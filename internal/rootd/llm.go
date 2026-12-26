package rootd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"agentbox/internal/decide"
	"agentbox/internal/ids"
	"agentbox/internal/llm"
)

// LLMUnit is the local LLM instance that keys has rootd restart on llm.recycle (§6.3).
const LLMUnit = llm.TaskUnit

// The model watch (#287): rootd looks for the pinned model every modelEvery; one missing for modelMissingAfter raises
// ALERT model_missing, again every modelAlertEvery while it stays missing. decide's watch (#31) looks for its socket
// on the same tick, and alerts at most every decideAlertEvery. It also asks agentboxd whether this box is too slow for
// decide (#983), and alerts once.
const (
	modelEvery        = time.Minute
	modelMissingAfter = time.Hour
	modelAlertEvery   = 24 * time.Hour
	decideAlertEvery  = time.Hour
)

// llmStopWait bounds the wait for the old instance's cgroup to empty after its stop. A var for tests.
var llmStopWait = 30 * time.Second

// llmState is llm.recycle's: one restart at a time, at most once a minute; and the model watch's, when rootd first
// saw the model missing and when it last alerted, in memory: a rootd restart starts the hour again.
type llmState struct {
	mu   sync.Mutex
	last time.Time

	watchMu      sync.Mutex
	missingSince time.Time
	alerted      time.Time
	decideOff    time.Time // when decide's watch first saw its socket missing, with the model in place
	decideAlert  time.Time // its last decide_off
	slowAlerted  bool      // decide_slow went out
}

// llmRecycle answers keys' llm.recycle (§6.3, #287): a fresh agentbox-llm@task, at most once a minute; a call within
// the minute waits for it. It answers ok only once the new instance is ready (recycleLLM); any other end is
// unavailable, and keys keeps the instance dirty.
func (s *server) llmRecycle() reply {
	s.llm.mu.Lock()
	defer s.llm.mu.Unlock()
	if wait := time.Until(s.llm.last.Add(time.Minute)); wait > 0 {
		time.Sleep(wait)
	}
	err := s.recycleLLM()
	s.llm.last = time.Now()
	if err != nil {
		log.Printf("llm.recycle: %v", err)
		return reply{"ok": false, "reason": "unavailable"}
	}
	log.Printf("llm.recycle: %s restarted", LLMUnit)
	return reply{"ok": true}
}

// recycleLLM restarts only the task instance, as a stop and a start. A stop that hangs ends in the unit's SIGKILL after
// TimeoutStopSec=; then no process of the old instance may be left in its cgroup, so no old output reaches the new
// one's callers. The start job ends only once the unit's ExecStartPost saw /health answer 200, and the unit must then
// run with an InvocationID it did not have before.
func (s *server) recycleLLM() error {
	old, err := s.unitProps(LLMUnit, "InvocationID", "ControlGroup")
	if err != nil {
		return err
	}
	if _, err := s.systemctl("stop", "--", LLMUnit); err != nil {
		return err
	}
	if err := s.cgroupEmpty(old["ControlGroup"], llmStopWait); err != nil {
		return err
	}
	s.systemctl("reset-failed", "--", LLMUnit) // a start limit an earlier crash loop hit must not refuse this start
	if _, err := s.systemctl("start", "--", LLMUnit); err != nil {
		return err
	}
	now, err := s.unitProps(LLMUnit, "InvocationID", "ActiveState")
	if err != nil {
		return err
	}
	if now["ActiveState"] != "active" || now["InvocationID"] == "" || now["InvocationID"] == old["InvocationID"] {
		return fmt.Errorf("%s after the restart: %s, invocation %q (it was %q)", LLMUnit, now["ActiveState"], now["InvocationID"], old["InvocationID"])
	}
	return nil
}

// systemctl runs systemctl with args: the config's for tests.
func (s *server) systemctl(args ...string) ([]byte, error) {
	return s.systemctlIn(context.Background(), args...)
}

// systemctlIn is systemctl, killed once ctx ends.
func (s *server) systemctlIn(ctx context.Context, args ...string) ([]byte, error) {
	if s.cfg.Systemctl != nil {
		return s.cfg.Systemctl(args...)
	}
	out, err := exec.CommandContext(ctx, "systemctl", args...).CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("systemctl %s: %v: %s", strings.Join(args, " "), err, bytes.TrimSpace(out))
	}
	return out, nil
}

// unitProps are unit's properties, by name, as systemctl show prints them.
func (s *server) unitProps(unit string, props ...string) (map[string]string, error) {
	args := []string{"show"}
	for _, p := range props {
		args = append(args, "-p", p)
	}
	out, err := s.systemctl(append(args, "--", unit)...)
	if err != nil {
		return nil, err
	}
	return showProps(string(out)), nil
}

// showProps are the properties of one unit in systemctl show's output, by name.
func showProps(out string) map[string]string {
	m := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			m[k] = v
		}
	}
	return m
}

// cgroupEmpty waits up to d for the unit cgroup cg (ControlGroup=, "" for a unit that never ran) to hold no process:
// systemd removes the cgroup once it is empty, and a process the final SIGKILL could not end keeps it.
func (s *server) cgroupEmpty(cg string, d time.Duration) error {
	if cg == "" {
		return nil
	}
	root := s.cfg.CgroupRoot
	if root == "" {
		root = "/sys/fs/cgroup"
	}
	procs := filepath.Join(root, filepath.Clean("/"+cg), "cgroup.procs")
	for end := time.Now().Add(d); ; {
		b, err := os.ReadFile(procs)
		switch {
		case errors.Is(err, os.ErrNotExist), err == nil && len(bytes.TrimSpace(b)) == 0:
			return nil
		case err != nil:
			return err
		case time.Now().After(end):
			return fmt.Errorf("%s still holds processes %s of the old instance after %v", cg, strings.Join(strings.Fields(string(b)), " "), d)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// taskTainted answers keys' task.tainted{task} (§6.3 Instance taint): the effective taint auditd holds for a live task,
// or for a live attach session, which keys serves too (#90). unavailable is auditd's failure only, which keys answers
// with AUDIT_UNAVAILABLE; a request whose taint is unknown runs on no instance (#287).
func (s *server) taskTainted(task string) reply {
	holder := "task:" + task
	if ids.Is(ids.Session, task) {
		if _, ok := s.tasks.sessions.Load(task); !ok {
			return fail("not_live")
		}
		holder = "session:" + task
	} else if _, ok := s.tasks.agentOf(task); !ok {
		return fail("not_live")
	}
	t, _, err := s.tasks.effectiveTaint(holder)
	if err != nil {
		return fail("unavailable")
	}
	return reply{"ok": true, "tainted": t}
}

func (s *server) modelPath() string {
	if s.cfg.Model != "" {
		return s.cfg.Model
	}
	return llm.Model
}

// modelInPlace says the pinned model is installed: the root step's file, of the pinned size.
func modelInPlace(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode().IsRegular() && fi.Size() == llm.ModelBytes
}

// modelLoop is the model watch (#287), every modelEvery until ctx ends.
func (s *server) modelLoop(ctx context.Context) {
	t := time.NewTicker(modelEvery)
	defer t.Stop()
	for {
		s.checkModel()
		s.checkDecide()
		s.checkDecideSpeed()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// checkModel sends ALERT model_missing and an ntfy alert once the pinned model has been missing for an hour, and again
// each day it stays missing: a box whose fetch keeps failing outside never fails a unit, so this is how a human hears.
func (s *server) checkModel() {
	now, in := s.clock(), modelInPlace(s.modelPath())
	m := &s.llm
	m.watchMu.Lock()
	defer m.watchMu.Unlock()
	switch {
	case in:
		m.missingSince, m.alerted = time.Time{}, time.Time{}
		return
	case m.missingSince.IsZero():
		m.missingSince = now
		return
	case now.Sub(m.missingSince) < modelMissingAfter, !m.alerted.IsZero() && now.Sub(m.alerted) < modelAlertEvery:
		return
	}
	m.alerted = now
	s.modelAlert("model_missing", "agentbox: local LLM model missing", fmt.Sprintf("The local LLM model (%s) has been missing for %v: "+
		"agentbox-model-fetch has not installed it, so /local requests get 403 and decide has no instance. See journalctl -u agentbox-model-fetch.",
		llm.ModelName, now.Sub(m.missingSince).Round(time.Minute)))
}

// modelAlert audits one ALERT with reason, and queues the ntfy alert title with msg.
func (s *server) modelAlert(reason, title, msg string) {
	log.Printf("ALERT %s: %s", reason, msg)
	go func() {
		if s.audit != nil {
			if err := s.audit(map[string]any{"type": "ALERT", "reason": reason}); err != nil {
				log.Printf("ALERT %s not audited: %v", reason, err)
			}
		}
		if s.cfg.Alert != nil {
			if err := s.cfg.Alert(title, msg); err != nil {
				log.Printf("alert not queued: %v", err)
			}
		}
	}()
}

func (s *server) decideSock() string {
	if s.cfg.DecideSock != "" {
		return s.cfg.DecideSock
	}
	return llm.DecideSock
}

// decideUp says decide's socket is there: PID 1 binds it only once the pinned model is in place (#287).
func decideUp(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode().Type() == fs.ModeSocket
}

// checkDecide is decide's watch (#31): with the pinned model in place, decide's socket missing at two ticks in a row
// raises ALERT decide_off and an ntfy alert, at most once every decideAlertEvery while it stays missing: no op
// escalates and no ask has a label meanwhile, though agentboxd lets every op through (§5.5). Without the model decide
// has no instance by design, and model_missing, which says so, is the alert: a box whose fetch fails hears once a day,
// not once an hour, and a gate box, which fetches no model, never.
func (s *server) checkDecide() {
	now, up, model := s.clock(), decideUp(s.decideSock()), modelInPlace(s.modelPath())
	m := &s.llm
	m.watchMu.Lock()
	defer m.watchMu.Unlock()
	switch {
	case up || !model:
		m.decideOff = time.Time{}
		return
	case m.decideOff.IsZero():
		m.decideOff = now // a tick's grace: the model's root step starts the socket just after the model lands
		return
	case !m.decideAlert.IsZero() && now.Sub(m.decideAlert) < decideAlertEvery:
		return
	}
	m.decideAlert = now
	s.modelAlert("decide_off", "agentbox: decide is off", fmt.Sprintf("decide's socket (%s) has been missing since %s, with the model in place: "+
		"decide checks no op, so no op escalates and no ask has a label. See systemctl status %s.",
		s.decideSock(), m.decideOff.UTC().Format(time.RFC3339), llm.DecideSocket))
}

// decideSpeed is what agentboxd knows of this box's speed (decide.Speed), which it tells only on svc-gate.sock.
func decideSpeed() (decide.Speed, error) {
	line, err := svcLineFor("gate", map[string]any{"call": "decide"}, 2*time.Second)
	if err != nil {
		return decide.Speed{}, err
	}
	var r struct {
		OK, Known, Slow bool
		TookMs          int64
	}
	if err := json.Unmarshal(line, &r); err != nil || !r.OK {
		return decide.Speed{}, fmt.Errorf("agentboxd's answer %.200q", line)
	}
	return decide.Speed{Known: r.Known, Slow: r.Slow, Took: time.Duration(r.TookMs) * time.Millisecond}, nil
}

// checkDecideSpeed is decide's watch for a box that is too slow (#983): agentboxd turned decide off, and one ALERT
// decide_slow and one ntfy alert say so, once for each start of rootd, since only a faster processor changes it.
func (s *server) checkDecideSpeed() {
	v, err := decideSpeed()
	m := &s.llm
	m.watchMu.Lock()
	defer m.watchMu.Unlock()
	if err != nil || !v.Slow || m.slowAlerted {
		return
	}
	m.slowAlerted = true
	s.modelAlert("decide_slow", "agentbox: decide is off, this box is too slow", fmt.Sprintf("A typical question to decide's model takes %v on this box, and "+
		"decide needs %v or less. So decide checks no op: each op runs or asks as your policies say, and no ask has a label. agentboxd measures "+
		"again each time it starts.", v.Took, decide.Limit))
}

// decideStatus is agentbox status's decide section (#31): its socket, on or off and why, how long a typical question
// takes (#983), since when decide's watch saw the socket missing with the model in place, and its last decide_off.
func (s *server) decideStatus() map[string]any {
	st := map[string]any{"socket": s.decideSock(), "state": "on"}
	v, err := decideSpeed()
	switch {
	case err != nil:
		st["speed"] = "unknown: agentboxd gave no answer: " + err.Error()
	case v.Known:
		st["speed"] = fmt.Sprintf("a typical question takes %v, and decide needs %v or less", v.Took, decide.Limit)
	case v.Took > 0:
		st["speed"] = fmt.Sprintf("not known yet: a typical question took %v at best so far, and decide needs %v or less", v.Took, decide.Limit)
	default:
		st["speed"] = "not measured yet"
	}
	switch {
	case !decideUp(s.decideSock()):
		st["state"], st["why"] = "off", "its socket is missing"
	case v.Slow:
		st["state"], st["why"] = "off", "this box is too slow"
	}
	s.llm.watchMu.Lock()
	defer s.llm.watchMu.Unlock()
	if !s.llm.decideOff.IsZero() {
		st["offSince"] = s.llm.decideOff.UTC().Format(time.RFC3339)
	}
	if !s.llm.decideAlert.IsZero() {
		st["alerted"] = s.llm.decideAlert.UTC().Format(time.RFC3339)
	}
	return st
}

// modelStatus is agentbox status's model section (#287): the pin, whether it is in place, since when it is missing,
// and each instance unit's state.
func (s *server) modelStatus() map[string]any {
	st := map[string]any{"name": llm.ModelName, "sha256": llm.ModelSHA256, "bytes": llm.ModelBytes, "url": llm.ModelURL, "state": "installed"}
	if !modelInPlace(s.modelPath()) {
		st["state"] = "missing"
		s.llm.watchMu.Lock()
		if !s.llm.missingSince.IsZero() {
			st["missingSince"] = s.llm.missingSince.UTC().Format(time.RFC3339)
		}
		s.llm.watchMu.Unlock()
	}
	for name, unit := range map[string]string{"task": llm.TaskUnit, "decide": llm.DecideUnit} {
		st[name] = "unknown"
		if p, err := s.unitProps(unit, "ActiveState"); err == nil && p["ActiveState"] != "" {
			st[name] = p["ActiveState"]
		}
	}
	return st
}
