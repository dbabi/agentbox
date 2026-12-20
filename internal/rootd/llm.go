package rootd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/llm"
)

// LLMUnit is the local LLM instance that keys has rootd restart on llm.recycle (§6.3).
const LLMUnit = llm.TaskUnit

// The model watch (#287): rootd looks for the pinned model every modelEvery; one missing for modelMissingAfter raises
// ALERT model_missing, again every modelAlertEvery while it stays missing.
const (
	modelEvery        = time.Minute
	modelMissingAfter = time.Hour
	modelAlertEvery   = 24 * time.Hour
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
	if s.cfg.Systemctl != nil {
		return s.cfg.Systemctl(args...)
	}
	out, err := exec.Command("systemctl", args...).CombinedOutput()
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
	m := map[string]string{}
	for _, l := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			m[k] = v
		}
	}
	return m, nil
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
	msg := fmt.Sprintf("The local LLM model (%s) has been missing for %v: agentbox-model-fetch has not installed it, so "+
		"/local requests get 403 and decide has no instance. See journalctl -u agentbox-model-fetch.", llm.ModelName, now.Sub(m.missingSince).Round(time.Minute))
	log.Printf("ALERT model_missing: %s", msg)
	go func() {
		if s.audit != nil {
			if err := s.audit(map[string]any{"type": "ALERT", "reason": "model_missing"}); err != nil {
				log.Printf("ALERT model_missing not audited: %v", err)
			}
		}
		if s.cfg.Alert != nil {
			if err := s.cfg.Alert("agentbox: local LLM model missing", msg); err != nil {
				log.Printf("alert not queued: %v", err)
			}
		}
	}()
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
