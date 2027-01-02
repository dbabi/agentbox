package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"agentbox/internal/fw"
	"agentbox/internal/rootd"
	"agentbox/internal/rootd/gens"
)

// testBox is the file only a gate install writes (hack/gate.sh, #736): without it no daemon runs a test hook, so a
// drop-in copied from a gate can't switch a floor off on a real box. Tests point it elsewhere.
var testBox = "/etc/agentbox/test-box"

// onTestBox reports whether this box is a test box, which every test hook needs: the daemons' and the laptop CLI's.
func onTestBox() bool { _, err := os.Stat(testBox); return err == nil }

// hookPrefix starts every test hook's name: each is a gate's, set in a drop-in on a test VM (#361).
const hookPrefix = "AGENTBOX_TEST_"

// hookNames are the test hooks env sets, by name, sorted: an empty value sets none, as every hook reads it.
func hookNames(env []string) []string {
	var h []string
	for _, kv := range env {
		if n, v, _ := strings.Cut(kv, "="); strings.HasPrefix(n, hookPrefix) && v != "" {
			h = append(h, n)
		}
	}
	slices.Sort(h)
	return slices.Compact(h)
}

// hookGuard is the first start check of each daemon that reads a test hook, rootd, agentboxd, auditd, the proxy and keys
// (#736): a hook on a box with no test-box file refuses the start with rootd's refusal status, which their units keep
// from restarting, so the journal has one line.
func hookGuard(daemon string) error {
	h := hookNames(os.Environ())
	if len(h) == 0 || onTestBox() {
		return nil
	}
	return fmt.Errorf("%s: test hooks %s are set but %s is absent, %w: only a gate install writes it, so a test hook runs only on a test box",
		daemon, strings.Join(h, " "), testBox, rootd.ErrRefused)
}

// statusSections are the sections of rootd's status reply that agentbox status prints, in this order, before the test
// hooks (#736). Each milestone 7 issue that fills one adds its key to the reply: os (#29), kernel (#116), image
// (#757), clis (#122), model (#287), decide (#31) and onfailure (#755). taint has a line for each active agent (#951), memory
// one for each whose facts a person should know about (#963), asks one for each near a cap on its asks (#975), and cleanup one
// for each removed agent whose data isn't gone yet (#1014).
var statusSections = []string{"release", "os", "kernel", "image", "clis", "model", "decide", "onfailure", "taint", "memory", "asks", "cleanup"}

// cmdStatus is agentbox status (#736): rootd's status reply, a section at a time in statusSections' order, then the
// test hooks each agentbox unit runs with. --banner, the login banner's, prints the OS lock while an OS change is under
// way (#29), and the hooks only on a box that has one on or the test-box file; it calls no daemon and never fails, so no
// login waits on it.
func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	banner := fs.Bool("banner", false, "only an OS change under way and the test hooks that are on, for the login banner")
	if err := parse(fs, args); err != nil {
		return err
	}
	hooks, herr := unitHooks(statusUnits(), systemctlShow)
	tb := onTestBox()
	if *banner {
		fmt.Print(printable(rootd.OSBanner(fw.RootdDB)))
		if herr == nil && (len(hooks) > 0 || tb) {
			fmt.Print(hooksSection(hooks, tb))
		}
		return nil
	}
	line, err := adminLineFor(map[string]any{"op": "status"}, "rootd status", 10*time.Second)
	var rep map[string]json.RawMessage
	if err == nil {
		err = json.Unmarshal(line, &rep)
	}
	for _, s := range statusSections {
		if b, ok := rep[s]; ok {
			fmt.Print(section(s, b))
		}
	}
	if err != nil {
		fmt.Printf("rootd\n  %s\n", printable(err.Error()))
	}
	if herr != nil {
		fmt.Printf("test hooks\n  unknown: %s\n", printable(herr.Error()))
	} else {
		fmt.Print(hooksSection(hooks, tb))
	}
	return errors.Join(err, herr)
}

// section prints one status section: its name, then each of its keys, sorted, with its JSON value, escaped.
func section(name string, b json.RawMessage) string {
	var m map[string]json.RawMessage
	if json.Unmarshal(b, &m) != nil {
		return name + "\n  " + printable(string(b)) + "\n"
	}
	var w strings.Builder
	w.WriteString(name + "\n")
	for _, k := range slices.Sorted(maps.Keys(m)) {
		v := string(m[k])
		var s string
		if json.Unmarshal(m[k], &s) == nil {
			v = s
		}
		fmt.Fprintf(&w, "  %s: %s\n", printable(k), printable(v))
	}
	return w.String()
}

// hooksSection is the test hooks section: each unit that runs with a hook, and its hooks.
func hooksSection(hooks map[string][]string, testBoxFile bool) string {
	head := "test hooks\n"
	if testBoxFile {
		head = "test hooks (a test box: " + testBox + " exists)\n"
	}
	if len(hooks) == 0 {
		return head + "  none\n"
	}
	var w strings.Builder
	w.WriteString(head)
	for _, u := range slices.Sorted(maps.Keys(hooks)) {
		fmt.Fprintf(&w, "  %s: %s\n", u, strings.Join(hooks[u], " "))
	}
	return w.String()
}

// statusUnits are the units whose test hooks agentbox status lists: the release's. Tests replace it.
var statusUnits = releaseUnits

// releaseUnits are the services the running release ships, but templates: <release>/systemd/*.service.
func releaseUnits() []string {
	exe, err := os.Executable()
	if err != nil {
		return nil
	}
	es, _ := os.ReadDir(filepath.Join(filepath.Dir(filepath.Dir(exe)), "systemd"))
	var u []string
	for _, e := range es {
		if strings.HasSuffix(e.Name(), ".service") && !strings.Contains(e.Name(), "@") {
			u = append(u, e.Name())
		}
	}
	return u
}

// systemctlShow is systemd's Id and Environment of each unit, in one call that a login never waits 2 s past.
var systemctlShow = func(units []string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "systemctl", append([]string{"show", "-p", "Id", "-p", "Environment", "--"}, units...)...).Output()
}

// unitHooks are the test hooks each of units runs with, as systemd has its Environment= (#736): the units with one,
// each with its hook names, sorted. shortcut: a hook from EnvironmentFile= or the manager's own environment is not
// listed (hookGuard still refuses it on a box that is not a test box); read those too if a gate ever sets one so.
func unitHooks(units []string, show func([]string) ([]byte, error)) (map[string][]string, error) {
	hooks := map[string][]string{}
	if len(units) == 0 {
		return hooks, nil
	}
	out, err := show(units)
	if err != nil {
		return nil, fmt.Errorf("systemctl show: %v", err)
	}
	for _, block := range bytes.Split(out, []byte("\n\n")) {
		var id string
		var env []string
		for _, l := range strings.Split(string(block), "\n") {
			if v, ok := strings.CutPrefix(l, "Id="); ok {
				id = v
			} else if v, ok := strings.CutPrefix(l, "Environment="); ok {
				for _, f := range strings.Fields(v) { // a quoted value with a space splits, but its hook name stays whole
					env = append(env, strings.Trim(f, `"`))
				}
			}
		}
		if h := hookNames(env); id != "" && len(h) > 0 {
			hooks[id] = h
		}
	}
	return hooks, nil
}

// bannerScript is the login banner (§3.2): pam_motd runs it at each login. It prints what the release check of this boot wrote
// for the PC's screen, which nobody sees who comes over SSH (#1167), then the OS lock while an OS change is under way and the
// test hooks that are on.
const bannerScript = "#!/bin/sh\n# Written by agentbox reconcile (#736): the login banner shows why agentbox did not start, an OS change under way and the test hooks agentbox's units run with.\n" +
	"cat /run/issue.d/agentbox-release.issue 2>/dev/null\n" +
	"exec /var/lib/agentbox/current/bin/agentbox status --banner\n"

// ensureBanner writes the banner script into dir, the generation's update-motd.d, when it is not there as written;
// reconcile runs it at every boot, so every generation has it. A box with no dir has no banner to write.
func ensureBanner(dir string) error {
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return nil
	}
	p := filepath.Join(dir, "60-agentbox")
	if b, err := os.ReadFile(p); err == nil && string(b) == bannerScript {
		if fi, err := os.Stat(p); err == nil && fi.Mode().Perm() == 0o755 {
			return nil
		}
	}
	return gens.WriteAtomic(p, []byte(bannerScript), 0o755)
}

// ensurePath makes link, a name on PATH, a link to the release's binary target, so a person can paste each command that
// agentbox prints (§3.2, #949); reconcile runs it at every boot, so every generation has it. It repairs a link to another
// target. Anything else of that name is not agentbox's, and stays as it is. An error is a journal line alone: every
// command also works with the binary's full path, so the boot goes on.
func ensurePath(link, target string) {
	had, err := os.Readlink(link)
	switch {
	case err == nil && had == target:
		return
	case err == nil:
		err = os.Remove(link)
	case errors.Is(err, os.ErrNotExist):
		err = nil
	case errors.Is(err, syscall.EINVAL):
		err = fmt.Errorf("%s is not a link, so it stays as it is", link)
	}
	if err == nil {
		err = os.Symlink(target, link)
	}
	if err != nil {
		log.Printf("agentbox is not on PATH: %v", err)
	}
}
