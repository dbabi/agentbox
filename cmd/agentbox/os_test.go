package main

import (
	"encoding/json"
	"errors"
	"flag"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"agentbox/internal/rootd/gens"
)

// TestOSArgs: agentbox os refuses words that name no one change of the OS before anything reaches rootd, and root's old
// approval by the plan's hash is an unknown flag (#740).
func TestOSArgs(t *testing.T) {
	got := fakeAdmin(t, `{"ok":true}`)
	const expected = "expected --install PKG[=VERSION], --remove PKG, unit enable|disable UNIT, rollback GEN or update"
	for _, tc := range []struct{ args, want string }{
		{"os", "expected plan, unit, rollback, update, update-policy, apply, status, health, mark-last-good or service-state"},
		{"os plan", "os plan: " + expected},
		{"os apply", "os apply: " + expected},
		{"os apply --no-reboot", "os apply: " + expected},
		{"os plan --install systemd stray", "each is a change of its own"},
		{"os plan --install hello --remove jq", "each is a change of its own"},
		{"os apply update --install hello", "each is a change of its own"},
		{"os unit", "os unit: " + expected},
		{"os unit mask ssh.service", "os unit: " + expected},
		{"os unit enable", "os unit: " + expected},
		{"os unit enable a.service b.service", "os unit: " + expected},
		{"os rollback", "os rollback: " + expected},
		{"os rollback gen-01", `"gen-01" is no generation`},
		{"os rollback latest", `"latest" is no generation`},
		{"os update now", "os update: " + expected},
		{"os update-policy", "os update-policy: --policy delta or off is required"},
		{"os update-policy delta", `unexpected argument "delta"`},
		{"os update-policy --policy on", "os update-policy: --policy delta or off is required"},
		{"os status x", `unexpected argument "x"`},
		{"os service-state", "expected check ntfy|tailscale"},
		{"os service-state check", "expected check ntfy|tailscale"},
		{"os service-state restore ntfy", "expected check ntfy|tailscale"},
		{"os service-state check ntfy tailscale", "expected check ntfy|tailscale"},
		{"os service-state check ssh", `no service "ssh"`},
		{"os frobnicate", `unknown subcommand "frobnicate"`},
		{"os apply --approve " + strings.Repeat("a", 64), "usage"},
		{"os plan --install hello --no-reboot", "usage"},
		{"os plan --install hello --reinstall", "usage"},
		{"os update --no-reboot", "usage"},
	} {
		if err := run(strings.Fields(tc.args)); err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(tc.want, "usage") != errors.Is(err, errUsage) {
			t.Errorf("%s: %v, want %q", tc.args, err, tc.want)
		}
	}
	if l := got(); len(l) != 0 {
		t.Errorf("rootd was asked %q", l)
	}
	for _, a := range []string{"--help", "help"} {
		if err := run([]string{"os", a}); !errors.Is(err, flag.ErrHelp) {
			t.Errorf("os %s: %v", a, err)
		}
	}
}

// TestOSPlanLines: an admin's os commands are one os.plan line each, with neither now nor root's flags, and name the
// laptop's step for the P that rootd made; a refusal prints rootd's whole reply and fails (#740).
func TestOSPlanLines(t *testing.T) {
	const pnd = "pnd_01MAHF17A9SD0X0HGMBVCY9JKN"
	got := fakeAdmin(t, `{"h":"ab","ok":true,"pending":"`+pnd+`"}`)
	for i, tc := range []struct{ args, line string }{
		{"os plan --install hello --install jq=1.7.1-3", `{"args":{"packages":["hello","jq=1.7.1-3"]},"op":"os.plan","target":"os.pkg.install"}`},
		{"os plan --install systemd --install base-files --install apt=3.2.1 --install systemd", // the op takes a sorted list
			`{"args":{"packages":["apt=3.2.1","base-files","systemd"]},"op":"os.plan","target":"os.pkg.install"}`},
		{"os plan --remove jq --remove hello --remove jq", `{"args":{"packages":["hello","jq"]},"op":"os.plan","target":"os.pkg.remove"}`},
		{"os unit enable fstrim.timer", `{"args":{"unit":"fstrim.timer"},"op":"os.plan","target":"os.unit.enable"}`},
		{"os unit disable fstrim.timer", `{"args":{"unit":"fstrim.timer"},"op":"os.plan","target":"os.unit.disable"}`},
		{"os rollback gen-2", `{"args":{"gen":2},"op":"os.plan","target":"os.rollback"}`},
		{"os rollback 2", `{"args":{"gen":2},"op":"os.plan","target":"os.rollback"}`},
		{"os update", `{"args":{},"op":"os.plan","target":"os.update"}`},
	} {
		out, err := stdout(t, func() error { return run(strings.Fields(tc.args)) })
		if l := got(); err != nil || len(l) != i+1 || l[i] != tc.line || !strings.Contains(string(out), "on the laptop, run agentbox approve "+pnd) {
			t.Errorf("%s: %v, sent %q, want %s; printed %s", tc.args, err, l, tc.line, out)
		}
	}
	fakeAdmin(t, `{"denial":{"code":"FLOOR_NEVER"},"error":"FLOOR_NEVER: Remv nftables 1.1.6-1: a protected package","ok":false}`)
	out, err := stdout(t, func() error { return run([]string{"os", "plan", "--remove", "nftables"}) })
	if err == nil || err.Error() != "os plan: refused" || !strings.Contains(string(out), "Remv nftables 1.1.6-1: a protected package") {
		t.Errorf("a refusal: %v, printed %s", err, out)
	}
}

// TestOSUpdatePolicyCLI: agentbox os update-policy is update.policy.set. delta names the laptop's step for the P that rootd
// made, and off, which takes effect at once, names none (#744).
func TestOSUpdatePolicyCLI(t *testing.T) {
	const pnd = "pnd_01MAHF17A9SD0X0HGMBVCY9JKN"
	for _, tc := range []struct{ policy, reply, want string }{
		{"delta", `{"h":"ab","ok":true,"pending":"` + pnd + `"}`, "on the laptop, run agentbox approve " + pnd},
		{"off", `{"changed":true,"ok":true,"policy":"off"}`, `"policy":"off"`},
	} {
		got := fakeAdmin(t, tc.reply)
		out, err := stdout(t, func() error { return run([]string{"os", "update-policy", "--policy", tc.policy}) })
		if err != nil || !strings.Contains(string(out), tc.want) || tc.policy == "off" && strings.Contains(string(out), "laptop") {
			t.Errorf("%s: %v, printed %s", tc.policy, err, out)
		}
		if l := got(); !slices.Equal(l, []string{`{"args":{"policy":"` + tc.policy + `"},"op":"update.policy.set"}`}) {
			t.Errorf("%s: sent %q", tc.policy, l)
		}
	}
}

// osRootd is rootd and the unit's journal under os apply: each os.status takes the next of locks, "" for none held.
type osRootd struct {
	op      string
	first   string   // os.plan's answer
	locks   []string // the lock's state at each look, and none after them; "down" is a rootd that doesn't answer, and stays so as the last
	journal []string // what the unit wrote by each look; the end has all that is left
	row     string   // pending.get's answer
	looks   int
	synced  bool
	got     []string
}

func (r *osRootd) answer(line string) string {
	r.got = append(r.got, line)
	switch {
	case strings.Contains(line, `"os.plan"`):
		return r.first
	case strings.Contains(line, `"pending.get"`):
		return r.row
	}
	st := ""
	if last := len(r.locks) - 1; r.looks <= last || r.locks[last] == "down" {
		st = r.locks[min(r.looks, last)]
	}
	r.looks++
	switch st {
	case "down":
		return ""
	case "slow": // it answers, but only once osPatience has passed
		time.Sleep(osPatience + 10*time.Millisecond)
		st = "build"
	case "":
		return `{"generations":[],"ok":true,"osLock":null}`
	case "other":
		return `{"generations":[],"ok":true,"osLock":{"gen":5,"name":"os.pkg.install","op":"pnd_other","state":"build","time":0}}`
	}
	return `{"generations":[],"ok":true,"osLock":{"gen":4,"name":"os.pkg.install","op":"` + r.op + `","state":"` + st + `","time":0}}`
}

// TestOSApply: root's os apply sends os.plan with now and its flags, follows the units of the generation that rootd builds,
// and prints their os: and agentbox: lines alone, escaped, each once (#740). It ends well once the trial is armed, with the
// line that names the entry, and with the row's end when the build fails, also across a restart of rootd. A kept
// generation's unit has run before: a rollback prints nothing from before its request (#743).
func TestOSApply(t *testing.T) {
	const pnd = "pnd_01MAHF17A9SD0X0HGMBVCY9JKN"
	saved, savedJ, savedS, poll, patience := gens.StateDir, unitJournal, journalSync, osPoll, osPatience
	t.Cleanup(func() {
		gens.StateDir, unitJournal, journalSync, osPoll, osPatience = saved, savedJ, savedS, poll, patience
	})
	osPoll = time.Millisecond
	started := `{"gen":4,"ok":true,"op":"` + pnd + `"}`
	built := []string{"os: clone gen-3 -> gen-4\nGet:1 http://ports.ubuntu.com hello\n", "Setting up hello\n fake\nos: dracut 7.0.0-43-generic\n", "",
		"os: boot once: agentbox-gen-4-7.0.0-43-generic\nagentbox: \x1b[2Jx\n"}
	for _, tc := range []struct {
		name, args, sent string
		first            string
		locks, journal   []string
		pending, row     string
		out, errOut, err string
	}{
		{"it is armed", "--install hello --no-reboot --reinstall", `{"args":{"packages":["hello"]},"noReboot":true,"now":true,"op":"os.plan","reinstall":true,"target":"os.pkg.install"}`,
			started, []string{"build", "build", "built", "armed"}, built, pnd, "",
			pnd + " builds gen-4\nbuilt gen-4: the next boot tries agentbox-gen-4-7.0.0-43-generic once; it commits once healthy, anything else falls back\n",
			"os: clone gen-3 -> gen-4\nos: dracut 7.0.0-43-generic\nos: boot once: agentbox-gen-4-7.0.0-43-generic\nagentbox: \\u001b[2Jx\n", ""},
		{"rootd restarts", "--remove hello", `{"args":{"packages":["hello"]},"now":true,"op":"os.plan","target":"os.pkg.remove"}`,
			started, []string{"build", "down", "down", "armed"}, built, pnd, "",
			pnd + " builds gen-4\nbuilt gen-4: the next boot tries agentbox-gen-4-7.0.0-43-generic once; it commits once healthy, anything else falls back\n",
			"os: clone gen-3 -> gen-4\nos: dracut 7.0.0-43-generic\nos: boot once: agentbox-gen-4-7.0.0-43-generic\nagentbox: \\u001b[2Jx\n", ""},
		{"rootd restarts twice, longer apart than the wait for one", "update", `{"args":{},"now":true,"op":"os.plan","target":"os.update"}`,
			started, []string{"down", "slow", "down", "armed"}, []string{""}, pnd, "",
			pnd + " builds gen-4\nbuilt gen-4: the next boot tries agentbox-gen-4-7.0.0-43-generic once; it commits once healthy, anything else falls back\n", "", ""},
		{"another row's trial is pending", "update", `{"args":{},"now":true,"op":"os.plan","target":"os.update"}`,
			started, []string{"armed"}, []string{""}, "pnd_other", "", pnd + " builds gen-4\n", "", "os apply: " + pnd + " has no trial of gen-4 pending"},
		{"the build fails", "unit enable fstrim.timer --no-reboot", `{"args":{"unit":"fstrim.timer"},"noReboot":true,"now":true,"op":"os.plan","target":"os.unit.enable"}`,
			started, []string{"build", ""}, []string{"os: clone gen-3 -> gen-4\n", "agentbox: ALERT: build gen-4 discarded: no btrfs.ko\n"}, "",
			`{"ok":true,"state":"failed","reason":"EFFECT_FAILED"}`, pnd + " builds gen-4\n",
			"os: clone gen-3 -> gen-4\nagentbox: ALERT: build gen-4 discarded: no btrfs.ko\n",
			"os apply: " + pnd + " ended failed EFFECT_FAILED: journalctl -u agentbox-rootd.service | grep " + pnd + " says why"},
		{"a rollback is armed", "rollback gen-4", `{"args":{"gen":4},"now":true,"op":"os.plan","target":"os.rollback"}`,
			started, []string{"build", "armed"}, []string{"os: clone gen-3 -> gen-4\nos: committed agentbox-gen-4-7.0.0-43-generic\n", // from before
				"os: update-grub\n", "os: boot once: agentbox-gen-4-7.0.0-43-generic\n"}, pnd, "",
			pnd + " goes back to gen-4\narmed gen-4: the next boot tries agentbox-gen-4-7.0.0-43-generic once; it commits once healthy, anything else falls back\n",
			"os: update-grub\nos: boot once: agentbox-gen-4-7.0.0-43-generic\n", ""},
		{"another row holds the lock by then", "rollback gen-4", `{"args":{"gen":4},"now":true,"op":"os.plan","target":"os.rollback"}`,
			started, []string{"other"}, []string{""}, "pnd_other", `{"ok":true,"state":"failed","reason":"EFFECT_FAILED"}`, pnd + " goes back to gen-4\n", "",
			"os apply: " + pnd + " ended failed EFFECT_FAILED"},
		{"rootd stays down", "update", `{"args":{},"now":true,"op":"os.plan","target":"os.update"}`,
			started, []string{"down"}, []string{""}, "", "", pnd + " builds gen-4\n", "", "os apply: rootd does not say how " + pnd + " goes on"},
		{"a refusal", "--install podman", `{"args":{"packages":["podman"]},"now":true,"op":"os.plan","target":"os.pkg.install"}`,
			`{"denial":{"code":"FLOOR_NEVER"},"error":"FLOOR_NEVER: Inst podman: a protected package","ok":false}`, nil, nil, "", "", "", "",
			"os apply: FLOOR_NEVER: Inst podman: a protected package"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// short only where rootd is down for longer: a machine that stands still for a moment must not look like that
			osPatience = time.Minute
			if len(tc.locks) > 0 && tc.locks[0] == "down" {
				osPatience = 40 * time.Millisecond
			}
			gens.StateDir = t.TempDir()
			if tc.pending != "" {
				b, _ := json.Marshal(gens.Pending{Gen: "gen-4", Entry: "agentbox-gen-4-7.0.0-43-generic", Op: tc.pending})
				os.WriteFile(filepath.Join(gens.StateDir, "pending.json"), b, 0o600)
			}
			r := &osRootd{op: pnd, first: tc.first, locks: tc.locks, row: tc.row, journal: tc.journal}
			fakeAdminFunc(t, func(line string) string {
				if a := r.answer(line); a != "" {
					return a + "\n"
				}
				return "" // the connection closes
			})
			asked := -1 // how many requests rootd had at the journal's first read
			unitJournal = func(unit, cursor string) ([]byte, error) {
				if unit != "osbuild-apply@gen-4.service" || filepath.Base(cursor) != "cursor" {
					t.Errorf("the journal of %s from %s", unit, cursor)
				}
				if asked < 0 {
					asked = len(r.got)
				}
				n := min(1, len(r.journal))
				if r.synced {
					n = len(r.journal)
				}
				l := strings.Join(r.journal[:n], "")
				r.journal = r.journal[n:]
				return []byte(l), nil
			}
			journalSync = func() { r.synced = true }
			var out []byte
			var err error
			errOut := stderr(t, func() {
				out, err = stdout(t, func() error { return run(append([]string{"os", "apply"}, strings.Fields(tc.args)...)) })
			})
			if string(out) != tc.out || errOut != tc.errOut || (err == nil) != (tc.err == "") || err != nil && !strings.HasPrefix(err.Error(), tc.err) {
				t.Errorf("printed %q and %q, %v; want %q and %q, %q", out, errOut, err, tc.out, tc.errOut, tc.err)
			}
			if r.got[0] != tc.sent {
				t.Errorf("sent %s, want %s", r.got[0], tc.sent)
			}
			if rb := strings.HasPrefix(tc.args, "rollback"); rb != (asked == 0) {
				t.Errorf("the journal was first read after %d requests", asked)
			}
			if n := len(r.locks); n > 0 && r.locks[n-1] != "down" && (!r.synced || r.looks != n) {
				t.Errorf("the journal's end waited for: %v; looked %d times, want %d", r.synced, r.looks, n)
			}
		})
	}
}

// TestOSStatusCLI: agentbox os status is os.status for a human: the entries that run and boot by default, how far behind
// the kernel is (#116), what holds the OS, the update policy and each generation (#740).
func TestOSStatusCLI(t *testing.T) {
	got := fakeAdmin(t, `{"generations":[{"booted":false,"committed":false,"gen":2,"kernel":"7.0.0-42-generic"},{"booted":true,"committed":true,"gen":3,"kernel":"7.0.0-43-generic"}],`+
		`"kernelLag":{"days":9,"kernel":"7.0.0-43-generic","newest":"7.0.0-48"},"lastMaint":null,"ok":true,"osLock":{"gen":4,"name":"os.pkg.install","op":"pnd_1","state":"armed","time":1798000000000},"updatePolicy":"off"}`)
	out, err := stdout(t, func() error { return run([]string{"os", "status"}) })
	if want := "booted:      agentbox-gen-3-7.0.0-43-generic\ncommitted:   agentbox-gen-3-7.0.0-43-generic\n" +
		"kernel:      7.0.0-43-generic, 9 days behind (the newest signed one seen is 7.0.0-48)\n" +
		"OS lock:     pnd_1 (os.pkg.install) for gen-4: armed, since " + utcMs(1798000000000) + "\nupdates:     off\n" +
		"gen-2   kernel=7.0.0-42-generic\ngen-3   kernel=7.0.0-43-generic\n"; err != nil || string(out) != want {
		t.Errorf("%v, printed\n%s\nwant\n%s", err, out, want)
	}
	if l := got(); !slices.Equal(l, []string{`{"op":"os.status"}`}) {
		t.Errorf("sent %q", l)
	}
	for lag, kernel := range map[string]string{"null": "unknown", `{"days":0,"kernel":"7.0.0-43-generic","newest":null}`: "7.0.0-43-generic, no newer signed one seen"} {
		fakeAdmin(t, `{"generations":[],"kernelLag":`+lag+`,"lastMaint":null,"ok":true,"osLock":null,"updatePolicy":"off"}`)
		if out, err := stdout(t, func() error { return run([]string{"os", "status"}) }); err != nil ||
			string(out) != "booted:      unknown\ncommitted:   unknown\nkernel:      "+kernel+"\nOS lock:     free\nupdates:     off\n" {
			t.Errorf("nothing listed, kernelLag %s: %v, %s", lag, err, out)
		}
	}
	for _, tc := range []struct{ rep, want string }{ // the policy and the last night (#744)
		{`"updatePolicy":"off","updatePolicyWhy":"no approver has signed it","lastMaint":{"at":1798000000000,"lists":"refreshed","os":"off","detail":"no approver has signed it"}`,
			"updates:     off: no approver has signed it\nlast maint:  " + utcMs(1798000000000) + ": off: no approver has signed it\n"},
		{`"updatePolicy":"delta","lastMaint":{"at":1798000000000,"lists":"refreshed","os":"started","detail":"pnd_1: 3 changes","op":"pnd_1","why":"outside_delta","held":["hello","jq-"],"state":"failed","reason":"STALE:stale_base"}`,
			"updates:     delta\nlast maint:  " + utcMs(1798000000000) + ": started: pnd_1: 3 changes (failed STALE:stale_base)\n" +
				"held:        hello, jq- (outside_delta): agentbox os update plans them\n"},
	} {
		fakeAdmin(t, `{"generations":[],"kernelLag":null,"ok":true,"osLock":null,`+tc.rep+`}`)
		if out, err := stdout(t, func() error { return run([]string{"os", "status"}) }); err != nil ||
			string(out) != "booted:      unknown\ncommitted:   unknown\nkernel:      unknown\nOS lock:     free\n"+tc.want {
			t.Errorf("%v, printed\n%s\nwant\n%s", err, out, tc.want)
		}
	}
	fakeAdmin(t, `{"error":"no gens","ok":false}`)
	if out, err := stdout(t, func() error { return run([]string{"os", "status"}) }); err == nil || !strings.Contains(string(out), "no gens") {
		t.Errorf("a refusal: %v, %s", err, out)
	}
}

// TestMarkLastGoodOnce: os mark-last-good is firstboot's alone. Once .firstboot-done exists it refuses, before it takes the
// lock or touches /bootpart (#740).
func TestMarkLastGoodOnce(t *testing.T) {
	saved, savedDir := firstbootDone, gens.StateDir
	t.Cleanup(func() { firstbootDone, gens.StateDir = saved, savedDir })
	dir := t.TempDir()
	firstbootDone, gens.StateDir = filepath.Join(dir, ".firstboot-done"), filepath.Join(dir, "os")
	os.WriteFile(firstbootDone, nil, 0o600)
	if err := run([]string{"os", "mark-last-good"}); err == nil || !strings.Contains(err.Error(), "only firstboot runs it") {
		t.Errorf("after firstboot: %v", err)
	}
	firstbootDone = filepath.Join(firstbootDone, "x") // ENOTDIR: whether firstboot is done is unknown
	if err := run([]string{"os", "mark-last-good"}); !errors.Is(err, syscall.ENOTDIR) {
		t.Errorf("an unreadable mark: %v", err)
	}
	if _, err := os.Stat(gens.StateDir); err == nil {
		t.Error("a refused run touched the box")
	}
}

// TestBootpartWriters pins who writes /bootpart (#740): of gens' functions that do, directly or through another one, only
// osbuild-apply@'s command calls any outside gens, but for firstboot's mark-last-good, and hack/powercut's program for the
// write on its own. rootd starts those units, as its sandbox has /bootpart read-only, and nobody else does.
func TestBootpartWriters(t *testing.T) {
	root := "../.."
	fset := token.NewFileSet()
	parse := func(p string) *ast.File {
		f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	// calls is the functions each function of gens names, called or passed on: its own variables are none
	calls := map[string][]string{}
	files, _ := filepath.Glob(filepath.Join(root, "internal/rootd/gens/*.go"))
	for _, p := range files {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		for _, d := range parse(p).Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			local := map[string]bool{}
			var ids []string
			ast.Inspect(fn, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.Field:
					for _, id := range n.Names {
						local[id.Name] = true
					}
				case *ast.AssignStmt:
					for _, e := range n.Lhs {
						if id, ok := e.(*ast.Ident); ok && n.Tok == token.DEFINE {
							local[id.Name] = true
						}
					}
				case *ast.ValueSpec:
					for _, id := range n.Names {
						local[id.Name] = true
					}
				case *ast.Ident:
					ids = append(ids, n.Name)
				}
				return true
			})
			calls[fn.Name.Name] = slices.DeleteFunc(ids, func(id string) bool { return local[id] || id == fn.Name.Name })
		}
	}
	// a writer replaces a file GRUB reads, writes committed, or makes or deletes a boot dir under gens/
	writer := map[string]bool{"replaceForGrub": true, "discard": true}
	for name, ids := range calls {
		if slices.Contains(ids, "Committed") && slices.Contains(ids, "WriteAtomic") || name == "Build" {
			writer[name] = true
		}
	}
	for grew := true; grew; {
		grew = false
		for name, ids := range calls {
			if !writer[name] && slices.ContainsFunc(ids, func(id string) bool { return writer[id] }) {
				writer[name], grew = true, true
			}
		}
	}
	var exported []string
	for name := range writer {
		if ast.IsExported(name) {
			exported = append(exported, name)
		}
	}
	slices.Sort(exported)
	if want := []string{"Arm", "ArmUpdate", "Build", "Commit", "Disarm", "FixGrub", "MarkLastGood", "PruneGens", "SetGrubEnv", "Settle", "SettleBoot", "UpdateGrub"}; !slices.Equal(exported, want) {
		t.Errorf("gens' writers of /bootpart are %q, want %q: a new one needs its caller pinned here", exported, want)
	}
	allowed := map[string]bool{ // file: function
		"cmd/agentbox/osbuild.go: Arm": true, "cmd/agentbox/osbuild.go: Build": true, "cmd/agentbox/osbuild.go: Commit": true,
		"cmd/agentbox/osbuild.go: Disarm": true, "cmd/agentbox/osbuild.go: FixGrub": true, "cmd/agentbox/osbuild.go: SettleBoot": true,
		"cmd/agentbox/os.go: MarkLastGood": true, "hack/powercut/grubenv/main.go: SetGrubEnv": true,
		"cmd/agentbox/update.go: ArmUpdate": true, "cmd/agentbox/update.go: Disarm": true, // update-agentbox.service
		"internal/rootd/osexec.go: RunApply": true, // the one start of an osbuild-apply@ unit
	}
	used := map[string]bool{}
	n := 0
	for _, dir := range []string{"cmd", "internal", "hack", "install"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") || strings.Contains(p, "internal/rootd/gens/") {
				return err
			}
			n++
			rel, _ := filepath.Rel(root, p)
			ast.Inspect(parse(p), func(n ast.Node) bool {
				if s, ok := n.(*ast.SelectorExpr); ok {
					if x, ok := s.X.(*ast.Ident); ok && x.Name == "gens" && (writer[s.Sel.Name] || s.Sel.Name == "RunApply") {
						if at := rel + ": " + s.Sel.Name; allowed[at] {
							used[at] = true
						} else {
							t.Errorf("%s: gens.%s is called outside osbuild-apply@: rootd starts that unit for it", fset.Position(s.Pos()), s.Sel.Name)
						}
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if n < 100 || len(used) != len(allowed) {
		t.Errorf("read %d files, found the callers %v of %v", n, used, allowed)
	}
	unit, err := os.ReadFile(filepath.Join(root, "systemd/agentbox-rootd.service"))
	if err != nil {
		t.Fatal(err)
	}
	strict := false
	for l := range strings.Lines(string(unit)) {
		l = strings.TrimSpace(l)
		strict = strict || l == "ProtectSystem=strict"
		if strings.HasPrefix(l, "ReadWritePaths=") && strings.Contains(l, "/boot") {
			t.Errorf("rootd's sandbox writes /bootpart: %s", l)
		}
	}
	if !strict {
		t.Error("agentbox-rootd.service has no ProtectSystem=strict, so /bootpart is writable there")
	}
}

// stderr is what f prints there.
func stderr(t *testing.T, f func()) string {
	t.Helper()
	saved := os.Stderr
	defer func() { os.Stderr = saved }()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	done := make(chan string)
	go func() { b, _ := io.ReadAll(r); done <- string(b) }()
	f()
	w.Close()
	return <-done
}
