package hack

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestGatePreflight (#147): the rootd and quota gates need a live public host. preflight.sh's preflight passes for a
// host that answers, any HTTP status included, and prints one ENV line with what the name resolved to for one that
// doesn't, under set -e as the gates run it, also for a name that doesn't resolve. With FLOW (rootd gate) or
// PREFLIGHT_NTFY (quota gate) on a port nothing listens on, or on a name that doesn't resolve, the gate exits 3 before
// its install; a run without the checks that need the host doesn't check it. An ENV line from the box makes the rootd
// gate's verdict ENV (exit 3), not the FAILs the dead host caused. The gates that plan an update stop in the same way
// when Tailscale's package repository (TSREPO) doesn't answer, and no script looks for another way to a host its network
// blocks (#888).
func TestGatePreflight(t *testing.T) {
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	for _, b := range []string{"curl", "python3"} {
		if _, err := exec.LookPath(b); err != nil {
			t.Skip(b + " not installed")
		}
	}
	srv := httptest.NewServer(http.NotFoundHandler()) // a 404 is still an answer
	defer srv.Close()
	up := strings.TrimPrefix(srv.URL, "http://")
	// Nobody answers on port 1, and the kernel never gives it to a program that asks for any free port. It does give away
	// a closed listener's port, so another test's server once answered here (#896).
	const dport = "1"
	const down = "127.0.0.1:" + dport
	// the ENV line's tail for down (connection refused), and for a .invalid name (RFC 6761: it never resolves)
	refused := regexp.QuoteMeta(down) + ` unreachable: resolved \[127\.0\.0\.1\]: curl: \(7\) `
	unknown := func(hp string) string { return regexp.QuoteMeta(hp) + ` unreachable: resolved \[\]: curl: \(6\) ` }
	status := func(err error) int {
		var e *exec.ExitError
		if errors.As(err, &e) {
			return e.ExitCode()
		}
		if err != nil {
			t.Fatal(err)
		}
		return 0
	}

	t.Run("preflight", func(t *testing.T) {
		uport := up[strings.LastIndex(up, ":")+1:]
		for _, c := range []struct {
			host, port, url string
			exit            int
			line            string // the one line it prints, "" for none
		}{
			{"127.0.0.1", uport, srv.URL + "/", 0, ""},
			{"127.0.0.1", dport, "http://" + down + "/", 3, refused},
			{"nohost.invalid", "80", "http://nohost.invalid/", 3, unknown("nohost.invalid:80")},
		} {
			out, err := exec.Command(dash, "-eu", "-c", `. ./preflight.sh && preflight "$@"`, "dash", c.host, c.port, c.url).CombinedOutput()
			s := status(err)
			if c.line == "" {
				if s != 0 || len(out) != 0 {
					t.Errorf("%s answers: exit %d, output %q; want 0 and none", c.url, s, out)
				}
				continue
			}
			re := regexp.MustCompile(`(?m)^ENV ` + c.line + `.+$`)
			if s != 3 || !re.Match(out) || strings.Count(string(out), "\n") != 1 {
				t.Errorf("%s doesn't answer: exit %d, output %q; want 3 and one line matching %s", c.url, s, out, re)
			}
		}
	})

	root := t.TempDir()
	for _, d := range []string{"llm-gate", "phone-gate"} {
		if err := os.MkdirAll(filepath.Join(root, "hack", d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"rootd-gate.sh", "quota-ntfy-gate.sh", "osplan-gate.sh", "osfloor-gate.sh", "osexec-gate.sh", "apply-gate.sh", "keys-gate.sh", "app-gate.sh", "service-state-gate.sh", "unit-rollback-gate.sh", "update-gate.sh", "llm-gate/model.sh", "phone-gate/host.sh", "clis.sh", "preflight.sh"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "hack", f), b, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// gate.sh (the install) and vm.sh stand-ins: each call is recorded, and fails
	called := filepath.Join(root, "called")
	for _, f := range []string{"gate.sh", "vm.sh"} {
		if err := os.WriteFile(filepath.Join(root, "hack", f), []byte("#!/bin/sh\necho \"${0##*/} $*\" >> "+called+"\nexit 1\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name, gate, env string
		args            []string
		exit            int
		install         bool   // gate.sh none ran
		out, line, says string // the gate's .vm file, a line it must hold, and what the gate must print
	}{
		{"rootd gate, FLOW down", "rootd-gate.sh", "FLOW=" + down, nil, 3, false, "rootd-gate.txt", `^ENV ` + refused, "rootd gate: ENV (network): rerun when 127.0.0.1 answers"},
		{"rootd gate, FLOW's name doesn't resolve", "rootd-gate.sh", "FLOW=nohost.invalid:80", nil, 3, false, "rootd-gate.txt", `^ENV ` + unknown("nohost.invalid:80"), "rootd gate: ENV (network): rerun when nohost.invalid answers"},
		{"rootd gate, FLOW up: the install runs", "rootd-gate.sh", "FLOW=" + up, []string{"install", "checks"}, 1, true, "", "", ""},
		{"rootd gate without checks: no preflight", "rootd-gate.sh", "FLOW=" + down, []string{"install"}, 1, true, "", "", ""},
		{"quota gate, ntfy down", "quota-ntfy-gate.sh", "PREFLIGHT_NTFY=" + down, nil, 3, false, "quota-ntfy-gate.txt", `^[0-9:]+ ENV ` + refused, "quota-ntfy gate: ENV (network): rerun when 127.0.0.1 answers"},
		{"quota gate, ntfy's name doesn't resolve", "quota-ntfy-gate.sh", "PREFLIGHT_NTFY=ntfy.invalid:443", nil, 3, false, "quota-ntfy-gate.txt", `^[0-9:]+ ENV ` + unknown("ntfy.invalid:443"), "quota-ntfy gate: ENV (network): rerun when ntfy.invalid answers"},
		{"quota gate without ntfy: no preflight", "quota-ntfy-gate.sh", "PREFLIGHT_NTFY=" + down, []string{"install", "quota"}, 1, true, "", "", ""},
		{"osplan gate, repository down", "osplan-gate.sh", "TSREPO=" + down, nil, 3, false, "osplan-gate.txt", `^[0-9:]+ ENV ` + refused, "ENV"},
		{"osplan gate, the repository's name doesn't resolve", "osplan-gate.sh", "TSREPO=ts.invalid:443", nil, 3, false, "osplan-gate.txt", `^[0-9:]+ ENV ` + unknown("ts.invalid:443"), "ENV"},
		{"osfloor gate, repository down", "osfloor-gate.sh", "TSREPO=" + down, nil, 3, false, "osfloor-gate.txt", `^[0-9:]+ ENV ` + refused, "ENV"},
		{"osfloor gate without floor: no preflight", "osfloor-gate.sh", "TSREPO=" + down, []string{"install"}, 1, true, "", "", ""},
		{"osexec gate, repository down", "osexec-gate.sh", "TSREPO=" + down, []string{"room"}, 3, false, "osexec-gate.txt", `^[0-9:]+ ENV ` + refused, "ENV"},
		{"osexec gate, the install alone: no preflight", "osexec-gate.sh", "TSREPO=" + down, []string{"install"}, 1, true, "", "", ""},
		{"apply gate, repository down", "apply-gate.sh", "TSREPO=" + down, []string{"none"}, 3, false, "apply-gate-none.txt", `^[0-9:]+ ENV ` + refused, "ENV"},
		{"keys gate, repository down", "keys-gate.sh", "TSREPO=" + down, []string{"install", "checks", "apply"}, 3, false, "keys-gate.txt", `^[0-9:]+ ENV ` + refused, "ENV"},
		{"keys gate without apply: no preflight", "keys-gate.sh", "TSREPO=" + down, []string{"install", "checks"}, 1, true, "", "", ""},
		{"app gate, repository down", "app-gate.sh", "TSREPO=" + down, []string{"install", "reboot"}, 3, false, "app-gate.txt", `^[0-9:]+ ENV ` + refused, "ENV"},
		{"app gate without reboot: no preflight", "app-gate.sh", "TSREPO=" + down, []string{"install", "deploy"}, 1, true, "", "", ""},
		{"service-state gate, repository down", "service-state-gate.sh", "TSREPO=" + down, []string{"none", "install", "phone"}, 3, false, "service-state-gate.txt", `^[0-9:]+ ENV ` + refused, "ENV"},
		{"service-state gate, the install alone: no preflight", "service-state-gate.sh", "TSREPO=" + down, []string{"none", "install"}, 1, true, "", "", ""},
		{"unit and rollback gate, repository down", "unit-rollback-gate.sh", "TSREPO=" + down, []string{"none", "install", "packages"}, 3, false, "unit-rollback-gate-none.txt", `^[0-9:]+ ENV ` + refused, "ENV"},
		{"unit and rollback gate without packages: no preflight", "unit-rollback-gate.sh", "TSREPO=" + down, []string{"none"}, 1, true, "", "", ""},
		{"update gate, repository down", "update-gate.sh", "TSREPO=" + down, nil, 3, false, "update-gate.txt", `^[0-9:]+ ENV ` + refused, "ENV"},
		{"update gate, the install alone: no preflight", "update-gate.sh", "TSREPO=" + down, []string{"install"}, 1, true, "", "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			os.Remove(called)
			os.RemoveAll(filepath.Join(root, ".vm"))
			cmd := exec.Command(dash, append([]string{filepath.Join(root, "hack", c.gate)}, c.args...)...)
			cmd.Env = append(os.Environ(), c.env)
			out, err := cmd.CombinedOutput()
			if s := status(err); s != c.exit {
				t.Errorf("exit %d, want %d\n%s", s, c.exit, out)
			}
			b, _ := os.ReadFile(called)
			if ran := strings.Contains(string(b), "gate.sh none"); ran != c.install {
				t.Errorf("gate.sh none ran: %v, want %v (calls: %q)", ran, c.install, b)
			}
			if c.out == "" {
				return
			}
			o, _ := os.ReadFile(filepath.Join(root, ".vm", c.out))
			re := regexp.MustCompile(`(?m)` + c.line)
			if !re.Match(o) || !strings.Contains(string(out), c.says) {
				t.Errorf(".vm/%s holds %q, want a line matching %s; the gate printed %q, want %q", c.out, o, re, out, c.says)
			}
		})
	}

	t.Run("no other way to a blocked host", func(t *testing.T) {
		public := regexp.MustCompile(`dns-query|dns\.google|dns\.quad9|application/dns-`)
		for _, dir := range []string{".", "../install"} {
			err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
				if err != nil || d.IsDir() || !strings.HasSuffix(p, ".sh") {
					return err
				}
				b, err := os.ReadFile(p)
				if m := public.Find(b); m != nil {
					t.Errorf("%s asks a public DNS service for an address (%s): a gate stops where its network blocks a host", p, m)
				}
				return err
			})
			if err != nil {
				t.Fatal(err)
			}
		}
	})

	t.Run("rootd gate verdict", func(t *testing.T) {
		src, err := os.ReadFile("rootd-gate.sh")
		if err != nil {
			t.Fatal(err)
		}
		var parts []string
		for _, re := range []string{`(?m)^die\(\) .*$`, `(?m)^env3\(\) .*$`, `(?s)\n\[ -n "\$\{CHECKED:-\}" \] \|\| exit 0\n.*$`} {
			m := regexp.MustCompile(re).Find(src)
			if m == nil {
				t.Fatalf("%s not found in rootd-gate.sh", re)
			}
			parts = append(parts, string(m))
		}
		four := "fails=0\nfails=0\nfails=0\n"
		env := "ENV example.com:80 unreachable: resolved [192.0.2.80]: curl: (28) Connection timed out\n"
		for _, c := range []struct {
			out  string
			exit int
		}{
			// the box didn't reach FLOW, and each check that needs it said ENV: rerun
			{env + "ENV a broker reaches the flow (needs example.com:80, which the box did not reach)\nfails=0\n" + four, 3},
			// #529: a FAIL that needs no host is the code's, whatever else failed to answer
			{"FAIL rootd starts (READY) once the firewall is up\nfails=1\n" + env + "FAIL every rootd.db table is STRICT\nfails=1\nfails=0\nfails=0\n", 1},
			{env + "fails=0\nfails=0\nfails=0\n", 1}, // a phase that did not finish
			{"PASS x\nFAIL a broker reaches the flow\nfails=1\n" + four, 1},
			{"PASS x\nfails=0\n" + four, 0},
		} {
			o := filepath.Join(t.TempDir(), "rootd-gate.txt")
			if err := os.WriteFile(o, []byte(c.out), 0o644); err != nil {
				t.Fatal(err)
			}
			script := "OUT=" + o + " LOG=/dev/null FLOW=example.com:80 CHECKED=1\n" + strings.Join(parts, "\n")
			out, err := exec.Command(dash, "-eu", "-c", script).CombinedOutput()
			if s := status(err); s != c.exit {
				t.Errorf("%q: exit %d, want %d\n%s", c.out, s, c.exit, out)
			}
		}
	})

	// #529: the quota-ntfy gate's verdict, FAIL first. The ntfy block's stream ENV line fires even when the preflight
	// passed, so it must hide no FAIL either.
	t.Run("quota gate verdict", func(t *testing.T) {
		src, err := os.ReadFile("quota-ntfy-gate.sh")
		if err != nil {
			t.Fatal(err)
		}
		var parts []string
		for _, re := range []string{`(?m)^env3\(\) .*$`, `(?s)\nwhile running; do sleep 2; done[^\n]*\n(.*)$`} {
			m := regexp.MustCompile(re).FindSubmatch(src)
			if m == nil {
				t.Fatalf("%s not found in quota-ntfy-gate.sh", re)
			}
			parts = append(parts, string(m[len(m)-1]))
		}
		stream := "10:20:00 ENV ntfy.sh:443 unreachable from the box: no stream opened in 15 s: \n"
		for _, c := range []struct {
			out  string
			exit int
		}{
			{"10:00:01 FAIL cas/ max exclusive is 10% of the pool\n" + stream, 1},
			{"10:00:01 PASS x\n" + stream, 3},
			{"10:00:01 PASS x\n10:00:02 ABORT no SSH after reboot\n" + stream, 1},
			{"10:00:01 PASS x\n", 0},
		} {
			o := filepath.Join(t.TempDir(), "quota-ntfy-gate.txt")
			if err := os.WriteFile(o, []byte(c.out), 0o644); err != nil {
				t.Fatal(err)
			}
			script := "OUT=" + o + " NTFY=ntfy.sh:443\n" + strings.Join(parts, "\n")
			out, err := exec.Command(dash, "-eu", "-c", script).CombinedOutput()
			if s := status(err); s != c.exit {
				t.Errorf("%q: exit %d, want %d\n%s", c.out, s, c.exit, out)
			}
		}
	})

	// #529: on the box, a check that needs the public host prints ENV once the box's preflight did, never FAIL, and
	// counts no fail; with the host reached it is a check like any other
	t.Run("checks that need the host", func(t *testing.T) {
		for _, g := range []struct{ file, check, helper, set string }{
			{"rootd-gate/checks.sh", `(?m)^check\(\) .*$`, `(?m)^fcheck\(\) .*$`, "FLOW=example.com:80 flow"},
			{"quota-ntfy-gate.sh", `(?m)^check\(\) .*$`, `(?m)^ncheck\(\) .*$`, "net"},
		} {
			src, err := os.ReadFile(g.file)
			if err != nil {
				t.Fatal(err)
			}
			var defs []string
			for _, re := range []string{g.check, g.helper} {
				m := regexp.MustCompile(re).Find(src)
				if m == nil {
					t.Fatalf("%s not found in %s", re, g.file)
				}
				defs = append(defs, strings.ReplaceAll(string(m), "/run/rg/check.log", "/dev/null"))
			}
			name := regexp.MustCompile(`^\w+`).FindString(defs[1])
			script := "fails=0\n" + strings.Join(defs, "\n") + "\n" + g.set + "=\n" + name + ` "needs the host" false; echo "fails=$fails"` + "\n" +
				g.set + "=1\n" + name + ` "needs the host" false; echo "fails=$fails"` + "\n"
			out, err := exec.Command(dash, "-u", "-c", script).CombinedOutput()
			if err != nil || !regexp.MustCompile(`^ENV needs the host .*\nfails=0\nFAIL needs the host\nfails=1\n$`).Match(out) {
				t.Errorf("%s: %v\n%s", g.file, err, out)
			}
		}
	})

	// #865: ntfy.sh takes 250 messages a day from one address. A check that publishes to it and fails since none is left
	// prints ENV with the time the count starts again, and counts no fail. Any other failure is a FAIL: messages left for
	// both of the box's addresses, no 429 in ntfy's journal, or no answer about the count
	t.Run("ntfy.sh out of messages", func(t *testing.T) {
		src, err := os.ReadFile("quota-ntfy-gate.sh")
		if err != nil {
			t.Fatal(err)
		}
		def := regexp.MustCompile(`(?ms)^ntfy_spent\(\) .*?^qcheck\(\) [^\n]*$`).Find(src)
		if def == nil {
			t.Fatal("ntfy_spent and qcheck not found in quota-ntfy-gate.sh")
		}
		script := "fails=0 tu=1798026110\n" + strings.ReplaceAll(string(def), "/tmp/gate-check.log", "/dev/null") + "\n" +
			`qcheck "a publish arrives" "$1"; echo "fails=$fails"`
		bin := t.TempDir()
		for name, sh := range map[string]string{
			// ntfy.sh's count for the address family curl is told to use; nothing answers for an empty one
			"curl":       `case $* in "-4 "*" https://ntfy.sh/v1/account") a=$V4 ;; "-6 "*" https://ntfy.sh/v1/account") a=$V6 ;; *) exit 2 ;; esac; [ -n "$a" ] || exit 7; echo "$a"`,
			"journalctl": `[ "$*" = "-u ntfy --since @1798026110 -o cat" ] && echo "$JOURNAL"`,
		} {
			if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+sh+"\n"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		const (
			refused = "WARN Unable to publish poll request, the upstream server https://ntfy.sh responded with HTTP 429 Too Many Requests; you may solve this by sending fewer daily messages"
			dropped = `WARN Unable to publish poll request (error=Post "https://ntfy.sh/911f": context deadline exceeded)`
			spent   = `{"stats":{"messages":250,"messages_remaining":0,"reset_at":1798084221}}` // as on 2026-12-23
			spent6  = `{"stats":{"messages":250,"messages_remaining":0,"reset_at":1798061573}}`
			left    = `{"stats":{"messages":112,"messages_remaining":138,"reset_at":1798061573}}`
			fail    = "FAIL a publish arrives\nfails=1\n"
		)
		env := func(until string) string {
			return "ENV a publish arrives (ntfy.sh takes no more messages from this address until " + until + " UTC)\nfails=0\n"
		}
		for _, c := range []struct{ name, check, journal, v4, v6, want string }{
			{"none left for IPv4, which ntfy used", "false", refused, spent, left, env("2026-12-24 03:50:21")},
			{"none left for IPv6", "false", refused, left, spent6, env("2026-12-23 21:32:53")},
			{"none left for both: the later time", "false", refused, spent, spent6, env("2026-12-24 03:50:21")},
			{"none left, no IPv6", "false", refused, spent, "", env("2026-12-24 03:50:21")},
			{"none left, and the check passes", "true", refused, spent, spent6, "PASS a publish arrives\nfails=0\n"},
			{"none left, but the publish failed another way", "false", dropped, spent, spent6, fail},
			{"a 429 with messages left", "false", refused, left, left, fail},
			{"an answer without the count", "false", refused, `{"code":50001,"http":500,"error":"internal server error"}`, "", fail},
			{"no answer", "false", refused, "", "", fail},
		} {
			cmd := exec.Command(dash, "-u", "-c", script, "dash", c.check)
			cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "JOURNAL="+c.journal, "V4="+c.v4, "V6="+c.v6)
			if out, err := cmd.Output(); err != nil || string(out) != c.want {
				t.Errorf("%s: %v\n%swant %s", c.name, err, out, c.want)
			}
		}
	})
}
