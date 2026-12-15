package hack

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// gateCase is one run of a gate's check under dash: files written into the run's dir (its $G), setup (stand-ins for
// the box), then the check, which must print PASS or FAIL as pass says.
type gateCase struct {
	name         string
	files        map[string]string
	setup, check string
	pass         bool
}

// gateChecks returns script's check() and its check calls by title prefix, each as the gate's source has it.
func gateChecks(t *testing.T, script string) (def string, call func(title string) string) {
	t.Helper()
	src, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	def = string(regexp.MustCompile(`(?m)^check\(\) \{.*\}$`).Find(src))
	return def, func(title string) string {
		t.Helper()
		m := regexp.MustCompile(`check "` + regexp.QuoteMeta(title) + `[^"]*" '(?:[^']|'"'"')*'`).Find(src) // '"'"' puts a ' in the body
		if def == "" || m == nil {
			t.Fatalf("check() or the check %q not found in %s", title, script)
		}
		return string(m)
	}
}

// runGateCases runs each case in a dir of its own, with vars set and the check's log there.
func runGateCases(t *testing.T, def, vars string, cases []gateCase) {
	t.Helper()
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	for _, c := range cases {
		dir := t.TempDir()
		for n, b := range c.files {
			if err := os.WriteFile(filepath.Join(dir, n), []byte(b), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		script := regexp.MustCompile(`>>/tmp/[a-z-]+\.log`).ReplaceAllLiteralString(def, ">>"+filepath.Join(dir, "check.log")) + "\n" +
			"G=" + dir + " C=" + dir + " " + vars + "\n" + c.setup + "\n" + c.check + "\n"
		out, err := exec.Command(dash, "-c", script).CombinedOutput()
		if err != nil || strings.HasPrefix(string(out), "PASS ") != c.pass {
			log, _ := os.ReadFile(filepath.Join(dir, "check.log"))
			t.Errorf("%s: %q %v, want pass %v; the check printed %q", c.name, out, err, c.pass, log)
		}
	}
}

// with is files with name set to body.
func with(files map[string]string, name, body string) map[string]string {
	f := map[string]string{name: body}
	for n, b := range files {
		if n != name {
			f[n] = b
		}
	}
	return f
}

// What hack/gocache-gate.sh's A-G3 task (.ag3/behave.sh) prints, and what the fake upstreams log meanwhile, when go
// behaves as section 3.2 says: past the fake proxy.golang.org's 404 for the checksum database, it asks the fake
// sum.golang.org (#445).
const (
	ag3 = `versions example.com/m v1.0.0 v1.1.0 v1.2.0
latest go: module example.com/pseudo: no matching versions for query "latest"
download v1.1.0 ok
gone v1.2.0 ok
forbidden v1.0.0 example.com/m@v1.0.0: reading http://127.0.0.1:8090/example.com/m/@v/v1.0.0.info: 403 Forbidden
vendor /tmp/ag3/vd/vendor/example.com/w/m01
explicit /tmp/ag3/c7/example.com/w/m01@v1.0.0
build 1
test 1
asked_after_build 0
rec /example.com/m/@v/list
rec /example.com/pseudo/@v/list
rec /example.com/pseudo/@latest
rec /example.com/m/@v/v1.1.0.info
rec /example.com/m/@v/v1.1.0.mod
rec /example.com/m/@v/v1.1.0.zip
rec /sumdb/sum.golang.org/supported
rec /example.com/m/@v/v1.2.0.info
rec /example.com/m/@v/v1.2.0.mod
rec /example.com/m/@v/v1.2.0.zip
rec /sumdb/sum.golang.org/supported
rec /example.com/m/@v/v1.0.0.info
rec /example.com/w/m01/@v/v1.0.0.mod
rec /example.com/w/m01/@v/v1.0.0.zip
`
	ag3up = `GET /example.com/m/@v/list
GET /example.com/m/@v/v1.1.0.info
GET /example.com/m/@v/v1.1.0.mod
GET /example.com/m/@v/v1.1.0.zip
GET /sumdb/sum.golang.org/supported
GET sum.golang.org/lookup/example.com/m@v1.1.0
GET sum.golang.org/tile/8/0/000
GET /example.com/m/@v/v1.2.0.info
GET /example.com/m/@v/v1.2.0.mod
GET /example.com/m/@v/v1.2.0.zip
GET /sumdb/sum.golang.org/supported
GET sum.golang.org/lookup/example.com/m@v1.2.0
GET /example.com/w/m01/@v/v1.0.0.mod
GET /example.com/w/m01/@v/v1.0.0.zip
`
)

// TestGocacheGateChecksFail runs gocache-gate.sh's checks under dash, with the gate's own check() and stand-ins for
// the box: each fails when what it checks did not happen (#365). The EDQUOT check took its status from its cleanup; on
// a rerun A-G8 (d) passed on the request log an earlier run left, whatever its diff found. A-G3's greps matched lines
// that stay when a fact changes, A-G7 took the entry off no list, go test past a cap was not shown to go over CONNECT,
// A-G12's waits fell through with no fill running, and A-G9's watch passed if it watched nothing.
func TestGocacheGateChecksFail(t *testing.T) {
	def, call := gateChecks(t, "gocache-gate.sh")
	edquot, hostile := call("A-G10 a direct write past the kernel limit"), call("A-G8 (d) a hostile proxy")
	reqs := `printf '12:00:00 GET /_cache/go/example.com/m/@v/v1.1.0.%s\n' mod zip > $P`
	first, answer := call("A-G3 go asks the first GOPROXY entry first"), call("  ... and otherwise takes the first entry's answer")
	vendor, build := call("A-G3 an explicit -mod makes go ignore vendor/"), call("A-G3 build commands never resolve")
	base := map[string]string{"ag3": ag3, "ag3-up": ag3up}
	agg7 := call("A-G7 taken off a list that had it")
	p7 := map[string]string{"p7on": "GOPROXY=http://127.0.0.1:8083,https://proxy.golang.org,direct\n", "p7off": "GOPROXY=off\n404\n"}
	isolated, ctl := call("A-G9 agent $A2's miss"), call("  ... and that watch counts what it should")
	i9 := map[string]string{"watch": "watching 5 dirs\nevents 0\n", "i9": "ms=342\n"}
	stubs9 := `arec() { echo '1 proxy {"key": "go:example.com/w/m01@v1.0.0.zip"}'; }; uplog() { echo "GET /example.com/w/m01/@v/v1.0.0.zip"; }`
	kill, revoke := call("A-G12 the proxy killed mid-fill"), call("A-G12 a fill whose task is revoked mid-download")
	stubs12 := `sleep() { :; }; consistent() { :; }; python3() { return 1; }; arec() { cat $G/arec; }`
	gone := `1 proxy {"key": "go:example.com/w/m41@v1.0.0.zip", "reason": "gone", "result": "failed"}` + "\n"
	src, _ := os.ReadFile("gocache-gate.sh")
	over := string(regexp.MustCompile(`(?ms)^overconnect\(\) \{.*?; \}$`).Find(src))
	if over == "" {
		t.Fatal("overconnect() not found in gocache-gate.sh")
	}
	overc := over + "\ntask() { cat $G/oc.in; echo task_X > $G/last; }; pj() { cat $G/pj; }"
	oc := map[string]string{"oc.in": "past_filter 70\nok  \texample.com/fx\t0.012s\n",
		"pj": "task task_X CONNECT proxy.golang.org:443: tunnel to 192.88.96.60:443\ntask task_X CONNECT proxy.golang.org:443: tunnel to 192.88.96.60:443\n"}
	tunnel := "task task_X CONNECT proxy.golang.org:443: tunnel to 192.88.96.60:443\n"
	// #445: the first task's fills look up each module at sum.golang.org, the second task's nothing
	lookups := call("A-G4 the first task's fills check their files against sum.golang.org itself")
	var w1 strings.Builder
	for i := 1; i <= 64; i++ {
		fmt.Fprintf(&w1, "GET /example.com/w/m%02d/@v/v1.0.0.info\nGET sum.golang.org/lookup/example.com/w/m%02d@v1.0.0\n", i, i)
	}
	w4 := map[string]string{"w1-up": w1.String(), "w2-up": "GET /example.com/w/m01/@v/v1.0.0.info\n"}
	alone, aloneGo := call("#445 with proxy.golang.org:443 alone"), call("  ... and go test passes over CONNECT")
	p445 := map[string]string{"p445": "GOPROXY=http://127.0.0.1:8083,https://proxy.golang.org,direct\n404\n"}
	cases := []gateCase{
		{"dd refused with EDQUOT", nil, `setpriv() { echo "dd: error writing 'big': Disk quota exceeded" >&2; return 1; }`, edquot, true},
		{"dd wrote every byte", nil, `setpriv() { :; }`, edquot, false},
		{"dd failed on another error", nil, `setpriv() { echo "dd: error writing 'big': No space left on device" >&2; return 1; }`, edquot, false},
		{"the same version and time, only .mod and .zip requests", nil, "echo v > $G/d0; echo v > $G/d1; " + reqs, hostile, true},
		{"another version, and the last run's request log", nil, "echo v > $G/d0; echo w > $G/d1; " + reqs + "; cp $P $G/hreq", hostile, false},
		{"a forged list request", nil, `echo v > $G/d0; echo v > $G/d1; echo "12:00:00 GET /_cache/go/example.com/m/@v/list" > $P`, hostile, false},
		{"no request", nil, "echo v > $G/d0; echo v > $G/d1; : > $P", hostile, false},

		{"A-G3: go behaves as section 3.2 says", base, "", first, true},
		{"A-G3: go never asked sum.golang.org itself", with(base, "ag3-up", strings.ReplaceAll(ag3up, "GET sum.golang.org/lookup/example.com/m@v1.1.0\n", "")), "", first, false},
		{"A-G3: the first entry never asked for the checksum database", with(base, "ag3", strings.ReplaceAll(ag3, "rec /sumdb/sum.golang.org/supported\n", "")), "", first, false},
		{"A-G3: go stops at a 410", with(base, "ag3", strings.Replace(ag3, "gone v1.2.0 ok", "gone v1.2.0 example.com/m@v1.2.0: 410 Gone", 1)), "", first, false},
		{"A-G3: the first entry's answers taken", base, "", answer, true},
		{"A-G3: go goes on after a 403", with(base, "ag3-up", ag3up+"GET /example.com/m/@v/v1.0.0.info\n"), "", answer, false},
		{"A-G3: an explicit -mod ignores vendor/", base, "", vendor, true},
		{"A-G3: an explicit -mod still reads vendor/", with(base, "ag3", strings.Replace(ag3, "explicit /tmp/ag3/c7/example.com/w/m01@v1.0.0", "explicit /tmp/ag3/vd/vendor/example.com/w/m01", 1)), "", vendor, false},
		{"A-G3: a build asks no entry", base, "", build, true},
		{"A-G3: a build asks for a version", with(base, "ag3", strings.Replace(ag3, "asked_after_build 0", "asked_after_build 2", 1)), "", build, false},

		{"A-G4: a lookup at sum.golang.org for each module", w4, "", lookups, true},
		{"A-G4: the lookups under proxy.golang.org/sumdb/", with(w4, "w1-up", strings.ReplaceAll(w1.String(), "GET sum.golang.org/", "GET /sumdb/sum.golang.org/")), "", lookups, false},
		{"A-G4: a module with no lookup", with(w4, "w1-up", strings.Replace(w1.String(), "GET sum.golang.org/lookup/example.com/w/m07@v1.0.0\n", "", 1)), "", lookups, false},
		{"A-G4: the second task looked up a module", with(w4, "w2-up", "GET sum.golang.org/lookup/example.com/w/m01@v1.0.0\n"), "", lookups, false},

		{"A-G7: the filter GOPROXY, then off", p7, `arec() { :; }`, agg7, true},
		{"A-G7: the same filter GOPROXY after the removal", with(p7, "p7off", "GOPROXY=http://127.0.0.1:8083,https://proxy.golang.org,direct\n404\n"), `arec() { :; }`, agg7, false},
		{"#445: the filter GOPROXY, a 404, nothing asked", p445, `arec() { :; }`, alone, true},
		{"#445: GOPROXY=off", with(p445, "p445", "GOPROXY=off\n404\n"), `arec() { :; }`, alone, false},
		{"#445: the cache asked upstream", p445, `arec() { :; }; ul="GET /example.com/w/m60/@v/v1.0.0.mod"`, alone, false},
		{"#445: the proxy tainted the task", p445, `arec() { echo '1 proxy {"source": "cache:go"}'; }`, alone, false},
		{"#445: go test over CONNECT, no fill", oc, overc + `; arec() { :; }`, aloneGo, true},
		{"#445: a fill", oc, overc + `; arec() { echo '1 proxy {"result": "stored"}'; }`, aloneGo, false},

		{"A-G9: a watch that saw nothing", i9, stubs9, isolated, true},
		{"A-G9: a watch on no dir", with(i9, "watch", "watching 0 dirs\nevents 0\n"), stubs9, isolated, false},
		{"A-G9: the control read counted", map[string]string{"watch-ctl": "watching 5 dirs\nevent 0x1 0b1c\nevent 0x10 0b1c\nevents 2\n"}, "", ctl, true},
		{"A-G9: the control read not counted", map[string]string{"watch-ctl": "watching 5 dirs\nevents 0\n"}, "", ctl, false},

		{"A-G10: go got files over CONNECT", oc, overc, call("  ... and go test still passes, over CONNECT"), true},
		{"A-G10: go got every file from the filter", with(oc, "oc.in", "past_filter 0\nok  \texample.com/fx\t0.012s\n"), overc, call("  ... and go test still passes, over CONNECT"), false},
		{"A-G10: only the live-check tunnel", with(oc, "pj", tunnel), overc, call("  ... and go test still passes, over CONNECT"), false},

		{"A-G12: a temp file at the kill", map[string]string{"tmp-at-kill": ".f-123\n"}, stubs12, kill, true},
		{"A-G12: no fill running at the kill", map[string]string{"tmp-at-kill": ""}, stubs12, kill, false},
		{"A-G12: a temp file at the stop, the fill failed gone", map[string]string{"tmp-at-revoke": ".f-456\n", "arec": gone}, stubs12, revoke, true},
		{"A-G12: no fill running at the stop", map[string]string{"tmp-at-revoke": "", "arec": gone}, stubs12, revoke, false},
		{"A-G12: no failed record for the stopped fill", map[string]string{"tmp-at-revoke": ".f-456\n", "arec": ""}, stubs12, revoke, false},
	}
	runGateCases(t, def, "A1=ga1 A2=gb1 A4=gd1 A5=ge1 T=task_X P=$G/standin.log hl=0", cases)
}

// TestProxyGateIPv6ChecksFail runs proxy-gate.sh's IPv6 drop checks under dash with stand-ins: they fail when the box
// has no IPv6 route (the old check passed on ENETUNREACH, which no drop rule gives) and when no drop counter moves.
func TestProxyGateIPv6ChecksFail(t *testing.T) {
	def, call := gateChecks(t, "proxy-gate.sh")
	route, drop := call("the box's IPv6 default route is a router"), call("as agentbox-proxy, over that route, nft drops IPv6")
	// pdrops counts up on each call when the probe's packet was dropped ($G/rise), and stays put otherwise
	pd := `pdrops() { n=$(cat $G/pd 2>/dev/null || echo 0); [ ! -e $G/rise ] || n=$((n + 1)); echo $n > $G/pd; echo $n; }`
	routed := `sleep() { :; }; ip() { echo "2606:4700:4700::1111 from :: via 2600:ffff:300::1 dev pgl0 proto static metric 1 pref medium"; }; `
	cases := []gateCase{
		{"the route, root's reset and datagram", nil, routed + `python3() { case $2 in tcp) echo ECONNREFUSED ;; *) echo ok ;; esac; }`, route, true},
		{"no IPv6 route", nil, `sleep() { :; }; ip() { echo "RTNETLINK answers: Network is unreachable"; }; python3() { echo ENETUNREACH; }`, route, false},
		{"a router that does not answer", nil, routed + `python3() { case $2 in tcp) echo timeout ;; *) echo ok ;; esac; }`, route, false},
		{"TCP dropped: timeout, the counter rises", nil, pd + `; touch $G/rise; runuser() { echo timeout; }`, drop, true},
		{"UDP dropped: EPERM, the counter rises", nil, pd + `; touch $G/rise; runuser() { echo EPERM; }`, drop, true},
		{"no route: ENETUNREACH", nil, pd + `; runuser() { echo ENETUNREACH; }`, drop, false},
		{"a timeout no drop rule counted", nil, pd + `; runuser() { echo timeout; }`, drop, false},
		{"let out: the router's reset", nil, pd + `; runuser() { echo ECONNREFUSED; }`, drop, false},
	}
	runGateCases(t, def, `p="tcp 2606:4700:4700::1111 443"`, cases)
}
