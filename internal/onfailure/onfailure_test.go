package onfailure

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func good() Struct {
	return Struct{Unit: "agentbox-proxy.service", Result: "restart", Timestamps: Timestamps{ActiveEnter: 1_766_140_800_123_456, Restarts: 1}}
}

// Check takes a release unit or app:<app>, a known result, an exit status or a signal, never both, and timestamps and
// counts in range.
func TestCheck(t *testing.T) {
	if err := good().Check(); err != nil {
		t.Fatal(err)
	}
	ok := []func(*Struct){
		func(s *Struct) { s.Unit = "app:web" },
		func(s *Struct) { s.Unit = "agentbox-health.timer" },
		func(s *Struct) { s.Result, s.ExitCode = "exit-code", 255 },
		func(s *Struct) { s.Result, s.Signal = "signal", 64 },
		func(s *Struct) { s.Timestamps.InactiveEnter = maxTime },
	}
	for i, f := range ok {
		s := good()
		f(&s)
		if err := s.Check(); err != nil {
			t.Errorf("ok %d: %+v: %v", i, s, err)
		}
	}
	bad := map[string]func(*Struct){
		"no unit":            func(s *Struct) { s.Unit = "" },
		"no unit type":       func(s *Struct) { s.Unit = "agentbox-proxy" },
		"a path":             func(s *Struct) { s.Unit = "../agentbox-proxy.service" },
		"app with no name":   func(s *Struct) { s.Unit = "app:" },
		"app name grammar":   func(s *Struct) { s.Unit = "app:Web" },
		"a newline":          func(s *Struct) { s.Unit = "agentbox-proxy.service\n" },
		"unknown result":     func(s *Struct) { s.Result = "success" },
		"no result":          func(s *Struct) { s.Result = "" },
		"exit 256":           func(s *Struct) { s.ExitCode = 256 },
		"exit -1":            func(s *Struct) { s.ExitCode = -1 },
		"signal 65":          func(s *Struct) { s.Signal = 65 },
		"exit and signal":    func(s *Struct) { s.ExitCode, s.Signal = 1, 9 },
		"negative time":      func(s *Struct) { s.Timestamps.ActiveEnter = -1 },
		"time past 2^53":     func(s *Struct) { s.Timestamps.InactiveEnter = maxTime + 1 },
		"negative restarts":  func(s *Struct) { s.Timestamps.Restarts = -1 },
		"restarts past 2^32": func(s *Struct) { s.Timestamps.Restarts = 1 << 32 },
	}
	for name, f := range bad {
		s := good()
		f(&s)
		if err := s.Check(); err == nil {
			t.Errorf("%s: %+v passed", name, s)
		}
	}
}

// unit.failed's struct: exactly the struct's members, one object in a form JCS takes; the error holds no input byte.
func TestParseStruct(t *testing.T) {
	const ok = `{"unit":"agentbox-proxy.service","result":"restart","exit_code":0,"signal":0,"timestamps":{"activeEnter":1,"inactiveEnter":2,"restarts":3}}`
	s, err := ParseStruct([]byte(ok))
	if err != nil || s != (Struct{Unit: "agentbox-proxy.service", Result: "restart", Timestamps: Timestamps{1, 2, 3}}) {
		t.Fatalf("%+v %v", s, err)
	}
	for _, b := range []string{
		`{"unit":"agentbox-proxy.service","result":"restart","exit_code":0,"signal":0}`,                                                    // no timestamps
		`{"unit":"agentbox-proxy.service","result":"restart","exit_code":0,"timestamps":{"activeEnter":1,"inactiveEnter":2,"restarts":3}}`, // no signal
		`{"unit":"agentbox-proxy.service","result":"restart","exit_code":0,"signal":0,"timestamps":{"activeEnter":1,"restarts":3}}`,
		strings.Replace(ok, `"signal":0`, `"signal":0,"journal":"x"`, 1),
		strings.Replace(ok, `"signal":0`, `"journal":0`, 1), // the right count of members, one of them unknown
		strings.Replace(ok, `"restarts":3`, `"text":3`, 1),
		strings.Replace(ok, `"restarts":3`, `"restarts":3,"text":"x"`, 1),
		strings.Replace(ok, `"signal":0`, `"signal":0,"signal":9`, 1),
		strings.Replace(ok, `"unit"`, `"Unit"`, 1),                             // a member named in another case
		strings.Replace(ok, `"activeEnter"`, `"ActiveEnter"`, 1),               // in timestamps too
		strings.Replace(ok, `"signal":0`, `"Unit":"agentbox-keys.service"`, 1), // the right count, signal missing
		strings.Replace(ok, `"exit_code":0`, `"exit_code":1.5`, 1),
		strings.Replace(ok, `"exit_code":0`, `"exit_code":"0"`, 1),
		strings.Replace(ok, `"restart"`, `"Restart"`, 1),
		ok + ` {}`, ok + `}`, `[` + ok + `]`, ``, `null`,
		strings.Replace(ok, `agentbox-proxy.service`, "agentbox-\xff.service", 1),
	} {
		if s, err := ParseStruct([]byte(b)); err == nil {
			t.Errorf("%q parsed: %+v", b, s)
		} else if strings.Contains(err.Error(), "journal") || strings.Contains(err.Error(), "agentbox-") {
			t.Errorf("%q: the error quotes the input: %v", b, err)
		}
	}
}

// JCS is canonical and parses back to the same struct; a struct that fails Check has none.
func TestJCS(t *testing.T) {
	s := good()
	s.Result, s.Signal = "signal", 9
	b, err := s.JCS()
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"exit_code":0,"result":"signal","signal":9,"timestamps":{"activeEnter":1766140800123456,"inactiveEnter":0,"restarts":1},"unit":"agentbox-proxy.service"}`
	if string(b) != want {
		t.Fatalf("JCS %s", b)
	}
	if back, err := ParseStruct(b); err != nil || back != s {
		t.Fatalf("back %+v %v", back, err)
	}
	s.Result = "nope"
	if _, err := s.JCS(); err == nil {
		t.Fatal("a struct that fails Check has a JCS")
	}
}

// The prompt is the fixed text and the struct's JCS, nothing else; the fixed text names no unit and no log.
func TestPrompt(t *testing.T) {
	b, _ := good().JCS()
	p := Prompt(b)
	if p != promptText+string(b) || !strings.HasSuffix(promptText, "\n\n") || strings.ContainsAny(promptText, "{}") || strings.Contains(promptText, "agentbox-proxy") {
		t.Fatalf("prompt %q", p)
	}
	if Prompt([]byte("{}")) != promptText+"{}" {
		t.Fatal("the struct is not the prompt's only variable part")
	}
}

// showOut is systemctl show's output, as systemd 259 prints Props for a service, a socket whose condition was not met when
// it last started, and a unit it can't find.
const showOut = `Id=agentbox-proxy.service
LoadState=loaded
ActiveState=active
UnitFileState=enabled
ActiveEnterTimestamp=Sat 2026-12-19 10:00:01.250000 UTC
InactiveEnterTimestamp=Sat 2026-12-19 10:00:00.125000 UTC
ConditionResult=yes
ConditionTimestamp=Sat 2026-12-19 10:00:01.000000 UTC
Result=success
NRestarts=2
ExecMainCode=0
ExecMainStatus=0

Id=agentbox-rootd-admin.socket
LoadState=loaded
ActiveState=failed
UnitFileState=enabled
ActiveEnterTimestamp=
InactiveEnterTimestamp=Sat 2026-12-19 09:00:00.000001 UTC
ConditionResult=no
ConditionTimestamp=Sat 2026-12-19 09:30:00.000001 UTC
Result=resources

Id=agentbox-gone.service
LoadState=not-found
ActiveState=inactive
UnitFileState=
ActiveEnterTimestamp=
InactiveEnterTimestamp=
ConditionResult=no
ConditionTimestamp=
Result=success
NRestarts=0
ExecMainCode=0
ExecMainStatus=0
`

func TestParseShow(t *testing.T) {
	got, err := ParseShow([]byte(showOut))
	us := func(s string) int64 { tm, _ := time.Parse(time.RFC3339Nano, s); return tm.UnixMicro() }
	want := []Unit{
		{ID: "agentbox-proxy.service", ActiveState: "active", Result: "success", NRestarts: 2, ActiveEnter: us("2026-12-19T10:00:01.25Z"), InactiveEnter: us("2026-12-19T10:00:00.125Z"),
			LoadState: "loaded", UnitFileState: "enabled"},
		{ID: "agentbox-rootd-admin.socket", ActiveState: "failed", Result: "resources", InactiveEnter: us("2026-12-19T09:00:00.000001Z"),
			LoadState: "loaded", UnitFileState: "enabled", Skipped: true},
		{ID: "agentbox-gone.service", ActiveState: "inactive", Result: "success", LoadState: "not-found"},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v %v", got, err)
	}
	if u, err := ParseShow(nil); err != nil || len(u) != 0 {
		t.Fatalf("no output: %v %v", u, err)
	}
	for name, out := range map[string]string{
		"no Id":            "ActiveState=active\nResult=success\n",
		"no state":         "Id=a.service\nResult=success\n",
		"no result":        "Id=a.service\nActiveState=active\n",
		"bad Id":           "Id=agentbox proxy.service\n",
		"a property twice": "Id=a.service\nNRestarts=1\nNRestarts=2\n",
		"no =":             "Id=a.service\nNRestarts\n",
		"a negative count": "Id=a.service\nNRestarts=-1\n",
		"a padded count":   "Id=a.service\nNRestarts=01\n",
		"a status of 256":  "Id=a.service\nExecMainStatus=256\n",
		"a code of 4":      "Id=a.service\nExecMainCode=4\n",
		"a state word":     "Id=a.service\nActiveState=Active\n",
		"a local time":     "Id=a.service\nActiveEnterTimestamp=Sat 2026-12-19 10:00:01 CET\n",
		"no microseconds":  "Id=a.service\nActiveEnterTimestamp=Sat 2026-12-19 10:00:01 UTC\n",
		"the wrong day":    "Id=a.service\nActiveEnterTimestamp=Mon 2026-12-19 10:00:01.000000 UTC\n",
		"unix seconds":     "Id=a.service\nActiveEnterTimestamp=@1766140800\n",
		"the epoch":        "Id=a.service\nActiveEnterTimestamp=Thu 1970-01-01 00:00:00.000000 UTC\n",
	} {
		if u, err := ParseShow([]byte(out)); err == nil {
			t.Errorf("%s: %+v", name, u)
		}
	}
	for _, l := range []string{"LoadState=", "UnitFileState=enabled now", "ConditionResult=true", "ConditionTimestamp=1766140800"} {
		if u, err := ParseShow([]byte("Id=a.service\nActiveState=active\nResult=success\n" + l + "\n")); err == nil {
			t.Errorf("%s: %+v", l, u)
		}
	}
	if u, err := ParseShow([]byte("Id=a.service\nActiveState=inactive\nResult=success\nSubState=dead\nDescription=a = b\n")); err != nil || len(u) != 1 {
		t.Fatalf("properties Props doesn't name are skipped: %v %v", u, err)
	}
	// an alias and its unit (dbus.service and dbus-broker.service on systemd 259): the unit once, as its first block
	alias := "Id=a.service\nActiveState=active\nResult=success\nNRestarts=1\n\nId=a.service\nActiveState=active\nResult=success\nNRestarts=2\n"
	if u, err := ParseShow([]byte(alias)); err != nil || len(u) != 1 || u[0].NRestarts != 1 {
		t.Fatalf("a unit shown twice: %+v %v", u, err)
	}
}

// Diff: a new failure with systemd's result, else more restarts as restart, one struct a unit; the same failure, the
// same count, a count reset and a unit that came back are none. Record keeps what the next run compares.
func TestDiff(t *testing.T) {
	cur := []Unit{
		{ID: "a.service", ActiveState: "active", NRestarts: 3, ActiveEnter: 20, InactiveEnter: 19},
		{ID: "b.service", ActiveState: "failed", Result: "exit-code", ExecMainCode: 1, ExecMainStatus: 2, NRestarts: 5, InactiveEnter: 30},
		{ID: "c.service", ActiveState: "failed", Result: "signal", ExecMainCode: 2, ExecMainStatus: 9, InactiveEnter: 40},
		{ID: "d.socket", ActiveState: "failed", Result: "service-start-limit-hit", InactiveEnter: 50},
		{ID: "e.service", ActiveState: "active", NRestarts: 1},
		{ID: "f.service", ActiveState: "failed", Result: "core-dump", ExecMainCode: 3, ExecMainStatus: 6, InactiveEnter: 60},
		{ID: "g.service", ActiveState: "active", NRestarts: 0},
	}
	last := State{Units: map[string]Seen{
		"a.service": {Restarts: 2},
		"b.service": {Restarts: 4},
		"c.service": {FailedAt: 40}, // failed when last seen: no new event
		"e.service": {Restarts: 1},
		"f.service": {FailedAt: 59},
		"g.service": {Restarts: 7, FailedAt: 3}, // a manual start reset its count and it came back
	}}
	got := Diff(last, cur)
	want := []Struct{
		{Unit: "a.service", Result: "restart", Timestamps: Timestamps{20, 19, 3}},
		{Unit: "b.service", Result: "exit-code", ExitCode: 2, Timestamps: Timestamps{0, 30, 5}},
		{Unit: "d.socket", Result: "other", Timestamps: Timestamps{0, 50, 0}},
		{Unit: "f.service", Result: "core-dump", Signal: 6, Timestamps: Timestamps{0, 60, 0}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("diff\n%+v\nwant\n%+v", got, want)
	}
	for _, s := range got {
		if err := s.Check(); err != nil {
			t.Fatalf("%+v: %v", s, err)
		}
	}
	rec := Record("b1", cur)
	if rec.Boot != "b1" || rec.Units["b.service"] != (Seen{5, 30}) || rec.Units["a.service"] != (Seen{3, 0}) || len(rec.Units) != len(cur) {
		t.Fatalf("record %+v", rec)
	}
	if again := Diff(rec, cur); len(again) != 0 {
		t.Fatalf("a second run sends %+v again", again)
	}
	if first := Diff(State{}, cur[:1]); len(first) != 1 || first[0].Result != "restart" {
		t.Fatalf("no state: %+v", first)
	}
}

// units.json: written in one boot, read in another or unreadable, it is no state.
func TestState(t *testing.T) {
	p := filepath.Join(t.TempDir(), "units.json")
	if s := ReadState(p, "b1"); s.Boot != "b1" || len(s.Units) != 0 || s.Units == nil {
		t.Fatalf("missing: %+v", s)
	}
	os.WriteFile(p, []byte(`{"boot":"b1","units":{"a.service":{"restarts":2,"failedAt":0}}}`), 0o600)
	if s := ReadState(p, "b1"); s.Units["a.service"].Restarts != 2 {
		t.Fatalf("same boot: %+v", s)
	}
	if s := ReadState(p, "b2"); len(s.Units) != 0 {
		t.Fatalf("another boot: %+v", s)
	}
	os.WriteFile(p, []byte(`{"boot":"b1","units":null}`), 0o600)
	if s := ReadState(p, "b1"); s.Units == nil {
		t.Fatal("null units")
	}
	os.WriteFile(p, []byte(`{`), 0o600)
	if s := ReadState(p, "b1"); len(s.Units) != 0 {
		t.Fatalf("torn: %+v", s)
	}
}

// The release units: unit files of the grammar's types, but templates and anything else in the dir.
func TestReleaseUnits(t *testing.T) {
	d := t.TempDir()
	for _, n := range []string{"agentbox-proxy.service", "agentbox-health.timer", "agentbox-rootd-admin.socket", "agentbox-osbuild-fetch@.service",
		"README", "x.conf"} {
		os.WriteFile(filepath.Join(d, n), nil, 0o644)
	}
	os.Mkdir(filepath.Join(d, "dir.service"), 0o755)
	os.Symlink("agentbox-proxy.service", filepath.Join(d, "link.service"))
	u, err := ReleaseUnits(d)
	if err != nil || !slices.Equal(u, []string{"agentbox-health.timer", "agentbox-proxy.service", "agentbox-rootd-admin.socket"}) {
		t.Fatalf("%v %v", u, err)
	}
	// the repo's own: every one a struct may name
	u, err = ReleaseUnits("../../systemd")
	if err != nil || !slices.Contains(u, "agentbox-proxy.service") || !slices.Contains(u, "agentbox-health.timer") {
		t.Fatalf("the release: %v %v", u, err)
	}
	for _, n := range u {
		if s := (Struct{Unit: n, Result: "restart"}); s.Check() != nil {
			t.Errorf("%s fails Check", n)
		}
	}
}

// checkShow is FuzzShow's body (#745 lands the target): ParseShow never panics; what it takes holds only valid units,
// each once, prints back to output that parses the same, and every struct Diff makes of it passes Check, with a JCS
// that parses back.
func checkShow(t *testing.T, b []byte) {
	us, err := ParseShow(b)
	if err != nil {
		return
	}
	var out strings.Builder
	for i, u := range us {
		if i > 0 {
			out.WriteString("\n")
		}
		ts := func(v int64) string {
			if v == 0 {
				return ""
			}
			return time.UnixMicro(v).UTC().Format(tsLayout)
		}
		fmt.Fprintf(&out, "Id=%s\nActiveState=%s\nResult=%s\nExecMainCode=%d\nExecMainStatus=%d\nNRestarts=%d\nActiveEnterTimestamp=%s\nInactiveEnterTimestamp=%s\n",
			u.ID, u.ActiveState, u.Result, u.ExecMainCode, u.ExecMainStatus, u.NRestarts, ts(u.ActiveEnter), ts(u.InactiveEnter))
		fmt.Fprintf(&out, "UnitFileState=%s\n", u.UnitFileState)
		if u.LoadState != "" {
			fmt.Fprintf(&out, "LoadState=%s\n", u.LoadState)
		}
		if u.Skipped {
			fmt.Fprintf(&out, "ConditionTimestamp=%s\nConditionResult=no\n", ts(1))
		}
	}
	again, err := ParseShow([]byte(out.String()))
	if err != nil || !reflect.DeepEqual(again, us) && len(us) > 0 {
		t.Fatalf("%q parsed to %+v, which prints to %q: %+v %v", b, us, out.String(), again, err)
	}
	for _, s := range Diff(State{}, us) {
		j, err := s.JCS()
		if err != nil {
			t.Fatalf("%+v: %v", s, err)
		}
		if back, err := ParseStruct(j); err != nil || back != s {
			t.Fatalf("%s: %+v %v", j, back, err)
		}
	}
}

// showSeeds are FuzzShow's seeds.
var showSeeds = []string{showOut, "", "\n\n\n", "Id=a.service\n", "Id=a.service\nActiveState=failed\nResult=watchdog\nInactiveEnterTimestamp=Sat 2026-12-19 09:00:00.000001 UTC\n",
	"Id=a.service\nExecMainCode=2\nExecMainStatus=200\nActiveState=failed\nResult=signal\nInactiveEnterTimestamp=Sat 2026-12-19 09:00:00.000001 UTC\n",
	"Id=a.service\nActiveState=inactive\nResult=success\nLoadState=masked\nUnitFileState=masked\nConditionResult=no\nConditionTimestamp=\n",
	"Id=a.service\nActiveState=inactive\nResult=success\nConditionTimestamp=Sat 2026-12-19 09:00:00.000001 UTC\nConditionResult=no\n",
	"Id=a.service\r\nNRestarts=1\r\n", "Id=a.service\nNRestarts=4294967295\n", "Id=a.service\nNRestarts=99999999999999999999\n", "Id==\n", "=\n"}

func TestShowFuzzSeeds(t *testing.T) {
	for _, s := range showSeeds {
		checkShow(t, []byte(s))
	}
}

// checkStruct is FuzzStruct's body (#745 lands the target): ParseStruct never panics, and what it takes has a JCS
// that is canonical (JCS of its parse is itself) and parses back to the same struct.
func checkStruct(t *testing.T, b []byte) {
	s, err := ParseStruct(b)
	if err != nil {
		return
	}
	j, err := s.JCS()
	if err != nil {
		t.Fatalf("%q parsed, but has no JCS: %v", b, err)
	}
	back, err := ParseStruct(j)
	if err != nil || back != s {
		t.Fatalf("%q: %s parses to %+v %v", b, j, back, err)
	}
	if j2, _ := back.JCS(); string(j2) != string(j) {
		t.Fatalf("JCS %s then %s", j, j2)
	}
}

// structSeeds are FuzzStruct's seeds.
var structSeeds = []string{
	`{"unit":"agentbox-proxy.service","result":"restart","exit_code":0,"signal":0,"timestamps":{"activeEnter":1,"inactiveEnter":2,"restarts":3}}`,
	`{"timestamps":{"restarts":0,"inactiveEnter":0,"activeEnter":9007199254740991},"signal":64,"exit_code":0,"result":"core-dump","unit":"app:web"}`,
	`{"unit":"a.service","result":"exit-code","exit_code":255,"signal":0,"timestamps":{"activeEnter":0,"inactiveEnter":0,"restarts":4294967295}}`,
	`{"unit":"a.service","result":"exit-code","exit_code":1e2,"signal":0,"timestamps":{"activeEnter":0,"inactiveEnter":0,"restarts":0}}`,
	`{"unit":"a.service","result":"other","exit_code":-0,"signal":0,"timestamps":{"activeEnter":0,"inactiveEnter":0,"restarts":0}}`,
	`{"unit":"a.service","result":"other","exit_code":0,"signal":0,"timestamps":{"activeEnter":0,"inactiveEnter":0,"restarts":0}}`,
	`{}`, `[]`, `"x"`, `{"unit":null}`,
}

func TestStructFuzzSeeds(t *testing.T) {
	for _, s := range structSeeds {
		checkStruct(t, []byte(s))
	}
}
