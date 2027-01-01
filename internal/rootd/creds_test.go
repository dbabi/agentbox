package rootd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"agentbox/internal/audit"
	"agentbox/internal/canary"
	"agentbox/internal/ids"
)

// secret.set (#108): the value goes to the encrypter on its own, into the owning service's dir by rename, never into
// audit, a reply or the journal; the INTENT names only the credential; the owning unit restarts; a name the box
// doesn't know or a value that isn't one short line changes nothing.
func TestSecretSet(t *testing.T) {
	dir := t.TempDir()
	var recs []map[string]any
	var enc, restarts []string
	s := &server{cfg: Config{CredStore: dir,
		Encrypt: func(name, value string) ([]byte, error) {
			enc = append(enc, name+"="+value)
			return []byte("ENC:" + name), nil
		},
		Restart: func(unit string, ifRunning bool) error {
			restarts = append(restarts, unit+" "+map[bool]string{true: "try", false: "now"}[ifRunning])
			return nil
		}},
		audit: func(r map[string]any) error { recs = append(recs, r); return nil }}
	const v = "sk-ant-api03-SECRETVALUE"
	rep := s.secretSet(request{Op: "secret.set", Name: "anthropic-api-key", Value: ptr(v)})
	if rep["ok"] != true || rep["service"] != "agentbox-keys" {
		t.Fatalf("secret.set: %v", rep)
	}
	b, err := os.ReadFile(filepath.Join(dir, "keys", "anthropic-api-key"))
	fi, _ := os.Stat(filepath.Join(dir, "keys", "anthropic-api-key"))
	if err != nil || string(b) != "ENC:anthropic-api-key" || fi.Mode().Perm() != 0o600 || !slices.Equal(enc, []string{"anthropic-api-key=" + v}) {
		t.Fatalf("stored %q %v %v %v", b, err, fi.Mode(), enc)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "keys", ".*")); len(left) != 0 {
		t.Errorf("temp files left: %v", left)
	}
	if !slices.Equal(restarts, []string{"agentbox-keys.service try"}) {
		t.Errorf("restarts %v", restarts)
	}
	all, _ := json.Marshal(append(recs, rep))
	if strings.Contains(string(all), "SECRETVALUE") {
		t.Errorf("the value reached audit or the reply: %s", all)
	}
	if len(recs) != 2 || recs[0]["type"] != "INTENT" || recs[0]["name"] != "secret.set" || recs[1]["type"] != "RESULT" || recs[1]["status"] != "executed" {
		t.Errorf("audit %v", recs)
	}
	if m, _ := recs[0]["args"].(map[string]string); len(m) != 1 || m["name"] != "anthropic-api-key" {
		t.Errorf("INTENT args %v", recs[0]["args"])
	}
	for _, r := range []request{{Name: "aws-key", Value: ptr("x")}, {Name: "openai-api-key"}, {Name: "openai-api-key", Value: ptr("")},
		{Name: "openai-api-key", Value: ptr("a\nb")}, {Name: "openai-api-key", Value: ptr(strings.Repeat("x", MaxSecret+1))}} {
		if rep := s.secretSet(r); rep["ok"] != false || strings.Contains(rep["error"].(string), "a\nb") {
			t.Errorf("%s accepted: %v", r.Name, rep)
		}
	}
	// a GitHub App installation token expires after 1 h and can't read its own user, which reconcile needs (F1.59);
	// agentbox-git trims the value, so a pasted space doesn't get one past
	for _, v := range []string{"ghs_", " ghs_"} {
		if rep := s.secretSet(request{Name: "github-token", Value: ptr(v + strings.Repeat("A", 36))}); rep["ok"] != false ||
			!strings.Contains(fmt.Sprint(rep["error"]), "installation token") || strings.Contains(fmt.Sprint(rep["error"]), "AAAA") {
			t.Errorf("an installation token %q...: %v", v, rep)
		}
	}
	if len(recs) != 2 || len(enc) != 1 {
		t.Errorf("a refused secret.set still ran: %d records, %d encryptions", len(recs), len(enc))
	}
	// the placeholders: every credential gets one until secret.set, and an existing one is left alone
	s.ensureCreds()
	for name, svc := range Credentials {
		if _, err := os.Stat(filepath.Join(dir, svc, name)); err != nil {
			t.Errorf("no placeholder for %s: %v", name, err)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "keys", "anthropic-api-key")); string(b) != "ENC:anthropic-api-key" || len(enc) != 3 || !slices.Contains(enc, "github-token=") {
		t.Errorf("ensureCreds: %q %v", b, enc)
	}
	// the key: the TPM2 with no PCRs when /etc/crypttab holds the LUKS root (tpm2 modes), the host key otherwise
	ct := filepath.Join(dir, "crypttab")
	os.WriteFile(ct, []byte("# none\n\n"), 0o644)
	if a := credKeyArgs(ct); !slices.Equal(a, []string{"--with-key=host"}) {
		t.Errorf("none mode: %v", a)
	}
	os.WriteFile(ct, []byte("root UUID=x none luks,discard\n"), 0o644)
	if a := credKeyArgs(ct); !slices.Equal(a, []string{"--with-key=tpm2", "--tpm2-pcrs="}) {
		t.Errorf("tpm2 mode: %v", a)
	}
	// the value on stdin, the ciphertext on stdout: rootd writes the file itself (#313)
	if a := encryptArgs("github-token", ct); !slices.Equal(a, []string{"encrypt", "--name=github-token", "--with-key=tpm2", "--tpm2-pcrs=", "-", "-"}) {
		t.Errorf("argv %q", a)
	}
}

// #1131: a stored value is of no use while its service may not reach the host that it is for, so the reply names each such
// host. Another service's list counts for nothing, and lists that don't load stop no secret.set.
func TestSecretSetUnlisted(t *testing.T) {
	dir := t.TempDir()
	s := &server{cfg: Config{CredStore: t.TempDir(), EgressDir: dir, Restart: func(string, bool) error { return nil },
		Encrypt: func(string, string) ([]byte, error) { return []byte("ENC"), nil }},
		audit: func(map[string]any) error { return nil }}
	for _, c := range []struct {
		list, name string
		want       []string
	}{
		{"", "anthropic-api-key", []string{"api.anthropic.com:443"}},
		{"", "openai-api-key", []string{"api.openai.com:443"}},
		{"", "github-token", []string{"github.com:443", "api.github.com:443"}},
		{"keys api.openai.com:443\n", "anthropic-api-key", []string{"api.anthropic.com:443"}},
		{"git api.anthropic.com:443\nkeys api.anthropic.com:8443\n", "anthropic-api-key", []string{"api.anthropic.com:443"}},
		{"keys api.anthropic.com:443\n", "anthropic-api-key", nil},
		{"git github.com:443\n", "github-token", []string{"api.github.com:443"}},
		{"git github.com:443\ngit api.github.com:443\n", "github-token", nil},
		{"keys\n", "anthropic-api-key", nil},                         // no list that loads
		{"", "anthropic-api-key", []string{"api.anthropic.com:443"}}, // as at first: a host that was listed once isn't forgotten
		{"", "github-token", []string{"github.com:443", "api.github.com:443"}},
	} {
		if err := os.WriteFile(filepath.Join(dir, "service.list"), []byte(c.list), 0o644); err != nil {
			t.Fatal(err)
		}
		rep := s.secretSet(request{Op: "secret.set", Name: c.name, Value: ptr("not-a-real-one")})
		got, _ := rep["unlisted"].([]string)
		if _, has := rep["unlisted"]; rep["ok"] != true || !slices.Equal(got, c.want) || has != (c.want != nil) {
			t.Errorf("%s with %q listed: %v, want %v", c.name, c.list, rep, c.want)
		}
	}
	for name := range Credentials {
		if len(credHosts[name]) == 0 {
			t.Errorf("no host for %s", name)
		}
	}
}

// An INTENT auditd refuses (F1.26, #362): secret.set encrypts nothing, stores nothing and restarts nothing.
func TestSecretSetIntentRefused(t *testing.T) {
	dir := t.TempDir()
	var enc, restarts int
	s := &server{cfg: Config{CredStore: dir,
		Encrypt: func(string, string) ([]byte, error) { enc++; return []byte("ENC"), nil },
		Restart: func(string, bool) error { restarts++; return nil }},
		audit: func(map[string]any) error { return &auditNACK{code: audit.CodeDiskFull, detail: ""} }}
	rep := s.secretSet(request{Op: "secret.set", Name: "github-token", Value: ptr("not-a-real-token")})
	if _, err := os.Stat(filepath.Join(dir, "git", "github-token")); rep["ok"] != false || enc != 0 || restarts != 0 || !errors.Is(err, os.ErrNotExist) {
		t.Errorf("secret.set with its INTENT NACKed: %v, %d encryptions, %d restarts, stored %v", rep, enc, restarts, err)
	}
}

// Concurrent secret.set calls for one name run one at a time through their restart (#313): each restart loads the
// value its own call stored, so every call's ok reply is true of the stored credential, and the last call's value is
// what stays. Each write goes through its own temp file, so no call fails on another's.
func TestSecretSetConcurrent(t *testing.T) {
	dir := t.TempDir()
	var mu sync.Mutex
	var events []string // "enc V" and "load V": what each encryption made, and what each restart found stored
	cred := filepath.Join(dir, "keys", "anthropic-api-key")
	s := &server{cfg: Config{CredStore: dir,
		Encrypt: func(name, value string) ([]byte, error) {
			mu.Lock()
			events = append(events, "enc "+value)
			mu.Unlock()
			time.Sleep(time.Millisecond) // let another call in, if anything lets it
			return []byte("ENC:" + value), nil
		},
		Restart: func(unit string, ifRunning bool) error {
			b, _ := os.ReadFile(cred)
			mu.Lock()
			events = append(events, "load "+strings.TrimPrefix(string(b), "ENC:"))
			mu.Unlock()
			return nil
		}},
		audit: func(map[string]any) error { return nil }}
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if rep := s.secretSet(request{Op: "secret.set", Name: "anthropic-api-key", Value: ptr(fmt.Sprintf("sk-ant-api03-V%02d", i))}); rep["ok"] != true || rep["restarted"] != true {
				t.Errorf("call %d: %v", i, rep)
			}
		}()
	}
	wg.Wait()
	if len(events) != 32 {
		t.Fatalf("events %q", events)
	}
	for i := 0; i < len(events); i += 2 {
		v, ok := strings.CutPrefix(events[i], "enc ")
		if !ok || events[i+1] != "load "+v {
			t.Fatalf("a restart did not load its own call's value: %q", events)
		}
	}
	b, _ := os.ReadFile(cred)
	if last := strings.TrimPrefix(events[len(events)-1], "load "); string(b) != "ENC:"+last {
		t.Errorf("stored %q, the last call stored %q", b, last)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "keys", ".*")); len(left) != 0 {
		t.Errorf("temp files left: %v", left)
	}
}

func ptr(s string) *string { return &s }

// keys gets the task's trace at register and in task.list_live (§6.3), and the gate its trace and skills (#348), [] for
// every agent until #971; the other services' calls stay as they were. The gate, keys and git get the task's
// canary at register (#105, #291); the proxy never does.
func TestKeysTrace(t *testing.T) {
	r := newRig(t)
	var regs []string
	r.t.cfg.Svc = func(svc string, req map[string]any) (map[string]any, error) {
		if req["call"] == "register" {
			_, has := req["trace"]
			sk, _ := json.Marshal(req["skills"])
			c, _ := req["canary"].(string)
			regs = append(regs, svc+" "+map[bool]string{true: "trace", false: "-"}[has]+" "+string(sk)+" "+map[bool]string{true: "canary", false: "-"}[canary.Valid(c)])
		}
		return map[string]any{"ok": true}, nil
	}
	id := ids.New(ids.Task)
	req, _ := r.t.newRequest("boxadmin", "claude", 3, time.Hour)
	rep := r.t.start(id, "claude", "admin:"+req)
	if rep["ok"] != true || !slices.Equal(regs, []string{"gate trace [] canary", "proxy - null -", "keys trace null canary", "git - null canary"}) {
		t.Fatalf("start %v, registers %v", rep, regs)
	}
	b, _ := json.Marshal(r.t.listLive(false, false))
	if !strings.Contains(string(b), `"trace":"`+rep["trace"].(string)+`","skills":[]`) {
		t.Errorf("task.list_live: %s", b)
	}
}

// Each broker unit loads exactly the credentials secret.set gives its service, from that service's dir in the store,
// and no other unit loads any (#108).
func TestUnitCredentials(t *testing.T) {
	want := map[string][]string{}
	for name, svc := range Credentials {
		want["agentbox-"+svc+".service"] = append(want["agentbox-"+svc+".service"], "LoadCredentialEncrypted="+name+":"+CredStore+"/"+svc+"/"+name)
	}
	units, _ := filepath.Glob("../../systemd/*.service")
	if len(units) == 0 {
		t.Fatal("no units")
	}
	for _, u := range units {
		b, err := os.ReadFile(u)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "LoadCredential") || strings.HasPrefix(l, "SetCredential") || strings.HasPrefix(l, "ImportCredential") {
				got = append(got, l)
			}
		}
		w := want[filepath.Base(u)]
		// every unit that ever holds a value dumps no memory pages: rootd (systemd-creds encrypt at secret.set, decrypt
		// at its start check) and each owner
		if (w != nil || filepath.Base(u) == "agentbox-rootd.service") && !strings.Contains(string(b), "\nCoredumpFilter=elf-headers\n") {
			t.Errorf("%s holds a secret.set value but dumps memory: no CoredumpFilter=elf-headers", filepath.Base(u))
		}
		slices.Sort(got)
		slices.Sort(w)
		if !slices.Equal(got, w) {
			t.Errorf("%s: credentials %q, want %q", filepath.Base(u), got, w)
		}
	}
}

// rootd's start check (F3.2): a stored credential that no longer decrypts (a cleared TPM, a new mainboard) fails its
// broker unit at every start, so rootd logs and alerts, in audit and ntfy, with the remedy, secret.set. It keeps the
// file, which only a new secret.set or the admin replaces. A credential that decrypts, or isn't stored, raises nothing.
func TestCheckCreds(t *testing.T) {
	dir := t.TempDir()
	var recs []map[string]any
	var checked, alerts []string
	s := &server{cfg: Config{CredStore: dir,
		Encrypt: func(name, value string) ([]byte, error) { return []byte("ENC:" + name + ":" + value), nil },
		Decrypt: func(name, path string) error {
			checked = append(checked, name+" "+path)
			if name == "github-token" || name == "anthropic-api-key" {
				return errors.New("systemd-creds decrypt: exit status 1: Failed to unseal secret using TPM2")
			}
			return nil
		},
		Alert: func(title, msg string) error { alerts = append(alerts, title+": "+msg); return nil }},
		audit: func(r map[string]any) error { recs = append(recs, r); return nil }}
	s.ensureCreds()
	for _, name := range []string{"anthropic-api-key", "github-token"} { // values secret.set stored, sealed to the old TPM
		if err := s.writeCred(name, "old-"+name); err != nil {
			t.Fatal(err)
		}
	}
	os.Remove(filepath.Join(dir, "keys", "openai-api-key")) // not stored: ensureCreds logged why
	s.checkCreds()
	if want := []string{"anthropic-api-key " + filepath.Join(dir, "keys", "anthropic-api-key"), "github-token " + filepath.Join(dir, "git", "github-token")}; !slices.Equal(checked, want) {
		t.Errorf("decrypted %q, want %q", checked, want)
	}
	if len(alerts) != 2 || !strings.HasPrefix(alerts[0], "agentbox: credentials: anthropic-api-key ") ||
		!strings.Contains(alerts[0], "agentbox-keys fails at every start") || !strings.Contains(alerts[0], "agentbox secret set --name anthropic-api-key") ||
		!strings.Contains(alerts[1], "agentbox-git fails at every start") || !strings.Contains(alerts[1], "agentbox secret set --name github-token") {
		t.Errorf("alerts %q", alerts)
	}
	if len(recs) != 2 || recs[0]["type"] != "ALERT" || recs[0]["reason"] != "credential_undecryptable" || recs[0]["credential"] != "anthropic-api-key" ||
		recs[1]["credential"] != "github-token" {
		t.Errorf("audit %v", recs)
	}
	for name, svc := range map[string]string{"anthropic-api-key": "keys", "github-token": "git"} {
		if b, _ := os.ReadFile(filepath.Join(dir, svc, name)); string(b) != "ENC:"+name+":old-"+name {
			t.Errorf("the check replaced %s: %q", name, b)
		}
	}
	// the plaintext goes to /dev/null, never into rootd
	if a := decryptArgs("github-token", "/s/git/github-token"); !slices.Equal(a, []string{"decrypt", "--name=github-token", "/s/git/github-token", "/dev/null"}) {
		t.Errorf("argv %q", a)
	}
}

// A restart that fails after the write (#330): the store holds the new value, which the unit's next start loads, so
// the RESULT says changed:true with a detail that says the unit did not restart, and the reply says the value is
// stored and the unit still runs the old one.
func TestSecretSetRestartFails(t *testing.T) {
	dir := t.TempDir()
	var recs []map[string]any
	s := &server{cfg: Config{CredStore: dir,
		Encrypt: func(name, value string) ([]byte, error) { return []byte("ENC:" + value), nil },
		Restart: func(unit string, ifRunning bool) error { return fmt.Errorf("unit %s failed", unit) }},
		audit: func(r map[string]any) error { recs = append(recs, r); return nil }}
	rep := s.secretSet(request{Op: "secret.set", Name: "anthropic-api-key", Value: ptr("sk-ant-api03-NEWVALUE")})
	if e, _ := rep["error"].(string); rep["ok"] != false || rep["changed"] != true || rep["restarted"] != false || !strings.HasPrefix(e, "stored; agentbox-keys did not restart") || strings.Contains(e, "NEWVALUE") {
		t.Fatalf("reply %v", rep)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "keys", "anthropic-api-key")); string(b) != "ENC:sk-ant-api03-NEWVALUE" {
		t.Errorf("stored %q", b)
	}
	// auditd takes only its fixed RESULT keys, so the detail is the record's restarted:false
	if d, _ := recs[len(recs)-1]["detail"].(string); len(recs) != 2 || recs[1]["status"] != "failed" || recs[1]["changed"] != true ||
		!strings.HasPrefix(d, "stored; agentbox-keys did not restart and still runs the old value: ") || strings.Contains(d, "NEWVALUE") {
		t.Errorf("RESULT %v", recs)
	}
}
