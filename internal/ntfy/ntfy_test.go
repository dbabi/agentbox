package ntfy

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/sockets"
)

func TestServerYML(t *testing.T) {
	y := ServerYML(BaseURL("box"))
	for _, l := range []string{`base-url: "https://box:8443"`, `listen-http: "-"`, "listen-unix: /run/ntfy/ntfy.sock", "web-root: disable",
		"listen-unix-mode: 0660", "behind-proxy: true", "auth-file: /var/lib/ntfy/user.db", "auth-default-access: deny-all", `upstream-base-url: "https://ntfy.sh"`} {
		if !strings.Contains("\n"+y, "\n"+l+"\n") {
			t.Errorf("server.yml has no line %q", l)
		}
	}
	if !strings.Contains(dropIn, "Requires=agentbox-firewall.service agentbox-rootd.service\n") || !strings.Contains(dropIn, "ExecStartPre=+"+agentboxBin+" fwcheck\n") {
		t.Error("drop-in lost the firewall gate")
	}
	if !strings.Contains(dropIn, "\nExecStartPre=+"+agentboxBin+" os service-state check ntfy\n") { // #573
		t.Error("drop-in lost the check of ntfy's state and setup")
	}
	if !strings.Contains(dropIn, "After=agentbox-firewall.service agentbox-rootd.service\n") { // #220: fwcheck compares rootd's refill
		t.Error("drop-in does not order ntfy after rootd")
	}
	// #257: each rootd restart restarts ntfy, so systemd's default start limit left it failed
	unit, svc, _ := strings.Cut(dropIn, "\n[Service]\n")
	if !strings.Contains(unit+"\n", "\nStartLimitIntervalSec=0\n") {
		t.Error("drop-in keeps systemd's start limit in [Unit]")
	}
	if !strings.Contains("\n"+svc, "\nRestartSec=2s\n") {
		t.Error("drop-in has no RestartSec=2s in [Service]")
	}
	if !strings.Contains(tmpfiles, "d /run/ntfy 2750 _ntfy agentbox-notify -\n") {
		t.Error("tmpfiles lost the setgid socket dir")
	}
	// #220: the packaged unit has no file-system sandbox; the drop-in sets what fwcheck then checks
	for _, l := range []string{"ProtectSystem=strict", "ReadWritePaths=/var/lib/ntfy /run/ntfy", "PrivateTmp=disconnected",
		"ProtectHome=yes", "NoNewPrivileges=yes"} {
		if !strings.Contains("\n"+svc, "\n"+l+"\n") {
			t.Errorf("drop-in has no %s in [Service]", l)
		}
	}
	// #473: journald discards each ntfy line that names an alert topic. ntfy 2.11 logs one in a failed poll request's
	// warning (topic=) and in a failed request's path (http_path=); its other lines, and other topics', stay.
	m := regexp.MustCompile(`(?m)^LogFilterPatterns=~(.+)$`).FindAllStringSubmatch(svc, -1)
	if len(m) != 1 {
		t.Fatalf("drop-in has %d LogFilterPatterns= lines in [Service], want one that drops the alert topic", len(m))
	}
	drop := regexp.MustCompile(m[0][1])
	topic := alertPrefix + "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	if !TopicOK(topic) {
		t.Fatalf("%q is no alert topic", topic)
	}
	for _, l := range []string{
		"WARN Unable to publish poll request (error=Post \"https://ntfy.sh/0f3a\": context deadline exceeded (Client.Timeout exceeded while awaiting headers), message_body_size=4, message_event=message, message_id=Aa1, message_time=1765872000, tag=publish, topic=" + topic + ", visitor_ip=0.0.0.0)",
		"INFO Connection closed with HTTP 500 (ntfy error 50001) (error=internal server error, http_method=GET, http_path=/" + topic + "/json?poll=1, visitor_ip=100.64.0.7)",
	} {
		if !drop.MatchString(l) {
			t.Errorf("journald keeps %q", l)
		}
	}
	for _, l := range []string{
		"WARN Unable to publish poll request (error=Post \"https://ntfy.sh/0f3a\": dial tcp: i/o timeout, message_id=Bb2, tag=publish, topic=agentbox-gate, visitor_ip=0.0.0.0)",
		"INFO Listening on /run/ntfy/ntfy.sock[http], ntfy 2.11.0, log level is INFO", "agentbox: alert not sent: " + Redact(topic),
	} {
		if drop.MatchString(l) {
			t.Errorf("journald drops %q", l)
		}
	}
}

// #573: a Setup that failed holds ntfy down by the mark it didn't write. Each run of reconcile first takes back the mark
// of the run before it, and writes the drop-in that asks for it.
func TestReady(t *testing.T) {
	dir, mark, drop := t.TempDir(), readyMark, dropInPath
	t.Cleanup(func() { readyMark, dropInPath = mark, drop })
	readyMark, dropInPath = filepath.Join(dir, "ready"), filepath.Join(dir, "ntfy.service.d/50-agentbox.conf")
	if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if err := Ready(); err == nil || !strings.Contains(err.Error(), "journalctl -u agentbox-reconcile.service") {
		t.Errorf("no setup in this boot: %v", err)
	}
	os.WriteFile(readyMark, nil, 0o600)
	if err := Ready(); err != nil {
		t.Errorf("after a setup that ended well: %v", err)
	}
	err := Guard()
	if os.Geteuid() == 0 && err != nil { // only root can give the file to root
		t.Error(err)
	}
	if b, rerr := os.ReadFile(dropInPath); string(b) != dropIn {
		t.Errorf("the drop-in %q, %v, %v", b, rerr, err)
	}
	if err := Ready(); err == nil {
		t.Error("Guard kept the mark of the run before it")
	}
}

// #220: fwcheck fails unless the unit runs as _ntfy inside the drop-in's sandbox, so a package or drop-in change that
// weakens it (Debian's later unit sets PrivateTmp=yes, the host's /var/tmp on disk) fails closed.
func TestCheckUnit(t *testing.T) {
	good := "User=_ntfy\nNoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\n" +
		"ReadWritePaths=/var/lib/ntfy /run/ntfy\nPrivateTmpEx=disconnected\n"
	if err := checkUnit(good); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ from, to, msg string }{
		{"User=_ntfy", "User=nobody", `ntfy.service runs as user "nobody", not _ntfy`},
		{"User=_ntfy", "", `ntfy.service runs as user "", not _ntfy`},
		{"PrivateTmpEx=disconnected", "PrivateTmpEx=connected", "ntfy.service has PrivateTmpEx=connected, not disconnected"},
		{"PrivateTmpEx=disconnected", "", "ntfy.service has PrivateTmpEx=, not disconnected"}, // a systemd without it
		{"ProtectSystem=strict", "ProtectSystem=full", "ntfy.service has ProtectSystem=full, not strict"},
		{"ReadWritePaths=/var/lib/ntfy /run/ntfy", "ReadWritePaths=/var/lib/ntfy /run/ntfy /var/tmp",
			"ntfy.service has ReadWritePaths=/var/lib/ntfy /run/ntfy /var/tmp, not /var/lib/ntfy /run/ntfy"},
		{"ProtectHome=yes", "ProtectHome=no", "ntfy.service has ProtectHome=no, not yes"},
		{"NoNewPrivileges=yes", "NoNewPrivileges=no", "ntfy.service has NoNewPrivileges=no, not yes"},
	} {
		show := strings.Replace(good, c.from+"\n", c.to+"\n", 1)
		if err := checkUnit(show); err == nil || err.Error() != "fwcheck: "+c.msg {
			t.Errorf("%q: %v, want %q", show, err, c.msg)
		}
	}
	// the drop-in sets each value checkUnit wants
	for _, s := range sandbox {
		if !strings.Contains(dropIn, "\n"+strings.TrimSuffix(s.prop, "Ex")+"="+s.want+"\n") {
			t.Errorf("drop-in does not set %s=%s", s.prop, s.want)
		}
	}
}

// #220: the alert topic is agentbox-alerts- and 26 random base32 characters, kept once written. ntfy.sh publishes each
// alert's poll request openly on SHA-256(base-url/topic), and a host name is no secret, so the entropy is in the topic.
func TestTopic(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "alerts.topic")
	if _, err := ReadTopic(p); err == nil {
		t.Fatal("no topic file, but a topic")
	}
	if err := ensureTopic(p); err != nil {
		t.Fatal(err)
	}
	a, err := ReadTopic(p)
	if err != nil || !regexp.MustCompile(`^agentbox-alerts-[A-Z2-7]{26}$`).MatchString(a) {
		t.Fatalf("minted %q, %v", a, err)
	}
	if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("topic file: %v, %v", fi.Mode(), err)
	}
	if err := ensureTopic(p); err != nil {
		t.Fatal(err)
	}
	if b, _ := ReadTopic(p); b != a {
		t.Fatalf("a second ensureTopic changed %q to %q", a, b)
	}
	for _, bad := range []string{"agentbox-alerts\n", "agentbox-gate\n", a + "X\n", a[:len(a)-1] + "\n",
		"agentbox-alerts-" + strings.ToLower(a[16:]) + "\n", "../" + a + "\n"} {
		os.WriteFile(p, []byte(bad), 0o600)
		if got, err := ReadTopic(p); err == nil {
			t.Errorf("%q read as the topic %q", bad, got)
		}
		if err := ensureTopic(p); err != nil {
			t.Fatal(err)
		}
		if got, err := ReadTopic(p); err != nil || got == a || strings.TrimSpace(bad) == got {
			t.Errorf("%q: ensureTopic left %q, %v", bad, got, err)
		}
	}
}

// #220: setupACL keeps the token file only when it is one token and nothing else, and `ntfy token list` lists that
// token. Publish sends the whole file as the bearer token, so a list line in the file would lose every alert.
func TestTokenListed(t *testing.T) {
	tok, other := "tk_"+strings.Repeat("a", 29), "tk_"+strings.Repeat("b", 29)
	list := "- " + tok + ", never expires, accessed from 0.0.0.0 at 01 Dec 26 10:00 UTC\n"
	for _, c := range []struct {
		file, list string
		keep       bool
	}{
		{tok + "\n", list, true},
		{tok, list, true},
		{other + "\n", list, false},              // not ntfy's token
		{tok + "\n", "", false},                  // ntfy lists no token
		{"- " + tok + "\n", list, false},         // a list line's head
		{tok + ", never expires\n", list, false}, // a token with more after it
		{tok + "\n" + other + "\n", list, false}, // two tokens
		{"", list, false},
		{tok[:31] + "\n", "- " + tok[:31] + "\n", false}, // too short to be a token
	} {
		if got := tokenListed([]byte(c.file), []byte(c.list)); got != c.keep {
			t.Errorf("tokenListed(%q, %q) = %v", c.file, c.list, got)
		}
	}
}

// #220: the agentbox-notify password goes to ntfy in runuser's environment, never on a command line (which any uid
// reads in /proc) or in the error a failed command returns (which reconcile prints to the journal).
func TestNtfyCLIEnv(t *testing.T) {
	dir := t.TempDir()
	// runuser as a failing ntfy would make it: argv and the password it got, and an error
	fake := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + dir + "/argv\nprintf %s \"$NTFY_PASSWORD\" > " + dir + "/env\n" +
		"echo 'user.db is locked' >&2\nexit 1\n"
	if err := os.WriteFile(filepath.Join(dir, "runuser"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	const pw = "0123456789abcdef0123456789abcdef0123456789abcdef"
	_, err := ntfyCLI([]string{"NTFY_PASSWORD=" + pw}, "user", "--config="+ConfigPath, "add", "--role=user", NotifyUser)
	argv, _ := os.ReadFile(filepath.Join(dir, "argv"))
	env, _ := os.ReadFile(filepath.Join(dir, "env"))
	if err == nil || strings.Contains(err.Error(), pw) || !strings.Contains(err.Error(), "user.db is locked") {
		t.Errorf("error %v", err)
	}
	if strings.Contains(string(argv), pw) || !strings.HasPrefix(string(argv), "-u\n_ntfy\n--\nntfy\nuser\n") {
		t.Errorf("runuser's argv %q", argv)
	}
	if string(env) != pw {
		t.Errorf("ntfy got the password %q from its environment, want %q", env, pw)
	}
}

func TestCheckStatusUID(t *testing.T) {
	st := "Name:\tntfy\nUid:\t983\t983\t983\t983\nGid:\t983\t983\t983\t983\n"
	if err := checkStatusUID(st, "983"); err != nil {
		t.Error(err)
	}
	for _, bad := range []string{strings.Replace(st, "983\t983\t983\t983\nGid", "983\t0\t983\t983\nGid", 1), "Name:\tntfy\n"} {
		if checkStatusUID(bad, "983") == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if checkStatusUID(st, "65534") == nil {
		t.Error("accepted another uid")
	}
}

// #84: ntfy between fork and setuid passes once it drops to _ntfy; one that stays root fails.
func TestSettleUID(t *testing.T) {
	root, ntfy := "Uid:\t0\t0\t0\t0\n", "Uid:\t972\t972\t972\t972\n"
	n := 0
	seq := func() (string, error) {
		if n++; n < 3 {
			return root, nil
		}
		return ntfy, nil
	}
	if err := settleUID(seq, "972", 10, 0); err != nil {
		t.Errorf("dropped to _ntfy on the third read: %v", err)
	}
	if err := settleUID(func() (string, error) { return root, nil }, "972", 10, 0); err == nil {
		t.Error("a process that stays root passed")
	}
}

func TestPublish(t *testing.T) {
	dir := t.TempDir()
	sock, tok := filepath.Join(dir, "ntfy.sock"), filepath.Join(dir, "token")
	os.WriteFile(tok, []byte("tk_test\n"), 0o600)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan string, 1)
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- fmt.Sprint(r.Method, " ", r.URL.Path, " ", r.Header.Get("Authorization"), " ", r.Header.Get("Title"), " ", string(b), " close=", r.Close)
		if r.URL.Path == "/denied" {
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	defer ln.Close()
	// #220: an alert goes to the box's own topic, read from its file; with none, nothing is sent
	topic := filepath.Join(dir, "alerts.topic")
	if err := Alert(sock, tok, topic, "t", "m", ""); err == nil {
		t.Fatal("an alert with no topic file went out")
	}
	const a = "agentbox-alerts-ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	os.WriteFile(topic, []byte(a+"\n"), 0o600)
	if err := Alert(sock, tok, topic, "t", "m", ""); err != nil {
		t.Fatal(err)
	}
	// close=true: no keep-alive, so no idle connection outlives the call (#220: rootd's outbox retries every 10 s)
	if g := <-got; g != "POST /"+a+" Bearer tk_test t m close=true" {
		t.Fatalf("request: %q", g)
	}
	if err := Publish(sock, tok, "denied", "t", "m", ""); err == nil {
		t.Fatal("a 403 must fail")
	}
	if g := <-got; !strings.HasSuffix(g, " close=true") {
		t.Fatalf("a refused request kept its connection: %q", g)
	}
}

// #936: ntfy sends a message on before it stores it, and answers 500 when it can't store it. Publish then asks it to store
// nothing and to tell ntfy.sh nothing, and says that only a connected phone got it. Any other error is ntfy's own, and so is any refusal, after one try.
func TestPublishNotStored(t *testing.T) {
	dir := t.TempDir()
	sock, tok := filepath.Join(dir, "ntfy.sock"), filepath.Join(dir, "token")
	os.WriteFile(tok, []byte("tk_test\n"), 0o600)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 9)
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- fmt.Sprintf("%s %s %q %q", r.Header.Get("Title"), b, r.Header["Cache"], r.Header["Unifiedpush"])
		switch {
		case r.URL.Path == "/full" && r.Header.Get("Cache") == "no":
		case r.URL.Path == "/denied":
			w.WriteHeader(http.StatusForbidden)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	for _, c := range []struct {
		topic string
		lost  bool
		want  []string
	}{
		{"full", true, []string{"t m [] []", `t m ["no"] ["1"]`}},
		{"broken", false, []string{"t m [] []", `t m ["no"] ["1"]`}},
		{"denied", false, []string{"t m [] []"}},
	} {
		err := Publish(sock, tok, c.topic, "t", "m", "")
		var sent []string
		for len(got) > 0 {
			sent = append(sent, <-got)
		}
		if err == nil || errors.Is(err, ErrNotStored) != c.lost || !slices.Equal(sent, c.want) {
			t.Errorf("%s: %v, sent %q; want %q, ErrNotStored: %v", c.topic, err, sent, c.want, c.lost)
		}
	}
}

// #473: the alert topic is the secret half of the hash ntfy.sh publishes for each alert (#220), so a failed send's
// error, which rootd's outbox and fwcheck write to the journal, names the socket and never the topic.
func TestPublishErrorHidesTopic(t *testing.T) {
	dir := t.TempDir()
	tok, topic := filepath.Join(dir, "token"), filepath.Join(dir, "alerts.topic")
	os.WriteFile(tok, []byte("tk_test\n"), 0o600)
	if err := ensureTopic(topic); err != nil {
		t.Fatal(err)
	}
	a, err := ReadTopic(topic)
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "no.sock")
	err = Alert(sock, tok, topic, "t", "m", "")
	if err == nil || strings.Contains(err.Error(), a) || strings.Contains(err.Error(), a[len(alertPrefix):]) || !strings.Contains(err.Error(), sock) {
		t.Fatalf("an alert to a missing socket: %v; want an error that names %s and not the topic", err, sock)
	}
}

// #344: the ntfy front relays tailscale serve's :8443 to ntfy's socket as a dynamic user in agentbox-notify, with no
// network of its own, nothing writable and no capability, and only its socket starts it.
func TestFrontUnit(t *testing.T) {
	b, err := os.ReadFile("../../systemd/agentbox-ntfy-front.service")
	if err != nil {
		t.Fatal(err)
	}
	u := string(b)
	for _, l := range []string{"ExecStart=/usr/lib/systemd/systemd-socket-proxyd " + Socket, "DynamicUser=yes", "SupplementaryGroups=" + Group,
		"PrivateNetwork=yes", "RestrictAddressFamilies=AF_UNIX", "ProtectSystem=strict", "PrivateTmp=disconnected", "NoNewPrivileges=yes",
		"CapabilityBoundingSet=", "Requires=agentbox-ntfy-front.socket", "After=agentbox-ntfy-front.socket"} {
		if !strings.Contains("\n"+u, "\n"+l+"\n") {
			t.Errorf("agentbox-ntfy-front.service has no line %q", l)
		}
	}
	for _, k := range []string{"[Install]", "User=", "Group=", "ReadWritePaths=", "StateDirectory=", "RuntimeDirectory=", "AmbientCapabilities="} {
		if strings.Contains("\n"+u, "\n"+k) {
			t.Errorf("agentbox-ntfy-front.service sets %s", k)
		}
	}
	i := slices.IndexFunc(sockets.Inventory(), func(e sockets.Entry) bool { return e.Service == "agentbox-ntfy-front.service" })
	if i < 0 || sockets.Inventory()[i].Path != "127.0.0.1:43200" {
		t.Fatal("no inventory socket starts the front on 127.0.0.1:43200")
	}
}

// #344: the box's tailnet name is <name>.<tailnet>.ts.net, three lowercase LDH labels, nothing more.
func TestBoxOK(t *testing.T) {
	l63 := strings.Repeat("a", 63)
	for _, b := range []string{"box.tail1234.ts.net", "a.b.ts.net", "my-box.cat-crocodile.ts.net", "xn--bcher-kva.tail1.ts.net", l63 + "." + l63 + ".ts.net"} {
		if !BoxOK(b) {
			t.Errorf("BoxOK(%q) = false", b)
		}
	}
	for _, b := range []string{"", "box", "box.ts.net", "a.b.c.ts.net", "box.tail1234.ts.net.", "Box.tail1234.ts.net", "-box.t.ts.net", "box-.t.ts.net",
		"b_x.t.ts.net", "box.tail1234.ts.net\n", "box.tail1234.tailscale.net", l63 + "a.t.ts.net", "box..ts.net", "box.t.ts.net:443", "bõx.t.ts.net"} {
		if BoxOK(b) {
			t.Errorf("BoxOK(%q) = true", b)
		}
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "phone.json")
	if _, err := ReadPhone(p); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("no record: %v", err)
	}
	for b, ok := range map[string]bool{`{"box":"box.tail1234.ts.net"}` + "\n": true, `{"box":"box"}`: false, `{}`: false, `[]`: false, `{"box":`: false} {
		os.WriteFile(p, []byte(b), 0o600)
		if r, err := ReadPhone(p); (err == nil) != ok || ok && r.Box != "box.tail1234.ts.net" {
			t.Errorf("ReadPhone(%q) = %v, %v", b, r, err)
		}
	}
}

// #344: a phone opens a notification's Click URL at a tap, so ntfy gets one only for the box's own page under its
// current name, with a fragment approvald serves: a pending id, or the passkey registration form.
func TestClick(t *testing.T) {
	const box = "box.tail1234.ts.net"
	pnd, id := "pnd_01JD00000000000000000000ZZ", "01JD00000000000000000000ZZ"
	reg := func(c, u, n string) string { return "reg=reg_" + id + "&c=" + c + "&u=" + u + "&n=" + n }
	c43, u22 := strings.Repeat("A", 42)+"_", strings.Repeat("-", 21)+"9"
	for _, f := range []string{pnd, reg(c43, u22, "boxadmin"), reg(c43, u22, "a"), reg(c43, u22, "a"+strings.Repeat("-", 31))} {
		if !ClickOK(box, "https://"+box+"/#"+f) {
			t.Errorf("refused #%s", f)
		}
	}
	page := "https://" + box + "/#"
	for _, c := range []string{"", "https://" + box + "/", page, "http://" + box + "/#" + pnd, "https://" + box + ":443/#" + pnd,
		"https://" + box + ":8443/#" + pnd, "https://" + box + "/x#" + pnd, "https://" + box + "//#" + pnd, "https://other.tail1234.ts.net/#" + pnd,
		"https://" + box + ".evil.example/#" + pnd, "https://evil.example/#" + pnd + "@" + box, "https://BOX.tail1234.ts.net/#" + pnd,
		page + pnd + "\r\nX-Evil: 1", page + pnd + "&n=x", page + "pnd_8" + id[1:], page + "pnd_" + id[:25], page + "task_" + id, page + "#" + pnd,
		page + reg(c43[1:], u22, "boxadmin"), page + reg(c43, u22+"A", "boxadmin"), page + reg(c43, u22, "Boxadmin"), page + reg(c43, u22, "a"+strings.Repeat("b", 32)),
		page + reg(c43, u22, "boxadmin") + "&x=1", page + reg(c43+"=", u22, "boxadmin"), page + "reg=pnd_" + id + "&c=" + c43 + "&u=" + u22 + "&n=boxadmin",
		page + "reg=reg_" + id + "&u=" + u22 + "&c=" + c43 + "&n=boxadmin", "javascript:alert(1)//https://" + box + "/#" + pnd} {
		if ClickOK(box, c) {
			t.Errorf("took %q", c)
		}
	}
	if ClickOK("box", "https://box/#"+pnd) || ClickOK("", "https:///#"+pnd) {
		t.Error("took a click for a box name outside the grammar")
	}

	// Publish sets the header only for the box PhonePath names
	dir := t.TempDir()
	saved := PhonePath
	t.Cleanup(func() { PhonePath = saved })
	PhonePath = filepath.Join(dir, "phone.json")
	sock, tok := filepath.Join(dir, "ntfy.sock"), filepath.Join(dir, "token")
	os.WriteFile(tok, []byte("tk_test\n"), 0o600)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan []string, 1)
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got <- r.Header.Values("Click") }))
	send := func(click string) []string {
		t.Helper()
		if err := Publish(sock, tok, "agentbox-t", "t", "m", click); err != nil {
			t.Fatal(err)
		}
		return <-got
	}
	if h := send(page + pnd); h != nil {
		t.Errorf("no phone record, yet Click %q", h)
	}
	os.WriteFile(PhonePath, []byte(`{"box":"`+box+`"}`), 0o600)
	if h := send(page + pnd); !slices.Equal(h, []string{page + pnd}) {
		t.Errorf("the box's own page: Click %q", h)
	}
	if h := send("https://old.tail1234.ts.net/#" + pnd); h != nil {
		t.Errorf("another box name (a rename): Click %q", h)
	}
	if h := send(""); h != nil {
		t.Errorf("no click: Click %q", h)
	}
}
