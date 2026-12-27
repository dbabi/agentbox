// Package ntfy configures Ubuntu's packaged ntfy for agentbox (ARCHITECTURE.md §2 "ntfy (packaged)", §2.1, §6.1):
// no TCP listener, a setgid Unix socket dir for the agentbox-notify group, deny-all topic ACLs, the firewall drop-in,
// and fwcheck's assertion on the unit's identity. rootd fills ntfy_dst4/6 and fw.Check holds them to rootd.db.
package ntfy

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"agentbox/internal/fw"
	"agentbox/internal/rootd/gens"
	"agentbox/internal/sockets"
)

const (
	Unit         = "ntfy.service"
	User         = "_ntfy"           // the package's sysusers entry; agentbox never creates an ntfy user (§12)
	Group        = "agentbox-notify" // the socket dir's group: agentbox, rootd and the ntfy-tcp proxy (§2.1)
	NotifyUser   = "agentbox-notify" // the ntfy ACL identity that publishes, write-only to Topics
	Topics       = "agentbox-*"
	ConfigPath   = "/etc/ntfy/server.yml"
	TmpfilesPath = sockets.NtfyTmpfiles
	Socket       = "/run/ntfy/ntfy.sock"
	TokenPath    = "/var/lib/agentbox/control/ntfy/notify.token"
	TopicPath    = "/var/lib/agentbox/control/ntfy/alerts.topic" // the box's alert topic, root-only like the token
	AuthFile     = "/var/lib/ntfy/user.db"
	PhoneUser    = "agentbox-phone" // the phone's ACL identity: read-only on the alert topic alone (#344)
	agentboxBin  = "/var/lib/agentbox/current/bin/agentbox"
)

// ServerYML is /etc/ntfy/server.yml. listen-http "-" turns off ntfy's default :80 on every interface; deny-all needs
// auth-file to mean anything; upstream-base-url (the iOS push relay, which gets only SHA-256(base-url/topic) and the
// message id, and publishes them openly: hence alertPrefix) needs base-url, or ntfy refuses to start. The phone app
// reads its topic through the API, so the web app is off: the front on :8443 serves no page (#344). ntfy gives every
// client on its Unix socket the address 0.0.0.0, so without behind-proxy the front's tailnet clients and the box's own
// publishers would be one rate-limit visitor, and any peer could spend the box's request and auth-failure tokens. With
// it, ntfy takes the visitor from the X-Forwarded-For that tailscale serve sets to the peer's address, and the box's
// publishers, which send none, stay 0.0.0.0 (#644).
func ServerYML(baseURL string) string {
	return `# Written by agentbox-reconcile (ARCHITECTURE.md §2); local edits are replaced at the next boot.
base-url: "` + baseURL + `"
listen-http: "-"
listen-unix: ` + Socket + `
listen-unix-mode: 0660
behind-proxy: true
web-root: disable
cache-file: /var/lib/ntfy/cache.db
auth-file: ` + AuthFile + `
auth-default-access: deny-all
upstream-base-url: "https://ntfy.sh"
`
}

// BaseURL is the tailscale serve URL that fronts 127.0.0.1:43200 (§5.4 Origin isolation: ntfy on --https=8443), for
// the box's tailnet name in PhonePath. Until phone setup writes that, the hostname stands in: ntfy needs a base-url for
// its upstream, and no phone reaches ntfy yet. Neither name is a secret (a ts.net name is in public CT logs).
func BaseURL(host string) string { return "https://" + host + ":8443" }

// PhonePath is phone setup's record, which rootd's phone.setup writes last (§5.4): {"box": the box's tailnet name}.
// ntfy's base URL and every Click URL name that box. No file: the phone path is off. A var: tests point it elsewhere.
// rootd's serve check adds tainted once it sees foreign content served on the box's name, and only phone setup
// clears it (#646).
var PhonePath = "/var/lib/agentbox/control/phone.json"

// Phone is PhonePath's content. Tainted is the serve check's reason and detail for the foreign content it saw, or "".
type Phone struct {
	Box     string `json:"box"`
	Tainted string `json:"tainted,omitempty"`
}

// boxRE is the box's tailnet name: <name>.<tailnet>.ts.net, three LDH labels and ts.net, lowercase (#344).
var boxRE = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.){2}ts\.net$`)

// BoxOK says name is a box's tailnet name in the strict grammar.
func BoxOK(name string) bool { return boxRE.MatchString(name) }

// ReadPhone reads a phone record: fs.ErrNotExist if there is none, and an error unless it names a box BoxOK takes.
func ReadPhone(path string) (Phone, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Phone{}, err
	}
	var p Phone
	if json.Unmarshal(b, &p) != nil || !BoxOK(p.Box) {
		return Phone{}, fmt.Errorf("%s holds no phone record", path)
	}
	return p, nil
}

// WritePhone writes a phone record, root-only. rootd's phone.setup writes it last, once the box is ready.
func WritePhone(path string, p Phone) error {
	if !BoxOK(p.Box) {
		return fmt.Errorf("phone record: %q is not a box name", p.Box)
	}
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return gens.WriteAtomic(path, append(b, '\n'), 0o600)
}

// ClickFragRE is every fragment approvald serves: a pending id, which the phone approves (#25), or the passkey
// registration form (#353): its reg_ id, the 32-byte challenge and 16-byte user handle in unpadded base64url, and the
// approver's name. approvald's page takes these and no other (#354).
var ClickFragRE = regexp.MustCompile(`^(pnd_[0-7][0-9A-HJKMNP-TV-Z]{25}|reg=reg_[0-7][0-9A-HJKMNP-TV-Z]{25}&c=[A-Za-z0-9_-]{43}&u=[A-Za-z0-9_-]{22}&n=[a-z][a-z0-9-]{0,31})$`)

// ClickOK says click is a URL a phone notification may open at a tap: the box's own page, https://<box>/#<fragment>,
// with a fragment approvald serves. Publish drops any other.
func ClickOK(box, click string) bool {
	frag, ok := strings.CutPrefix(click, "https://"+box+"/#")
	return ok && BoxOK(box) && ClickFragRE.MatchString(frag)
}

// tmpfiles: the ntfy dirs of the socket inventory (§2.1); the setgid /run/ntfy gives the socket its group.
var tmpfiles = "# Written by agentbox-reconcile (ARCHITECTURE.md §2).\n" + sockets.TmpfilesLines(sockets.Inventory(), sockets.NtfyTmpfiles)

// dropIn: the packaged unit orders only After=network.target, so without it ntfy starts outside the firewall gate.
// It starts after rootd's READY=1 too, which waits for the refill its fwcheck compares (§6.1, #220). No start limit,
// as rootd's own unit: systemd's default (5 starts in 10 s) left ntfy failed after six rootd restarts (#257). The
// packaged unit has no file-system sandbox either, so the drop-in adds the one fwcheck checks (sandbox, #220).
// journald discards each ntfy line that names an alert topic: ntfy logs it in a failed poll request's warning
// (topic=) and in a failed request's path (http_path=), and more users read the journal than the topic file (#473).
// Its first check holds ntfy down while this boot owes its state a snapshot or a restore, or Setup did not end well (Ready,
// #573). RestartSec= asks it again every 2 s, so a reconcile that then ends well brings ntfy up.
const dropIn = `# Written by agentbox-reconcile (ARCHITECTURE.md §2).
[Unit]
Requires=agentbox-firewall.service agentbox-rootd.service
After=agentbox-firewall.service agentbox-rootd.service
# every rootd restart restarts ntfy through Requires=; the start limit must never leave it down
StartLimitIntervalSec=0

[Service]
ExecStartPre=+` + agentboxBin + ` os service-state check ntfy
ExecStartPre=+` + agentboxBin + ` fwcheck
# with no start limit, a failing ntfy restarts every 2 s, not every 100 ms
RestartSec=2s
# _ntfy writes only its state (a subvolume with its own limit) and its socket dir; /tmp and /var/tmp are a private
# tmpfs, not the host's /var/tmp on the pool. fwcheck fails without these.
ProtectSystem=strict
ReadWritePaths=/var/lib/ntfy /run/ntfy
PrivateTmp=disconnected
ProtectHome=yes
NoNewPrivileges=yes
# ntfy's lines that name the alert topic never reach the journal, which the adm and systemd-journal groups read
LogFilterPatterns=~` + topicPattern + `
`

func run(name string, args ...string) ([]byte, error) {
	var stderr bytes.Buffer
	c := exec.Command(name, args...)
	c.Env = append(os.Environ(), "LC_ALL=C")
	c.Stderr = &stderr
	out, err := c.Output()
	if err != nil {
		return out, fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, bytes.TrimSpace(stderr.Bytes()))
	}
	return out, nil
}

// Vars for the tests: ntfy's drop-in, and the mark that is there once Setup ended well in this boot.
var (
	dropInPath = "/etc/systemd/system/ntfy.service.d/50-agentbox.conf"
	readyMark  = "/run/agentbox-ntfy-ready"
)

// Ready is an error unless reconcile's last run in this boot set ntfy up. The drop-in's first ExecStartPre= asks it, so a
// failed Setup keeps ntfy down and nothing else (§3.3, #573): ntfy can't open a user.db that a later ntfy migrated.
func Ready() error {
	if _, err := os.Stat(readyMark); err != nil {
		return fmt.Errorf("%s stays down: its setup did not end well in this boot (%v): journalctl -u agentbox-reconcile.service says why", Unit, err)
	}
	return nil
}

// Guard comes before Setup. It takes back what an earlier run said (Ready), and writes the drop-in: without it the
// packaged unit starts ntfy outside the firewall gate, and on its default :80. So no unit starts after a failed Guard.
func Guard() error {
	if err := os.Remove(readyMark); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	changed, err := gens.WriteIfChanged(dropInPath, dropIn, 0o644)
	if err != nil {
		return fmt.Errorf("ntfy: %s: %v", dropInPath, err)
	}
	if changed {
		_, err = run("systemctl", "daemon-reload")
	}
	return err
}

// Setup is the §2 install order, run by agentbox-reconcile on every boot after install.sh put the package in:
// _ntfy exists → write the files → systemd-tmpfiles --create → the ruleset parses → ACLs → enable ntfy.service → the
// mark that Ready reads. Guard ran before it.
func Setup() error {
	if _, err := user.Lookup(User); err != nil {
		return fmt.Errorf("ntfy: no %s user (is the ntfy package installed?): %v", User, err)
	}
	if _, err := user.LookupGroup(Group); err != nil {
		if _, err := run("groupadd", "--system", Group); err != nil {
			return err
		}
	}
	host, err := os.Hostname()
	if err != nil {
		return err
	}
	if p, err := ReadPhone(PhonePath); err == nil {
		host = p.Box
	} else if !errors.Is(err, fs.ErrNotExist) {
		// the phone check reports the record as bad, so the phone path stays refused; the box itself still starts
		fmt.Fprintf(os.Stderr, "ntfy: %v: the base URL names the hostname until phone setup runs again\n", err)
	}
	for _, f := range []struct {
		p, c string
	}{{ConfigPath, ServerYML(BaseURL(host))}, {TmpfilesPath, tmpfiles}} {
		if _, err := gens.WriteIfChanged(f.p, f.c, 0o644); err != nil {
			return fmt.Errorf("ntfy: %s: %v", f.p, err)
		}
	}
	if _, err := run("systemd-tmpfiles", "--create", TmpfilesPath); err != nil {
		return err
	}
	if err := fw.WriteConfig(); err != nil { // the ruleset names _ntfy: it must parse before ntfy is enabled
		return err
	}
	if err := setupACL(); err != nil { // ntfy's user list names the phone user's grant, the alert topic (#344)
		return errors.New(Redact(err.Error()))
	}
	if _, err := run("systemctl", "enable", Unit); err != nil {
		return err
	}
	return os.WriteFile(readyMark, nil, 0o600)
}

// ntfyCLI runs the ntfy CLI as _ntfy, so user.db stays owned by the uid that serves it.
func ntfyCLI(env []string, args ...string) ([]byte, error) {
	return ntfyRun(env, append([]string{"ntfy"}, args...)...)
}

// ntfyRun runs args as _ntfy with env added to its environment: runuser keeps it (all but HOME, SHELL, USER and
// LOGNAME), and only its uid can read it in /proc. A secret never goes in args, which any uid can read and the error
// repeats (#220).
func ntfyRun(env []string, args ...string) ([]byte, error) {
	out, stderr, err := ntfyRunIn("", env, args...)
	if err != nil {
		return out, fmt.Errorf("%s: %v: %s", strings.Join(args, " "), err, bytes.TrimSpace(stderr))
	}
	return append(out, stderr...), nil
}

// ntfyRunIn is ntfyRun with in on stdin, where a secret may go, and stdout and stderr apart.
func ntfyRunIn(in string, env []string, args ...string) (stdout, stderr []byte, err error) {
	var e bytes.Buffer
	c := exec.Command("runuser", append([]string{"-u", User, "--"}, args...)...)
	c.Env = append(append(os.Environ(), "LC_ALL=C"), env...)
	c.Stdin = strings.NewReader(in)
	c.Stderr = &e
	c.Dir = "/"
	out, err := c.Output()
	return out, e.Bytes(), err
}

var tokenRE = regexp.MustCompile(`\btk_[0-9A-Za-z]{29}\b`)

// tokenFileRE is a whole token file: one token and nothing else.
var tokenFileRE = regexp.MustCompile(`^tk_[0-9A-Za-z]{29}$`)

// TokenOK says t is one ntfy token and nothing else.
func TokenOK(t string) bool { return tokenFileRE.MatchString(t) }

// tokenListed says the token file holds one token and nothing else, and `ntfy token list` lists that token. Publish
// sends the whole file as the bearer token, so any other file (a list line, say) is replaced with a new token (#220).
func tokenListed(file, list []byte) bool {
	t := strings.TrimSpace(string(file))
	return tokenFileRE.MatchString(t) && slices.Contains(tokenRE.FindAllString(string(list), -1), t)
}

// alertPrefix is the alert topic's fixed half, under NotifyUser's Topics. ntfy.sh publishes each alert's poll request
// openly on SHA-256(base-url/topic), and a host name is no secret (a ts.net one is in public CT logs), so the other
// half is: crypto/rand's Text, 26 base32 characters (128 bits, #220).
const alertPrefix = "agentbox-alerts-"

// topicPattern is an alert topic: in topicRE and secretRE, and in the drop-in's journal filter, which systemd reads
// as PCRE2.
const topicPattern = alertPrefix + `[A-Z2-7]{26}`

var topicRE = regexp.MustCompile(`^` + topicPattern + `$`)

// secretRE is an ntfy token or an alert topic anywhere in a string.
var secretRE = regexp.MustCompile(`tk_[0-9A-Za-z]{29}|` + topicPattern)

// TopicOK says t is an alert topic and nothing else.
func TopicOK(t string) bool { return topicRE.MatchString(t) }

// Redact hides each ntfy token and alert topic in s: an error that quotes one must never reach a log.
func Redact(s string) string { return secretRE.ReplaceAllString(s, "<redacted>") }

// ReadTopic is the alert topic in path.
func ReadTopic(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	if t := strings.TrimSpace(string(b)); topicRE.MatchString(t) {
		return t, nil
	}
	return "", fmt.Errorf("ntfy: %s holds no alert topic", path)
}

// ensureTopic keeps the alert topic in path, or writes a new one, mode 0600, if path holds none.
func ensureTopic(path string) error {
	if _, err := ReadTopic(path); err == nil {
		return nil
	}
	return gens.WriteAtomic(path, []byte(alertPrefix+rand.Text()+"\n"), 0o600)
}

// setupACL gives NotifyUser write-only access to Topics and nothing else (deny-all covers everyone else), and keeps
// one access token for it in TokenPath (root-only; agentbox-notify publishes with it over the socket).
func setupACL() error {
	// the CLI refuses a missing auth-file ("start the server at least once"); an empty one gets the schema. ntfy
	// must not serve before its ACLs exist, so create it here.
	if _, err := os.Stat(AuthFile); errors.Is(err, os.ErrNotExist) {
		if _, err := ntfyRun(nil, "touch", AuthFile); err != nil {
			return err
		}
	}
	cfg := "--config=" + ConfigPath
	out, err := ntfyCLI(nil, "user", cfg, "list")
	if err != nil {
		return err
	}
	if !regexp.MustCompile(`(?m)^user ` + regexp.QuoteMeta(NotifyUser) + ` `).Match(out) {
		// tokens authenticate; the password is never used, so it is random and never stored
		pw := make([]byte, 24)
		f, err := os.Open("/dev/urandom")
		if err != nil {
			return err
		}
		_, err = f.Read(pw)
		f.Close()
		if err != nil {
			return err
		}
		if _, err := ntfyCLI([]string{fmt.Sprintf("NTFY_PASSWORD=%x", pw)}, "user", cfg, "add", "--role=user", NotifyUser); err != nil {
			return err
		}
	}
	if _, err := ntfyCLI(nil, "access", cfg, NotifyUser, Topics, "write-only"); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(TokenPath), 0o700); err != nil {
		return err
	}
	if err := ensureTopic(TopicPath); err != nil {
		return err
	}
	tok, _ := os.ReadFile(TokenPath)
	list, err := ntfyCLI(nil, "token", cfg, "list", NotifyUser)
	if err != nil && !strings.Contains(err.Error(), "no tokens") {
		return err
	}
	if tokenListed(tok, list) {
		return nil
	}
	out, err = ntfyCLI(nil, "token", cfg, "add", NotifyUser)
	if err != nil {
		return err
	}
	t := tokenRE.Find(out)
	if t == nil {
		return fmt.Errorf("ntfy token add printed no token: %q", out)
	}
	_, err = gens.WriteIfChanged(TokenPath, string(t)+"\n", 0o600)
	return err
}

// sandbox is the drop-in's file-system sandbox as `systemctl show` names it. fwcheck fails without each value, so a
// package or drop-in change can't weaken it (Debian's later unit sets PrivateTmp=yes, the host's /var/tmp, #220).
var sandbox = []struct{ prop, want string }{{"ProtectSystem", "strict"}, {"ReadWritePaths", "/var/lib/ntfy /run/ntfy"},
	{"PrivateTmpEx", "disconnected"}, {"ProtectHome", "yes"}, {"NoNewPrivileges", "yes"}}

// CheckUser is fwcheck's ntfy assertion (§6.1): the unit runs as _ntfy, the uid the ruleset names, in its sandbox, and
// a running ntfy has exactly that uid. Anything else fails closed, so a packaging change can't leave ntfy unconfined.
func CheckUser() error {
	args := []string{"show", "-p", "User"}
	for _, s := range sandbox {
		args = append(args, "-p", s.prop)
	}
	out, err := run("systemctl", append(args, Unit)...)
	if err != nil {
		return err
	}
	if err := checkUnit(string(out)); err != nil {
		return err
	}
	u, err := user.Lookup(User)
	if err != nil {
		return fmt.Errorf("fwcheck: %v", err)
	}
	out, err = run("systemctl", "show", "-P", "MainPID", Unit)
	if err != nil {
		return err
	}
	pid := strings.TrimSpace(string(out))
	if pid == "0" || pid == "" {
		return nil
	}
	return settleUID(func() (string, error) {
		st, err := os.ReadFile("/proc/" + pid + "/status")
		return string(st), err
	}, u.Uid, 10, 100*time.Millisecond)
}

// checkUnit checks the unit's user and sandbox in `systemctl show -p User -p <prop> ...` output. systemctl prints an
// empty property it was asked for, and no line for one its systemd doesn't have: either fails.
func checkUnit(show string) error {
	p := map[string]string{}
	for _, l := range strings.Split(show, "\n") {
		k, v, _ := strings.Cut(l, "=")
		p[k] = v
	}
	if p["User"] != User {
		return fmt.Errorf("fwcheck: %s runs as user %q, not %s", Unit, p["User"], User)
	}
	for _, s := range sandbox {
		if p[s.prop] != s.want {
			return fmt.Errorf("fwcheck: %s has %s=%s, not %s", Unit, s.prop, p[s.prop], s.want)
		}
	}
	return nil
}

// settleUID checks one process's uids, again up to tries times: systemd forks ntfy as root and drops to _ntfy just
// before exec, so a check in that window must wait (#84). A process that stays on another uid still fails.
func settleUID(status func() (string, error), uid string, tries int, wait time.Duration) error {
	for i := 0; ; i++ {
		st, err := status()
		if errors.Is(err, os.ErrNotExist) {
			return nil // exited since systemctl show
		}
		if err != nil {
			return err
		}
		err = checkStatusUID(st, uid)
		if err == nil || i >= tries {
			return err
		}
		time.Sleep(wait)
	}
}

// checkStatusUID checks the real, effective, saved and fs uids of /proc/<pid>/status.
func checkStatusUID(status, uid string) error {
	for _, l := range strings.Split(status, "\n") {
		if f := strings.Fields(l); len(f) == 5 && f[0] == "Uid:" {
			for _, v := range f[1:] {
				if v != uid {
					return fmt.Errorf("fwcheck: %s is running with uids %s, not %s (%s)", Unit, strings.Join(f[1:], " "), uid, User)
				}
			}
			return nil
		}
	}
	return errors.New("fwcheck: no Uid line in ntfy's /proc status")
}

// Alert publishes one box alert (§4.2's token-scan hit, and later alerts) on the topic in topicPath (TopicPath), with
// click as its Click URL if ClickOK takes it ("" for none).
func Alert(sock, tokenPath, topicPath, title, msg, click string) error {
	topic, err := ReadTopic(topicPath)
	if err != nil {
		return err
	}
	return Publish(sock, tokenPath, topic, title, msg, click)
}

// ErrNotStored is Publish's error for a message that ntfy sent on and can't store.
var ErrNotStored = errors.New("only a phone that was connected got it, since ntfy can't store it")

// Publish posts one message to topic on ntfy's Unix socket with NotifyUser's token. The caller must reach the socket
// (root, or the agentbox-notify group). A click goes out as ntfy's Click header only for the box's own page under its
// current name in PhonePath (ClickOK): a renamed box's old name may be another device's by now.
//
// ntfy sends a message on to the phones before it stores it, and answers 500 when it can't store it, as on a disk that is
// full or takes no write. Publish then sends it once more, for the phones that are connected alone (Cache: no), and without
// word to ntfy.sh, which takes 250 a day (UnifiedPush: 1). If ntfy takes that, the error is ErrNotStored: a caller that tried
// again at once would reach the same phones once more (#936).
func Publish(sock, tokenPath, topic, title, msg, click string) error {
	code, err := publish(sock, tokenPath, topic, title, msg, click, true)
	if code == http.StatusInternalServerError {
		if _, err = publish(sock, tokenPath, topic, title, msg, click, false); err == nil {
			err = ErrNotStored
		}
	}
	return err
}

// publish is one try of Publish, which has ntfy store the message or not, and ntfy's status, or 0 if it gave none.
func publish(sock, tokenPath, topic, title, msg, click string, store bool) (int, error) {
	tok, err := os.ReadFile(tokenPath)
	if err != nil {
		return 0, err
	}
	// no keep-alive: this Transport is dropped after one request, and an idle connection in it would never close
	// (rootd's outbox retries every 10 s)
	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		}}}
	req, err := http.NewRequest(http.MethodPost, "http://ntfy/"+topic, strings.NewReader(msg))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(tok)))
	req.Header.Set("Title", title)
	req.Header.Set("Priority", "high")
	if !store {
		req.Header.Set("Cache", "no")
		req.Header.Set("UnifiedPush", "1")
	}
	if p, err := ReadPhone(PhonePath); click != "" && err == nil && ClickOK(p.Box, click) {
		req.Header.Set("Click", click)
	}
	resp, err := c.Do(req)
	if err != nil {
		// net/http's *url.Error quotes the URL, and so the topic, which the journal must not get (#473): keep its
		// cause, which names the socket
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return 0, fmt.Errorf("ntfy publish: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return resp.StatusCode, fmt.Errorf("ntfy publish: %s: %s", resp.Status, bytes.TrimSpace(b))
	}
	return resp.StatusCode, nil
}
