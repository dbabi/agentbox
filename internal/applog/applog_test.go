package applog

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"agentbox/internal/rootd/accounts"
)

// web is app 7: uid 71007, ingress port 45007, 10007 on the box's name, and the sub-ids from 1946615808.
var web = App{App: accounts.App{M: 7}, ServePort: 10007, Tailnet: "tail1234"}

// Token-shaped values are built at run time, so no token-shaped literal sits in the repo.
var (
	ghp  = "gh" + "p_" + "0aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1wX"
	aws  = "AK" + "IA" + "ABCDEFGH234567QR"
	sk   = "sk-ant-" + "api03-" + strings.Repeat("aB3_x-9Zq", 10) + "abcAA"
	pem  = "-----BEGIN " + "PRIVATE KEY-----\n" + strings.Repeat("MIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n", 4) + "-----END " + "PRIVATE KEY-----"
	stdo = "2026-12-23T14:08:18.123456789-07:00 stdout "
	stde = "2026-12-23T14:08:18.123456789-07:00 stderr "
)

// The redaction's goldens (#752): each thing an agent must not learn from a log, in the shapes a log holds it in, goes
// to its fixed token, and what only looks like one stays.
func TestRedact(t *testing.T) {
	for _, c := range []struct{ name, in, want string }{
		{"a GitHub token", "GH_TOKEN=" + ghp + "\n", "GH_TOKEN=[credential]\n"},
		{"an AWS key", "key " + aws + ", next", "key [credential], next"},
		{"a model vendor's key in JSON", `{"key":"` + sk + `"}`, `{"key":"[credential]"}`},
		{"a private key over lines", "a\n" + pem + "\nb", "a\n[credential]\nb"},
		{"two tokens back to back", ghp + ghp, "[credential][credential]"},
		{"a key that stands alone once the token before it is gone", ghp + aws, "[credential][credential]"},
		{"a token with a colour in it", ghp[:9] + "\x1b[31m" + ghp[9:] + "\x1b[0m", "[credential]"},
		{"a token with a zero-width space in it", ghp[:9] + "\u200b" + ghp[9:], "[credential]"},
		{"a token that holds the app's uid", ghp[:20] + "71007" + ghp[25:], "[credential]"},

		{"an email address", "mail from ada.lovelace+x@mail.example.co.uk: ok", "mail from [email]: ok"},
		{"an email address in a URL", "GET /?to=ada%40example.com&x=1", "GET /?to=[email]&x=1"},
		{"an address of an internationalized domain", "<ada@xn--exmple-cua.xn--p1ai>", "<[email]>"},
		{"a login with no domain", "login ada@github ok, bob@passkey", "login [email] ok, [email]"},
		{"a package's version", "npm install express@4.18.2 @types/node root@localhost", "npm install express@4.18.2 @types/node root@localhost"},

		{"a visitor's headers", "Tailscale-User-Login: ada@example.com\nTailscale-User-Name: Ada Lovelace\nTailscale-User-Profile-Pic: https://x.example/a.png\nok",
			"Tailscale-User-Login [visitor]\nTailscale-User-Name [visitor]\nTailscale-User-Profile-Pic [visitor]\nok"},
		{"a visitor's headers with a space alone before each value", "Tailscale-User-Login ada@example.com\nseen Tailscale-User-Name Ada Lovelace\nTAILSCALE_USER_NAME_Ada\ntailscale user profile pic x.example/a.png\nok",
			"Tailscale-User-Login [visitor]\nseen Tailscale-User-Name [visitor]\nTAILSCALE_USER_NAME [visitor]\ntailscale user profile pic [visitor]\nok"},
		{"a header of a visitor that Tailscale doesn't send", "Tailscale-User-Phone 555 Ada", "Tailscale-User [visitor]"},
		{"a visitor's name in JSON", `{"tailscale-user-name":"Ada Lovelace","host":"x"}`, `{"tailscale-user-name [visitor]`},
		{"a visitor's name in the environment", "HTTP_TAILSCALE_USER_NAME=Ada Lovelace", "HTTP_TAILSCALE_USER_NAME [visitor]"},
		{"a visitor's name on the next line", "'Tailscale-User-Name',\n'Ada Lovelace',\nnext", "'Tailscale-User-Name [visitor]\nnext"},

		{"the box's name", "Host: box.tail1234.ts.net:10007", "Host: [host]:[app-id]"},
		{"a Service's page", "https://claude-web.Tail1234.TS.net./x", "https://[host]/x"},
		{"another tailnet's name", "a.b.tail99.ts.net", "[host]"},
		{"a Service", "tailscale serve --service=svc:claude-web on", "tailscale serve --service=[service] on"},
		{"the tailnet's label alone", "search tail1234 TAIL1234-x", "search [tailnet] [tailnet]-x"},
		{"a file of TypeScript", "at main.ts:10 net.ts", "at main.ts:10 net.ts"},

		{"the app's user", "app-7 app-7-pod.service (app-07) user=app-7", "[app-id] [app-id]-pod.service ([app-id]) user=[app-id]"},
		{"another number after app-", "app-70 app-77 app-1 app-6", "app-70 app-77 app-1 app-6"},
		{"the app's dirs and units", "/run/agentbox-apps/7/in.sock agentbox-ingress@7: up", "/run/[app-id]/in.sock agentbox-[app-id]: up"},
		{"a unit of it, which reads as an address", "agentbox-ingress@7.service user@71007.service", "[email] [email]"},
		{"the app's uid", "uid=71007 /run/user/71007 user@71007 u71007x", "uid=[app-id] /run/user/[app-id] user@[app-id] u[app-id]x"},
		{"the app's ports", "listen :45007, https :10007", "listen :[app-id], https :[app-id]"},
		{"the app's sub-ids", "1 1946615808 65536, last 1946681343", "1 [app-id] 65536, last [app-id]"},
		{"numbers near those", "71006 71008 710070 45008 10008 1946615807 1946681344 7", "71006 71008 710070 45008 10008 1946615807 1946681344 7"},

		{"IPv4", "10.88.0.1:8080 -> 100.64.0.9/32, v1.2.3.4", "[ip]:8080 -> [ip]/32, v[ip]"},
		{"IPv4 with zeros in front", "192.168.001.002", "[ip]"},
		{"IPv4 with more numbers before or after it", "1000.10.2.3.4 10.2.3.4.5", "[ip] [ip]"},
		{"dotted numbers that are no address", "1.2.3 2026.12.23.100 300.1.1.1", "1.2.3 2026.12.23.100 300.1.1.1"},
		{"IPv6", "fd7a:115c:a1e0::1 ::1 [::]:80 fe80::1%eth0", "[ip] [ip] [[ip]]:80 [ip]%eth0"},
		{"IPv6 that holds IPv4", "::ffff:10.0.0.1.", "[ip]."},
		{"IPv6 with a port and no brackets", "at :::8080 fd7a:115c:a1e0:ab12:4843:cd96:6258:b240:443", "at [ip]:8080 [ip]:443"},
		{"IPv6 after a word and before a colon", "addr:fd7a::1: refused", "addr:[ip]: refused"},
		{"times and paths that are no address", "12:34:56 std::string cmd:: a::get a:b foo::bar 10:20", "12:34:56 std::string cmd:: a::get a:b foo::bar 10:20"},

		{"terminal sequences", "\x1b[1;32mok\x1b[0m \x1b]0;title\x07x\x1b(B \x1b[2K1%\r2%\r\nend", "ok x 1%\n2%\nend"},
		{"control and bidi characters", "a\x00b\x07c\u202ed\u2066e\tf\xff", "abcde\tf"},
	} {
		if got := redact(plain(c.in), web); got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
	// while rootd doesn't know the tailnet's label, the rest still goes
	if got := redact("tail1234 box.tail1234.ts.net", App{App: accounts.App{M: 7}}); got != "tail1234 [host]" {
		t.Errorf("with no label: %q", got)
	}
}

// The lines of app.logs: the build's newest 100, then the app's newest, each part under its heading, with the k8s-file
// records joined into the lines the app wrote.
func TestLines(t *testing.T) {
	build := File{B: []byte("STEP 1/2: FROM base\nSTEP 2/2: COPY . /\n")}
	app := File{B: []byte(stdo + "F one\n" + stdo + "P two " + ghp[:9] + "\n" + stde + "F err\n" + stdo + "P " + ghp[9:30] + "\n" + stdo + "F " + ghp[30:] + " end\n" +
		stdo + "F \n" + "not a record\n" + stde + "P last words")}
	want := []string{"build log:", "STEP 1/2: FROM base", "STEP 2/2: COPY . /", "app log:", "one", "err", "two [credential] end", "", "not a record", "last words"}
	if got := Lines(build, app, web, MaxLines); !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	if got := Lines(File{}, app, web, 2); !slices.Equal(got, []string{"app log:", "not a record", "last words"}) {
		t.Errorf("the last two lines: %q", got)
	}
	if got := Lines(File{}, File{}, web, 5); len(got) != 0 || got == nil {
		t.Errorf("no log: %#v, want an empty list", got)
	}

	// the end of a file: the line the cut is in goes, and so does the rest of a line whose first records are before it
	cut := File{Cut: true, B: []byte("8.123-07:00 stdout P " + ghp[:9] + "\n" + stdo + "P " + ghp[9:20] + "\n" + stde + "F err 1\n" + stdo + "F " + ghp[20:] + "\n" +
		stdo + "F out 2\n" + stde + "F err 2\n")}
	if got := Lines(File{Cut: true, B: []byte("half a line\nwhole\n")}, cut, web, 9); !slices.Equal(got, []string{"build log:", "whole", "app log:", "out 2", "err 2"}) {
		t.Errorf("the end of each file: %q", got)
	}

	// the limits: 100 build lines, then the lines asked for up to 1,000, 256 KiB as JSON in all, 8 KiB a line
	var b, a strings.Builder
	for i := range 3000 {
		fmt.Fprintf(&b, "build %d\n", i)
		fmt.Fprintf(&a, "%sF line %d\n", stdo, i)
	}
	got := Lines(File{B: []byte(b.String())}, File{B: []byte(a.String())}, web, 1<<40)
	if len(got) != 1+MaxBuild+1+MaxLines || got[1] != "build 2900" || got[MaxBuild] != "build 2999" || got[MaxBuild+2] != "line 2000" || got[len(got)-1] != "line 2999" {
		t.Errorf("%d lines: %q … %q", len(got), got[:3], got[len(got)-1])
	}
	long := strings.Repeat("<é", 1<<12) // 12 KiB, and 6 bytes for each < in JSON
	b.Reset()
	a.Reset()
	for range 60 {
		b.WriteString(long + "\n")
		a.WriteString(stdo + "F " + long + "\n")
	}
	got = Lines(File{B: []byte(b.String())}, File{B: []byte(a.String())}, web, MaxLines)
	j, _ := json.Marshal(got)
	at := slices.Index(got, "app log:")
	if len(j) > maxBytes || len(j) < maxBytes*3/4 || at < 2 || len(got)-at < 6 {
		t.Errorf("%d bytes of JSON, %d build lines, %d app lines", len(j), at-1, len(got)-at-1)
	}
	if l := got[1]; !strings.HasSuffix(l, " [cut]") || len(l) > maxLine+len(" [cut]") || !utf8.ValidString(l) {
		t.Errorf("a long line: %d bytes, %q", len(l), l[len(l)-12:])
	}
}

// appLogSeeds are FuzzAppLog's seeds (#745 makes the target): the bytes of a build log and of an app log, whether each
// is the end of a longer file, and how many lines are asked for.
var appLogSeeds = []struct {
	build, app string
	cut        bool
	lines      int
}{
	{"", "", false, 0},
	{"STEP 1/2: FROM base\n", stdo + "F hello\n", false, 1000},
	{"a\r\nb\rc", stdo + "P one\n" + stde + "P two\n" + stdo + "F three\n", true, 5},
	{ghp + "\n" + pem, stdo + "F -----BEGIN " + "PRIVATE KEY-----\n" + stdo + "F AAAA\n", false, 1000},
	{"Tailscale-User-Name:", stdo + "F Tailscale-User-Login\n" + stdo + "P ", false, 7},
	{"\x1b]0;no end", stdo + "F \x1b[" + strings.Repeat("1;", 99) + "\n", false, 1000},
	{":::::::::", stdo + "F ::1::2:::3 fd7a:115c::10.0.0.1.2.3\n", true, 1000},
	{strings.Repeat(":", 200), stdo + "F 1.1.1.1.1.1 app-7app-7 71007.71007\n", false, 3},
	{"\xff\xfe\x00", "stdout F\n" + stdo + "X y\n" + stdo + "F\n \n", true, 1000},
	{strings.Repeat("é<\u202e", 3000), strings.Repeat(stdo+"F "+strings.Repeat("&", 700)+"\n", 80), false, 1 << 30},
	{"0", " stderr P 0\r1", false, -43},
}

// checkAppLog is FuzzAppLog's body. Whatever two logs hold, the answer keeps to its limits, holds no control character,
// and no line of an app shows an agent the values planted in it: a token, a visitor's name and address, the box's name,
// a Service, two IP addresses, and the app's user, uid and ports. The values come from the logs' hash, so no input
// already holds them.
func checkAppLog(t *testing.T, build, app string, cut bool, lines int) {
	h := sha256.Sum256([]byte(build + "\x00" + app))
	x := hex.EncodeToString(h[:])
	who := App{App: accounts.App{M: 100 + int(h[0])}, ServePort: 10100 + int(h[0]), Tailnet: "tail" + x[:6]}
	var v6 [16]byte
	copy(v6[:], h[:16])
	v6[0] = 0xfd
	plant := []string{
		"gh" + "p_" + strings.Map(func(r rune) rune {
			if r == '-' || r == '_' {
				return 'x'
			}
			return r
		}, base64.RawURLEncoding.EncodeToString(h[:27])),
		"n" + x[:10] + "@" + x[10:20] + ".example",
		"box" + x[:5] + "." + who.Tailnet + ".ts.net",
		"svc:" + "a" + x[5:9] + "-web",
		netip.AddrFrom16(v6).String(),
		fmt.Sprintf("10.%d.%d.%d", h[1], h[2], h[3]),
		who.User(), fmt.Sprint(who.UID()), fmt.Sprint(who.IngressPort()), fmt.Sprint(who.ServePort), fmt.Sprint(who.SubID() + int(h[4])),
		"Visitor" + strings.Map(func(r rune) rune { return 'k' + r%16 }, x[20:30]), // letters alone, as a name
	}
	line := " " + strings.Join(plant[:len(plant)-1], " , ") + " , Tailscale-User-Name" + []string{": ", " "}[h[5]&1] + plant[len(plant)-1]
	for i, n := range []int{lines, MaxLines} {
		b, a := File{[]byte(build), cut}, File{[]byte(app), cut}
		if i == 1 { // the planted line, whole in the build log, and over three records and between two lines in the app's, after each stream's end
			b.B = []byte(build + "\n" + line + "\nlast\n")
			a.B = []byte(app + "\n" + stdo + "F \n" + stde + "F \n" + stdo + "P " + line[:30] + "\n" + stdo + "P " + line[30:90] + "\n" + stdo + "F " + line[90:] + "\n" + stdo + "F last\n")
		}
		got := Lines(b, a, who, n)
		j, err := json.Marshal(got)
		if err != nil || len(j) > maxBytes || len(got) > 2+MaxBuild+max(0, min(n, MaxLines)) {
			t.Fatalf("%d lines, %d bytes of JSON for %d: %v", len(got), len(j), n, err)
		}
		for _, l := range got {
			if !utf8.ValidString(l) || strings.ContainsFunc(l, func(r rune) bool { return r != '\t' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r)) }) {
				t.Fatalf("a control character in %q", l)
			}
		}
		if i == 0 {
			continue
		}
		all := strings.Join(got, "\n")
		for _, v := range plant { // as a word: a longer number can hold the uid's digits
			if regexp.MustCompile(`(?i)(^|\W)` + regexp.QuoteMeta(v) + `($|\W)`).MatchString(all) {
				t.Fatalf("%q shows in %q", v, all)
			}
		}
		if got[len(got)-1] != "last" {
			t.Fatalf("the last line is %q", got[len(got)-1])
		}
	}
}

func TestAppLogFuzzSeeds(t *testing.T) {
	for _, s := range appLogSeeds {
		checkAppLog(t, s.build, s.app, s.cut, s.lines)
	}
}
