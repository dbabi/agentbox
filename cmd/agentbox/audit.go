package main

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"os/user"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"agentbox/internal/audit"
	"agentbox/internal/escape"
	"agentbox/internal/git"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/rootd"
)

const auditDir = "/var/lib/agentbox/audit"

// producers maps each producer socket's name (its FileDescriptorName=) to the user whose uid may use it (§2.1).
var producers = map[string]string{"rootd": "root", "agentboxd": "agentbox", "proxy": "agentbox-proxy", "keys": "agentbox-keys", "git": "agentbox-git"}

func uidOf(name string) (uint32, uint32, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, 0, err
	}
	uid, _ := strconv.ParseUint(u.Uid, 10, 32)
	gid, _ := strconv.ParseUint(u.Gid, 10, 32)
	return uint32(uid), uint32(gid), nil
}

// listenFDs returns systemd's socket-activation listeners by FileDescriptorName (sd_listen_fds).
func listenFDs() (map[string]net.Listener, error) {
	if os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) {
		return nil, errors.New("no sockets from systemd (LISTEN_PID): run from its .socket units")
	}
	n, _ := strconv.Atoi(os.Getenv("LISTEN_FDS"))
	names := strings.Split(os.Getenv("LISTEN_FDNAMES"), ":")
	ls := map[string]net.Listener{}
	for i := 0; i < n; i++ {
		f := os.NewFile(uintptr(3+i), "listen")
		l, err := net.FileListener(f)
		f.Close()
		if err != nil {
			return nil, err
		}
		if i >= len(names) || names[i] == "" {
			return nil, fmt.Errorf("socket fd %d has no FileDescriptorName", 3+i)
		}
		ls[names[i]] = l
	}
	return ls, nil
}

func sdNotify(state string) {
	p := os.Getenv("NOTIFY_SOCKET")
	if p == "" {
		return
	}
	if p[0] == '@' {
		p = "\x00" + p[1:]
	}
	if c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: p, Net: "unixgram"}); err == nil {
		c.Write([]byte(state))
		c.Close()
	}
}

// crashHook is the crash gates' fault injection, auditd's and rootd's: AGENTBOX_TEST_CRASH=<point>:<marker> kills the
// process with SIGKILL at <point>, once (the marker file records that it fired). Unset, it does nothing.
func crashHook() func(string) {
	v := os.Getenv("AGENTBOX_TEST_CRASH")
	point, marker, ok := strings.Cut(v, ":")
	if !ok {
		return nil
	}
	return func(p string) {
		if p != point {
			return
		}
		f, err := os.OpenFile(marker, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return
		}
		f.Close()
		fmt.Fprintf(os.Stderr, "AGENTBOX_TEST_CRASH: SIGKILL at %s\n", p)
		syscall.Kill(os.Getpid(), syscall.SIGKILL)
		select {}
	}
}

func logf(format string, args ...any) { fmt.Fprintf(os.Stderr, format+"\n", args...) }

// cmdAuditd is agentbox-auditd.service (§9): the producer sockets come from its .socket units.
func cmdAuditd(args []string) error {
	if err := hookGuard("auditd"); err != nil {
		return err
	}
	fs := flag.NewFlagSet("auditd", flag.ContinueOnError)
	dir := fs.String("dir", auditDir, "audit directory (segments, taint.db, .reserve)")
	sealSock := fs.String("seal-socket", "/run/agentbox-rootd/audit-seal.sock", "rootd's audit.create/audit.seal socket")
	segBytes := fs.Int64("segment-bytes", audit.DefaultSegmentBytes, "rotate a segment at this size")
	reserve := fs.Int64("reserve-bytes", audit.DefaultReserveBytes, "size of audit/.reserve")
	if err := parse(fs, args); err != nil {
		return err
	}
	if err := serviceFilter(); err != nil {
		return err
	}
	ls, err := listenFDs()
	if err != nil {
		return err
	}
	s := &audit.Server{Dir: *dir, Seal: audit.SealClient{Path: *sealSock}, SegmentBytes: *segBytes, ReserveBytes: *reserve, Logf: logf, Crash: crashHook()}
	type served struct {
		l net.Listener
		p audit.Producer
	}
	var srv []served
	for name, l := range ls {
		uname, ok := producers[name]
		if !ok {
			return fmt.Errorf("socket %q is not a producer socket", name)
		}
		uid, _, err := uidOf(uname)
		if err != nil {
			return fmt.Errorf("producer %s: %w", name, err)
		}
		srv = append(srv, served{l, audit.Producer{Name: name, UID: uid}})
	}
	if err := s.Start(); err != nil {
		return err
	}
	errc := make(chan error, len(srv))
	for _, x := range srv {
		go func() { errc <- s.Serve(x.l, x.p) }()
	}
	sdNotify("READY=1")
	// only now: agentbox-rootd.service starts after auditd, so it stops before auditd and its drained RESULTs get here.
	// The seal work Start left needs rootd; until it is done nothing is ACKed, and each record tries again.
	if err := s.Settle(); err != nil {
		logf("audit: %v; nothing is ACKed until the seal succeeds", err)
	}
	go func() {
		for range time.Tick(10 * time.Second) {
			s.EndRepeats()
		}
	}()
	return <-errc
}

func cmdAudit(args []string) error {
	if len(args) == 0 {
		return errors.New("audit: expected verify, export, denial, who or send")
	}
	fs := flag.NewFlagSet("audit "+args[0], flag.ContinueOnError)
	switch args[0] {
	case "verify":
		dir := fs.String("dir", auditDir, "the audit directory, or a copy of one; with --heads, the box's log comes over ssh unless --dir is given")
		heads := fs.String("heads", "", "a heads file, such as ~/.agentbox/heads: also check that the chain holds each head saved for the box")
		box := fs.String("box", os.Getenv("AGENTBOX_BOX"), "with --heads: the box, as agentbox approve named it (default $AGENTBOX_BOX)")
		cfg := fs.String("ssh-config", "", "with --heads and no --dir: an ssh config file, for ssh -F")
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		set := map[string]bool{}
		fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
		switch {
		case *heads == "" && (set["box"] || set["ssh-config"]):
			return usageError("audit verify: --box and --ssh-config go with --heads")
		case *heads != "" && !reDest.MatchString(*box):
			return usageError("audit verify: --heads needs the box: --box or AGENTBOX_BOX, as agentbox approve named it")
		case set["dir"] && set["ssh-config"]:
			return usageError("audit verify: --ssh-config is for the fetch over ssh, and --dir reads a copy here: give one of them")
		case *heads != "":
			return verifyHeads(laptop{box: *box, config: *cfg, errw: os.Stderr}, *heads, *dir, set["dir"])
		}
		own, prior, err := audit.VerifyBox(*dir, set["dir"])
		return verifyReport(own, err, prior...)
	case "export":
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		return auditExport(os.Stdout)
	case "denial":
		dir := fs.String("dir", auditDir, "audit directory")
		if err := fs.Parse(args[1:]); err != nil {
			return errUsage
		}
		if fs.NArg() != 1 || !ids.Is(ids.Denial, fs.Arg(0)) && !ids.Is(ids.Pending, fs.Arg(0)) {
			fmt.Fprintf(os.Stderr, "agentbox: audit denial: want one denial id, dn_<ULID> (or an ask's pnd_<ULID>), got %+q\n", fs.Args())
			return errUsage
		}
		return auditDenial(os.Stdout, *dir, fs.Arg(0))
	case "who":
		if err := fs.Parse(args[1:]); err != nil {
			return errUsage
		}
		if fs.NArg() != 1 || !ids.Is(ids.Pending, fs.Arg(0)) && !git.ValidOID(fs.Arg(0)) {
			fmt.Fprintf(os.Stderr, "agentbox: audit who: want one pending id, pnd_<ULID>, or one full commit id, 40 or 64 lowercase hex digits, got %+q\n", fs.Args())
			return errUsage
		}
		return auditWho(os.Stdout, fs.Arg(0))
	case "send":
		sock := fs.String("socket", "", "producer socket, e.g. /run/agentbox-audit/rootd.sock")
		timeout := fs.Duration("timeout", 10*time.Second, "give up on a reply after this long")
		if err := fs.Parse(args[1:]); err != nil {
			return errUsage
		}
		if *sock == "" || fs.NArg() == 0 {
			return errors.New("audit send: --socket and at least one JSON record are required")
		}
		return auditSend(*sock, *timeout, fs.Args())
	}
	return fmt.Errorf("audit: unknown subcommand %q", args[0])
}

// verifyReport prints audit verify's line for each segment in rep, one for each log of an earlier box (#117), then the result, err.
func verifyReport(rep []audit.SegReport, err error, prior ...audit.Prior) error {
	records := 0
	for i, r := range rep {
		records += r.Records
		fmt.Printf("%s: %d records", audit.SegName(r.Seg), r.Records)
		if r.Closed {
			fmt.Print(", closed")
		}
		for _, t := range r.Torn {
			fmt.Printf(", torn bytes %d-%d skipped", t.Offset, t.Offset+t.Len)
		}
		if r.ClockSteps > 0 {
			fmt.Printf(", %d clock_step", r.ClockSteps)
		}
		for _, seq := range r.Unconfirmed {
			fmt.Printf(", INTENT %d never confirmed", seq)
		}
		if r.Undeclared > 0 && i == len(rep)-1 {
			fmt.Printf(", %d trailing bytes not yet marked torn (auditd marks them at its next start)", r.Undeclared)
		}
		fmt.Println()
	}
	for i, p := range prior {
		n := 0
		for _, r := range p.Segs {
			n += r.Records
		}
		if p.Segs == nil {
			fmt.Printf("prior/%d: not checked: this copy lacks the log of an earlier box, which has %d segments and ends with record %d\n", i+1, p.Chain.Segments, p.Chain.Seq)
			continue
		}
		fmt.Printf("prior/%d: %d segments, %d records: the log of an earlier box, as it was imported\n", i+1, len(p.Segs), n)
	}
	if err != nil {
		return fmt.Errorf("audit verify: FAILED: %w", err)
	}
	fmt.Printf("audit verify: OK: %d segments, %d records\n", len(rep), records)
	return nil
}

// auditExport is `agentbox audit export` (#133): rootd-admin.sock's audit.export, a tar of the segments, to out. It
// reads the tar as the laptop does while it copies it, so a stream cut short exits 1.
func auditExport(out io.Writer) error {
	c, err := net.Dial("unix", AdminSocket)
	if err != nil {
		return err
	}
	defer c.Close()
	if _, err := c.Write(encodeLine(map[string]any{"op": "audit.export"})); err != nil {
		return err
	}
	br := bufio.NewReader(c)
	line, err := br.ReadBytes('\n')
	var rep struct {
		OK bool `json:"ok"`
	}
	if err != nil || json.Unmarshal(line, &rep) != nil || !rep.OK {
		return fmt.Errorf("audit export: refused: %s", bytes.TrimSpace(line))
	}
	if err := audit.ReadExport(io.TeeReader(br, out), nil); err != nil {
		return fmt.Errorf("audit export: %w", err)
	}
	return nil
}

// auditDenial is `agentbox audit denial <id>` (§9 Access): one line for each DENY record with denial id id, and, in
// chain order with them, one for each DENY_FLOOD of their task or app and enforcer, which counts the refusals past that
// one's cap. It reads the chain as audit verify does, so bytes a torn record declares and lines off the chain are never
// shown, and it fails when the chain doesn't verify, after the records it read before the break.
func auditDenial(out io.Writer, dir, id string) error {
	type group struct{ task, app, by string }
	of := func(d ops.DenyRecord) group { // app: an app's record, as the line shows it (#750)
		if d.App != nil {
			return group{d.Task, fmt.Sprintf(" app=%d", *d.App), d.By}
		}
		return group{d.Task, "", d.By}
	}
	type rec struct {
		audit.Record
		d ops.DenyRecord // a DENY_FLOOD fills task or app, by and count
	}
	var recs []rec // the hits, and every task's or app's DENY_FLOOD: which are the hits' is known only at the end
	hits := map[group]bool{}
	_, err := audit.WalkDir(dir, func(_ uint64, r audit.Record, _ string) {
		var d ops.DenyRecord
		if r.Type != "DENY" && r.Type != "DENY_FLOOD" || json.Unmarshal(r.Body, &d) != nil {
			return
		}
		if r.Type == "DENY" && d.ID == id {
			hits[of(d)] = true
			recs = append(recs, rec{r, d})
		} else if r.Type == "DENY_FLOOD" && (d.Task != "" || d.App != nil) {
			recs = append(recs, rec{r, d})
		}
	})
	// val is one value on a line: - when empty, and quoted, with every control and non-ASCII byte escaped, when it holds
	// anything but printable ASCII, or a space, a quote or a backslash. So a detail, which can carry bytes a task chose,
	// stays on its line, starts no field and can't drive the terminal.
	// shortcut: %+q quoting, not milestone 6's escaper; show the values through it once it lands.
	val := func(s string) string {
		if s == "" {
			return "-"
		}
		if strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r > '~' || r == '"' || r == '\\' }) {
			return strconv.QuoteToASCII(s)
		}
		return s
	}
	at := utcMs
	for _, r := range recs {
		d, where := r.d, fmt.Sprintf("producer=%s seq=%d at=%s", val(r.Producer), r.Seq, at(r.TsWall))
		if r.Type == "DENY_FLOOD" {
			if hits[of(d)] {
				fmt.Fprintf(out, "DENY_FLOOD task=%s by=%s%s count=%d %s\n", val(d.Task), val(d.By), of(d).app, d.Count, where)
			}
			continue
		}
		line := fmt.Sprintf("DENY id=%s code=%s what=%s by=%s task=%s agent=%s op=%s%s", val(d.ID), val(d.Code), val(d.What),
			val(d.By), val(d.Task), val(d.Agent), val(d.Op), of(d).app)
		var sub map[string]json.RawMessage // each field of the subject is a field of the line
		b, _ := json.Marshal(d.Subject)
		json.Unmarshal(b, &sub)
		for _, k := range slices.Sorted(maps.Keys(sub)) {
			s := string(sub[k]) // a number, as JSON writes it
			json.Unmarshal(sub[k], &s)
			line += " " + k + "=" + val(s)
		}
		fmt.Fprintf(out, "%s count=%d first=%s last=%s %s detail=%s\n", line, d.Count, at(d.First), at(d.Last), where, val(d.Detail))
	}
	switch {
	case err != nil:
		return fmt.Errorf("audit denial: the chain does not verify, so the search stopped: %w", err)
	case len(hits) == 0:
		return fmt.Errorf("no DENY record %s", id)
	}
	return nil
}

// utcMs is a time in Unix milliseconds as the audit commands print it.
func utcMs(ms int64) string { return time.UnixMilli(ms).UTC().Format("2006-01-02T15:04:05.000Z") }

// auditWho is `agentbox audit who <pnd id|commit>` (#143): rootd-admin.sock's audit.who, each row on one line, then
// each disagreement with the audit log, and a line when rootd left newer rows out. It fails unless a row names id
// and auditd agrees with each one that ran.
func auditWho(out io.Writer, id string) error {
	req := map[string]any{"op": "audit.who", "id": id}
	if !ids.Is(ids.Pending, id) {
		req = map[string]any{"op": "audit.who", "oid": id}
	}
	line, err := adminLineFor(req, "audit who", time.Minute)
	if err != nil {
		fmt.Fprint(out, printable(string(line)))
		return err
	}
	var rep rootd.WhoReply
	if err := json.Unmarshal(line, &rep); err != nil {
		return fmt.Errorf("audit who: rootd's answer does not decode: %v", err)
	}
	for _, r := range rep.Ops {
		fmt.Fprintln(out, whoLine(r))
	}
	for _, m := range rep.Mismatches {
		fmt.Fprintf(out, "mismatch id=%s what=%s rootd=%s audit=%s\n", whoVal(m.ID), whoVal(m.What), whoVal(cmp.Or(m.Rootd, "-")), whoVal(cmp.Or(m.Audit, "-")))
	}
	if rep.More {
		fmt.Fprintf(out, "more: these are the oldest %d, and newer ones name it too\n", len(rep.Ops))
	}
	switch {
	case len(rep.Ops) == 0:
		return fmt.Errorf("audit who: no operation names %s", id)
	case rep.AuditUnavailable:
		return errors.New("audit who: auditd did not answer, so the operations that ran are not checked against the audit log")
	case len(rep.Mismatches) > 0:
		return fmt.Errorf("audit who: %d disagreements between rootd's rows and the audit log", len(rep.Mismatches))
	}
	return nil
}

// whoLine is one row of audit who: its id, then key=value for each field it has, in one order.
func whoLine(r rootd.WhoRow) string {
	ts := func(ms int64) string {
		if ms == 0 {
			return ""
		}
		return utcMs(ms)
	}
	num := func(n int64) string {
		if n == 0 {
			return ""
		}
		return strconv.FormatInt(n, 10)
	}
	var res rootd.WhoResult
	if r.Result != nil {
		res = *r.Result
	}
	var pol rootd.WhoPolicy
	idx, sig, inForce := "", "", ""
	if r.Policy != nil {
		pol, inForce = *r.Policy, "no"
		if pol.InForce {
			inForce = "yes"
		}
	}
	if r.BatchIdx != nil {
		idx = strconv.FormatInt(*r.BatchIdx, 10)
	}
	if r.NoSignature {
		sig = "none"
	}
	b := []string{whoVal(r.ID)}
	for _, f := range [][2]string{{"op", r.Op}, {"kind", r.Kind}, {"state", r.State}, {"reason", r.Reason}, {"next", r.Next}, {"batch", r.Batch},
		{"batchIdx", idx}, {"created", ts(r.CreatedAt)}, {"approved", ts(r.ApprovedAt)}, {"expires", ts(r.ExpiresAt)}, {"agent", r.Agent},
		{"task", r.Task}, {"chain", strings.Join(r.Chain, ",")}, {"origin", r.Origin}, {"trace", r.Trace}, {"human", r.Human}, {"remote", r.Remote},
		{"url", r.RemoteURL}, {"project", r.Project}, {"ref", r.Ref}, {"oid", r.OID}, {"srcOid", r.SrcOID}, {"dstOid", r.DstOID},
		{"number", num(r.Number)}, {"result.oid", res.OID}, {"result.headOid", res.HeadOID}, {"result.number", num(res.Number)},
		{"result.url", res.URL}, {"signer", r.Signer}, {"fingerprint", r.Fingerprint}, {"credIdHash", r.CredIDHash}, {"signature", sig},
		{"policy", pol.ID}, {"policy.inForce", inForce}, {"policy.setAt", ts(pol.SetAt)}, {"audit", r.Audit}} {
		if f[1] != "" {
			b = append(b, f[0]+"="+whoVal(f[1]))
		}
	}
	return strings.Join(b, " ")
}

// whoVal is one value of an audit who line: as it is when it holds only printable ASCII and no space, quote or
// backslash; otherwise quoted, with each quote and backslash escaped and each rune internal/escape refuses written as
// \u{XXXX}. So no value, a URL GitHub gave included, starts a field, ends its line or drives the terminal.
func whoVal(s string) string {
	if !strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r > '~' || r == '"' || r == '\\' }) {
		return s
	}
	e, _ := escape.String(strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s))
	return `"` + e + `"`
}

// auditSend is a producer: it sends each record and waits for its reply, which it prints. It fails unless every reply
// is an ACK, so `agentbox audit send ... && <effect>` runs the effect only after a durable ACK.
func auditSend(sock string, timeout time.Duration, recs []string) error {
	if err := oneLineEach("audit send", recs); err != nil {
		return err
	}
	c, err := net.DialTimeout("unix", sock, timeout)
	if err != nil {
		return fmt.Errorf("%s: %w", audit.CodeUnavailable, err)
	}
	defer c.Close()
	br := bufio.NewReader(c)
	for _, r := range recs {
		c.SetDeadline(time.Now().Add(timeout))
		if _, err := c.Write([]byte(strings.TrimSpace(r) + "\n")); err != nil {
			return fmt.Errorf("%s: %w", audit.CodeUnavailable, err)
		}
		line, err := br.ReadBytes('\n')
		if err != nil {
			return fmt.Errorf("%s: no reply: %w", audit.CodeUnavailable, err)
		}
		os.Stdout.Write(line)
		var rep audit.Reply
		if err := json.Unmarshal(line, &rep); err != nil || !rep.OK {
			return fmt.Errorf("NACK: %s", strings.TrimSpace(string(line)))
		}
	}
	return nil
}

// oneLineEach refuses an argument with a newline inside it: the peer answers each line, so the replies would no longer
// match the arguments. The reply read for the last one could be an earlier line's ACK, with a NACK after it never read
// (#213).
func oneLineEach(cmd string, args []string) error {
	for i, a := range args {
		if strings.Contains(strings.TrimSpace(a), "\n") {
			return fmt.Errorf("%s: argument %d has a newline inside it: give each one as one line", cmd, i+1)
		}
	}
	return nil
}
