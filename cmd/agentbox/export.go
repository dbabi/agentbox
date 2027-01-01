package main

import (
	"bufio"
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"agentbox/internal/broker"
	"agentbox/internal/export"
	"agentbox/internal/recovery"
)

// cmdExport is agentbox export (§3.2, #117): the agents' work and the audit log, which a reinstall would lose, in one file on standard
// output that only the owner of a recovery key can open. rootd writes it once an approver signed that; what the human has to know goes
// to standard error.
func cmdExport(args []string) error {
	if len(args) > 0 && args[0] == "verify" {
		return exportVerify(args[1:])
	}
	if len(args) > 0 && args[0] == "decrypt" {
		return exportDecrypt(args[1:])
	}
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	to := fs.String("to", "", "recovery.pub, whose recovery.key alone can open the file; - reads it from standard input")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *to == "" {
		return errors.New("export: --to is required, as in: ssh BOX agentbox export --to - < recovery.pub > box.export")
	}
	if isTerminal(os.Stdout) {
		return errors.New("export: the file goes to standard output, and that is a terminal or /dev/null here: add > box.export")
	}
	in := os.Stdin
	if *to != "-" {
		f, err := os.Open(*to)
		if err != nil {
			return err
		}
		defer f.Close()
		in = f
	}
	key, err := io.ReadAll(io.LimitReader(in, 64<<10))
	if err != nil {
		return err
	}
	pub, err := recovery.ParsePublic(key)
	if err != nil {
		return fmt.Errorf("export: %w", err)
	}
	sum, err := recovery.SHA256(pub)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "encrypting to the recovery.pub with SHA-256 %s\n", sum)
	return exportTo(os.Stdout, string(key))
}

// adminFor is a connection to rootd for the command cmd, which writes a file to out. ended closes it, and gives the reason for err.
//
// Until the call ends no other one can begin. So this looks whether anybody still reads out, and if not, closes the connection.
func adminFor(cmd string, out *os.File) (c net.Conn, ended func(err error) error, err error) {
	if c, err = net.Dial("unix", AdminSocket); err != nil {
		return nil, nil, err
	}
	over, fd := make(chan struct{}), out.Fd()
	var gone atomic.Bool
	go func() {
		for look := time.Tick(500 * time.Millisecond); ; {
			select {
			case <-over:
				return
			case <-look:
				if unread(fd) {
					gone.Store(true)
					c.Close()
					return
				}
			}
		}
	}()
	return c, func(err error) error {
		close(over)
		c.Close()
		if err != nil && gone.Load() {
			return errors.New(cmd + ": nobody reads the file any more, so the command has ended")
		}
		return err
	}, nil
}

// unread is whether nobody reads the open file fd any more: ssh doesn't tell a command on the box that its user has ended it. A poll for a
// hang-up alone finds only that: Linux says so as an error.
func unread(fd uintptr) bool {
	n, _ := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLHUP}}, 0)
	return n > 0
}

// exportTo asks rootd for an export to key, and writes the file to out (internal/rootd/export.go has the protocol).
func exportTo(out *os.File, key string) (err error) {
	c, ended, err := adminFor("export", out)
	if err != nil {
		return err
	}
	defer func() { err = ended(err) }()
	if _, err := c.Write(encodeLine(map[string]any{"op": export.Op, "key": key})); err != nil {
		return err
	}
	in := bufio.NewReaderSize(c, 1<<20)
	var m struct {
		OK, Stream, OldNotes                    bool
		Reason, Error, Part, Pending, Manifest  string
		Copied, Tasks, Agents, Bytes, ExpiresAt int64
	}
	var manifest string
	next := func() error {
		line, err := in.ReadBytes('\n')
		if err != nil {
			return fmt.Errorf("export: rootd has ended the call: %w", err)
		}
		m.OK, m.Stream, m.Reason, m.Error, m.Part, m.Pending, m.Copied = false, false, "", "", "", "", 0
		if json.Unmarshal(line, &m); !m.OK {
			return fmt.Errorf("export: %s", cmp.Or(m.Error, m.Reason, "rootd answers with a line that this agentbox doesn't know"))
		}
		return nil
	}
	say := func(format string, a ...any) { fmt.Fprintf(os.Stderr, format+"\n", a...) }
	for !m.Stream {
		if err := next(); err != nil {
			return err
		}
		switch {
		case m.Copied > 0:
			say("the file will hold the agents' work as it is now, %s. What they change from now on isn't in it. Running tasks: %d", utcMs(m.Copied), m.Tasks)
			if m.OldNotes {
				say("agentboxd couldn't put away the notes that a clear or a restore had ended. So after an import, agents may use some of them again")
			}
		case m.Part != "":
			say("read %s: %s", m.Part, megabytes(m.Bytes))
		case m.Pending != "":
			manifest = m.Manifest
			say("agents: %d. All parts: %s. An approver has until %s to sign: on the laptop, run\n  agentbox approve %s", m.Agents, megabytes(m.Bytes), utcMs(m.ExpiresAt), m.Pending)
		case m.Stream:
			say("signed. Writing the file")
		}
	}
	if _, err := broker.CopyFrames(out, in); err != nil {
		return fmt.Errorf("export: the file is cut short, so delete it: %w", err)
	}
	if err := next(); err != nil {
		return fmt.Errorf("%w. The file is cut short, so delete it", err)
	}
	say("the file is whole. The SHA-256 of its manifest is %s\nBefore you reinstall the box, check the file on the laptop:\n  agentbox export verify --key recovery.key --in box.export", manifest)
	return nil
}

func megabytes(n int64) string { return fmt.Sprintf("%.1f MB", float64(n)/1e6) }

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// openExport opens the file that args name with the recovery key that they name, for the command cmd. The caller closes f.
func openExport(cmd string, args []string) (f *os.File, in io.Reader, err error) {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	key := fs.String("key", "", "recovery.key, whose recovery.pub the export was made for")
	file := fs.String("in", "", "the file that agentbox export wrote")
	if err := parse(fs, args); err != nil {
		return nil, nil, err
	}
	if *key == "" || *file == "" {
		return nil, nil, errors.New(cmd + ": --key and --in are required")
	}
	if f, err = os.Open(*file); err != nil {
		return nil, nil, err
	}
	priv, err := recoveryKey(*key)
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	in, err = export.Open(bufio.NewReaderSize(f, 1<<20), priv)
	clear(priv)
	if err != nil {
		f.Close()
		return nil, nil, fmt.Errorf("%s: FAILED: %w", cmd, err)
	}
	return f, in, nil
}

// exportDecrypt is agentbox export decrypt: it writes the file, decrypted, to standard output, for the agentbox import at the other end
// of an ssh. So the key stays where it is, and the plain file is on no disk.
func exportDecrypt(args []string) error {
	if isTerminal(os.Stdout) {
		return errors.New("export decrypt: the decrypted file goes to standard output, and that is a terminal or /dev/null here: add | ssh BOX agentbox import")
	}
	f, in, err := openExport("export decrypt", args)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := io.Copy(os.Stdout, in); err != nil {
		return fmt.Errorf("export decrypt: %w", err)
	}
	return nil
}

// exportVerify is agentbox export verify: it reads a whole export with the recovery key, as an import would, and says what it holds. It
// writes nothing to the disk.
func exportVerify(args []string) error {
	f, in, err := openExport("export verify", args)
	if err != nil {
		return err
	}
	defer f.Close()
	h, _, m, err := export.Read(in)
	if err != nil {
		return fmt.Errorf("export verify: FAILED: %w", err)
	}
	for _, p := range m.Parts {
		if err := p.Copy(io.Discard, in); err != nil {
			return fmt.Errorf("export verify: FAILED: %w", err)
		}
	}
	if n, err := in.Read(make([]byte, 1)); n > 0 {
		return errors.New("export verify: FAILED: it doesn't end after its last part")
	} else if err != io.EOF {
		return fmt.Errorf("export verify: FAILED: after its last part: %w", err)
	}
	var names []string
	for _, a := range m.Active() {
		names = append(names, a.Name)
	}
	fmt.Printf("export verify: OK: %d parts, %s\nthe box as it was at %s, with agentbox %s\nagents: %s\naudit log: %d records, the last with SHA-256 %s\nmanifest: SHA-256 %s\n",
		len(m.Parts), megabytes(m.Bytes()), time.UnixMilli(m.At).UTC().Format(time.RFC3339), m.Release, cmp.Or(strings.Join(names, ", "), "none"), m.Audit[0].Seq, m.Audit[0].Hash, h.Digest())
	return nil
}
