package rootd

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/resolve"
)

type stubSeal struct{}

func (stubSeal) Create(uint64) error       { return nil }
func (stubSeal) Seal(uint64, string) error { return nil }

type stubResolver struct{}

func (stubResolver) ResolveHostname(_ context.Context, name string) ([]netip.Addr, error) {
	if name == "ipv4only.arpa" {
		return []netip.Addr{netip.MustParseAddr("192.0.0.170")}, nil
	}
	return []netip.Addr{netip.MustParseAddr("93.184.215.14")}, nil
}

type stubNft struct{}

func (stubNft) Run(string) error              { return nil }
func (stubNft) List(string) ([]string, error) { return nil, nil }

// FuzzRequest sends a short history of request lines (one per input line; sel[i] picks line i's socket) to the broker,
// seal and gate sockets of a fresh rootd whose kernel, resolver and nft are stubs (issue #10). Each input gets its own
// rootd.db, so a crasher holds every line that built the state it needs and replays the same way under go test. The
// admin socket is left out: its refill runs the host's nft; its entries go through resolve.ParseEntry, which
// FuzzParseEntry covers, and its lines through the same decode. The gate socket is rootd.sock: its task ops carry
// Cedar's object (#348) with the taint epochs it read (#639), with an ask.quote's itemsCedar (#356) or an ask.batch's
// membersCedar (#357), which rootd checks before anything else. One task is live, at claude, beside a second agent, codex:
// it may send tasks, list the agents (#953) and quote ops on shared memory (#34), and an op of any other task ends at
// TASK_ENDED. After the last line no task has more than its 5 children, and what it gave them is what its asks_granted says.
// hack's TestFuzzCoverage checks that the gate socket and those shapes stay in the seeds (#361).
func FuzzRequest(f *testing.F) {
	socks := []string{sockSeal, "resolve-keys", "resolve-git", "resolve-proxy", "resolve-ntfy", sockGate}
	cedarDeny := string(ops.Deny(ops.DeniedPolicy, "", ops.Slots{Op: "file.write", By: "cedar", Rule: "cedar.custom"}).JSON())
	op := func(cedar string) string {
		return `{"op":"task.op","name":"file.write","task":"T1","agent":"claude","args":{"path":"/srv/a/x","content":"c"},"cedar":` + cedar + `}`
	}
	dig := appendixD().Digest()
	run := `{"outcome":"run","cause":"","denial":null}`
	// #356: an ask.quote and its itemsCedar, one outcome per item; none, a short one, another op's denial in it, and
	// itemsCedar on another op are bad_request
	quote := func(items string) string {
		return `{"op":"task.op","name":"ask.quote","task":"T1","agent":"claude","args":{"ops":[{"name":"repo.push","args":{"remote":"origin"}},` +
			`{"name":"file.write","args":{}}]},"cedar":{"outcome":"run","cause":"","denial":null,"policyDigest":"` + dig + `","taintEpochs":{"task:T1":0}}` + items + `}`
	}
	// #357: an ask.batch and its membersCedar, one outcome per member; none, itemsCedar instead, and a member denial of
	// another op are bad_request
	batch := func(members string) string {
		return `{"op":"task.op","name":"ask.batch","task":"T1","agent":"claude","args":{"shape":"push+pr","ops":[{"name":"repo.push","args":{"remote":"origin",` +
			`"ref":"refs/heads/agent/claude/x","oid":"` + strings.Repeat("a", 40) + `"}},{"name":"gh.pr.create","args":{"remote":"origin","head":"refs/heads/agent/claude/x",` +
			`"base":"main","title":"t","body":"b"}}]},"cedar":{"outcome":"run","cause":"","denial":null,"policyDigest":"` + dig + `","taintEpochs":{"task:T1":0}}` + members + `}`
	}
	prDeny := string(ops.Deny(ops.DeniedPolicy, "", ops.Slots{Op: "gh.pr.create", By: "cedar", Rule: "cedar.custom"}).JSON())
	seeds := []string{`{"op":"resolve","host":"api.example.com","port":443}`,
		batch(`,"membersCedar":[` + run + `,{"outcome":"deny","cause":"","denial":` + prDeny + `}]`), batch(""), batch(`,"itemsCedar":[` + run + `,` + run + `]`),
		batch(`,"membersCedar":[` + run + `,{"outcome":"deny","cause":"","denial":` + cedarDeny + `}]`), `{"op":"resolve","host":"ntfy.sh","port":443,"task":"T1"}`,
		`{"call":"audit.seal","seg":1,"last_hash":"` + strings.Repeat("a", 64) + `"}`, `{"call":"audit.create","seg":1}`, `{"op":"resolve","x":1}`,
		`{"op":"resolve","host":"a.b","port":-1} trailing`,
		op(`{"outcome":"run","cause":"","denial":null,"policyDigest":"` + dig + `","taintEpochs":{"task:T1":0}}`), op(`{"outcome":"ask","cause":"spend","denial":null,"policyDigest":"` + dig + `","taintEpochs":{"task:T1":0}}`),
		op(`{"outcome":"deny","cause":"","denial":` + cedarDeny + `,"policyDigest":"` + dig + `","taintEpochs":{"task:T1":0}}`),
		op(`{"outcome":"run","cause":"","denial":null,"policyDigest":"` + dig + `","taintEpochs":{"task:T1":0},"x":1}`), `{"op":"budget.left","task":"T1"}`,
		quote(`,"itemsCedar":[` + run + `,{"outcome":"deny","cause":"","denial":` + cedarDeny + `}]`), quote(""), quote(`,"itemsCedar":[` + run + `]`),
		quote(`,"itemsCedar":[` + run + `,{"outcome":"ask","cause":"review","denial":null}]`),
		strings.Replace(op(`{"outcome":"run","cause":"","denial":null,"policyDigest":"`+dig+`","taintEpochs":{"task:T1":0}}`), `"cedar"`, `"itemsCedar":[`+run+`],"cedar"`, 1),
		// #615: the length of the line agentboxd read, past the op's cap
		strings.Replace(op(`{"outcome":"run","cause":"","denial":null,"policyDigest":"`+dig+`","taintEpochs":{"task:T1":0}}`), `"cedar"`, `"lineLen":65537,"cedar"`, 1)}
	// #359: net.allow_domain's binder takes a vendor host in any case with a trailing dot, a deputy host on any port and
	// a host:port that doesn't parse
	for _, args := range []string{`{"host":"API.Anthropic.com.","port":443,"reason":"r"}`, `{"host":"Proxy.Golang.org","port":8443,"reason":"r"}`,
		`{"host":"x.example.","port":0,"reason":"\u202e"}`, `{"host":"New.Example","port":443,"reason":"r"}`} {
		seeds = append(seeds, `{"op":"task.op","name":"net.allow_domain","task":"T1","agent":"claude","args":`+args+
			`,"cedar":{"outcome":"ask","cause":"","denial":null,"policyDigest":"`+dig+`","taintEpochs":{"task:T1":0}}}`)
	}
	// #349: ask.status names one of the task's asks, or none for the task's own; a pnd_ id that is not the task's and
	// one that is not an id at all reach rootd the same way
	for _, args := range []string{`{}`, `{"id":"pnd_01JH0000000000000000000000"}`, `{"id":"op_x"}`, `{"id":7}`} {
		seeds = append(seeds, `{"op":"task.op","name":"ask.status","task":"T1","agent":"claude","args":`+args+`,"cedar":`+
			`{"outcome":"run","cause":"","denial":null,"policyDigest":"`+dig+`","taintEpochs":{"task:T1":0}}}`)
	}
	// #953: the live task's own calls, each of which rootd answers with ok on a fresh rootd.db
	const live = "task_01JD000000000000000000000Z"
	bus := func(rest string) string {
		return `{"op":"task.op",` + rest + `,"task":"` + live + `","agent":"claude","cedar":{"outcome":"run","cause":"","denial":null,"policyDigest":"` + dig +
			`","taintEpochs":{"workspace:claude#1":0}}}`
	}
	send := func(args string) string {
		return bus(`"name":"bus.task.send","args":{"message":{"parts":[{"text":"hi"}]},` + args + `}`)
	}
	works := []string{bus(`"name":"bus.agents.list","args":{}`), send(`"to":"codex"`), send(`"to":"claude","cli":"claude","asks":1,"deadline":1800000060000`)}
	// #34: a quoted op that agentboxd runs has its price, {cost, reason}; without one, with one on an op of rootd's, and with
	// other words the line is bad_request
	priced := func(item, price string) string {
		return bus(`"name":"ask.quote","args":{"ops":[` + item + `]},"itemsCedar":[{"outcome":"run","cause":"","denial":null` + price + `}]`)
	}
	const write = `{"name":"memory.write","args":{"scope":"project/app","title":"t","body":"b"}}`
	const forget = `{"name":"memory.forget","args":{"factId":"fact_01JD000000000000000000000Z"}}`
	works = append(works, priced(write, `,"price":{"cost":"run","reason":""}`), priced(write, `,"price":{"cost":"quarantine","reason":"shared_scope"}`),
		priced(forget, `,"price":{"cost":"deny","reason":"NOT_FOUND_OR_NOT_OWNED"}`))
	seeds = append(seeds, works...)
	seeds = append(seeds, priced(write, ""), priced(write, `,"price":{"cost":"deny","reason":""}`), priced(write, `,"price":["run",""]`),
		priced(`{"name":"repo.create","args":{"name":"lib"}}`, `,"price":{"cost":"run","reason":""}`))
	for _, l := range seeds {
		for i := range socks {
			f.Add([]byte{uint8(i)}, []byte(l))
		}
	}
	f.Add([]byte{1, 1, 0, 0}, []byte(strings.Join([]string{seeds[0], seeds[0], seeds[3], seeds[2]}, "\n")))
	gate := []byte{uint8(slices.Index(socks, sockGate))}
	f.Add(gate, []byte(strings.Repeat(works[1]+"\n", 6)))                                             // one more than its children
	f.Add(gate, []byte(strings.Repeat(works[2]+"\n", 4)+send(`"to":"codex","asks":9`)+"\n"+works[0])) // one more than its asks

	// the rootd.db that each run starts with a copy of: to make one takes longer than a run's lines
	path := filepath.Join(f.TempDir(), "rootd.db")
	db, err := OpenDB(path)
	if err != nil {
		f.Fatal(err)
	}
	for _, a := range []string{"claude", "codex"} {
		if _, err := accounts.Add(db, a, 0, time.Now()); err != nil {
			f.Fatal(err)
		}
	}
	if _, err := db.Exec(`INSERT INTO task_registry(task, agent, uid, chain, origin, trace, deadline, started_at, asks_budget)
		VALUES(?1,'claude',70001,'["human:boxadmin","agent:claude"]','admin:x','trace_01JD000000000000000000000Z',?2+3600000,?2,3)`, live, 1_800_000_000_000); err != nil {
		f.Fatal(err)
	}
	if err := db.Close(); err != nil {
		f.Fatal(err)
	}
	fresh, err := os.ReadFile(path)
	if err != nil {
		f.Fatal(err)
	}
	log.SetOutput(io.Discard) // handle logs every refused seal call
	f.Fuzz(func(t *testing.T, sel, lines []byte) {
		// not t.TempDir: its name has the seed's #, which ends a path in a SQLite URI, so all seeds would share one rootd.db
		dir, err := os.MkdirTemp("", "fuzz-request")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(dir) })
		if err := os.WriteFile(filepath.Join(dir, "service.list"), []byte("keys api.example.com:443\ngit github.com:443\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "rootd.db"), fresh, 0o600); err != nil {
			t.Fatal(err)
		}
		tk := newRigIn(t, dir).t // every effect of a task's start or stop is a stub
		db := tk.db
		tk.cfg.Accounts = idsAccounts{db}
		s := &server{cfg: Config{EgressDir: dir}, db: db, seal: stubSeal{}, audit: func(map[string]any) error { return nil }, sleep: func(time.Duration) {}, tasks: tk,
			git: func(map[string]any, time.Duration) (map[string]any, error) { return nil, ErrNoSvc },
			svc: &resolve.Service{DB: db, Dir: dir, Resolver: stubResolver{}, Route: func(netip.Addr) string { return "" },
				Own: func() ([]netip.Prefix, error) { return nil, nil }, Nft: stubNft{},
				Flows: func(netip.Addr, uint16, uint32) (int, error) { return 0, nil }, Now: time.Now, Clock: func() (string, int64) { return "boot", 0 },
				Timeout: 10 * time.Minute}}
		s.policy.Store(appendixD())
		s.handlers = map[string]func(taskRow, map[string]any, cedarOutcome, string) reply{"bus.task.send": s.busSend} // as #33 sets it
		for i, line := range bytes.SplitN(lines, []byte("\n"), 32) {
			sock := socks[0]
			if len(sel) > 0 {
				sock = socks[int(sel[i%len(sel)])%len(socks)]
			}
			out := s.line(sock, line)
			var rep map[string]any
			if len(out) == 0 || out[len(out)-1] != '\n' || strings.Count(string(out), "\n") != 1 || json.Unmarshal(out, &rep) != nil {
				t.Fatalf("line %d to %s: reply %q", i, sock, out)
			}
			if _, ok := rep["ok"].(bool); !ok {
				t.Fatalf("line %d to %s: reply %q has no ok", i, sock, out)
			}
			if i == 0 && sock == "resolve-keys" && string(line) == seeds[0] && rep["ok"] != true {
				t.Fatalf("an allowlisted resolve on a fresh rootd: reply %q", out) // #222: the resolve path stays reachable
			}
			if i == 0 && sock == sockGate && slices.Contains(works, string(line)) && rep["ok"] != true {
				t.Fatalf("a live task's %s on a fresh rootd: reply %q", line, out) // and so do the send's (#953) and the quote's (#34)
			}
		}
		var over int
		if err := db.QueryRow(`SELECT count(*) FROM task_registry t WHERE (SELECT count(*) FROM delegations WHERE parent=t.task) > ?
			OR (SELECT coalesce(sum(asks), 0) FROM delegations WHERE parent=t.task) != t.asks_granted OR t.asks_granted > t.asks_budget`, maxChildren).Scan(&over); err != nil || over != 0 {
			t.Fatalf("%d tasks have more children or gave more asks than they may: %v", over, err)
		}
	})
}

// FuzzRootdDeny: whatever a broker sent and the resolver refused, rootd's DENY record passes auditd's sink check (C-G1).
func FuzzRootdDeny(f *testing.F) {
	svcs := []string{"keys", "git", "proxy"} // the brokers; denyOf drops rootd's own ntfy refresh
	f.Add(uint8(0), "evil.example:443", resolve.NotAllowlisted, "")
	f.Add(uint8(1), "192.168.1.10:80", resolve.NonPublic, "192.168.1.10: private4")
	f.Add(uint8(2), "bad name:x", "weird", strings.Repeat("é", 600))
	f.Add(uint8(3), "a.example:99999999999", resolve.Unavailable, "\x00\x1b[2J")
	f.Fuzz(func(t *testing.T, si uint8, entry, code, detail string) {
		d, ok := denyOf(svcs[int(si)%len(svcs)], entry, code, detail)
		if !ok {
			t.Fatal("a broker's refusal has no record")
		}
		sent := make(chan map[string]any, 1)
		c := newDenyAudit(func(rec map[string]any) error { sent <- rec; return nil })
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go c.Run(ctx)
		c.Deny(d)
		var r map[string]any
		select {
		case r = <-sent:
		case <-time.After(10 * time.Second):
			t.Fatal("the refusal sent no record")
		}
		delete(r, "type")
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if err := ops.CheckDenyRecord("DENY", b); err != nil {
			t.Fatalf("%s: %v", b, err)
		}
	})
}
