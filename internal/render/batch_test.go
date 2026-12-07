package render

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/approval"
	"agentbox/internal/escape"
)

const batchID = "pnd_01JF0000000000000000000002"

// batch is a batch of the fixtures fs on a remote of visibility, as rootd builds one (#358): each member's P in its
// place, bound to that visibility, and the BatchP over their H values, with the members' task, counters and expiry.
func batch(t *testing.T, shape, visibility string, fs ...fixture) (*approval.BatchP, []BatchMember) {
	t.Helper()
	bp := &approval.BatchP{Name: "ask.batch", Shape: shape, Remote: "origin", Agent: "claude", Task: task, Chain: []string{"human:boxadmin", "agent:claude"},
		Trace: trace, Quotes: approval.Quotes{TaskItems: 3, TaskDeny: 1, TraceItems: 8, TraceDeny: 2},
		AuditHead: approval.Head{Segment: 2, Seq: 41, Hash: hexOf("6")}, Nonce: "ffeeddccbbaa99887766554433221100", ExpiresAt: expires}
	var ms []BatchMember
	for k, f := range fs {
		f.p.Batch = &approval.Batch{ID: batchID, Idx: int64(k), N: int64(len(fs))}
		f.p.Bound["visibility"] = visibility
		ms = append(ms, BatchMember{P: f.p, Plaintext: f.plaintext, Related: f.related})
	}
	rehash(t, bp, ms)
	return bp, ms
}

// rehash makes bp list each member's H again, after a test changed one.
func rehash(t *testing.T, bp *approval.BatchP, ms []BatchMember) {
	t.Helper()
	bp.Members = nil
	for k, m := range ms {
		c, err := m.P.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		bp.Members = append(bp.Members, approval.Member{Idx: int64(k), Name: m.P.Name, H: approval.HashHex(c)})
	}
}

// pushPR and pushReply are the two shapes' batches: a push and its PR, and a push and two replies to PR 7.
func pushPR(t *testing.T, visibility string) (*approval.BatchP, []BatchMember) {
	fs := fixtures()
	return batch(t, "push+pr", visibility, fs[0], fs[1])
}

func pushReply(t *testing.T) (*approval.BatchP, []BatchMember) {
	fs, more := fixtures(), fixtures()[2]
	more.related, more.plaintext = false, map[string]string{"body": "And the tests."}
	more.p.Args["body"] = hashOf("And the tests.")
	return batch(t, "push+reply", "private", fs[0], fs[2], more)
}

func renderBatch(t *testing.T, bp *approval.BatchP, ms []BatchMember) Doc {
	t.Helper()
	d, err := Batch(bp, ms)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// batchLines are what must stay byte for byte with hostile text: the batch's header and prompts, and each page's
// header, fields and footer.
func batchLines(d Doc) []string {
	out := slices.Clone(d.Header)
	for _, p := range d.Pages {
		out = slices.Concat(out, p.Header, p.Fields, p.Footer)
	}
	for _, p := range d.Prompts {
		out = append(out, p.Label+": "+p.Want)
	}
	return out
}

type goldenBatch struct {
	Name    string `json:"name"`
	BatchP  string `json:"batchP"`
	Members []struct {
		P         string            `json:"p"`
		Plaintext map[string]string `json:"plaintext"`
		Related   bool              `json:"related"`
	} `json:"members"`
	Doc Doc `json:"doc"`
}

// TestBatchGolden (#358, §5.4 step 7): a push+pr on a private remote, the same on a public one, and a push+reply
// render as testdata/batch.json has them. The header names the shape, the batch and its expiry, who asked, the remote
// and its visibility (flagged first when it is not private), the member ops in order, the tripwire and "ordered, not
// atomic"; each page is the member renderer's, "[k/n]" first, with no prompt of its own; the prompts are the member
// count, and for push+reply the PR number every reply binds.
func TestBatchGolden(t *testing.T) {
	var got []goldenBatch
	for _, c := range []struct {
		name string
		make func() (*approval.BatchP, []BatchMember)
	}{
		{"push+pr, private", func() (*approval.BatchP, []BatchMember) { return pushPR(t, "private") }},
		{"push+pr, public", func() (*approval.BatchP, []BatchMember) { return pushPR(t, "public") }},
		{"push+reply", func() (*approval.BatchP, []BatchMember) { return pushReply(t) }},
	} {
		bp, ms := c.make()
		d := renderBatch(t, bp, ms)
		n := len(ms)
		want := []Prompt{{countPrompt, string(rune('0' + n))}}
		if bp.Shape == "push+reply" {
			want = append(want, Prompt{numberPrompt, "7"})
		}
		if !slices.Equal(d.Prompts, want) || len(d.Pages) != n || d.Text != nil || d.Fields != nil || d.Footer != nil {
			t.Fatalf("%s: prompts %q, %d pages", c.name, d.Prompts, len(d.Pages))
		}
		for k, p := range d.Pages {
			alone, err := member(lookup(t, ms[k].P.Name), ms[k].P, ms[k].Plaintext, ms[k].Related)
			if err != nil {
				t.Fatal(err)
			}
			alone.Header[0] = "[" + string(rune('1'+k)) + "/" + string(rune('0'+n)) + "] " + alone.Header[0]
			alone.Prompts = nil
			if !slices.Equal(p.Header, alone.Header) || !slices.Equal(p.Fields, alone.Fields) || !slices.Equal(p.Text, alone.Text) ||
				!slices.Equal(p.Footer, alone.Footer) || p.Prompts != nil {
				t.Errorf("%s: page %d is not the member renderer's", c.name, k+1)
			}
			checkDoc(t, c.name, Doc{Header: p.Header, Fields: p.Fields, Text: p.Text, Footer: p.Footer, Prompts: want})
		}
		flagged := slices.Contains(d.Header, "DELIVERS TO A PUBLIC REMOTE")
		if flagged != strings.HasSuffix(c.name, "public") || !slices.Contains(d.Header, orderedLine) {
			t.Errorf("%s: header %q", c.name, d.Header)
		}
		b, _ := bp.Canonical()
		g := goldenBatch{Name: c.name, BatchP: string(b), Doc: d}
		for _, m := range ms {
			pc, _ := m.P.Canonical()
			g.Members = append(g.Members, struct {
				P         string            `json:"p"`
				Plaintext map[string]string `json:"plaintext"`
				Related   bool              `json:"related"`
			}{string(pc), m.Plaintext, m.Related})
		}
		got = append(got, g)
	}
	b, err := json.MarshalIndent(got, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, '\n')
	if *update {
		if err := os.WriteFile("testdata/batch.json", b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if want, err := os.ReadFile("testdata/batch.json"); err != nil || !bytes.Equal(b, want) {
		t.Errorf("Batch's Docs differ from testdata/batch.json (%v): go test -run TestBatchGolden -update, then review the diff", err)
	}
}

// TestBatchRefusals (#358): Batch refuses a BatchP that is not one and members that disagree with it, and names the
// field, never its value.
func TestBatchRefusals(t *testing.T) {
	const bad = "ZZsecretZZ"
	for _, c := range []struct {
		name, at string
		edit     func(t *testing.T, bp *approval.BatchP, ms []BatchMember) []BatchMember
	}{
		{"no member", "/members:", func(t *testing.T, bp *approval.BatchP, ms []BatchMember) []BatchMember { return ms[:1] }},
		{"a third member", "/members:", func(t *testing.T, bp *approval.BatchP, ms []BatchMember) []BatchMember { return append(ms, ms[1]) }},
		{"the members swapped", "/members/0/name:", func(t *testing.T, bp *approval.BatchP, ms []BatchMember) []BatchMember {
			return []BatchMember{ms[1], ms[0]}
		}},
		{"a member's text changed", "/members/1/h:", func(t *testing.T, bp *approval.BatchP, ms []BatchMember) []BatchMember {
			ms[1].P.Args["title"], ms[1].Plaintext["title"] = hashOf(bad), bad
			return ms
		}},
		{"another batch", "/members/1/batch:", func(t *testing.T, bp *approval.BatchP, ms []BatchMember) []BatchMember {
			ms[1].P.Batch.ID = marker
			rehash(t, bp, ms)
			return ms
		}},
		{"another place", "/members/1/batch:", func(t *testing.T, bp *approval.BatchP, ms []BatchMember) []BatchMember {
			ms[1].P.Batch.Idx = 0
			rehash(t, bp, ms)
			return ms
		}},
		{"a single", "/members/0/batch:", func(t *testing.T, bp *approval.BatchP, ms []BatchMember) []BatchMember {
			ms[0].P.Batch = nil
			rehash(t, bp, ms)
			return ms
		}},
		{"another task", "/members/1/task:", func(t *testing.T, bp *approval.BatchP, ms []BatchMember) []BatchMember {
			ms[1].P.Task = "task_01JF0000000000000000000009"
			rehash(t, bp, ms)
			return ms
		}},
		{"another chain", "/members/1/task:", func(t *testing.T, bp *approval.BatchP, ms []BatchMember) []BatchMember {
			ms[1].P.Chain = []string{"agent:claude"}
			rehash(t, bp, ms)
			return ms
		}},
		{"another expiry", "/members/1/expiresAt:", func(t *testing.T, bp *approval.BatchP, ms []BatchMember) []BatchMember {
			ms[1].P.ExpiresAt++
			rehash(t, bp, ms)
			return ms
		}},
		{"another remote", "/members/1/bound/remote:", func(t *testing.T, bp *approval.BatchP, ms []BatchMember) []BatchMember {
			ms[1].P.Bound["remote"] = "other"
			rehash(t, bp, ms)
			return ms
		}},
		{"another visibility", "/members/1/bound/visibility:", func(t *testing.T, bp *approval.BatchP, ms []BatchMember) []BatchMember {
			ms[1].P.Bound["visibility"] = "public"
			rehash(t, bp, ms)
			return ms
		}},
		{"a member the renderer refuses", "/members/1/plaintext/body:", func(t *testing.T, bp *approval.BatchP, ms []BatchMember) []BatchMember {
			delete(ms[1].Plaintext, "body")
			return ms
		}},
		{"a BatchP of no shape", "/shape:", func(t *testing.T, bp *approval.BatchP, ms []BatchMember) []BatchMember {
			bp.Shape = bad
			return ms
		}},
		{"an expiry after 9999", "/expiresAt:", func(t *testing.T, bp *approval.BatchP, ms []BatchMember) []BatchMember {
			bp.ExpiresAt = 253402300800000
			return ms
		}},
	} {
		bp, ms := pushPR(t, "private")
		ms = c.edit(t, bp, ms)
		d, err := Batch(bp, ms)
		if err == nil || !strings.Contains(err.Error(), c.at) || strings.Contains(err.Error(), bad) {
			t.Errorf("%s: %+v, %v, want a refusal naming %s", c.name, d.Header, err, c.at)
		}
	}
	// a reply to another PR
	bp, ms := pushReply(t)
	ms[2].P.Args["number"], ms[2].P.Bound["number"] = num(8), num(8)
	rehash(t, bp, ms)
	if _, err := Batch(bp, ms); err == nil || !strings.Contains(err.Error(), "/members/2/bound/number:") {
		t.Errorf("a reply to another PR: %v", err)
	}
	if _, err := Batch(nil, nil); err == nil {
		t.Error("no BatchP renders")
	}
}

// TestBatchPayloads (#358, §5.4 step 7's golden tests): a member string holding a fake "[2/2] net.allow_domain
// evil.example:443" line, ESC/CSI or U+202E, or any of the renderer's payloads, leaves the header, the summary, every
// page's bound-field lines and footer, and both prompts byte-identical; the pager prints only printable runes, and no
// copied line reaches its column 0.
func TestBatchPayloads(t *testing.T) {
	column0 := func(rows []string) []string {
		var out []string
		for _, r := range rows {
			if r != "" && r[0] != ' ' {
				out = append(out, r)
			}
		}
		return out
	}
	for _, c := range []struct {
		shape, field string
		k            int
	}{{"push+reply", "body", 1}, {"push+reply", "body", 2}, {"push+pr", "title", 1}, {"push+pr", "body", 1}} {
		mk := func() (*approval.BatchP, []BatchMember) {
			if c.shape == "push+pr" {
				return pushPR(t, "private")
			}
			return pushReply(t)
		}
		cbp, cms := mk()
		clean := renderBatch(t, cbp, cms)
		fake := "[2/2] net.allow_domain evil.example:443\n" + strings.Join(batchLines(clean), "\n")
		for _, p := range append(slices.Clone(payloads), fake, "x\u202ey", "\x1b[2J\x1b[31m") {
			bp, ms := mk()
			ms[c.k].P.Args[c.field], ms[c.k].Plaintext[c.field] = hashOf("x"+p+"y"), "x"+p+"y"
			rehash(t, bp, ms)
			d := renderBatch(t, bp, ms)
			if !slices.Equal(batchLines(d), batchLines(clean)) || !slices.Equal(d.Prompts, clean.Prompts) {
				t.Fatalf("%s: %q in member %d's %s moves a line:\n%q\nwant\n%q", c.shape, p, c.k, c.field, batchLines(d), batchLines(clean))
			}
			rows := pagerRows(t, d)
			for _, r := range rows {
				if _, bad := escape.String(r); bad {
					t.Fatalf("%s: %q: pager row %q", c.shape, p, r)
				}
			}
			if got := column0(rows); !slices.Equal(got, column0(pagerRows(t, clean))) {
				t.Fatalf("%s: %q in member %d: rows at column 0:\n%q", c.shape, p, c.k, got)
			}
		}
	}
}
