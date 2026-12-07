package render

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"agentbox/internal/approval"
	"agentbox/internal/ops"
)

// BatchMember is one page of a batch for Batch: a member's P, the texts of its hash-class values by name, and
// pending.get's related for it.
type BatchMember struct {
	P         *approval.P
	Plaintext map[string]string
	Related   bool
}

const (
	countPrompt  = "Type the number of ops in this batch"
	numberPrompt = "Type the PR number every reply goes to"
	orderedLine  = "ordered, not atomic"
)

// Batch renders an ask.batch (§5.4 CLI rendering step 7): a header with the shape, the batch id and expiry, who
// asked, the remote and its visibility, a DELIVERS TO line first when it is not private, one summary line of the
// member ops in order, the tripwire line and the words "ordered, not atomic"; then one page per member, the member
// renderer's (member), its first header line after "[k/n] ". The prompts are the member count and, for push+reply,
// the PR number every reply binds: each only confirms what the members' P already hold. It refuses a BatchP its
// grammar refuses and members that disagree with it: another count, a P that is not the one bp lists at its place
// (by name and H), or that names another batch, task, agent, chain, trace or expiry, and a member whose bound remote
// is not bp's or whose visibility or PR number is not the first one's. The error names the field, never its value.
func Batch(bp *approval.BatchP, members []BatchMember) (Doc, error) {
	if bp == nil {
		return Doc{}, errors.New("render: /name: no batch")
	}
	if _, err := bp.Canonical(); err != nil { // ParseBatchP's rules again, so a BatchP built elsewhere passes them too
		return Doc{}, fmt.Errorf("render: %w", err)
	}
	if bp.ExpiresAt > maxExpiry {
		return Doc{}, errors.New("render: /expiresAt: after the year 9999")
	}
	n := len(bp.Members)
	if len(members) != n {
		return Doc{}, errors.New("render: /members: not the batch's member count")
	}
	d := Doc{}
	var id, visibility, number string
	var names []string
	for k, m := range members {
		at := "render: /members/" + strconv.Itoa(k)
		p, want := m.P, bp.Members[k]
		if p == nil || p.Name != want.Name {
			return Doc{}, errors.New(at + "/name: not the op the batch lists")
		}
		c, err := p.Canonical()
		if err != nil {
			return Doc{}, fmt.Errorf("%s: %w", at, err)
		}
		if approval.HashHex(c) != want.H {
			return Doc{}, errors.New(at + "/h: not the P the batch lists")
		}
		if k == 0 && p.Batch != nil {
			id = p.Batch.ID
		}
		switch {
		case p.Batch == nil || *p.Batch != (approval.Batch{ID: id, Idx: int64(k), N: int64(n)}):
			return Doc{}, errors.New(at + "/batch: not its place in the batch")
		case p.Agent != bp.Agent || p.Task != bp.Task || !slices.Equal(p.Chain, bp.Chain) || p.Trace != bp.Trace:
			return Doc{}, errors.New(at + "/task: not the batch's task")
		case p.ExpiresAt != bp.ExpiresAt:
			return Doc{}, errors.New(at + "/expiresAt: not the batch's")
		case p.Bound["remote"] != bp.Remote:
			return Doc{}, errors.New(at + "/bound/remote: not the batch's remote")
		}
		v, _ := p.Bound["visibility"].(string)
		if k == 0 {
			visibility = v
		} else if v != visibility {
			return Doc{}, errors.New(at + "/bound/visibility: not the first member's")
		}
		if p.Name == "gh.pr.comment" {
			if num := value(p.Bound["number"]); number == "" {
				number = num
			} else if num != number {
				return Doc{}, errors.New(at + "/bound/number: not the PR the other replies name")
			}
		}
		o, _ := ops.Lookup(p.Name) // ParseBatchP took the name as an op of the shape
		page, err := member(o, p, m.Plaintext, m.Related)
		if err != nil {
			rest := strings.TrimPrefix(err.Error(), "render: ")
			if !strings.HasPrefix(rest, "/") {
				rest = ": " + rest
			}
			return Doc{}, errors.New(at + rest)
		}
		page.Header[0] = fmt.Sprintf("[%d/%d] %s", k+1, n, page.Header[0])
		page.Prompts = nil // the batch's prompts are the human's one answer for every page
		d.Pages = append(d.Pages, page)
		names = append(names, fmt.Sprintf("[%d/%d] %s", k+1, n, p.Name))
	}
	d.Header = []string{"ask.batch " + bp.Shape + ", batch " + id + ", expires " + time.UnixMilli(bp.ExpiresAt).UTC().Format(time.RFC3339),
		"agent " + bp.Agent, "task " + bp.Task, "chain " + strings.Join(bp.Chain, ", ")}
	if visibility != "private" {
		d.Header = append(d.Header, "DELIVERS TO A "+strings.ToUpper(visibility)+" REMOTE")
	}
	d.Header = append(d.Header, "remote "+bp.Remote+", visibility "+visibility, strings.Join(names, ", "),
		fmt.Sprintf("quotes by this trace: %d items, %d deny", bp.Quotes.TraceItems, bp.Quotes.TraceDeny), orderedLine)
	d.Prompts = []Prompt{{Label: countPrompt, Want: strconv.Itoa(n)}}
	if bp.Shape == ops.ShapePushReply {
		d.Prompts = append(d.Prompts, Prompt{Label: numberPrompt, Want: number})
	}
	return d, nil
}
