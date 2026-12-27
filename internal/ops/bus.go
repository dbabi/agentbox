package ops

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"

	"agentbox/internal/ids"
)

// The limits and kinds of the agent bus and of shared memory (ARCHITECTURE.md §7, §8). The in-task check of a reply
// (CheckResult) relies on the limits, so they are constants and no budget keys: a key that a human raised could make a
// good reply fail. What stores a text, a message or a fact uses the same constants.
const (
	MaxText          = 64 << 10  // bytes of one text, as long as a request line may be
	MaxParts         = 16        // parts of one message or artifact
	MaxArtifacts     = 16        // artifacts of one bus.task.update; a bus task has no limit on their number
	MaxName          = 200       // bytes of an artifact's name
	MaxDescription   = 1 << 10   // bytes of an artifact's description
	MaxMetadata      = 4 << 10   // bytes of one metadata object, as compact JSON
	MaxMetadataDepth = 4         // levels of one metadata object, itself the first
	MaxBusTask       = 512 << 10 // bytes of a bus task's messages and artifacts as a reply encodes them, so it stays under MaxResult
	MaxMessages      = 512       // messages in one bus.inbox.read
	MaxInbox         = 64 << 10  // bytes of their list as the reply encodes it, unless it has a single one
	MaxAgents        = 999       // agents in one bus.agents.list: a box has no more
	MaxChain         = 6         // names in a bus task's chain: a human and 5 agents
	MaxAsks          = 10        // asks a bus.task.send may give its task
	MaxWaitMs        = 25000     // the longest wait of a bus read
	MaxSubject       = 512       // bytes of the subject that a taint.clear names

	MaxTitle       = 200      // bytes of a fact's title
	MaxBody        = 16 << 10 // bytes of a fact's body
	MaxFacts       = 40       // facts in one memory.read
	MaxTaskFacts   = 20       // facts that one task may store
	MaxTTLDays     = 3650     // days that a memory.write may name
	DefaultTTLDays = 180      // days until a fact expires whose write names none
	KeepFactDays   = 30       // days until a forgotten, an expired or a quarantined fact is deleted
)

// textOf is any text of lo to hi bytes. A JSON schema counts characters, so the description names the bytes.
func textOf(lo, hi int) kindDef {
	s := js{"type": "string", "maxLength": hi, "description": fmt.Sprintf("at most %d bytes", hi)}
	if lo > 0 {
		s["minLength"], s["description"] = lo, fmt.Sprintf("%d to %d bytes", lo, hi)
	}
	return kindDef{func(v any) bool { x, ok := v.(string); return ok && len(x) >= lo && len(x) <= hi }, s}
}

// unread is a text of a request that nothing reads: agentboxd sets its own.
var unread = withSchema(textOf(0, MaxText), js{"description": "ignored: the box sets its own"})

// Reserved starts the metadata keys that only agentbox may set (§7 Provenance). Provenance is the one that it sets.
const (
	Reserved   = "agentbox.dev/"
	Provenance = Reserved + "provenance/v1"
)

// metadataOf is a JSON object of at most MaxMetadata bytes and MaxMetadataDepth levels. A result has no reserved key at
// any depth. An arg may: agentboxd removes and counts it (§7 Provenance).
func metadataOf(result bool) kindDef {
	desc := fmt.Sprintf("at most %d bytes of JSON and %d levels", MaxMetadata, MaxMetadataDepth)
	if result {
		desc += ", and no key that starts with " + Reserved
	}
	return kindDef{func(v any) bool {
		_, ok := v.(map[string]any)
		return ok && levels(v) <= MaxMetadataDepth && jsonLen(v) <= MaxMetadata && !(result && hasReserved(v))
	}, js{"type": "object", "description": desc}}
}

// levels is how deep v's objects and lists nest: 0 for a value that is neither.
func levels(v any) int {
	n := 0
	switch x := v.(type) {
	case map[string]any:
		for _, e := range x {
			n = max(n, levels(e))
		}
	case []any:
		for _, e := range x {
			n = max(n, levels(e))
		}
	default:
		return 0
	}
	return n + 1
}

// jsonLen is the length of v's compact JSON, with <, > and & as they are.
func jsonLen(v any) int {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if e.Encode(v) != nil {
		return math.MaxInt
	}
	return b.Len() - 1 // Encode ends it with a newline
}

// hasReserved reports whether an object in v, at any depth, has a reserved key.
func hasReserved(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			if strings.HasPrefix(k, Reserved) || hasReserved(e) {
				return true
			}
		}
	case []any:
		for _, e := range x {
			if hasReserved(e) {
				return true
			}
		}
	}
	return false
}

// partsOf are the parts of a message or an artifact, each a text.
func partsOf(metadata kindDef) kindDef {
	return listOf(1, MaxParts, object(nil, col{"text", textOf(0, MaxText)}, col{"metadata?", metadata}), "")
}

// artifactCols are the columns of an artifact beside its id.
func artifactCols(metadata kindDef) []col {
	return []col{{"parts", partsOf(metadata)}, {"name?", textOf(0, MaxName)}, {"description?", textOf(0, MaxDescription)}, {"metadata?", metadata}}
}

var (
	argMeta, resMeta = metadataOf(false), metadataOf(true)
	agentName        = pattern(reAgent, nil)
	unixMs           = integerIn(minMs, maxMs)

	title    = textOf(1, MaxTitle)
	scope    = pattern(regexp.MustCompile(`^(agent/[a-z][a-z0-9-]{0,31}|project/[a-z0-9][a-z0-9_-]{0,63}|procedural)$`), nil)
	busState = enumOf("TASK_STATE_SUBMITTED", "TASK_STATE_WORKING", "TASK_STATE_INPUT_REQUIRED", "TASK_STATE_COMPLETED", "TASK_STATE_FAILED",
		"TASK_STATE_CANCELED")

	reSubject = regexp.MustCompile(`^(workspace:[a-z][a-z0-9-]{0,31}#[1-9][0-9]{0,2}` +
		`|ref:[a-z][a-z0-9-]{0,31}/[a-z0-9][a-z0-9_-]{0,63}:refs/heads/[A-Za-z0-9_][A-Za-z0-9._/-]*)$`)

	// timestamp is RFC 3339 in UTC with milliseconds, a day and a time that exist.
	timestamp = pattern(regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$`), func(s string) bool {
		_, err := time.Parse("2006-01-02T15:04:05.000Z", s)
		return err == nil
	})

	// storedMessage is a message as a reply has it: its id and role are agentbox's.
	storedMessage = object(nil, col{"messageId", idOf(ids.Message)}, col{"role", enumOf("ROLE_USER", "ROLE_AGENT")}, col{"parts", partsOf(resMeta)},
		col{"metadata?", resMeta})

	// provenance says where a bus task comes from (§7 Provenance). human is a name of the chain like an agent's. Only an
	// answer to raise: true has tainted or withheld (#33), which the in-task check can't see.
	provenance = object(nil, col{"chain", listOf(1, MaxChain, agentName, "")}, col{"deadline", unixMs}, col{"executor?", agentName},
		col{"reason?", pattern(regexp.MustCompile(`^[a-z][a-z_]{2,30}$`), nil)}, col{"tainted?", boolKind}, col{"withheld?", boolKind})

	busTask = object(nil, col{"id", idOf(ids.Task)}, col{"contextId", idOf(ids.Trace)},
		col{"status", object(nil, col{"state", busState}, col{"timestamp", timestamp}, col{"message?", storedMessage})},
		col{"artifacts?", listOf(0, noMax, object(nil, append([]col{{"artifactId", pattern(regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`), nil)}},
			artifactCols(resMeta)...)...), "")},
		col{"metadata", object(nil, col{Provenance, provenance})})
)

// validSubject: at most MaxSubject bytes, and a branch passes gitBranch, as one of kind ref does. Git refuses a few more
// names, such as one with a part that starts with a dot. No branch has such a name, so a clear of it finds no subject.
func validSubject(s string) bool {
	_, ref, isRef := strings.Cut(s, ":refs/heads/")
	return len(s) <= MaxSubject && (!isRef || gitBranch(ref))
}
