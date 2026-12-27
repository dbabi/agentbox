package ops

import (
	"errors"
	"slices"
	"strings"
)

// BatchDenied is pending.reason for a batch member a human denied without striking it (§5.2 Batches): it carries no
// code, and the member may be asked again.
const BatchDenied = "batch_denied"

// signedReasons are pending.reason for a row that a human signed and that then failed: a clear, a release or a purge
// (§7, §8). They are words for humans and no codes, so the row's RESULT has the code EFFECT_FAILED (§9).
var signedReasons = []string{"CACHE_PURGE_FAILED", "no_agent", "no_fact", "not_quarantined", "gate_unavailable", "purge_incomplete"}

// PendingReason is pending.reason for a row that ends with denial d: its code, then ":" and its what when it has one.
func PendingReason(d Denial) string {
	if d.What != "" {
		return d.Code + ":" + d.What
	}
	return d.Code
}

// ParsePendingReason reads pending.reason strictly: a code in the table alone, or a code, ":" and one of that code's
// whats; or BatchDenied or one of signedReasons, which gives the zero Code and no what.
func ParsePendingReason(s string) (Code, string, error) {
	if s == BatchDenied || slices.Contains(signedReasons, s) {
		return Code{}, "", nil
	}
	name, what, hasWhat := strings.Cut(s, ":")
	c, ok := LookupCode(name)
	if !ok {
		return Code{}, "", errors.New("pending reason: not a code in the table")
	}
	if hasWhat && !slices.ContainsFunc(codeDefs[name].Whats, func(x What) bool { return x.Name == what }) {
		return Code{}, "", errors.New("pending reason: not a what of its code")
	}
	return c, what, nil
}

// HumanReplies are the fixed words a human's approval and approver calls answer with (pending.approve, approver.*,
// passkey.*, approve.sock); no reply word holds a request byte.
var HumanReplies = []string{"approval_stale", "bad_signature", "unknown_signer", "batch_member", "not_found", "last_approver", "no_window",
	"contested", "phone_off", "refused", "bad_request"}

// LaptopRefusals are the words the laptop CLI refuses a P with before anything is signed (§5.4 CLI rendering).
var LaptopRefusals = []string{"hash_mismatch", "registry_mismatch", "not_canonical", "typed_mismatch", "bad_reply", "render_refused"}

// StartRefusals are milestone 7's reasons task.start, task.new, agent.attach and workbench.import refuse with, each a
// fixed word that holds no request byte: a kernel past kernel.stale_deny_days (#116), maint's reboot step (#744), an
// approved restore waiting for its claim (#30), a pool at 92% (#741), the triage caps (#755), no task image recorded
// yet (#757), an agent CLI below its floor (#122, which task.probed refuses with) and a devcontainer import not yet
// signed (#132). Append-only.
var StartRefusals = []string{"kernel_stale", "os_reboot_pending", "restore_pending", "disk_full", "onfailure_cap", "task_image_pending",
	"cli_below_floor", "import_pending"}

// ReviewRefusals are the words that a review of tainted content, its clear and a review or purge of a fact are refused
// with (§7, §8), each with its sentence: the reply has the word as reason and the sentence as error. After the sentence
// a caller may add a colon and a detail: an id, escaped paths, a limit or a command. MemoryRefusals are the words that
// only a fact's review or purge has. Append-only.
var ReviewRefusals = map[string]string{
	"bad_subject":        "the subject is not a workspace or a branch of this box",
	"no_agent":           "no such active agent",
	"holder":             "the workspace is in use; end the task or session, or wait",
	"control_paths":      "control paths changed; read them, then accept them with the digest that the review prints",
	"control_unresolved": "the control paths can't be listed",
	"too_many_paths":     "there is too much to review; have a task delete what you don't need, then review again",
	"nested_subvolume":   "the workspace holds a nested subvolume",
	"audit_unavailable":  "auditd doesn't answer; try again",
	"git_unavailable":    "agentbox-git can't say what the branch holds; try again",
	"quota_fence":        "qgroups are inconsistent: writing ops wait for the rescan", // as every op that the fence stops says
	"review_ended":       "the review ended; a newer one began, or 2 hours passed",
}

var MemoryRefusals = map[string]string{
	"no_fact":          "no such fact",
	"not_quarantined":  "the state of the fact doesn't allow this",
	"gate_unavailable": "agentboxd doesn't answer; try again",
	"purge_incomplete": "old bytes may remain, run it again",
}
