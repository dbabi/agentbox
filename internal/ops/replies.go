package ops

import (
	"errors"
	"slices"
	"strings"
)

// BatchDenied is pending.reason for a batch member a human denied without striking it (§5.2 Batches): it carries no
// code, and the member may be asked again.
const BatchDenied = "batch_denied"

// PendingReason is pending.reason for a row that ends with denial d: its code, then ":" and its what when it has one.
func PendingReason(d Denial) string {
	if d.What != "" {
		return d.Code + ":" + d.What
	}
	return d.Code
}

// ParsePendingReason reads pending.reason strictly: a code in the table alone, or a code, ":" and one of that code's
// whats; or BatchDenied, which gives the zero Code and no what.
func ParsePendingReason(s string) (Code, string, error) {
	if s == BatchDenied {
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
