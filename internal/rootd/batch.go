package rootd

import (
	"slices"

	"agentbox/internal/ops"
)

// The pure batch view (ARCHITECTURE.md §5.2 Batches, #356): what ask.batch's own checks say of 2 or more ops as one
// batch, before each member's. ask.quote shows it for the ops it prices, and #357's admission takes the same steps.

// batchView is the batch view of a quote's ops ms, priced as ps, for a task whose budget view is a: the shape whose
// members they are in order and count, with ops.CheckBatch (batch_shape, batch_text_cap); the task's 1 open batch
// (batch_open); a private remote for push+reply (batch_remote_not_private); and no member whose match key holds an
// open, executed or indeterminate ask (batch_member_open). Each member's own refusal is its item's price, not the
// batch's.
func batchView(a ops.Asks, ms []any, ps []priced) *ops.QuoteBatch {
	names := make([]string, len(ms))
	for i, m := range ms {
		mm, _ := m.(map[string]any)
		names[i], _ = mm["name"].(string)
	}
	shape := ops.ShapeOf(names)
	no := func(what string) *ops.QuoteBatch { return &ops.QuoteBatch{What: what} }
	if what := ops.CheckBatch(map[string]any{"shape": shape, "ops": ms}); what != "" {
		return no(what)
	}
	switch {
	case a.OpenBatch >= 1:
		return no("batch_open")
	case slices.ContainsFunc(ps, func(p priced) bool { return notPrivate(shape, p.rem, p.found) }):
		return no("batch_remote_not_private")
	case slices.ContainsFunc(ps, func(p priced) bool { return p.open }):
		return no("batch_member_open")
	}
	return &ops.QuoteBatch{OK: true, Shape: shape, Asks: 1}
}

// notPrivate reports a member of shape whose remote, rem as the resolver found it, is not private where the shape
// needs it (push+reply): ADMISSION_REJECTED{batch_remote_not_private}. A remote not found is the member's own refusal.
func notPrivate(shape string, rem remoteRow, found bool) bool {
	return ops.Shapes[shape].Private && found && rem.Visibility != "private"
}

// memberOpen reports a member whose match key's rule (keyOutcome: open, rep) is an open ask, an executed op or an
// indeterminate one, which ask.batch never admits as a member: ADMISSION_REJECTED{batch_member_open}.
func memberOpen(open *keyRow, rep reply) bool {
	d, _ := rep["denial"].(ops.Denial)
	return open != nil || rep["ok"] == true || d.Code == ops.Indeterminate.String()
}
