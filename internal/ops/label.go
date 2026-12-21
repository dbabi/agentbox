package ops

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
)

// Label is decide's approval label (ARCHITECTURE.md §5.5, #31): one of LabelChoices, which code picks from the model's
// one digit, and that choice's probability. It sits outside P and H: no class, channel or expiry reads it, and only
// the approval renderers show it, after the footer, under a heading that calls it untrusted. No task reply, quote,
// denial, ask.status reply or ntfy text holds one.
type Label struct {
	Choice string  `json:"choice"`
	P      float64 `json:"p"`
}

// LabelChoices are the only words a label holds, from the lowest risk to the highest.
var LabelChoices = []string{"routine", "unusual", "suspicious"}

// Valid reports whether l is a label rootd takes: a choice of LabelChoices and p from 0 to 1.
func (l Label) Valid() bool { return slices.Contains(LabelChoices, l.Choice) && l.P >= 0 && l.P <= 1 }

// ParseLabel reads a label's JSON strictly: an object of exactly choice, a string, and p, a number, that is Valid.
func ParseLabel(raw []byte) (Label, error) {
	var m map[string]json.RawMessage
	var l Label
	if json.Unmarshal(raw, &m) != nil || len(m) != 2 {
		return Label{}, errors.New("a label is {choice, p}")
	}
	c, p := bytes.TrimSpace(m["choice"]), bytes.TrimSpace(m["p"])
	number := len(p) > 0 && (p[0] == '-' || p[0] >= '0' && p[0] <= '9') // a null would leave p 0
	if len(c) == 0 || c[0] != '"' || json.Unmarshal(c, &l.Choice) != nil || !number || json.Unmarshal(p, &l.P) != nil || !l.Valid() {
		return Label{}, errors.New("a label's choice is routine, unusual or suspicious, and its p from 0 to 1")
	}
	return l, nil
}
