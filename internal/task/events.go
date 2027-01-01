package task

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"agentbox/internal/taskrun"
)

// eventForm is the --output-format of Claude Code that prints events: one JSON object on a line for each thing that it does (#1143). Its text
// form prints nothing before the end.
const eventForm = "stream-json"

// events reads them. answer is what the text form would have printed. Only of a run that ends in an error of Claude Code's own it says more.
type events struct {
	answer taskrun.Tail
	ended  bool // a result has come
}

type event struct {
	Type, Subtype string
	Message       struct{ Content json.RawMessage }
	Result        *string
	Errors        []string
	// of an api_retry
	Attempt int
	Of      int     `json:"max_retries"`
	DelayMS float64 `json:"retry_delay_ms"`
	Status  int     `json:"error_status"`
	Error   any
}

// read is the JSON object that l is.
func read(l []byte) (v event, err error) {
	err = json.Unmarshal(l, &v)
	if errors.As(err, new(*json.UnmarshalTypeError)) { // another release may have a field in another form. The others are read
		err = nil
	}
	return v, err
}

var (
	object = []byte(`{"`)                                      // how one begins
	kinds  = []string{"assistant", "user", "result", "system"} // those that line reads
)

// second is where the last event of l begins if something else stands before it, and 0 if it doesn't. An error of the vendor's, which may stand
// behind words, is an object with a type too.
func second(l []byte) int {
	for i := 1; ; i++ {
		next := bytes.Index(l[i:], object)
		if next < 0 {
			return 0
		}
		i += next
		if v, err := read(l[i:]); err == nil && slices.Contains(kinds, v.Type) {
			return i
		}
	}
}

// line takes one line, and returns what a person who watches gets to read of it.
func (e *events) line(l []byte) string {
	v, err := read(l)
	if err != nil {
		if i := second(l); i > 0 { // the write before it was cut short, as it is in a full home, so there was no new line
			return e.line(l[:i]) + e.line(l[i:])
		}
		if bytes.HasPrefix(l, object) { // the start of an event: Claude Code was killed while it wrote that, or its home was full
			return ""
		}
	}
	if err != nil || v.Type == "" { // it is no event, so Claude Code has said it in another way
		e.say(string(l))
		return shown(string(l))
	}
	switch v.Type {
	case "assistant", "user":
		var parts []part
		json.Unmarshal(v.Message.Content, &parts) // a prompt is a string and has none
		s := ""
		for _, p := range parts {
			s += p.lines()
		}
		return s
	case "result":
		text := strings.Join(append([]string{v.Subtype}, v.Errors...), "\n")
		if v.Result != nil {
			text = *v.Result
		}
		if e.ended { // it went on after the one before, with what it had running in the background
			text = "\n" + text
		}
		if !strings.HasSuffix(text, "\n") {
			text += "\n"
		}
		e.ended = true
		e.say(text)
	case "system":
		if v.Subtype == "api_retry" {
			why := strings.TrimPrefix(fmt.Sprint(v.Status, " ", v.Error), "0 ")
			return fmt.Sprintf("(its request to the model failed: %s. Try %d of %d comes in %.0f s)\n", why, v.Attempt, v.Of, v.DelayMS/1000)
		}
	}
	return ""
}

func (e *events) say(s string) { e.answer.Put(e.answer.End(), s) }

// part is a part of a message: words of the agent's, a tool that it uses, or what that gave.
type part struct {
	Type, Text, Name string
	Input, Content   json.RawMessage
}

// lines is p as lines to read. What the agent thinks, and a picture, have none.
func (p part) lines() string {
	switch p.Type {
	case "text":
		if p.Text != "" {
			return strings.TrimSuffix(p.Text, "\n") + "\n"
		}
	case "tool_use":
		var in struct {
			Command string
			File    string `json:"file_path"`
		}
		json.Unmarshal(p.Input, &in)
		name := strings.ReplaceAll(strings.TrimPrefix(p.Name, "mcp__"), "__", " ")
		switch {
		case in.Command != "":
			return "$ " + few(in.Command)
		case in.File != "":
			return name + " " + few(in.File)
		}
		return name + " " + few(string(p.Input))
	case "tool_result":
		var text string
		if json.Unmarshal(p.Content, &text) != nil {
			var parts []part
			json.Unmarshal(p.Content, &parts)
			for _, c := range parts {
				text += c.Text
			}
		}
		if text = shown(text); text == "" {
			return ""
		}
		return "  " + strings.ReplaceAll(strings.TrimSuffix(few(text), "\n"), "\n", "\n  ") + "\n"
	}
	return ""
}

// few is s in whole lines: the first 4 and the last 7 if it has more than 12, and no more than 300 bytes of each.
func few(s string) string {
	l := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if n := len(l) - 11; n > 1 {
		l = slices.Concat(l[:4], []string{fmt.Sprintf("... (%d lines)", n)}, l[len(l)-7:])
	}
	for i := range l {
		if len(l[i]) > 300 {
			l[i] = strings.ToValidUTF8(l[i][:300], "") + "..."
		}
	}
	return strings.Join(l, "\n") + "\n"
}
