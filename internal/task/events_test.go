package task

import (
	"fmt"
	"strings"
	"testing"
)

// #1143: what a person who watches reads of Claude Code's events, and the answer: what its text form prints. The events are those of Claude
// Code 2.1.330 without the fields that nothing here reads, and the answers what its text form printed in the same runs.
func TestEvents(t *testing.T) {
	const (
		start = `{"type":"system","subtype":"init","cwd":"/workspace","tools":["Task","Bash"],"model":"claude-opus-5-5","permissionMode":"bypassPermissions","claude_code_version":"2.1.330"}`
		think = `{"type":"assistant","message":{"role":"assistant","content":[{"type":"thinking","thinking":"I wonder.","signature":"YQ=="}]},"parent_tool_use_id":null}`
	)
	says := func(s string) string {
		return fmt.Sprintf(`{"type":"assistant","message":{"role":"assistant","content":[{"type":"text","text":%q}]},"parent_tool_use_id":null}`, s)
	}
	uses := func(tool, in string) string {
		return fmt.Sprintf(`{"type":"assistant","message":{"role":"assistant","content":[{"type":"tool_use","id":"toolu_0_0","name":%q,"input":%s}]},"parent_tool_use_id":null}`, tool, in)
	}
	gives := func(s string) string {
		return fmt.Sprintf(`{"type":"user","message":{"role":"user","content":[{"tool_use_id":"toolu_0_0","type":"tool_result","content":%q,"is_error":false}]},"parent_tool_use_id":null,"tool_use_result":{"stdout":"x"}}`, s)
	}
	ends := func(s string) string {
		return fmt.Sprintf(`{"duration_api_ms":42,"stop_reason":"end_turn","total_cost_usd":0.00028,"is_error":false,"num_turns":2,"subtype":"success","result":%q,"type":"result"}`, s)
	}
	var many, few []string
	for i := 1; i <= 30; i++ {
		many = append(many, fmt.Sprint("line ", i))
		if i < 5 || i > 23 {
			few = append(few, fmt.Sprint("  line ", i))
		}
		if i == 5 {
			few = append(few, "  ... (19 lines)")
		}
	}
	for _, c := range []struct {
		name         string
		lines        []string
		want, answer string
	}{
		{"an answer alone", []string{`{"type":"system","subtype":"ui_invalidate","event":"ui.render"}`, start, says("One line."), ends("One line.")}, "One line.\n", "One line.\n"},
		{"it ends with a new line", []string{says("One line.\n"), ends("One line.\n")}, "One line.\n", "One line.\n"},
		{"it ends with two", []string{says("Two\nlines.\n\n"), ends("Two\nlines.\n\n")}, "Two\nlines.\n\n", "Two\nlines.\n\n"},
		{"words with colors", []string{`{"type":"assistant","message":{"role":"assistant","content":[{"type":"text","text":"\u001b[1mDone.\u001b[0m"}]}}`}, "Done.\n", ""},
		{"an empty answer", []string{says(""), ends("")}, "", "\n"},
		{"a thought", []string{`{"type":"system","subtype":"thinking_tokens","estimated_tokens":3}`, think, says("Thought."), ends("Thought.")}, "Thought.\n", "Thought.\n"},
		{"a command", []string{says("I look first."), uses("Bash", `{"command":"echo hi","description":"a command"}`), gives("hi"), says("Done: hi."), ends("Done: hi.")},
			"I look first.\n$ echo hi\n  hi\nDone: hi.\n", "Done: hi.\n"},
		{"a command that prints nothing", []string{uses("Bash", `{"command":"true"}`), gives("(Bash completed with no output)")}, "$ true\n  (Bash completed with no output)\n", ""},
		{"a command that fails", []string{uses("Bash", `{"command":"echo out; echo bad >&2; exit 3"}`), gives("Exit code 3\nout\nbad")},
			"$ echo out; echo bad >&2; exit 3\n  Exit code 3\n  out\n  bad\n", ""},
		{"a command of two lines", []string{uses("Bash", `{"command":"cat > a <<EOF\nx\nEOF\n"}`)}, "$ cat > a <<EOF\nx\nEOF\n", ""},
		{"a long output", []string{gives(strings.Join(many, "\n") + "\n")}, strings.Join(few, "\n") + "\n", ""},
		{"12 lines are not long", []string{gives(strings.Join(many[:12], "\n"))}, "  " + strings.Join(many[:12], "\n  ") + "\n", ""},
		{"13 are", []string{gives(strings.Join(many[:13], "\n"))}, "  line 1\n  line 2\n  line 3\n  line 4\n  ... (2 lines)\n  line 7\n  line 8\n  line 9\n  line 10\n  line 11\n  line 12\n  line 13\n", ""},
		{"a long line", []string{gives(strings.Repeat("x", 299) + "ßy")}, "  " + strings.Repeat("x", 299) + "...\n", ""},
		{"colors, and a bar that shows progress", []string{`{"type":"user","message":{"role":"user","content":[{"type":"tool_result","content":"\u001b[32mok\u001b[0m\n 1%\r 50%\r100%\r\ndone"}]}}`},
			"  ok\n  100%\n  done\n", ""},
		{"files", []string{uses("Read", `{"file_path":"/workspace/notes.txt"}`), gives("1\ta file\n2\tof two lines"),
			uses("Edit", `{"replace_all":false,"file_path":"/workspace/notes.txt","old_string":"two","new_string":"2"}`)},
			"Read /workspace/notes.txt\n  1\ta file\n  2\tof two lines\nEdit /workspace/notes.txt\n", ""},
		{"a tool of the box", []string{uses("mcp__agentbox__ask_status", `{"id":"pnd_1"}`),
			`{"type":"user","message":{"role":"user","content":[{"type":"tool_result","content":[{"type":"text","text":"still "},{"type":"image","source":{}},{"type":"text","text":"pending"}],"tool_use_id":"toolu_0_0"}]}}`},
			"agentbox ask_status {\"id\":\"pnd_1\"}\n  still pending\n", ""},
		{"a tool with an odd input", []string{uses("Bash", `{"command":7}`), uses("WebFetch", `{"url":"https://example.com/x"}`)}, "Bash {\"command\":7}\nWebFetch {\"url\":\"https://example.com/x\"}\n", ""},
		{"the model is busy", []string{`{"type":"system","subtype":"api_retry","attempt":2,"max_retries":10,"retry_delay_ms":1134.2,"error_status":529,"error":"overloaded"}`},
			"(its request to the model failed: 529 overloaded. Try 2 of 10 comes in 1 s)\n", ""},
		{"no answer from the model's server", []string{`{"type":"system","subtype":"api_retry","attempt":1,"max_retries":10,"retry_delay_ms":603,"error_status":null,"error":"unknown"}`},
			"(its request to the model failed: unknown. Try 1 of 10 comes in 1 s)\n", ""},
		{"the box refuses", []string{says("API Error: Request rejected (429) · agentbox KEYS_BUDGET: the day's limit is used up"),
			`{"is_error":true,"subtype":"success","result":"API Error: Request rejected (429) · agentbox KEYS_BUDGET: the day's limit is used up","type":"result"}`},
			"API Error: Request rejected (429) · agentbox KEYS_BUDGET: the day's limit is used up\n", "API Error: Request rejected (429) · agentbox KEYS_BUDGET: the day's limit is used up\n"},
		{"work in the background, and a second answer", []string{says("Started it."), ends("Started it."), `{"type":"system","subtype":"task_updated","patch":{"status":"completed"}}`,
			says("It is done."), ends("It is done.")}, "Started it.\nIt is done.\n", "Started it.\n\nIt is done.\n"},
		{"an end with no answer", []string{`{"type":"result","subtype":"error_during_execution","errors":["one","two"]}`}, "", "error_during_execution\none\ntwo\n"},
		{"lines that are no events", []string{"Error: bad settings", `{"oops":1}`, "null", says("Hi."), ends("Hi.")},
			"Error: bad settings\n{\"oops\":1}\nnull\nHi.\n", "Error: bad settings\n{\"oops\":1}\nnull\nHi.\n"},
		{"half an event", []string{ends("Hi."), `{"type":"assistant","message":{"role":"assistant","content":[{"type":"te`}, "", "Hi.\n"},
		{"half an event, and the next one on its line", []string{says("Hi.")[:60] + ends("Hi.")}, "", "Hi.\n"},
		{"... after two halves", []string{says("Hi.")[:60] + says("Ho.")[:70] + says("Hi."), ends("Hi.")}, "Hi.\n", "Hi.\n"},
		{"two events on a line", []string{says("Hi.") + ends("Hi.")}, "Hi.\n", "Hi.\n"},
		{"words, and an event on their line", []string{"warning: " + ends("Hi.")}, "warning: \n", "warning: Hi.\n"},
		{"words with an error's own JSON", []string{`API Error: 529 {"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`},
			"API Error: 529 {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"Overloaded\"}}\n",
			"API Error: 529 {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"Overloaded\"}}\n"},
		{"a field in another form", []string{`{"type":"result","subtype":"success","errors":{"n":0},"max_retries":"10","result":"Hi."}`}, "", "Hi.\n"},
		{"a picture", []string{uses("Read", `{"file_path":"/workspace/a.png"}`), `{"type":"user","message":{"role":"user","content":[{"type":"tool_result","content":[{"type":"image","source":{}}],"tool_use_id":"toolu_0_0"}]}}`},
			"Read /workspace/a.png\n", ""},
		{"what the person asked", []string{`{"type":"user","message":{"role":"user","content":"Look around."}}`}, "", ""},
	} {
		var e events
		got := ""
		for _, l := range c.lines {
			got += e.line([]byte(l + "\n"))
		}
		if _, answer := e.answer.From(0); got != c.want || answer != c.answer || e.answer.End() != int64(len(c.answer)) {
			t.Errorf("%s:\n%q\nanswer %q of %d bytes\nwant\n%q\nanswer %q", c.name, got, answer, e.answer.End(), c.want, c.answer)
		}
	}
}
