package keys

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// Requests shaped as the vendors document them (platform.claude.com/docs/en/api/messages, code.claude.com/docs/en/
// llm-gateway-protocol, OpenAI's Responses and Chat Completions references) pass; each refused shape gets its what,
// pointer and, where Claude Code's retry needs it, the vendor's wording.
func TestValidate(t *testing.T) {
	msgs := endpoints["/anthropic/v1/messages"]
	count := endpoints["/anthropic/v1/messages/count_tokens"]
	resp := endpoints["/openai/v1/responses"]
	chat := endpoints["/openai/v1/chat/completions"]
	cc := `{"model":"claude-opus-5-5","max_tokens":32000,"stream":true,"thinking":{"type":"adaptive"},"output_config":{"effort":"xhigh"},
		"metadata":{"user_id":"user_abc_session_1"},
		"system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1.330"},{"type":"text","text":"You are Claude Code.","cache_control":{"type":"ephemeral"}}],
		"tools":[{"name":"WebFetch","description":"fetch","input_schema":{"type":"object","properties":{"url":{"type":"string"}},"required":["url"]}},
		         {"name":"Bash","input_schema":{"type":"object"},"cache_control":{"type":"ephemeral","ttl":"1h"}}],
		"messages":[{"role":"user","content":[{"type":"text","text":"<system-reminder>x</system-reminder>"},{"type":"text","text":"fix it","cache_control":{"type":"ephemeral"}}]},
		  {"role":"assistant","content":[{"type":"thinking","thinking":"","signature":"sig"},{"type":"tool_use","id":"toolu_1","name":"WebFetch","input":{"url":"https://example.com"}}]},
		  {"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":[{"type":"text","text":"page"}]},
		    {"type":"image","source":{"type":"base64","media_type":"image/png","data":"iVBO"}},
		    {"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"JVBE"},"title":"a.pdf"}]},
		  {"role":"system","content":"a reminder"},
		  {"role":"system","content":[],"output_config":{"effort":"low"}}]}`
	for _, c := range []struct {
		name string
		ep   endpoint
		body string
	}{
		{"Claude Code turn", msgs, cc},
		{"count_tokens", count, `{"model":"claude-haiku-5-5","messages":[{"role":"user","content":"hi"}],"tools":[]}`},
		{"context editing", msgs, `{"model":"claude-sonnet-5-5","max_tokens":10,"messages":[],"context_management":{"edits":[{"type":"clear_tool_uses_20250919"}]}}`},
		{"Codex turn", resp, `{"model":"gpt-5.5","instructions":"be codex","input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"hi"}]},
			{"type":"reasoning","summary":[],"encrypted_content":"gAAA"},{"type":"function_call","call_id":"c1","name":"shell","arguments":"{\"command\":[\"ls\"]}"},
			{"type":"function_call_output","call_id":"c1","output":"a.go"},{"type":"custom_tool_call","call_id":"c2","name":"apply_patch","input":"*** Begin Patch"},
			{"type":"custom_tool_call_output","call_id":"c2","output":"ok"},{"role":"user","content":"easy message"}],
			"tools":[{"type":"function","name":"shell","description":"run","strict":false,"parameters":{"type":"object","properties":{"url":{}}}},
			{"type":"custom","name":"apply_patch","format":{"type":"grammar","syntax":"lark","definition":"start: x"}}],
			"tool_choice":"auto","parallel_tool_calls":false,"reasoning":{"effort":"medium","summary":"auto"},"store":false,"stream":true,
			"include":["reasoning.encrypted_content"],"prompt_cache_key":"019a","text":{"verbosity":"low"}}`},
		{"data: image in a chat request", chat, `{"model":"gpt-5.4-mini","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,iVBO"}}]},
			{"role":"assistant","content":null,"tool_calls":[{"id":"t","type":"function","function":{"name":"f","arguments":"{\"url\":\"http://x\"}"}}]},
			{"role":"tool","tool_call_id":"t","content":"r"}],"tools":[{"type":"function","function":{"name":"f","parameters":{"type":"object"}}}],"n":1}`},
		{"Codex 0.171 (responses lite): its tools in an additional_tools item, by namespace; client_metadata; reasoning context", resp,
			`{"model":"gpt-6.2-sol","stream":true,"store":false,"tool_choice":"auto","parallel_tool_calls":true,"prompt_cache_key":"019a",
			"reasoning":{"effort":"low","context":"all_turns"},"text":{"verbosity":"low"},"include":["reasoning.encrypted_content"],
			"client_metadata":{"turn_id":"t1","x-codex-turn-metadata":"{\"session_id\":\"s\"}"},
			"input":[{"type":"additional_tools","id":"at_1","role":"developer","tools":[{"type":"namespace","name":"functions","description":"d",
			"tools":[{"type":"custom","name":"exec","description":"x","format":{"type":"grammar","syntax":"lark","definition":"start: x"}},
			{"type":"function","name":"wait","strict":false,"parameters":{"type":"object","properties":{"url":{"type":"string"}}}}]}]},
			{"type":"message","id":"msg_1","role":"developer","content":[{"type":"input_text","text":"You are Codex"}]},
			{"type":"function_call","call_id":"c1","name":"wait","namespace":"functions","arguments":"{}"}]}`},
		{"responses input_file with file_data", resp, `{"model":"gpt-5.5","input":[{"role":"user","content":[{"type":"input_file","file_data":"data:application/pdf;base64,JVBE","filename":"a.pdf"},
			{"type":"input_image","image_url":"data:image/png;base64,iVBO"}]}]}`},
		// #364: what Codex 0.171 sends back from a reasoning model's turn. A reasoning item that came without content
		// (or encrypted content) goes back with null there; models from gpt-5.3-codex on give assistant messages a
		// phase, which Codex keeps; and multi-agent v2 mail (a sub-agent's task, its final answer) is an agent_message.
		{"Codex 0.171 replays reasoning items that came without content or encrypted content", resp, `{"model":"gpt-6.2-sol","stream":true,"store":false,
			"reasoning":{"effort":"low","context":"all_turns"},"include":["reasoning.encrypted_content"],"input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"hi"}]},
			{"type":"reasoning","id":"rs_1","summary":[{"type":"summary_text","text":"Run it."}],"content":null,"encrypted_content":"gAAA"},
			{"type":"custom_tool_call","id":"ctc_1","call_id":"c1","name":"exec","namespace":"functions","input":"text(\"hi\")","status":"completed"},
			{"type":"custom_tool_call_output","call_id":"c1","output":"hi"},{"type":"reasoning","summary":[],"content":null,"encrypted_content":null}]}`},
		{"Codex 0.171 replays phased assistant messages", resp, `{"model":"gpt-6.2-sol","input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"hi"}]},
			{"type":"message","id":"msg_1","role":"assistant","status":"completed","content":[{"type":"output_text","text":"Running it.","annotations":[]}],"phase":"commentary"},
			{"type":"message","role":"assistant","content":[{"type":"output_text","text":"So far."}],"phase":"partial_answer"},
			{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Done."}],"phase":"final_answer"}]}`},
		{"Codex multi-agent v2 mail: a sub-agent's task, plain and encrypted, and its final answer to the parent", resp, `{"model":"gpt-6.2-sol","input":[
			{"type":"agent_message","author":"/root","recipient":"/root/worker","content":[{"type":"input_text","text":"Message Type: NEW_TASK\nTask name: /root/worker\nSender: /root\nPayload:\nsay hi"}]},
			{"type":"agent_message","id":"am_1","author":"/root","recipient":"/root/worker","content":[{"type":"input_text","text":"Message Type: NEW_TASK\nTask name: /root/worker\nSender: /root\nPayload:\n"},
			{"type":"encrypted_content","encrypted_content":"gAAA"}]},
			{"type":"agent_message","author":"/root/worker","recipient":"/root","content":[{"type":"input_text","text":"Message Type: FINAL_ANSWER\nTask name: /root\nSender: /root/worker\nPayload:\nhi"}]}]}`},
		{"reasoning effort max", resp, `{"model":"gpt-6.2-sol","input":"hi","reasoning":{"effort":"max"}}`},
		{"chat reasoning_effort max", chat, `{"model":"gpt-5.5","messages":[{"role":"user","content":"hi"}],"reasoning_effort":"max"}`},
		// #364: Chat Completions names the tool it forces inside function, custom or allowed_tools (LangChain's
		// with_structured_output sends the first); /v1/responses names it flat
		{"chat forces a function", chat, `{"model":"gpt-5.5","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"f","parameters":{"type":"object"}}}],
			"tool_choice":{"type":"function","function":{"name":"f"}}}`},
		{"chat allows some tools", chat, `{"model":"gpt-5.5","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"f"}}],
			"tool_choice":{"type":"allowed_tools","allowed_tools":{"mode":"required","tools":[{"type":"function","function":{"name":"f"}}]}}}`},
		{"chat forces a custom tool", chat, `{"model":"gpt-5.5","messages":[{"role":"user","content":"hi"}],"tool_choice":{"type":"custom","custom":{"name":"g"}}}`},
		{"chat tool_choice none", chat, `{"model":"gpt-5.5","messages":[{"role":"user","content":"hi"}],"tool_choice":"none"}`},
		{"responses forces a function by name", resp, `{"model":"gpt-5.5","input":"hi","tools":[{"type":"function","name":"f"}],"tool_choice":{"type":"function","name":"f"}}`},
	} {
		if _, r := validate(c.ep, []byte(c.body), nil); r != nil {
			t.Errorf("%s: refused: %+v", c.name, *r)
		}
	}
	for _, c := range []struct {
		name, body         string
		ep                 endpoint
		what, ptr, wording string
	}{
		{"URL image", `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":[{"type":"image","source":{"type":"url","url":"https://x/a.png"}}]}]}`,
			msgs, "url_field", "/messages/0/content/0/source/url", ""},
		{"URL PDF", `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":[{"type":"document","source":{"type":"url","url":"https://x/a.pdf"}}]}]}`,
			msgs, "url_field", "/messages/0/content/0/source/url", ""},
		{"a file source", `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":[{"type":"document","source":{"type":"file","file_id":"file_1"}}]}]}`,
			msgs, "url_field", "/messages/0/content/0/source/file_id", ""},
		{"a content source", `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":[{"type":"document","source":{"type":"content","content":"x"}}]}]}`,
			msgs, "source_type", "/messages/0/content/0/source/type", ""},
		{"mcp_servers", `{"model":"claude-opus-5-5","max_tokens":1,"messages":[],"mcp_servers":[{"type":"url","url":"https://mcp.example","name":"m"}]}`,
			msgs, "field", "/mcp_servers", ""},
		{"container", `{"model":"claude-opus-5-5","max_tokens":1,"messages":[],"container":"c1"}`, msgs, "field", "/container", ""},
		{"http image_url", `{"model":"gpt-5.4-mini","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"http://x/a.png"}}]}]}`,
			chat, "url_field", "/messages/0/content/0/image_url/url", ""},
		{"responses image by URL", `{"model":"gpt-5.5","input":[{"role":"user","content":[{"type":"input_image","image_url":"https://x/a.png"}]}]}`,
			resp, "url_field", "/input/0/content/0/image_url", ""},
		{"previous_response_id", `{"model":"gpt-5.5","input":"hi","previous_response_id":"resp_1"}`, resp, "field", "/previous_response_id", ""},
		{"background", `{"model":"gpt-5.5","input":"hi","background":true}`, resp, "field", "/background", ""},
		{"web_search with no policy", `{"model":"claude-opus-5-5","max_tokens":1,"messages":[],"tools":[{"type":"web_search_20260209","name":"web_search"}]}`,
			msgs, "server_tool", "/tools/0/type", ""},
		{"an Anthropic-defined client tool", `{"model":"claude-opus-5-5","max_tokens":1,"messages":[],"tools":[{"type":"bash_20250124","name":"bash"}]}`,
			msgs, "tool_type", "/tools/0/type", "tools.0.type: Input tag 'bash_20250124' found using 'type' does not match any of the expected tags"},
		{"openai web_search", `{"model":"gpt-5.5","input":"hi","tools":[{"type":"web_search"}]}`, resp, "server_tool", "/tools/0/type", ""},
		{"web_search in a Codex namespace", `{"model":"gpt-5.5","input":[{"type":"additional_tools","role":"developer","tools":[{"type":"namespace","name":"n","tools":[{"type":"web_search"}]}]}]}`,
			resp, "server_tool", "/input/0/tools/0/tools/0/type", ""},
		{"an image URL in a Codex tool output", `{"model":"gpt-5.5","input":[{"type":"function_call_output","call_id":"c","output":[{"type":"input_image","image_url":"https://x/a.png"}]}]}`,
			resp, "url_field", "/input/0/output/0/image_url", ""},
		{"a server tool result block", `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":[{"type":"web_search_tool_result","tool_use_id":"s","content":[]}]}]}`,
			msgs, "block_type", "/messages/0/content/0/type", "messages.0.content.0.type: Input tag 'web_search_tool_result' found using 'type' does not match any of the expected tags"},
		{"an item reference", `{"model":"gpt-5.5","input":[{"type":"item_reference","id":"msg_1"}]}`, resp, "block_type", "/input/0/type", ""},
		{"model", `{"model":"claude-2","max_tokens":1,"messages":[]}`, msgs, "model", "/model", ""},
		{"max_tokens", `{"model":"claude-haiku-4-5","max_tokens":64001,"messages":[]}`, msgs, "max_tokens", "/max_tokens", ""},
		{"an unknown field", `{"model":"claude-opus-5-5","max_tokens":1,"messages":[],"safeguards":{"x":1}}`, msgs, "field", "/safeguards",
			"safeguards: Extra inputs are not permitted"},
		{"an unknown nested field", `{"model":"claude-opus-5-5","max_tokens":1,"messages":[],"output_config":{"effort":"high","speed":"fast"}}`, msgs, "field",
			"/output_config/speed", "output_config.speed: Extra inputs are not permitted"},
		{"a repeated key", `{"model":"claude-opus-5-5","model":"x","max_tokens":1,"messages":[]}`, msgs, "field", "/", ""},
		{"n above 1", `{"model":"gpt-5.4-mini","messages":[],"n":4}`, chat, "field", "/n", "n: only 1 is allowed"},
		{"a phase outside the vocabulary", `{"model":"gpt-5.5","input":[{"type":"message","role":"assistant","content":[],"phase":"draft"}]}`, resp, "field",
			"/input/0/phase", "input.0.phase: Input should be commentary, partial_answer, final_answer"},
		{"reasoning content that is no list", `{"model":"gpt-5.5","input":[{"type":"reasoning","summary":[],"content":"x"}]}`, resp, "field", "/input/0/content",
			"input.0.content: Input should be a valid list"},
		{"an agent_message part outside its two types", `{"model":"gpt-5.5","input":[{"type":"agent_message","author":"/root","recipient":"/root/w",
			"content":[{"type":"input_image","image_url":"data:image/png;base64,iVBO"}]}]}`, resp, "block_type", "/input/0/content/0/type", ""},
		{"a URL in an agent_message", `{"model":"gpt-5.5","input":[{"type":"agent_message","author":"/root","recipient":"/root/w",
			"content":[{"type":"input_text","text":"x","url":"https://x.example"}]}]}`, resp, "url_field", "/input/0/content/0/url", ""},
		{"an agent_message key outside its schema", `{"model":"gpt-5.5","input":[{"type":"agent_message","author":"/root","recipient":"/root/w","content":[],
			"internal_chat_message_metadata_passthrough":{}}]}`, resp, "field", "/input/0/internal_chat_message_metadata_passthrough",
			"input.0.internal_chat_message_metadata_passthrough: Extra inputs are not permitted"},
		{"Codex's ultra, which it resolves before it sends", `{"model":"gpt-6.2-sol","input":"hi","reasoning":{"effort":"ultra"}}`, resp, "field", "/reasoning/effort", ""},
		// #295: remote compaction's trigger, and the vendor's encrypted summary it would replay; tasks' Codex compacts locally
		{"a remote compaction trigger", `{"model":"gpt-6.2-sol","input":[{"role":"user","content":"hi"},{"type":"compaction_trigger"}]}`, resp, "block_type", "/input/1/type", ""},
		{"a remote compaction summary", `{"model":"gpt-6.2-sol","input":[{"type":"compaction","encrypted_content":"gAAA"}]}`, resp, "block_type", "/input/0/type", ""},
		{"a chat tool_choice in the Responses shape", `{"model":"gpt-5.5","messages":[],"tool_choice":{"type":"function","name":"f"}}`, chat, "field",
			"/tool_choice/name", "tool_choice.name: Extra inputs are not permitted"},
		{"a chat tool_choice key outside its schema", `{"model":"gpt-5.5","messages":[],"tool_choice":{"type":"function","function":{"name":"f","arguments":"{}"}}}`, chat, "field",
			"/tool_choice/function/arguments", "tool_choice.function.arguments: Extra inputs are not permitted"},
		{"a Responses tool_choice in the chat shape", `{"model":"gpt-5.5","input":"hi","tool_choice":{"type":"function","function":{"name":"f"}}}`, resp, "field",
			"/tool_choice/function", "tool_choice.function: Extra inputs are not permitted"},
		{"a caller key outside its schema", `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"t","name":"f","input":{},
			"caller":{"type":"direct","via":"x"}}]}]}`, msgs, "field", "/messages/0/content/0/caller/via", "messages.0.content.0.caller.via: Extra inputs are not permitted"},
	} {
		_, r := validate(c.ep, []byte(c.body), nil)
		if r == nil {
			t.Errorf("%s: passed", c.name)
			continue
		}
		if r.what != c.what || r.ptr != c.ptr || (c.wording != "" && r.wording != c.wording) {
			t.Errorf("%s: %+v, want what %s ptr %s wording %q", c.name, *r, c.what, c.ptr, c.wording)
		}
	}
	// a server tool the policy allows passes, and is reported for its taint
	c, r := validate(msgs, []byte(`{"model":"claude-opus-5-5","max_tokens":1,"messages":[],"tools":[{"type":"web_search_20260209","name":"web_search","max_uses":3}]}`),
		func(f string) bool { return f == "web_search" })
	if r != nil || len(c.server) != 1 || c.server[0] != "web_search" {
		t.Errorf("allowed web_search: %v %+v", c.server, r)
	}
	// #332: the next turn replays the server tool's own blocks and citations, with their vendor-made URLs. They pass when
	// the policy names the family, and are refused when it does not; a url key outside them is refused either way.
	ws := func(f string) bool { return f == "web_search" }
	turn2 := `{"model":"claude-opus-5-5","max_tokens":1,"tools":[{"type":"web_search_20260209","name":"web_search"}],"messages":[
		{"role":"user","content":"news?"},
		{"role":"assistant","content":[{"type":"server_tool_use","id":"srvtoolu_1","name":"web_search","input":{"query":"news"}},
			{"type":"web_search_tool_result","tool_use_id":"srvtoolu_1","content":[{"type":"web_search_result","url":"https://example.com/a",
				"title":"A","encrypted_content":"e","page_age":"1 day"}]},
			{"type":"text","text":"A happened.","citations":[{"type":"web_search_result_location","url":"https://example.com/a",
				"title":"A","encrypted_index":"i","cited_text":"A"}]}]},
		{"role":"user","content":"more?"}]}`
	oa2 := `{"model":"gpt-5.5","tools":[{"type":"web_search"}],"input":[{"role":"user","content":"news?"},
		{"type":"web_search_call","id":"ws_1","status":"completed","action":{"type":"search","query":"news","sources":[{"type":"url","url":"https://example.com/a"}]}},
		{"type":"message","role":"assistant","content":[{"type":"output_text","text":"A happened.","annotations":[{"type":"url_citation",
			"url":"https://example.com/a","title":"A","start_index":0,"end_index":1}]}]},
		{"role":"user","content":"more?"}]}`
	for name, c := range map[string]struct {
		ep   endpoint
		body string
	}{"anthropic": {msgs, turn2}, "openai": {resp, oa2}} {
		if ck, r := validate(c.ep, []byte(c.body), ws); r != nil || !slices.Equal(ck.server, []string{"web_search"}) {
			t.Errorf("%s turn 2, web_search allowed: %+v %v", name, r, ck.server)
		}
		if _, r := validate(c.ep, []byte(c.body), nil); r == nil {
			t.Errorf("%s turn 2, no policy: passed", name)
		}
		if _, r := validate(c.ep, []byte(c.body), func(f string) bool { return f == "web_fetch" }); r == nil {
			t.Errorf("%s turn 2, only web_fetch allowed: passed", name)
		}
	}
	for name, b := range map[string]string{
		"a url beside the result blocks":                         strings.Replace(turn2, `"text":"A happened."`, `"text":"A happened.","url":"https://x.example"`, 1),
		"a server_tool_use of a family the policy does not name": strings.Replace(turn2, `"name":"web_search","input"`, `"name":"web_fetch","input"`, 1),
		"an extra key in a result block":                         strings.Replace(turn2, `"tool_use_id":"srvtoolu_1","content"`, `"tool_use_id":"srvtoolu_1","mcp_servers":[],"content"`, 1),
	} {
		if _, r := validate(msgs, []byte(b), ws); r == nil {
			t.Errorf("%s: passed", name)
		}
	}
	// #364: from web_search_20260209 on, the vendor runs the search from code execution it provisions itself (dynamic
	// filtering, the default). Turn 2 sends back that code execution's blocks with the search's, and each search
	// block names its caller, as every tool-use block does, a client tool_use's included. They pass when the policy
	// names the web tool; code execution itself still needs the policy to name it.
	df := `{"model":"claude-opus-5-5","max_tokens":1,"tools":[{"type":"web_search_20260209","name":"web_search"},{"name":"f","input_schema":{"type":"object"}}],"messages":[
		{"role":"user","content":"news?"},
		{"role":"assistant","content":[{"type":"server_tool_use","id":"srvtoolu_1","name":"code_execution","input":{"code":"r = await web_search({'query': 'news'})"},"caller":{"type":"direct"}},
			{"type":"server_tool_use","id":"srvtoolu_2","name":"web_search","input":{"query":"news"},"caller":{"type":"code_execution_20260120","tool_id":"srvtoolu_1"}},
			{"type":"web_search_tool_result","tool_use_id":"srvtoolu_2","caller":{"type":"code_execution_20260120","tool_id":"srvtoolu_1"},
				"content":[{"type":"web_search_result","url":"https://example.com/a","title":"A","encrypted_content":"e"}]},
			{"type":"code_execution_tool_result","tool_use_id":"srvtoolu_1","content":{"type":"code_execution_result","stdout":"A","stderr":"","return_code":0,"content":[]}},
			{"type":"text","text":"A happened."},
			{"type":"tool_use","id":"toolu_1","name":"f","input":{},"caller":{"type":"direct"}}]},
		{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":"ok"}]}]}`
	if ck, r := validate(msgs, []byte(df), ws); r != nil || !slices.Equal(ck.server, []string{"web_search"}) {
		t.Errorf("dynamic filtering's turn 2, web_search allowed: %+v %v", r, ck.server)
	}
	if _, r := validate(msgs, []byte(df), func(f string) bool { return f == "web_search" || f == "code_execution" }); r != nil {
		t.Errorf("dynamic filtering's turn 2, web_search and code_execution allowed: %+v", r)
	}
	wf := `{"model":"claude-opus-5-5","max_tokens":1,"tools":[{"type":"web_fetch_20260209","name":"web_fetch"}],"messages":[{"role":"user","content":"read it"},
		{"role":"assistant","content":[{"type":"server_tool_use","id":"srvtoolu_1","name":"code_execution","input":{"code":"r = await web_fetch({'url': 'https://example.com/a'})"}},
			{"type":"server_tool_use","id":"srvtoolu_2","name":"web_fetch","input":{"url":"https://example.com/a"},"caller":{"type":"code_execution_20260120","tool_id":"srvtoolu_1"}},
			{"type":"web_fetch_tool_result","tool_use_id":"srvtoolu_2","caller":{"type":"code_execution_20260120","tool_id":"srvtoolu_1"},
				"content":{"type":"web_fetch_result","url":"https://example.com/a","content":{"type":"document","source":{"type":"text","media_type":"text/plain","data":"A"}}}},
			{"type":"code_execution_tool_result","tool_use_id":"srvtoolu_1","content":{"type":"code_execution_result","stdout":"A","stderr":"","return_code":0,"content":[]}}]}]}`
	if _, r := validate(msgs, []byte(wf), func(f string) bool { return f == "web_fetch" }); r != nil {
		t.Errorf("web_fetch's dynamic filtering, web_fetch allowed: %+v", r)
	}
	if _, r := validate(msgs, []byte(df), nil); r == nil {
		t.Error("dynamic filtering's turn 2, no policy: passed")
	}
	if _, r := validate(msgs, []byte(`{"model":"claude-opus-5-5","max_tokens":1,"messages":[],"tools":[{"type":"code_execution_20260120","name":"code_execution"}]}`),
		ws); r == nil || r.what != "server_tool" {
		t.Errorf("a code execution tool, only web_search allowed: %+v", r)
	}
	// #414: from code_execution_20250825 on, code execution runs its own bash and text editor, whose blocks carry their
	// names. A later turn sends them back, with the files a command left (file_id); they pass as code execution's own
	// blocks do: when the policy names code execution, or a web tool whose filtering ran them.
	ce := `{"model":"claude-opus-5-5","max_tokens":1,"tools":[{"type":"web_search_20260209","name":"web_search"},{"type":"code_execution_20260120","name":"code_execution"}],"messages":[
		{"role":"user","content":"count the lines"},
		{"role":"assistant","content":[{"type":"server_tool_use","id":"srvtoolu_1","name":"bash_code_execution","input":{"command":"wc -l data.csv > $OUTPUT_DIR/n"}},
			{"type":"bash_code_execution_tool_result","tool_use_id":"srvtoolu_1","content":{"type":"bash_code_execution_result","stdout":"","stderr":"","return_code":0,
				"content":[{"type":"bash_code_execution_output","file_id":"file_1"}]}},
			{"type":"server_tool_use","id":"srvtoolu_2","name":"text_editor_code_execution","input":{"command":"view","path":"data.csv"}},
			{"type":"text_editor_code_execution_tool_result","tool_use_id":"srvtoolu_2","content":{"type":"text_editor_code_execution_view_result","file_type":"text",
				"content":"a\nb\nc","num_lines":3,"start_line":1,"total_lines":3}},
			{"type":"text","text":"3 lines."}]},
		{"role":"user","content":"thanks"}]}`
	if ck, r := validate(msgs, []byte(ce), func(f string) bool { return f == "web_search" || f == "code_execution" }); r != nil ||
		!slices.Equal(ck.server, []string{"web_search", "code_execution"}) {
		t.Errorf("code execution's turn 2, web_search and code_execution allowed: %+v %v", r, ck.server)
	}
	later := strings.Replace(ce, `"tools":[{"type":"web_search_20260209","name":"web_search"},{"type":"code_execution_20260120","name":"code_execution"}],`, "", 1)
	for name, allowed := range map[string]func(string) bool{"code_execution": func(f string) bool { return f == "code_execution" }, "web_search": ws,
		"web_fetch": func(f string) bool { return f == "web_fetch" }} {
		if _, r := validate(msgs, []byte(later), allowed); r != nil {
			t.Errorf("code execution's blocks, without the tools, %s allowed: %+v", name, r)
		}
	}
	if _, r := validate(msgs, []byte(later), func(f string) bool { return f == "file_search" }); r == nil {
		t.Error("code execution's blocks, only file_search allowed: passed")
	}
	if _, r := validate(msgs, []byte(strings.Replace(later, `{"type":"bash_code_execution_output","file_id":"file_1"}`, "", 1)), nil); r == nil ||
		r.what != "block_type" || r.ptr != "/messages/1/content/0/type" {
		t.Errorf("code execution's blocks, no policy: %+v", r)
	}
	// OpenAI's store goes out false, whatever the request said
	for _, b := range []string{`{"model":"gpt-5.5","input":"hi","store":true}`, `{"model":"gpt-5.5","input":"hi"}`} {
		c, r := validate(resp, []byte(b), nil)
		var out map[string]any
		if r != nil || json.Unmarshal(c.body, &out) != nil || out["store"] != false {
			t.Errorf("%s: forwarded %s (%+v)", b, c.body, r)
		}
	}
	// #364: and nothing else changes. A Structured Outputs schema's key order is the order the model writes the
	// fields in, so a body encoded again from its tree, keys sorted, made it answer before it reasoned.
	for _, c := range []struct {
		ep      endpoint
		in, out string
	}{
		{resp, `{"model":"gpt-5.5","input":"hi","text":{"format":{"type":"json_schema","name":"r","strict":true,"schema":{"type":"object",
			"properties":{"reasoning":{"type":"string"},"answer":{"type":"string"}},"required":["reasoning","answer"]}}},"temperature":1.0E0}`,
			`{"model":"gpt-5.5","input":"hi","text":{"format":{"type":"json_schema","name":"r","strict":true,"schema":{"type":"object",
			"properties":{"reasoning":{"type":"string"},"answer":{"type":"string"}},"required":["reasoning","answer"]}}},"temperature":1.0E0,"store":false}`},
		{resp, `{"model":"gpt-5.5","store":true,"input":"hi"}`, `{"model":"gpt-5.5","store":false,"input":"hi"}`},
		{resp, `{ "model" : "gpt-5.5" , "input":"hi" } `, `{ "model" : "gpt-5.5" , "input":"hi","store":false } `},
		{chat, `{"stream":true,"model":"gpt-5.5","messages":[{"role":"user","content":"hi"}],"response_format":{"type":"json_schema","json_schema":{"name":"r",
			"schema":{"properties":{"z":{},"a":{}}}}},"stream_options":{"include_obfuscation":false},"store":false}`,
			`{"stream":true,"model":"gpt-5.5","messages":[{"role":"user","content":"hi"}],"response_format":{"type":"json_schema","json_schema":{"name":"r",
			"schema":{"properties":{"z":{},"a":{}}}}},"stream_options":{"include_obfuscation":false,"include_usage":true},"store":false}`},
		{chat, `{"model":"gpt-5.5","stream":true,"messages":[]}`, `{"model":"gpt-5.5","stream":true,"messages":[],"store":false,"stream_options":{"include_usage":true}}`},
	} {
		if ck, r := validate(c.ep, []byte(c.in), nil); r != nil || string(ck.body) != c.out {
			t.Errorf("%s: forwarded %s (%+v)", c.in, ck.body, r)
		}
	}
	// the local LLM's route drops tools and tool_choice, and names them (#287): no request schema reaches llama-server's
	// json-schema-to-grammar
	if out, _, dropped, r := (&Local{MaxTokens: LocalMaxTokens}).rebuild([]byte(`{"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"f"}}],
		"tool_choice":{"type":"function","function":{"name":"f"}}}`)); r != nil || strings.Contains(string(out), "tool") || strings.Join(dropped, ",") != "tool_choice,tools" {
		t.Errorf("local, tools: %s %v %+v", out, dropped, r)
	}
	// Anthropic's bytes go out as sent: preserved thinking and the attribution block need the request as Claude Code built it
	if c, _ := validate(msgs, []byte(cc), nil); string(c.body) != cc {
		t.Error("an Anthropic body was re-encoded")
	}
	if c, _ := validate(msgs, []byte(cc), nil); c.maxOut != 32000 || !c.stream || c.model != "claude-opus-5-5" {
		t.Errorf("checked %+v", c)
	}
}

// #392: a server tool passes only when keys can bill what the vendor charges for it, even when the policy names its
// family. Code execution bills its run time, which no reply reports, but costs nothing in a request that also has a
// web search or web fetch tool of version 20260209 or later. OpenAI's code interpreter bills its containers by the
// minute; image generation and the advisor bill another model's tokens. A file search bills per call, which the reply
// lists: its reservation holds 10 calls, or max_tool_calls.
func TestServerToolBilling(t *testing.T) {
	msgs, resp := endpoints["/anthropic/v1/messages"], endpoints["/openai/v1/responses"]
	all := func(string) bool { return true }
	claude := func(tools string) string {
		return `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":"hi"}],"tools":[` + tools + `]}`
	}
	const exec = `{"type":"code_execution_20260120","name":"code_execution"}`
	for _, c := range []struct {
		name      string
		ep        endpoint
		body, ptr string
	}{
		{"code execution alone", msgs, claude(exec), "/tools/0/type"},
		{"code execution beside a web search of 20250305", msgs, claude(exec + `,{"type":"web_search_20250305","name":"web_search"}`), "/tools/0/type"},
		{"code execution beside a web fetch of 20250910", msgs, claude(`{"type":"web_fetch_20250910","name":"web_fetch"},` + exec), "/tools/1/type"},
		{"OpenAI's code interpreter", resp, `{"model":"gpt-6.2-sol","input":"hi","tools":[{"type":"code_interpreter","container":{"type":"auto"}}]}`, "/tools/0/type"},
		{"image generation", resp, `{"model":"gpt-6.2-sol","input":"hi","tools":[{"type":"image_generation"}]}`, "/tools/0/type"},
		{"the advisor", msgs, claude(`{"type":"advisor_20260301","name":"advisor","model":"claude-opus-5-5"}`), "/tools/0/type"},
	} {
		if _, r := validate(c.ep, []byte(c.body), all); r == nil || r.what != "server_tool" || r.ptr != c.ptr {
			t.Errorf("%s, the policy naming every family: %+v, want server_tool at %s", c.name, r, c.ptr)
		}
	}
	for _, c := range []struct {
		name         string
		ep           endpoint
		body         string
		server       []string
		fileSearches int64
	}{
		{"code execution beside a web search of 20260209", msgs, claude(exec + `,{"type":"web_search_20260209","name":"web_search"}`),
			[]string{"code_execution", "web_search"}, 0},
		{"code execution beside a web fetch of 20260209", msgs, claude(`{"type":"web_fetch_20260209","name":"web_fetch"},{"type":"code_execution_20260521","name":"code_execution"}`),
			[]string{"web_fetch", "code_execution"}, 0},
		{"a file search", resp, `{"model":"gpt-6.2-sol","input":"hi","tools":[{"type":"file_search","vector_store_ids":["vs_1"],"max_num_results":50}]}`,
			[]string{"file_search"}, 10},
		{"a file search, max_tool_calls 3", resp, `{"model":"gpt-6.2-sol","input":"hi","max_tool_calls":3,"tools":[{"type":"file_search","vector_store_ids":["vs_1"]}]}`,
			[]string{"file_search"}, 3},
	} {
		if ck, r := validate(c.ep, []byte(c.body), all); r != nil || !slices.Equal(ck.server, c.server) || ck.fileSearches != c.fileSearches {
			t.Errorf("%s: %+v, families %v, %d file searches reserved", c.name, r, ck.server, ck.fileSearches)
		}
	}
}

func TestBetas(t *testing.T) {
	if r := checkBetas([]string{"claude-code-20250219,interleaved-thinking-2025-05-14", " context-1m-2025-08-07 "}, betas); r != nil {
		t.Errorf("allowed betas refused: %+v", *r)
	}
	r := checkBetas([]string{"claude-code-20250219", "mcp-client-2025-11-20"}, betas)
	if r == nil || r.what != "beta_header" || r.wording != "capability_rejected: beta_header:mcp-client-2025-11-20" {
		t.Errorf("mcp beta: %+v", r)
	}
	if r := checkBetas([]string{"oauth-2025-04-20"}, betas); r == nil || r.name != "oauth-2025-04-20" {
		t.Errorf("the OAuth beta (v1 is API keys only) passed: %+v", r)
	}
	if r := checkBetas([]string{"Bad Value\x1b[0m"}, betas); r == nil || r.wording != "" || r.name != "" {
		t.Errorf("a value outside the grammar was echoed: %+v", r)
	}
}

// FuzzValidate: no body panics the check, and nothing it passes holds a refused field or a URL-bearing key outside
// the client's own tool arguments and schemas and the replayed results of the server tools the policy names.
func FuzzValidate(f *testing.F) {
	f.Add(`{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":[{"type":"image","source":{"type":"base64","data":"x"}}]}]}`, 0)
	f.Add(`{"model":"gpt-5.5","input":[{"role":"user","content":[{"type":"input_image","image_url":"data:x"}]}],"tools":[{"type":"function","name":"f","parameters":{"url":1}}]}`, 2)
	f.Add(`{"model":"gpt-5.4-mini","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:,x"}}]}]}`, 3)
	// the next turn of an allowed web search replays the vendor's own result, URLs and all (#332)
	f.Add(`{"model":"claude-opus-5-5","max_tokens":1,"tools":[{"type":"web_search_20260209","name":"web_search"}],"messages":[{"role":"user","content":"q"},
		{"role":"assistant","content":[{"type":"server_tool_use","id":"srvtoolu_1","name":"web_search","input":{"query":"q"}},{"type":"web_search_tool_result",
		"tool_use_id":"srvtoolu_1","content":[{"type":"web_search_result","url":"https://example.com/a","title":"A","encrypted_content":"e"}]}]},{"role":"user","content":"more?"}]}`, 0)
	eps := []endpoint{endpoints["/anthropic/v1/messages"], endpoints["/anthropic/v1/messages/count_tokens"], endpoints["/openai/v1/responses"],
		endpoints["/openai/v1/chat/completions"]}
	all := func(string) bool { return true }
	local := &Local{MaxTokens: LocalMaxTokens}
	f.Fuzz(func(t *testing.T, body string, n int) {
		// the local LLM's rebuild (#287) on every input too: only its fields go out, max_tokens within the cap, no URL
		// key, and the tree it returns is the body it sends
		if out, tree, _, r := local.rebuild([]byte(body)); r == nil {
			v, err := decodeJSON(out)
			top, _ := v.(map[string]any)
			if err != nil || top == nil {
				t.Fatalf("local: sent bytes that don't decode: %v", err)
			}
			for k := range top {
				if !slices.Contains(localFields, k) || tree[k] == nil && top[k] != nil {
					t.Fatalf("local: sent %s", k)
				}
			}
			if m, err := top["max_tokens"].(json.Number).Int64(); err != nil || m < 0 || m > LocalMaxTokens {
				t.Fatalf("local: max_tokens %v", top["max_tokens"])
			}
			if r := urlScanAllowed(top, nil, all); r != nil {
				t.Fatalf("local: sent a URL key at %s", r.ptr)
			}
		}
		ep := eps[(n%len(eps)+len(eps))%len(eps)]
		c, r := validate(ep, []byte(body), all)
		if r != nil {
			return
		}
		v, err := decodeJSON(c.body)
		if err != nil {
			t.Fatalf("passed bytes that don't decode: %v", err)
		}
		top := v.(map[string]any)
		for _, k := range never {
			if _, ok := top[k]; ok {
				t.Fatalf("passed %s", k)
			}
		}
		if r := urlScanAllowed(top, nil, all); r != nil {
			t.Fatalf("passed a URL key at %s", r.ptr)
		}
		if ep.vendor == "openai" && top["store"] != false {
			t.Fatalf("store goes out %v", top["store"])
		}
		if strings.Contains(c.model, "\n") {
			t.Fatal("a model with a newline")
		}
	})
}
