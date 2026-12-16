package keys

import (
	"bytes"
	"encoding/json"
)

// usageOf reads what a reply says it used (§6.3 "Spend is reconciled from usage"), from a JSON reply or one SSE data
// line, for each vendor's shape. Anthropic counts input without the cache reads and writes; OpenAI's input includes
// its cached and written tokens, which come out into cacheRead and cacheWrite here.
type usageJSON struct {
	InputTokens         int64 `json:"input_tokens"`
	OutputTokens        int64 `json:"output_tokens"`
	CacheReadInput      int64 `json:"cache_read_input_tokens"`
	CacheCreationInput  int64 `json:"cache_creation_input_tokens"`
	CacheCreationDetail *struct {
		M5 int64 `json:"ephemeral_5m_input_tokens"`
		H1 int64 `json:"ephemeral_1h_input_tokens"`
	} `json:"cache_creation"`
	ServerToolUse *struct {
		WebSearches int64 `json:"web_search_requests"`
	} `json:"server_tool_use"`
	InputDetails *inputDetails `json:"input_tokens_details"`
	// Chat Completions
	PromptTokens     int64         `json:"prompt_tokens"`
	CompletionTokens int64         `json:"completion_tokens"`
	PromptDetails    *inputDetails `json:"prompt_tokens_details"`
}

// inputDetails is OpenAI's breakdown of the input: cache reads, and cache writes, which GPT-5.6 and later bill, with
// the Responses API's split by lifetime.
type inputDetails struct {
	Cached      int64 `json:"cached_tokens"`
	CacheWrite  int64 `json:"cache_write_tokens"`
	WriteDetail *struct {
		M30 int64 `json:"ttl_30m_tokens"`
		H12 int64 `json:"ttl_12h_tokens"`
	} `json:"cache_write_tokens_details"`
}

func (u usageJSON) usage(vendor string) usage {
	if vendor == "anthropic" {
		out := usage{in: u.InputTokens, out: u.OutputTokens, cacheRead: u.CacheReadInput, cacheWrite: u.CacheCreationInput, known: true}
		if d := u.CacheCreationDetail; d != nil {
			out.cacheWrite, out.cacheWriteLong = max(out.cacheWrite, d.M5+d.H1), d.H1
		}
		if s := u.ServerToolUse; s != nil {
			out.searches = s.WebSearches
		}
		return out
	}
	in, d := u.InputTokens, u.InputDetails
	out := usage{out: u.OutputTokens, known: true}
	if u.PromptTokens+u.CompletionTokens > 0 {
		in, d, out.out = u.PromptTokens, u.PromptDetails, u.CompletionTokens
	}
	if d != nil {
		out.cacheRead, out.cacheWrite = d.Cached, d.CacheWrite
		if w := d.WriteDetail; w != nil {
			out.cacheWrite, out.cacheWriteLong = max(out.cacheWrite, w.M30+w.H12), w.H12
		}
	}
	out.in = max(in-out.cacheRead-out.cacheWrite, 0)
	return out
}

// merge keeps the larger count of each field: a stream reports usage more than once, and the later counts are totals.
// Anthropic's message_delta gives the cache writes' total without message_start's split by lifetime, so the split
// stands and only a total that grew adds shorter-lived writes (#364).
func (u *usage) merge(v usage) {
	u.in, u.out = max(u.in, v.in), max(u.out, v.out)
	u.cacheRead, u.cacheWrite, u.cacheWriteLong = max(u.cacheRead, v.cacheRead), max(u.cacheWrite, v.cacheWrite), max(u.cacheWriteLong, v.cacheWriteLong)
	u.searches, u.fileSearches = max(u.searches, v.searches), max(u.fileSearches, v.fileSearches)
	u.known = u.known || v.known
}

// fromJSON is the usage in one reply object or SSE event: the top-level usage member, or the one inside message
// (Anthropic's message_start) or response (OpenAI's response.completed).
func fromJSON(vendor string, b []byte) (usage, bool) {
	u, ok, _ := event(vendor, b)
	return u, ok
}

// reply is where a reply or event keeps its usage, and OpenAI's output items: a web_search_call bills unless its
// action is opening a page or finding in one, and each file_search_call bills (#392).
type reply struct {
	Usage  *usageJSON `json:"usage"`
	Output []struct {
		Type   string `json:"type"`
		Action *struct {
			Type string `json:"type"`
		} `json:"action"`
	} `json:"output"`
}

// event is fromJSON for one SSE event, and whether its usage is the request's final count: Anthropic's message_delta,
// which comes after the last content block (message_start's counts 1 output token); OpenAI's response.completed,
// .incomplete or .failed; a Chat Completions chunk, which carries usage only last.
func event(vendor string, b []byte) (usage, bool, bool) {
	var ev struct {
		reply
		Type     string `json:"type"`
		Object   string `json:"object"`
		Message  *reply `json:"message"`
		Response *reply `json:"response"`
	}
	if json.Unmarshal(b, &ev) != nil {
		return usage{}, false, false
	}
	for _, r := range []*reply{&ev.reply, ev.Message, ev.Response} {
		if r == nil || r.Usage == nil {
			continue
		}
		final := ev.Type == "message_delta"
		u := r.Usage.usage(vendor)
		if vendor != "anthropic" {
			final = ev.Type == "response.completed" || ev.Type == "response.incomplete" || ev.Type == "response.failed" ||
				ev.Type == "" && ev.Object == "chat.completion.chunk"
			for _, it := range r.Output {
				switch {
				case it.Type == "web_search_call" && (it.Action == nil || it.Action.Type != "open_page" && it.Action.Type != "find_in_page"):
					u.searches++
				case it.Type == "file_search_call":
					u.fileSearches++
				}
			}
		}
		return u, true, final
	}
	return usage{}, false, false
}

// sseUsage collects usage from an SSE stream as it passes, a line at a time. final is set once the request's final
// count came: only then is u what the vendor bills.
type sseUsage struct {
	vendor string
	line   []byte
	u      usage
	final  bool
}

func (s *sseUsage) feed(b []byte) {
	for len(b) > 0 {
		i := bytes.IndexByte(b, '\n')
		if i < 0 {
			if len(s.line) < 1<<20 { // a data line past 1 MiB holds no usage worth its memory
				s.line = append(s.line, b...)
			}
			return
		}
		l := append(s.line, b[:i]...)
		s.line, b = s.line[:0], b[i+1:]
		if d, ok := bytes.CutPrefix(bytes.TrimRight(l, "\r"), []byte("data:")); ok {
			if u, ok, final := event(s.vendor, bytes.TrimSpace(d)); ok {
				s.u.merge(u)
				s.final = s.final || final
			}
		}
	}
}

// usageChunks drops the usage-only chunk (no choices, a usage count) from a Chat Completions stream whose client did
// not ask for it: keys asked, to bill the request (#364). It holds back the line it has not seen whole; a line past
// 64 KiB is no usage chunk, and passes as it comes.
type usageChunks struct {
	line []byte
	pass bool // the line held back was too long to drop: the rest of it passes as it comes
	gap  bool // the last line was the dropped chunk: the blank line that ends its event goes too
}

func (c *usageChunks) feed(b []byte) []byte {
	var out []byte
	for len(b) > 0 {
		i := bytes.IndexByte(b, '\n')
		if c.pass {
			if i < 0 {
				return append(out, b...)
			}
			out, b, c.pass = append(out, b[:i+1]...), b[i+1:], false
			continue
		}
		if i < 0 {
			if c.line = append(c.line, b...); len(c.line) > 64<<10 {
				out, c.line, c.pass = append(out, c.line...), c.line[:0], true
			}
			return out
		}
		l := append(c.line, b[:i+1]...)
		c.line, b = c.line[:0], b[i+1:]
		switch blank := len(bytes.TrimRight(l, "\r\n")) == 0; {
		case blank && c.gap:
			c.gap = false
		case usageOnly(l):
			c.gap = true
		default:
			c.gap = false
			out = append(out, l...)
		}
	}
	return out
}

// rest is the line held back when the stream ends.
func (c *usageChunks) rest() []byte {
	if usageOnly(c.line) {
		return nil
	}
	return c.line
}

// usageOnly is an SSE data line whose chunk has no choices and a usage count.
func usageOnly(l []byte) bool {
	d, ok := bytes.CutPrefix(bytes.TrimRight(l, "\r\n"), []byte("data:"))
	if !ok {
		return false
	}
	var ch struct {
		Choices *[]json.RawMessage `json:"choices"`
		Usage   json.RawMessage    `json:"usage"`
	}
	return json.Unmarshal(bytes.TrimSpace(d), &ch) == nil && ch.Choices != nil && len(*ch.Choices) == 0 &&
		len(ch.Usage) > 0 && string(ch.Usage) != "null"
}
