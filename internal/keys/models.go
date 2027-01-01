package keys

import (
	"maps"
	"slices"
)

// The model allowlist and its prices, a release constant (ARCHITECTURE.md §6.3): a model not here is refused with
// KEYS_REQUEST_REJECTED{model}. Prices are nanodollars per token, so $4 per million tokens is 4000; the "long" rates
// apply once a request's input passes longAbove tokens.
//
// Sources (opened 2026-11-30; TestPrices pins them): Anthropic's price page, platform.claude.com/docs/en/about-claude/
// pricing (Claude Haiku 5.5 bills $0.50/$2.50 above 100K prompt tokens); OpenAI's standard tier at
// developers.openai.com/api/docs/pricing (short context up to 272K input tokens, long above) and its prompt caching
// guide.
//
// shortcut: no prices.toml yet; a price change or a new model needs a release, which the closed allowlist wants anyway.
type price struct {
	in, out, cacheRead        int64
	longIn, longOut, longRead int64
	longAbove                 int64
	maxOut                    int64 // the max_tokens cap (§6.3), and what a request that names none reserves
	// a cache write's rate in quarters of the input rate, at the shorter and the longer lifetime: Anthropic's 5 min
	// and 1 h cost 1.25x and 2x; OpenAI's 30 min and 12 h cost 1.25x and 2.5x from GPT-5.6 on, plain input before
	write, writeLong int64
}

// anthropicPrice is a Claude model: its cache-read rate is its own (0.1x input on most, 0.025x or 0.05x on the newest).
func anthropicPrice(in, out, cacheRead, maxOut int64) price {
	return price{in: in, out: out, cacheRead: cacheRead, longIn: in, longOut: out, longRead: cacheRead, longAbove: 1 << 62, maxOut: maxOut,
		write: 5, writeLong: 8}
}

// openaiPrice is an OpenAI model before GPT-5.6: a cache write costs plain input.
func openaiPrice(in, cached, out, longIn, longCached, longOut int64) price {
	return price{in: in, out: out, cacheRead: cached, longIn: longIn, longOut: longOut, longRead: longCached, longAbove: 272_000, maxOut: 128_000,
		write: 4, writeLong: 4}
}

// writes is p from GPT-5.6 on, which bills its cache writes (#391): 1.25x for 30 min, 2.5x for 12 h.
func writes(p price) price {
	p.write, p.writeLong = 5, 10
	return p
}

func flat(p price) price {
	p.longIn, p.longOut, p.longRead, p.longAbove = p.in, p.out, p.cacheRead, 1<<62
	return p
}

// Models is the names of vendor's models, sorted.
func Models(vendor string) []string { return slices.Sorted(maps.Keys(models[vendor])) }

var models = map[string]map[string]price{
	"anthropic": {
		"claude-fable-5-2":  anthropicPrice(8000, 40000, 200, 128_000),
		"claude-mythos-5-2": anthropicPrice(8000, 40000, 200, 128_000),
		"claude-fable-5-1":  anthropicPrice(10000, 50000, 250, 128_000),
		"claude-mythos-5-1": anthropicPrice(10000, 50000, 250, 128_000),
		"claude-fable-5":    anthropicPrice(10000, 50000, 1000, 128_000),
		"claude-opus-5-5":   anthropicPrice(4000, 20000, 200, 128_000),
		"claude-opus-5":     anthropicPrice(5000, 25000, 500, 128_000),
		"claude-opus-4-8":   anthropicPrice(5000, 25000, 500, 128_000),
		"claude-opus-4-7":   anthropicPrice(5000, 25000, 500, 128_000),
		"claude-opus-4-6":   anthropicPrice(5000, 25000, 500, 128_000),
		"claude-sonnet-5-5": anthropicPrice(2000, 10000, 100, 128_000),
		"claude-sonnet-5":   anthropicPrice(2000, 10000, 200, 128_000),
		"claude-sonnet-4-6": anthropicPrice(3000, 15000, 300, 128_000),
		"claude-haiku-5-5": func() price {
			p := anthropicPrice(100, 500, 10, 128_000)
			p.longIn, p.longOut, p.longRead, p.longAbove = 500, 2500, 50, 100_000
			return p
		}(),
		"claude-haiku-4-5": anthropicPrice(1000, 5000, 100, 64_000),
	},
	"openai": {
		"gpt-6.2-astra": writes(openaiPrice(8000, 400, 40000, 16000, 800, 60000)),
		"gpt-6.2-sol":   writes(openaiPrice(2000, 100, 10000, 4000, 200, 15000)),
		"gpt-6-astra":   writes(openaiPrice(10000, 1000, 50000, 20000, 2000, 75000)),
		"gpt-6.1-sol":   writes(openaiPrice(2000, 100, 10000, 4000, 200, 15000)),
		"gpt-6.1-terra": writes(openaiPrice(1000, 50, 5000, 2000, 100, 7500)),
		"gpt-6-luna":    writes(openaiPrice(100, 10, 500, 200, 20, 750)),
		"gpt-6-sol":     writes(openaiPrice(2000, 200, 10000, 4000, 400, 15000)),
		"gpt-5.6-sol":   writes(openaiPrice(4000, 400, 20000, 8000, 800, 30000)),
		"gpt-5.6-terra": writes(openaiPrice(2000, 200, 12000, 4000, 400, 18000)),
		"gpt-5.6-luna":  writes(openaiPrice(200, 20, 1200, 400, 40, 1800)),
		"gpt-5.5":       openaiPrice(5000, 500, 30000, 10000, 1000, 45000),
		"gpt-5.4":       openaiPrice(2500, 250, 15000, 5000, 500, 22500),
		"gpt-5.4-mini":  flat(openaiPrice(750, 75, 4500, 0, 0, 0)),
		"gpt-5.4-nano":  flat(openaiPrice(200, 20, 1250, 0, 0, 0)),
		"gpt-5.3-codex": flat(openaiPrice(1750, 175, 14000, 0, 0, 0)),
		"gpt-5.2":       flat(openaiPrice(1750, 175, 14000, 0, 0, 0)),
		"gpt-5.1":       flat(openaiPrice(1250, 125, 10000, 0, 0, 0)),
		"gpt-5":         flat(openaiPrice(1250, 125, 10000, 0, 0, 0)),
		"gpt-5-mini":    flat(openaiPrice(250, 25, 2000, 0, 0, 0)),
		"gpt-5-nano":    flat(openaiPrice(50, 5, 400, 0, 0, 0)),
	},
}

// Searches, which the vendors bill by the call: a web search costs $10 per 1,000 on both (OpenAI's rate for its
// reasoning models, which are all keys allows), an OpenAI file search $2.50 per 1,000 (#392; the file search's
// vector storage costs the same whether or not a task searches it, since keys has no endpoint that makes or fills a
// vector store). A tool that names no cap reserves searchesUncapped; maxSearches bounds what any request reserves, so
// a huge max_uses can't wrap the ledger's sums.
//
// shortcut: 10 searches is an estimate for a tool with no cap, since the vendors set none; a request that runs more
// settles from usage, and the agent's next request sees the spend.
const (
	webSearchFee     = 10_000_000
	fileSearchFee    = 2_500_000
	searchesUncapped = 10
	maxSearches      = 1 << 20
)

// usage is what a reply says it used, as each vendor reports it.
type usage struct {
	in, out, cacheRead int64
	// cacheWrite is every token written to the cache, and cacheWriteLong how many of them at the longer lifetime: a
	// stream's last count may give only the total, so each keeps the largest count seen (#364)
	cacheWrite, cacheWriteLong int64
	searches, fileSearches     int64 // web searches and OpenAI file searches the vendor ran
	known                      bool  // the reply carried usage
}

// cost is spend in nanodollars for p at u: Anthropic's input_tokens exclude cache reads and writes, OpenAI's include
// them (the caller takes them out into cacheRead and cacheWrite).
func (p price) cost(u usage) int64 {
	write := max(u.cacheWrite, u.cacheWriteLong)
	in, out, rd := p.in, p.out, p.cacheRead
	if u.in+u.cacheRead+write > p.longAbove {
		in, out, rd = p.longIn, p.longOut, p.longRead
	}
	return u.in*in + u.out*out + u.cacheRead*rd + (write-u.cacheWriteLong)*in*p.write/4 + u.cacheWriteLong*in*p.writeLong/4 +
		u.searches*webSearchFee + u.fileSearches*fileSearchFee
}

// ClaudeModel is the model that Claude Code asks for by itself (TestReplay).
const ClaudeModel = "claude-opus-5-5"

// Answer is what the longest answer of a model of Anthropic's costs, in nanodollars. A request that names no smaller max_tokens, as Claude Code's
// don't, holds that and the price of its input until its answer is there (reserve).
func Answer(model string) int64 {
	p := models["anthropic"][model]
	return p.cost(usage{out: p.maxOut})
}

// reserve is §6.3's reservation: maxOut output tokens at the output price, an input estimate (a token per 3 bytes of
// request body) at the costliest rate an input token bills at, a cache write at the longer lifetime, and the web and
// file searches the request allows.
func (p price) reserve(maxOut, bodyBytes, searches, fileSearches int64) int64 {
	return p.cost(usage{cacheWrite: bodyBytes / 3, cacheWriteLong: bodyBytes / 3, out: maxOut, searches: searches, fileSearches: fileSearches})
}
