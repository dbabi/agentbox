package ops_test

import (
	"encoding/json"
	"fmt"
	"regexp"
	"testing"

	"agentbox/internal/ops"
	"agentbox/internal/ops/opstest"
)

// #32 (C-G7.deploy): an agent knows an app by its name alone. No text it reads about its tools, the tool list and the
// denials' messages, names an app's OS account, uid, ports, sub-ids, Tailscale Service or tailnet name, by a number or
// by the rule that makes one.
func TestNoAppIDsInTools(t *testing.T) {
	rule := regexp.MustCompile(`(?i)\bapp-[<{0-9]|\b[ug]ids?\b|\bsub-?[ug]?ids?\b|\b(?:71000|45000|10000|1946157056)\b|0x74000000|\bsvc:|\.ts\.net\b`)
	leak := func(text string) string {
		if id := opstest.AppID([]byte(text)); id != "" {
			return id
		}
		return rule.FindString(text)
	}
	var tools []any
	if err := json.Unmarshal(ops.MCPTools(), &tools); err != nil || len(tools) == 0 {
		t.Fatalf("%d tools: %v", len(tools), err)
	}
	texts := map[string]string{}
	for _, tl := range tools {
		texts[fmt.Sprint("tool ", tl.(map[string]any)["name"])] = fmt.Sprint(tl)
	}
	for _, c := range ops.CodeTable {
		texts["code "+c.Name] = fmt.Sprint(c.Msg, c.WhatMsg, c.Admin)
	}
	for name, text := range texts {
		if id := leak(text); id != "" {
			t.Errorf("%s names an app by %q: %s", name, id, text)
		}
	}
	for _, text := range []string{"app-7", "account app-<M>", "uid 71007", "gid 71000+M", "port 45007", "https at 10007", "port 10000+M", "sub-ids from 0x74000000",
		"1946615808", "svc:claude-web", "https://box.tail0.ts.net"} {
		if leak(text) == "" {
			t.Errorf("the check misses %q", text)
		}
	}
}
