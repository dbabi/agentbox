package ops

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func taintLike(k string) bool { return strings.Contains(strings.ToLower(k), "taint") }

// taintKeys are the keys inside o's agent-visible outputs whose name says taint, each with its path and its type. A key of
// free metadata is another agent's own text, so it has no schema to be in.
func taintKeys(o Op) []string {
	var got []string
	var in func(at string, s js)
	in = func(at string, s js) {
		if it, ok := s["items"].(js); ok {
			in(at, it)
		}
		props, _ := s["properties"].(js)
		for _, k := range slices.Sorted(maps.Keys(props)) {
			p := props[k].(js)
			if taintLike(k) {
				got = append(got, fmt.Sprintf("%s/%s %s", at, k, p["type"]))
			}
			in(at+"/"+k, p)
		}
	}
	for _, f := range o.Out {
		if d, ok := kinds[f.Kind]; ok {
			in(o.Name+" "+f.Name, d.schema)
		}
	}
	return got
}

// X-G1, one taint shape: in gen/denial.v1.json, gen/ask.v1.json and gen/mcp-tools.json, in the Go types of every reply
// a task reads (a denial, an ask.quote's and an ask.status's), and in every result field CheckResult lets an op's reply
// carry, the only field whose name says taint is taint, which is exactly {tainted, workspaceBound}, two booleans that
// are always there. A denial (the NEEDS_SIGNATURE), ask.quote and ask.status each carry it. Inside a result, a fact and a
// bus task's provenance have tainted, a boolean: the item's own mark, not the task's (#949).
func TestOneTaintShape(t *testing.T) {
	const shape = `{"additionalProperties":false,"properties":{"tainted":{"type":"boolean"},"workspaceBound":{"type":"boolean"}},` +
		`"required":["tainted","workspaceBound"],"type":"object"}`
	carried := map[string]bool{}
	// walk checks every properties object under v: a taint-like property is taint, of the one shape, which it doesn't
	// descend into
	var walk func(path string, v any)
	walk = func(path string, v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, e := range x {
				props, ok := e.(map[string]any)
				if k != "properties" || !ok {
					walk(path+"/"+k, e)
					continue
				}
				for name, p := range props {
					if !taintLike(name) {
						walk(path+"/properties/"+name, p)
						continue
					}
					if b, _ := json.Marshal(p); name != "taint" || string(b) != shape {
						t.Errorf("%s: property %s is %s, want only taint, %s", path, name, b, shape)
					}
					carried[path] = true
				}
			}
		case []any:
			for i, e := range x {
				walk(fmt.Sprintf("%s/%d", path, i), e)
			}
		}
	}
	for _, f := range []string{DenialFile, AskFile, MCPFile} {
		b, err := os.ReadFile(filepath.Join(genDir, f))
		if err != nil {
			t.Fatal(err)
		}
		var v any
		if err := json.Unmarshal(b, &v); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		walk(f, v)
	}
	for _, p := range []string{DenialFile, AskFile + "/ask.quote", AskFile + "/ask.status"} {
		if !carried[p] {
			t.Errorf("%s carries no taint", p)
		}
	}

	// the Go reply types, through every field they hold
	seen := map[reflect.Type]bool{}
	var fields func(path string, ty reflect.Type)
	fields = func(path string, ty reflect.Type) {
		for ty.Kind() == reflect.Pointer || ty.Kind() == reflect.Slice || ty.Kind() == reflect.Map {
			ty = ty.Elem()
		}
		if ty.Kind() != reflect.Struct || seen[ty] {
			return
		}
		seen[ty] = true
		for f := range ty.Fields() {
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if !taintLike(name) {
				fields(path+"."+name, f.Type)
				continue
			}
			if name != "taint" || f.Type != reflect.TypeFor[Taint]() && f.Type != reflect.TypeFor[*Taint]() {
				t.Errorf("%s.%s is a %v, want only taint, an ops.Taint", path, name, f.Type)
			}
		}
	}
	for _, v := range []any{Denial{}, QuoteReply{}, StatusReply{}} {
		fields(reflect.TypeOf(v).Name(), reflect.TypeOf(v))
	}
	var got []string
	for f := range reflect.TypeFor[Taint]().Fields() {
		got = append(got, f.Tag.Get("json")+" "+f.Type.String())
	}
	if want := []string{"tainted bool", "workspaceBound bool"}; !slices.Equal(got, want) {
		t.Errorf("ops.Taint is %q, want %q", got, want)
	}

	// every result field an op's reply may carry, as CheckResult lets it through: each candidate name with a value
	// of each JSON type it might take
	oid, digest := strings.Repeat("a", 40), strings.Repeat("0", 64)
	var passed []string
	for _, o := range mcpOps(Registry) {
		if o.Name == "ask.quote" || o.Name == "ask.status" {
			continue // QuoteReply and StatusReply, above
		}
		names := slices.Clone(resultFields(o.Name))
		for _, f := range o.Out {
			names = append(names, f.Name)
			// one with a kind passes only in its grammar, which the values below may miss
			if f.Kind != "" && taintLike(f.Name) {
				t.Errorf("%s's result has the output %s", o.Name, f.Name)
			}
		}
		for _, k := range names {
			for _, v := range []string{`true`, `1`, `"origin"`, `"` + oid + `"`, `"` + digest + `"`, `{}`, `[]`} {
				if _, _, _, ok := CheckResult(o.Name, []byte(`{"opId":"","result":{"`+k+`":`+v+`}}`)); ok {
					passed = append(passed, o.Name+" "+k)
					if taintLike(k) {
						t.Errorf("%s's result passes the in-task check with %s: %s", o.Name, k, v)
					}
				}
			}
		}
	}
	// and every key inside such a field, at any depth
	var inside []string
	for _, o := range mcpOps(Registry) {
		inside = append(inside, taintKeys(o)...)
	}
	if want := []string{"bus.task.get task/metadata/agentbox.dev/provenance/v1/tainted boolean", "memory.read facts/tainted boolean"}; !slices.Equal(inside, want) {
		t.Errorf("keys inside a result that say taint:\n got %q\nwant %q", inside, want)
	}
	kinds["nested"] = object(nil, col{"notes", listOf(0, 1, object(nil, col{"from?", object(nil, col{"taintSource", title})}), "")})
	t.Cleanup(func() { delete(kinds, "nested") })
	if got := taintKeys(Op{Name: "x.y", Out: []Field{obj("z").is("nested")}}); !slices.Equal(got, []string{"x.y z/notes/from/taintSource string"}) {
		t.Errorf("a nested taintSource: %q", got)
	}
	// the probe finds the outputs a task does see
	for _, w := range []string{"repo.push oid", "gh.pr.create headOid", "net.allow_domain alreadyAllowed", "gh.pr.read pr", "repo.merge oid"} {
		if !slices.Contains(passed, w) {
			t.Errorf("no result with %s passes the in-task check", w)
		}
	}
}
