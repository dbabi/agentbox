package policy

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"

	"agentbox/internal/ops"
)

// hostID is the box's one Host entity.
const hostID = "box"

var (
	reAgent   = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)     // an agent or app name
	reProject = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`) // git.ValidProject's grammar
)

// ResourcesFor builds the Cedar resources of a request for op from its registry entry: the resource type and the arg
// it comes from. An owned op's ids are <executor>/<id>, so a request names only the executor's own items. A list arg
// is one resource per element, which Strictest combines. Every named app is the executor's own, App::"<executor>/<app>"
// with both changed flags true (#746): app names resolve only in the executor's namespace, in rootd, so Cedar can't
// learn whether another agent has one, and rootd answers a name the executor has no app of. A Task here is the missing one,
// with no executor, skill or originator: agentboxd's own lookup fills in one that the caller may see. An Inbox has no peers:
// agentboxd's lookup adds the caller if a task links the two agents (#960). A Lease has no holder, as the box keeps none yet. A
// Path has an app only under a clean /srv/<app>/, a scope is agent/<name>, project/<p> or procedural, and skills are the
// executor's, for an Agent resource that is the executor. Any other arg is an error, which the caller denies with POLICY_ERROR.
func ResourcesFor(op string, args map[string]any, executor string, skills []string) ([]Resource, error) {
	o, ok := ops.Lookup(op)
	switch {
	case !ok || o.Group == "":
		return nil, fmt.Errorf("%q is no Cedar action", op)
	case !reAgent.MatchString(executor):
		return nil, fmt.Errorf("executor %q is not an agent name", executor)
	}
	typ, from := o.Resource[0], o.ResourceFrom
	one := func(r Resource) ([]Resource, error) { return []Resource{r}, nil }
	if from == "" {
		switch typ {
		case "Host":
			return one(Resource{Type: "Host", ID: hostID})
		case "Inbox":
			return one(inbox(executor))
		}
		return nil, fmt.Errorf("%s: no resource for %s from the caller", op, typ)
	}
	v, present := args[from]
	if typ == "Package" && from == "packages" {
		l, ok := v.([]any)
		if !ok || len(l) == 0 {
			return nil, fmt.Errorf("%s: %s is not a list of packages", op, from)
		}
		var rs []Resource
		for _, x := range l {
			s, ok := x.(string)
			if !ok {
				return nil, fmt.Errorf("%s: a package that is not a string", op)
			}
			s, _, _ = strings.Cut(s, "=") // os.pkg.install's name=<version>: Cedar sees the package, so a forbid by name holds
			rs = append(rs, Resource{Type: typ, ID: s, Attrs: map[string]any{"name": s}})
		}
		return rs, nil
	}
	if typ == "Generation" {
		n, err := integer(v)
		if err != nil {
			return nil, fmt.Errorf("%s: %s: %v", op, from, err)
		}
		return one(Resource{Type: typ, ID: n})
	}
	s, ok := v.(string)
	switch {
	case typ == "Agent" && !present:
		s, ok = "", true // the skills board: no agent
	case !ok:
		return nil, fmt.Errorf("%s: %s is not a string", op, from)
	}
	id := s
	if o.Resolution == ops.Owned {
		id = executor + "/" + s
	}
	switch typ {
	case "App":
		return one(OwnApp(id, executor))
	case "Path":
		r := Resource{Type: typ, ID: id, Attrs: map[string]any{"path": s}}
		if rest, ok := strings.CutPrefix(s, "/srv/"); ok && path.Clean(s) == s {
			if seg, file, ok := strings.Cut(rest, "/"); ok && file != "" && reAgent.MatchString(seg) {
				r.Attrs["app"] = OwnApp(executor+"/"+seg, executor)
			}
		}
		return one(r)
	case "Repo", "WorkspaceSnap", "Domain", "Lease", "Task":
		return one(Resource{Type: typ, ID: id})
	case "Package", "Unit":
		return one(Resource{Type: typ, ID: id, Attrs: map[string]any{"name": s}})
	case "Inbox":
		return one(inbox(s))
	case "Agent":
		var sk []string
		if s == executor {
			sk = skills
		}
		return one(Resource{Type: typ, ID: s, Attrs: map[string]any{"skills": sk}})
	case "MemoryScope":
		if from != "scope" {
			return nil, fmt.Errorf("%s: the scope of a %s needs agentboxd's fact lookup", op, from)
		}
		return scope(op, s)
	}
	return nil, fmt.Errorf("%s: no resource builder for %s", op, typ)
}

// OwnApp is App id of the executor: owned by it, with both changed flags set, so its own-app permits match it, and
// app-identical never does: a deploy's floor decides whether it changes anything signed (#747).
func OwnApp(id, executor string) Resource {
	return Resource{Type: "App", ID: id, Attrs: map[string]any{"owner": Ref{"Agent", executor}, "manifestChanged": true, "exposureChanged": true}}
}

// MissingApp is a missing App: owned by no agent, with both changed flags set, so no own-app permit matches it. Only
// the gate's strict test hook builds one (AGENTBOX_TEST_MISSING_APPS), and only to take permits away.
func MissingApp(id string) Resource {
	return Resource{Type: "App", ID: id, Attrs: map[string]any{"owner": Ref{"Agent", ""}, "manifestChanged": true, "exposureChanged": true}}
}

func inbox(owner string) Resource {
	return Resource{Type: "Inbox", ID: owner, Attrs: map[string]any{"owner": Ref{"Agent", owner}, "peers": []Ref{}}}
}

// scope is a memory scope (§8): agent/<name>, owned by that agent, project/<p> or procedural.
func scope(op, s string) ([]Resource, error) {
	kind, name, _ := strings.Cut(s, "/")
	r := Resource{Type: "MemoryScope", ID: s, Attrs: map[string]any{"kind": kind}}
	switch {
	case s == "procedural":
	case kind == "agent" && reAgent.MatchString(name):
		r.Attrs["owner"] = Ref{"Agent", name}
	case kind == "project" && reProject.MatchString(name):
	default:
		return nil, fmt.Errorf("%s: scope %q is not agent/<name>, project/<p> or procedural", op, s)
	}
	return []Resource{r}, nil
}

// integer is a whole-number arg as decimal text: the gate's args hold json.Number.
func integer(v any) (string, error) {
	switch n := v.(type) {
	case json.Number:
		if _, err := strconv.ParseInt(string(n), 10, 64); err != nil {
			return "", fmt.Errorf("%q is not an integer", n)
		}
		return string(n), nil
	case int64:
		return strconv.FormatInt(n, 10), nil
	case int:
		return strconv.Itoa(n), nil
	}
	return "", fmt.Errorf("a %T, not an integer", v)
}
