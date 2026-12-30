package attach

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/maphash"
	"io"
	"io/fs"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"

	"agentbox/internal/controlpaths"
	"agentbox/internal/rootd/rmtree"
	"agentbox/internal/wsfs"
)

// BaselineSchema is the state the admin last accepted of each agent's workspace and session-home (§4.2: rootd refuses agent.attach
// while control paths or installed packages changed since). snapshot is the agent's one reviewed snapshot, "" for none: the
// workspace as it was accepted (#453). manifest is the list of the control paths with the state of each. No row is the empty
// workspace. An older release reads the list alone, so its format stays, but for a string that isn't UTF-8 (stored).
const BaselineSchema = `
CREATE TABLE IF NOT EXISTS attach_baseline(agent TEXT PRIMARY KEY, manifest TEXT NOT NULL CHECK(json_valid(manifest)),
  snapshot ` + BaselineSnapshot + `) STRICT;
`

// BaselineSnapshot is what the column snapshot is, also in a table that an older release made.
const BaselineSnapshot = `TEXT NOT NULL DEFAULT ''`

// HomePaths are the session-home paths a CLI loads as instructions or runs from (#153): Claude's, Codex's user skills
// and plugins in ~/.agents (#186), npm's and ~/.local/bin. They are also the files the shells and tools in a session
// read at startup and can run code from (#200): bash's startup files (Claude's Bash tool sources ~/.bashrc, Codex runs
// a login shell) and what they pull in on Ubuntu, readline's, vim's, nano's, less's (lesskey can set LESSOPEN),
// tmux's and screen's, the python user site, node's home module dirs, ~/bin (on the login PATH), ssh's config, git's
// per-user attributes and go's env file (GOFLAGS). Not git's ignore file, which Claude Code writes and which runs
// nothing, nor go's telemetry counters, which every go command updates. And they are what else in ~/.claude Claude Code
// 2.1.330 runs or obeys without asking (#465): key bindings, which can make any key say yes to a question, the settings
// a claude typed in ~ reads, whose helper command runs as it starts, the scripts it sources before a resumed session's
// commands, background jobs, which start again in the mode saved with them, mods, workflows and the like. Not what an ordinary session writes there: transcripts, shell snapshots, backups. Nor plugins:
// the managed settings allow no marketplace, so none loads, and claude -p writes a file there each time. Session-home
// persists and the session can write it, so a file planted there would steer every later attach: they are control paths
// too, in the same baseline as the workspace's, keyed by their path in the session (/home/agent/...), which no
// workspace-relative path can match.
var HomePaths = []string{".claude/CLAUDE.md", ".claude/rules", ".claude/skills", ".claude/agents", ".claude/commands",
	".claude/keybindings.json", ".claude/settings.local.json", ".claude/session-env", ".claude/jobs", ".claude/daemon", ".claude/daemon.json", ".claude/dev-mods", ".claude/workflows",
	".claude/routines", ".claude/loop.md", ".claude/scheduled_tasks.json", ".claude/output-styles", ".claude/themes",
	".claude/.config.json", // a global config of an old version, which takes the place of claudeState
	".agents", ".npmrc", ".local/bin",
	".bashrc", ".bash_profile", ".bash_login", ".profile", ".bash_logout", ".bash_aliases", ".bash_completion", ".local/share/bash-completion",
	".inputrc", ".vimrc", ".exrc", ".vim", ".config/vim", ".nanorc", ".config/nano", ".lesskey", ".config/lesskey", ".less", ".config/less",
	".lessfilter", ".tmux.conf", ".config/tmux", ".screenrc", ".local/lib", ".node_modules", ".node_libraries", "bin", ".ssh", ".config/git/attributes", ".config/go/env"}

// claudeState is Claude Code's global config in session-home. Each session writes its own state there, so the file is no
// control path, but the env map in it is one (claudeEnv).
const claudeState = ".claude.json"

func homePath(rel string) bool {
	return slices.ContainsFunc(HomePaths, func(hp string) bool { return rel == hp || under(rel, hp) })
}

// ControlTree is an attach's control-path state: the workspace's control paths and session-home's HomePaths, each file's
// mode and sha256 and each symlink's target, and the env map in claudeState. What a control path leads to is one too
// (#202, #210): the target of a symlink at or under one, in the workspace or session-home, each link on the way there,
// and each file an instruction file imports with @path (Claude's memory imports), and each file a git config in a git
// dir includes (#193), followed again from there. A link, import or include that leads into /proc or /dev refuses the
// attach. So does a check of more than budget (#920). ControlTree ends with an error once ctx is done. The roots by which it
// found the workspace's paths are for the check of the packages, whose trees go by the same ones (#453).
func ControlTree(ctx context.Context, p Paths) (Tree, error) {
	w := newWork(ctx, p.Workspace, p.SessionHome)
	m, err := w.check()
	if err != nil {
		return Tree{}, err
	}
	return w.tree(m), nil
}

// Manifest is the workspace's control paths alone, the same way. A link, import or include that leads into session-home
// refuses here too: what is there is not known.
func Manifest(ws string) (map[string]string, error) { return controls(context.Background(), ws, "") }

// Tree is what a review or an attach knows of the control paths of one tree (#165): the paths, for a review each dir that their rules
// name, with its mode, and the roots that it found them by.
type Tree struct {
	Paths, Dirs map[string]string
	Roots       controlpaths.Roots
}

// ReviewTree is the control paths of the workspace, or a snapshot of one, at ws, read within l.
func ReviewTree(l *wsfs.Limit, ws string) (Tree, error) {
	w := newWork(l.Ctx, ws, "")
	w.limit, w.dirsIn = l, map[string]string{}
	m, err := w.check()
	if errors.Is(err, errGone) {
		_, rel := controlpaths.Where(w.took.most(Workspace), controlpaths.Trees(nil, nil))
		err = l.Err(ws, rel)
	}
	if err != nil {
		return Tree{}, err
	}
	return w.tree(m), nil
}

// tree is m, what the check found, with the rest of a Tree.
func (w *work) tree(m map[string]string) Tree {
	w.roots.Links, w.roots.Docs = nil, nil // for the check alone
	return Tree{m, w.dirsIn, w.roots}
}

// maxExtra and maxRounds bound what links, imports and includes add: more paths, or links, imports and includes nested
// deeper, refuse the attach instead of walking on. maxExtra also bounds the names includes give, and the includes, or the
// different imports that lead to a file, of one file: each can lead to a path that is there already (#915).
const (
	maxExtra  = 1000
	maxRounds = 16
)

// configCap is the largest git config read for its includes, which holds 9,000 branches. The parser takes several copies.
const configCap = 1 << 20

// froms counts, by the path it is for, what links, imports and includes added, or samples of a check's work.
type froms map[string]int

// most is what to delete when they are too many: the deepest path that more than half of them are for, at or below it,
// else last.
func (fs froms) most(last string) string {
	at, all, sum := "", 0, map[string]int{}
	for _, n := range fs {
		all += n
	}
	for from, n := range fs {
		for p := from; p != ""; p = p[:strings.LastIndexByte(p, '/')] {
			if sum[p] += n; 2*sum[p] > all && len(p) > len(at) {
				at = p
			}
		}
	}
	return cmp.Or(at, last)
}

// Most is what to delete in a workspace if weights are too much: the deepest path that has more than half of them, or "." if none has.
// weights are by the path in it, with a "/" in front.
func Most(weights map[string]int) string {
	return cmp.Or(strings.TrimPrefix(froms(weights).most(""), "/"), ".")
}

// perProcess is a path that is another file for each process: some lead into the workspace.
var perProcess = regexp.MustCompile(`^/(proc/(self|thread-self|[0-9]+)|dev/(fd|stdin|stdout|stderr))(/|$)`)

func (w *work) controls(ws, home string) (map[string]string, error) {
	roots, err := controlpaths.FindRootsIn(w.limit, ws, func(rel string, n int) error { return w.spend(Workspace+"/"+rel, n) })
	if err != nil {
		return nil, err
	}
	w.roots = roots
	docs := [2][]string{roots.Docs}
	var homeLinks map[string]string
	if home != "" {
		if homeLinks, docs[1], err = index(home, func(rel string, n int) error { return w.spend(Home+"/"+rel, n) }); err != nil {
			return nil, err
		}
	}
	trees, dirs, refuse := controlpaths.Trees(roots.Links, homeLinks), w.dirs, w.refuse
	extra := [2]paths{{}, {}} // what links, imports and includes add, by tree: the workspace, then session-home
	// recorded is whether the walks will record rel of tree t; the work of finding out is for at
	recorded := func(at string, t int, rel string) (bool, error) {
		if err := w.spend(at, controlpaths.LookCost(rel)); err != nil {
			return false, err
		}
		if _, ok := extra[t].cover(rel); ok {
			return true, nil
		}
		if t == controlpaths.TreeWorkspace {
			_, gitDir := slices.BinarySearch(roots.GitDirs, rel)
			return (gitDir || roots.Is(rel)) && !roots.Inert(rel), nil
		}
		return homePath(rel), nil
	}
	grew := "" // what added a path or a name last in this round
	marked := froms{}
	mark := func(from string, t int, rel string) error {
		switch ok, err := recorded(from, t, rel); {
		case ok || err != nil:
			return err
		case len(extra[0])+len(extra[1]) >= maxExtra:
			return refuse(marked.most(from), "brings what control-path links, imports and includes lead to over %d paths", maxExtra)
		}
		extra[t][rel], grew = true, from
		marked[from]++
		return nil
	}
	// take records rel of tree t, which the control path from leads to through the links via, and each of those:
	// retargeting one changes what the control path reads
	take := func(from string, t int, rel string, via []string) error {
		for _, v := range via {
			t, rel := controlpaths.Where(v, trees)
			if err := mark(from, t, rel); err != nil {
				return err
			}
		}
		if t < 0 {
			return nil // the session's image: read-only, and nothing in it persists
		}
		return mark(from, t, rel)
	}
	// add records what p, which the control path from links to or includes, leads to
	add := func(from, p string) error {
		t, rel, via, err := controlpaths.Resolve(p, trees, from, w.spend)
		switch {
		case err != nil && from == p: // the first link, which a path of HomePaths can be below: rm would follow it
			return refuse(append(via, from)[0], "%v", err)
		case err != nil:
			return refuse(from, "%v", err)
		case t >= 0 && trees[t].Opaque:
			return fmt.Errorf("%q leads to %q, in %s", from, p, trees[t].Why)
		}
		return take(from, t, rel, via)
	}
	linkDirs := linkParents(trees, w.spend)
	// ups is every dir that k ".." from a name of dir d can reach, for an import of the file at abs: not ok if they are more
	// than maxExtra
	ups := func(abs, d string, k int) ([]string, bool) {
		level := []string{d}
		for range k {
			next := map[string]bool{}
			for _, y := range level {
				ps, ok := linkDirs(y)
				n := controlpaths.LookCost("") + 4*len(y)
				for _, x := range append(ps, path.Dir(y)) {
					next[x], n = true, n+256+len(x)
				}
				if !ok || len(next) > maxExtra || w.spend(abs, n) != nil {
					return nil, false
				}
			}
			level = slices.Sorted(maps.Keys(next))
		}
		return level, true
	}
	// names passes to each every path the import imp of the file at abs can name, from each dir in bases: as the kernel
	// reads it, and cleaned as Node's path.resolve does
	names := func(abs, imp string, bases []string, each func(string) error) error {
		c, k := path.Clean(imp), 0
		for c == ".." || strings.HasPrefix(c, "../") {
			c, k = strings.TrimPrefix(strings.TrimPrefix(c, ".."), "/"), k+1
		}
		if path.IsAbs(imp) {
			bases = []string{""}
		} else if bases == nil {
			return refuse(abs, "has an import, and more than %d links lead to it: each gives the import another meaning", maxExtra)
		}
		for _, b := range bases {
			xs, ok := ups(abs, b, k)
			if !ok {
				return refuse(abs, "has an import that can mean a file in more than %d dirs, through links to the dirs above it", maxExtra)
			}
			if strings.Contains(imp, "..") { // after a link, the kernel's is another dir
				if err := each(b + "/" + imp); err != nil {
					return err
				}
			}
			for _, x := range xs {
				if err := each(path.Join("/", x, c)); err != nil {
					return err
				}
			}
		}
		return nil
	}
	// follow takes what an instruction file imports, given its path and its text (#210, #921). Claude Code puts the path of a
	// skill's dir before its text, so the path can import too, and is all that a link has. A dir is no import: Claude Code
	// reads no file in it, and gives a command only their names, which any session can list. Nor is what isn't there: the
	// next attach looks again.
	follow := func(at string, text []byte) error {
		in := path.Dir(at)
		// an import is from the file's dir, or that of a link that leads to it, or, in a command or a skill, the working dir:
		// the workspace, or the dir whose .claude has the file
		var bases []string
		if ls, ok := linkDirs(at); ok {
			bases = append(ls, in, Workspace)
			for _, b := range bases {
				if i := strings.LastIndex(b+"/", "/.claude/"); i > 0 {
					bases = append(bases, b[:i])
				}
			}
			slices.Sort(bases)
			bases = slices.Compact(bases)
		}
		found, tried := map[string]bool{}, map[string]bool{} // the names that lead to a file; whether each can be a dir's
		// look takes what is at p, which the import name can mean, and says whether it can be a dir
		look := func(name, p string) (dir bool, err error) {
			t, rel, via, err := controlpaths.Resolve(p, trees, at, w.spend)
			switch {
			case err != nil:
				return false, w.err // nil if the work isn't over: the session can't open p either
			case t < 0: // the image, where nothing changes, and nothing here tells a dir from a file
				return true, take(at, t, rel, via)
			case trees[t].Opaque:
				if len(via) > 0 || t == controlpaths.TreeHome || perProcess.MatchString(path.Clean(p)) {
					return false, fmt.Errorf("%q leads to %q, in %s", at, p, trees[t].Why)
				}
				return true, nil // as /dev/null, or an alias of a module that starts /dev/
			default:
				if err := w.spend(at, controlpaths.OpenCost(rel)); err != nil {
					return false, err
				}
				m, err := wsfs.Lstat(dirs[t], rel)
				switch {
				case errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ENAMETOOLONG):
					return false, nil
				case err == nil && m.IsDir():
					return true, nil
				}
			}
			if found[name] = true; len(found) > maxExtra {
				return false, refuse(at, "has more than %d different imports", maxExtra)
			}
			return false, take(at, t, rel, via)
		}
		prefix := in + "/" // once: a dir's path can take 64 KiB, and a file can have millions of imports
		spend := func(n int) error { return w.spend(at, n) }
		try := func(b []byte) (dir bool, err error) {
			if err := w.spend(at, 64+8*len(b)); err != nil {
				return false, err
			}
			name := string(b)
			if name == "~" || strings.HasPrefix(name, "~/") {
				name = Home + name[1:]
			} else if rest, ok := strings.CutPrefix(name, prefix); ok {
				name = "./" + rest // from ${CLAUDE_SKILL_DIR}, maybe: Claude Code then takes the dir's name from the link that it came by
			} else if rest, ok := strings.CutPrefix(name, Workspace+"/"); ok {
				name = "./" + rest // from ${CLAUDE_PROJECT_DIR}, maybe: the working dir
			}
			if len(name) >= controlpaths.PathMax { // the kernel takes none as long, but Claude Code cleans it first
				name = path.Clean(name)
			}
			// each "../" that it still starts with takes a dir away: the path that the kernel gets has none
			if dir, ok := tried[name]; ok || len(strings.TrimLeft(name, "./")) >= controlpaths.PathMax || strings.Contains(name, "\x00") {
				return dir, nil
			}
			err = names(at, name, bases, func(p string) error {
				d, err := look(name, p)
				dir = dir || d
				return err
			})
			if len(tried) == 1<<12 {
				clear(tried)
			}
			tried[name] = dir
			return dir, err
		}
		return cmp.Or(imports(text, in, spend, try), imports([]byte(at), in, spend, try))
	}
	if home != "" {
		for _, hp := range HomePaths { // as a CLI opens them: through any link on the way
			if err := add(Home+"/"+hp, Home+"/"+hp); err != nil {
				return nil, err
			}
		}
	}
	// include records what the git config that git opens as n includes (#193), and keeps each name for the next round:
	// git's includes nest. Nothing is read in the session's image, which is read-only and keeps nothing a session writes,
	// nor over GitConfigs in session-home, where the session reads the empty config Prepare binds.
	incs, named := map[string]string{}, froms{} // each name, and the config that gave it first
	include := func(n, from string) error {
		t, rel, _, err := controlpaths.Resolve(n, trees, from, w.spend)
		switch {
		case err != nil: // n is a config of the workspace, a link: add took each other name
			return refuse(from, "%v", err)
		case t < 0 || trees[t].Opaque || t == controlpaths.TreeHome && slices.Contains(GitConfigs, rel):
			return nil // add, or the link check for a linked config, refuses an opaque tree
		}
		at := trees[t].Abs(rel)
		b, err := wsfs.ReadFile(dirs[t], rel, configCap)
		if err := w.spend(at, controlpaths.OpenCost(rel)+16*len(b)); err != nil { // the parser takes 16 times as long as the read
			return err
		}
		switch {
		case errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) || errors.Is(err, wsfs.ErrNotRegular):
			return nil // git includes nothing from a missing file, a dir, FIFO or device
		case errors.Is(err, wsfs.ErrTooLarge):
			return refuse(at, "is over 1 MiB, more than agentbox reads of a git config, so what it includes is not known")
		case err != nil:
			return fmt.Errorf("%q can't be read in full, so what it includes is not known: %v", n, err)
		}
		ps, err := controlpaths.GitIncludes(b)
		switch {
		case err != nil:
			return fmt.Errorf("%q: %v", n, err)
		case len(ps) > maxExtra:
			return refuse(at, "has more than %d includes", maxExtra)
		}
		for _, p := range ps {
			if len(p) >= controlpaths.PathMax {
				return refuse(at, "includes a path of more than %d bytes", controlpaths.PathMax-1)
			}
			name, err := includeName(n, p)
			if err != nil {
				return fmt.Errorf("%q includes %q: %v", n, p, err)
			}
			if name == "" {
				continue
			}
			if err := add(at, name); err != nil {
				return err
			}
			if incs[name] == "" {
				if len(incs) == maxExtra {
					return refuse(named.most(at), "brings what git configs include over %d names", maxExtra)
				}
				incs[name], grew = at, at
				named[at]++
			}
		}
		return nil
	}
	var configs []string
	for _, c := range roots.Configs {
		configs = append(configs, Workspace+"/"+c)
	}
	type visit struct{ what, tree, path string }
	seen := map[visit]bool{}
	for round := 0; round == 0 || grew != ""; round++ {
		if round == maxRounds {
			return nil, refuse(grew, "is at the end of a chain of control-path links, imports and includes more than %d deep", maxRounds)
		}
		grew = ""
		for _, n := range slices.Concat(configs, slices.Sorted(maps.Keys(incs))) {
			if v := (visit{"config", "", n}); !seen[v] {
				seen[v] = true
				if err := include(n, cmp.Or(incs[n], n)); err != nil {
					return nil, err
				}
			}
		}
		for t := range 2 {
			// a symlink at or under a control path: what it leads to is one too
			for rel := range trees[t].Links {
				v, at := visit{"link", trees[t].Mount, rel}, trees[t].Abs(rel)
				if seen[v] {
					continue
				}
				ok, err := recorded(at, t, rel)
				if ok {
					seen[v] = true
					err = cmp.Or(add(at, at), follow(at, nil))
				}
				if err != nil {
					return nil, err
				}
			}
			// an instruction file's imports, and an import target's, whatever its name
			for _, d := range slices.Concat(docs[t], slices.Sorted(maps.Keys(extra[t]))) {
				v := visit{"doc", trees[t].Mount, d}
				if seen[v] {
					continue
				}
				at := trees[t].Abs(d)
				ok, err := recorded(at, t, d)
				if ok {
					seen[v] = true
					b := w.text(t, d)
					err = cmp.Or(w.spend(at, controlpaths.OpenCost(d)+len(b)), follow(at, b))
				}
				if err != nil {
					return nil, err
				}
			}
		}
	}
	w.buf = nil
	var added [2][]string
	for t := range 2 {
		added[t] = slices.Sorted(maps.Keys(extra[t]))
	}
	m, err := w.walk(controlpaths.TreeWorkspace, func(rel string, _ wsfs.Entry) sel {
		x, linked := extra[0].cover(rel)
		switch {
		case linked && (roots.Inert(x) || !roots.Inert(rel)):
			return record // what a link or import leads to, with everything under it; git's objects only if it names them
		case !linked && !roots.Is(rel):
			return descend
		case roots.Inert(rel):
			if _, planted := slices.BinarySearch(roots.GitDirs, rel); planted || below(roots.GitDirs, rel) || below(added[0], rel) {
				return descend // a link or import target is below, or a git dir planted in git's objects or refs
			}
			return skip
		}
		return record
	})
	if err != nil || home == "" {
		return m, err
	}
	h, err := w.walk(controlpaths.TreeHome, func(rel string, d wsfs.Entry) sel {
		_, linked := extra[1].cover(rel)
		above := below(added[1], rel) || slices.ContainsFunc(HomePaths, func(hp string) bool { return under(hp, rel) })
		switch {
		case slices.Contains(GitConfigs, rel):
			return skip // the empty git config Prepare binds over it: rootd makes the file, the session can't write it
		case rmtree.IsAside(d.UID, d.Mode):
			return skip // as in index: a session can give it the name of a control path
		case linked || homePath(rel):
			return record
		case above && d.Mode&fs.ModeSymlink != 0:
			return record // ~/.local as a link: the CLI would follow it to a bin dir no walk sees
		case above:
			return descend
		}
		return skip
	})
	for k, v := range h {
		m[Home+"/"+k] = v
	}
	if err != nil {
		return m, err
	}
	env, err := claudeEnv(home)
	if k := Home + "/" + claudeState; env != "" && m[k] == "" { // set: a control path leads to the file, so all of it counts
		m[k] = env
	}
	return m, err
}

// linkParents returns a func that gives the dirs of the links in trees that lead to the session path d, besides d's own
// parent: not ok if they are more than maxExtra. A name through such a link is a name of d too, and Node's path.resolve,
// which Claude may use for an import, takes ".." from the name, not from d. A link of a few bytes can lead to a path of
// 64 KiB, so what is kept of that path is its hash (#914): two paths of one hash would only add names.
func linkParents(trees []controlpaths.Tree, spend controlpaths.Spend) func(d string) (out []string, ok bool) {
	type dir struct {
		tree int
		rel  string
	}
	parents, seed := map[uint64][]dir{}, maphash.MakeSeed()
	for t := range 2 {
		for rel := range trees[t].Links {
			at := trees[t].Abs(rel)
			if lt, lrel, _, err := controlpaths.Resolve(at, trees, at, spend); err == nil && lt >= 0 && !trees[lt].Opaque {
				h, d := maphash.String(seed, trees[lt].Abs(lrel)), dir{t, path.Dir(rel)}
				if ps := parents[h]; len(ps) <= maxExtra && !slices.Contains(ps, d) { // one past what the func takes
					parents[h] = append(ps, d)
				}
			}
		}
	}
	return func(d string) (out []string, ok bool) {
		ps := parents[maphash.String(seed, d)]
		if len(ps) > maxExtra {
			return nil, false
		}
		for _, p := range ps {
			out = append(out, trees[p.tree].Abs(p.rel))
		}
		return out, true
	}
}

// claudeEnv is the state of the env map in session-home's claudeState, "" when it sets nothing. Claude Code takes each
// variable in it for its own process before it asks anything, so a PATH there gives it a planted git (#465). A file it
// can't read is an error, as for Tokens: Claude may still read an env there. So is one over 1 MiB: an ordinary session
// leaves a few KiB, and 64 MiB of short names took rootd 1 GiB of heap to parse.
func claudeEnv(home string) (string, error) {
	b, err := wsfs.ReadFile(home, claudeState, 1<<20)
	if errors.Is(err, fs.ErrNotExist) || err == nil && len(bytes.TrimSpace(b)) == 0 {
		return "", nil
	}
	var top map[string]json.RawMessage // by exact name, as JavaScript reads it: a struct's field takes "ENV" too
	if err == nil {
		err = json.Unmarshal(bytes.TrimPrefix(b, []byte("\ufeff")), &top)
	}
	if err != nil {
		return "", fmt.Errorf("session-home's %s can't be read for the env it sets: %v: make it a regular JSON file of at most 1 MiB, or remove it, then attach again", claudeState, err)
	}
	var env bytes.Buffer // without the white space, which Claude Code's next write of the file changes
	if v, ok := top["env"]; ok {
		if err := json.Compact(&env, v); err != nil {
			return "", err
		}
	}
	if s := env.String(); s == "" || s == "{}" || s == "null" {
		return "", nil
	}
	return fmt.Sprintf("env %x", sha256.Sum256(env.Bytes())), nil
}

// includeName is the file git opens for the include path p in the config file it opened as n (git's handle_path_include
// and interpolate_path): ~/ is HOME, %(prefix)/ is the image git's prefix, /usr, and a relative path is from n's dir,
// cut at its last slash and not cleaned, so a ".." after a link climbs from the link's target as git's open does. git
// takes a ":(optional)" prefix as part of the path. "" is an empty path, which names n's dir: git reads no config from a
// dir. Another user's home dir (~user/) is not known: refused.
func includeName(n, p string) (string, error) {
	switch {
	case p == "":
		return "", nil
	case p == "~" || strings.HasPrefix(p, "~/"):
		return Home + p[1:], nil
	case strings.HasPrefix(p, "~"):
		return "", errors.New("another user's home dir, which is not known: name the file another way")
	case strings.HasPrefix(p, "%(prefix)/"):
		if p = strings.TrimPrefix(p, "%(prefix)/"); !path.IsAbs(p) {
			p = "/usr/" + p
		}
		return p, nil
	case path.IsAbs(p):
		return p, nil
	}
	return n[:strings.LastIndexByte(n, '/')+1] + p, nil
}

// paths is a set of tree-relative paths, each a control path with everything under it.
type paths map[string]bool

// cover returns the path in the set that rel, a clean path, is or is below (the nearest one), if any.
func (ps paths) cover(rel string) (string, bool) {
	for p := rel; ; {
		if ps[p] {
			return p, true
		}
		switch i := strings.LastIndexByte(p, '/'); {
		case i >= 0:
			p = p[:i] // path.Dir would read all of p again
		case p != ".":
			p = "."
		default:
			return "", false
		}
	}
}

// below reports whether one of the sorted paths ps is below rel.
func below(ps []string, rel string) bool {
	i, _ := slices.BinarySearch(ps, rel+"/")
	return i < len(ps) && strings.HasPrefix(ps[i], rel+"/")
}

// under reports whether p is below root; root "." is the whole tree.
func under(p, root string) bool {
	_, ok := controlpaths.Under(p, root)
	return ok
}

// index is a tree's symlinks (path: target) and regular .md files, as many as the walk's bound takes (FindRoots).
func index(dir string, spend controlpaths.Spend) (map[string]string, []string, error) {
	links, docs := map[string]string{}, []string(nil)
	err := wsfs.Walk(dir, func(e wsfs.Entry) error {
		if err := spend(e.Rel, controlpaths.LookCost(e.Rel)); err != nil {
			return err
		}
		switch {
		case e.Mode&fs.ModeSymlink != 0:
			l, err := e.Readlink()
			if err != nil {
				return err
			}
			links[e.Rel] = l
			return e.Keep(len(e.Rel) + len(l) + controlpaths.EntryCost)
		case e.Mode.IsRegular() && strings.HasSuffix(e.Name, ".md"):
			docs = append(docs, e.Rel)
			return e.Keep(len(e.Rel) + controlpaths.DocCost)
		case rmtree.IsAside(e.UID, e.Mode):
			return fs.SkipDir // rootd is deleting an earlier session's CODEX_HOME, and no session can enter it
		}
		return nil
	})
	return links, docs, err
}

type sel int

const (
	record  sel = iota // in the manifest, with everything under it
	descend            // not itself, but maybe something under it
	skip               // neither
)

// hashCap is the largest control-path file walk hashes. A larger one is recorded by size and ctime instead: any write
// to it moves its ctime, and a session can't set ctime back, so a change still shows (a chmod or touch shows too). It
// also bounds what is read of an instruction file for its imports (a var: tests lower it).
var hashCap int64 = 64 << 20

// maxEntries and maxBytes bound one walk's manifest (names and values, as printed counts them): a session or task makes
// the tree, and rootd holds the manifest in its heap and in rootd.db. Past either, the attach is refused (tooMany).
var maxEntries, maxBytes = 50_000, 32 << 20

// printed is how many bytes s takes once it is quoted and in JSON, as a reply has it: up to six times its own. In
// rootd.db it takes at most a fifth more, or six bytes more (stored).
func printed(s string) int {
	b, _ := json.Marshal(strconv.QuoteToASCII(s))
	return len(b)
}

const tooMany = "has more control paths than agentbox records (50000, or 32 MiB of them)"

// walk is the manifest of what which says to record in tree t.
func (w *work) walk(t int, which func(rel string, d wsfs.Entry) sel) (map[string]string, error) {
	m := map[string]string{}
	size, mount := 0, [2]string{Workspace, Home}[t]
	err := w.limit.Walk(w.dirs[t], func(e wsfs.Entry) error {
		rel := e.Rel
		if rel == "." {
			return nil
		}
		at := mount + "/" + rel
		if err := w.spend(at, controlpaths.LookCost(rel)); err != nil {
			return err
		}
		switch which(rel, e) {
		case skip:
			if e.IsDir() {
				return fs.SkipDir
			}
			return nil
		case descend:
			return nil
		}
		if len(m) >= maxEntries || size > maxBytes {
			return e.Stop(tooMany)
		}
		size += printed(rel)
		v := ""
		switch t := e.Mode.Type(); {
		case t.IsDir() && w.dirsIn == nil:
			return nil
		case t.IsDir():
			w.dirsIn[rel] = "dir " + e.Mode.String()
			return e.Keep(len(rel) + controlpaths.EntryCost)
		case t&fs.ModeSymlink != 0:
			l, err := e.Readlink()
			if err != nil {
				return err
			}
			v = "link " + l
		case t.IsRegular():
			s, err := w.sum(at, e)
			if err != nil {
				return err
			}
			v = s
		default:
			v = "special " + t.String() // a fifo or device: unusual, so it needs an ack too
		}
		m[rel] = v
		size += printed(v)
		return e.Keep(len(rel) + len(v) + controlpaths.EntryCost)
	})
	return m, err
}

// ControlChanges is the control paths added, changed or removed since the accepted state, sorted. list is the list of it (Baseline).
// reviewed is the control paths of the reviewed snapshot, nil if there is none. With one, the list gives only the names of a workspace's
// paths and the snapshot the state of each: a later release can have more control paths, and two equal snapshots would accept such a
// file though nobody was ever shown it. No snapshot holds session-home, whose paths are absolute, so the list has their state (#453).
func ControlChanges(list, reviewed, cur map[string]string) []string {
	base := list
	if reviewed != nil {
		base = map[string]string{}
		for p, v := range list {
			if !path.IsAbs(p) {
				was, ok := reviewed[p]
				if !ok {
					continue
				}
				v = was
			}
			base[p] = v
		}
	}
	var out []string
	for p, v := range cur {
		if was, ok := base[p]; !ok || was != v {
			out = append(out, p)
		}
	}
	for p := range base {
		if _, ok := cur[p]; !ok {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return out
}

// Baseline is agent's accepted state: the list of its control paths, and the id of its reviewed snapshot, "" for none. Both are empty
// before its first.
func Baseline(db *sql.DB, agent string) (list map[string]string, snapshot string, err error) {
	list = map[string]string{}
	var s string
	err = db.QueryRow(`SELECT manifest, snapshot FROM attach_baseline WHERE agent=?`, agent).Scan(&s, &snapshot)
	if errors.Is(err, sql.ErrNoRows) {
		return list, "", nil
	}
	var raw map[string]string
	if err == nil {
		err = json.Unmarshal([]byte(s), &raw)
	}
	for p, v := range raw {
		list[unstored(p)] = unstored(v)
	}
	return list, snapshot, err
}

// stored is s, a path or its state, as the list has it. JSON holds only UTF-8, and Go writes U+FFFD for any other byte. The list then had a
// name that no file has, and each attach asked about that file again (#1034). So such a string is quoted, after a NUL byte, which no path
// or link's target can have. An older release takes it for another name and still asks.
func stored(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	return "\x00" + strconv.QuoteToASCII(s)
}

// unstored is what stored made s of.
func unstored(s string) string {
	if q, ok := strings.CutPrefix(s, "\x00"); ok {
		s, _ = strconv.Unquote(q) // of a damaged row "", which is no path: the attach asks
	}
	return s
}

// Reviewed is the id of agent's reviewed snapshot, "" for none.
func Reviewed(db *sql.DB, agent string) (snapshot string, err error) {
	if err = db.QueryRow(`SELECT snapshot FROM attach_baseline WHERE agent=?`, agent).Scan(&snapshot); errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return snapshot, err
}

// Digest names a list of control-path changes with the state each path is in now. agent.attach prints it with the
// refusal, and --ack-control-changes must quote it: the ack accepts what the admin was shown, and nothing a task
// changed since. Each path and state is quoted, so no two lists share an encoding.
func Digest(changed []string, cur map[string]string) string {
	h := sha256.New()
	for _, p := range changed {
		v, ok := cur[p]
		WriteState(h, p, v, ok)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// WriteState is what a digest of control-path changes takes of the path p, whose state is v now, or which is gone (not ok).
func WriteState(h io.Writer, p, v string, ok bool) { fmt.Fprintf(h, "%q %q %t\n", p, v, ok) }

// SaveBaseline makes cur, the control paths of the snapshot with that id and of session-home, agent's accepted state.
func SaveBaseline(db *sql.DB, agent string, cur map[string]string, snapshot string) error {
	list := make(map[string]string, len(cur))
	for p, v := range cur {
		list[stored(p)] = stored(v)
	}
	b, _ := json.Marshal(list)
	_, err := db.Exec(`INSERT INTO attach_baseline(agent, manifest, snapshot) VALUES(?,?,?)
		ON CONFLICT(agent) DO UPDATE SET manifest=excluded.manifest, snapshot=excluded.snapshot`, agent, string(b), snapshot)
	return err
}

// SaveWorkspace makes cur, the control paths of a workspace's snapshot alone (Manifest), the workspace's part of agent's accepted state.
// The part of session-home, whose paths are absolute, stays as it is. It returns the reviewed snapshot from before. No attach of the
// agent runs meanwhile: the caller holds its task block.
func SaveWorkspace(db *sql.DB, agent string, cur map[string]string, snapshot string) (before string, err error) {
	next, before, err := Baseline(db, agent)
	if err != nil {
		return "", err
	}
	maps.DeleteFunc(next, func(p, _ string) bool { return !path.IsAbs(p) })
	maps.Copy(next, cur)
	return before, SaveBaseline(db, agent, next, snapshot)
}

// ForgetBaseline drops a removed agent's baseline: a new agent of the same name starts from the empty workspace.
func ForgetBaseline(db *sql.DB, agent string) error {
	_, err := db.Exec(`DELETE FROM attach_baseline WHERE agent=?`, agent)
	return err
}
