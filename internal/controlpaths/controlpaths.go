// Package controlpaths is the workspace control-path list (ARCHITECTURE.md §4.2 "Workspace control files can't steer
// later tasks"): the files an agent CLI, an IDE or git reads as config or instructions, or runs. A change to one needs
// an explicit acknowledgement at `taint review` and `agent.attach` (--ack-control-changes). Lockfiles (go.mod,
// go.sum, package-lock.json, ...) are not control paths; the dependency report covers them (§7).
package controlpaths

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"iter"
	"maps"
	"path"
	"slices"
	"strings"

	"agentbox/internal/wsfs"
)

var (
	// Dirs are control paths with everything under them, at any depth of the workspace (one repo per project dir).
	// .git matches a nested repo's dir and a worktree's or submodule's gitdir file alike.
	Dirs = []string{".claude", ".codex", ".agents", ".opencode", ".git", ".devcontainer", ".vscode", ".idea", ".zed"}
	// Files are control paths by base name, at any depth. Codex reads AGENTS.override.md in place of AGENTS.md, and
	// Claude loads CLAUDE.local.md as project memory. An IDE runs the commands of a .devcontainer.json as it does those of
	// .devcontainer, and agentbox workbench import takes them from either (#132).
	Files = []string{".mcp.json", "CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "AGENTS.override.md", ".envrc", "opencode.json", "opencode.jsonc",
		".devcontainer.json"}
	// GitInert is what in a git dir starts no program and changes no setting of git or a CLI: objects, history, refs and the index.
	// Everything else there (config, hooks, info/attributes, anything unknown) is a control path. An index can still make the next
	// git commit take a file that nobody staged, which the review of a workspace finds (internal/githistory, #964).
	GitInert = []string{"objects", "logs", "refs", "index", "HEAD", "ORIG_HEAD", "FETCH_HEAD", "MERGE_HEAD", "COMMIT_EDITMSG", "packed-refs", "description", "lfs"}
)

// Workspace is the workspace's path inside a task or session, which an absolute gitdir: line names. Home is
// session-home's path in an attach: it persists and a session can write it, so a git dir there could change after its
// .git file was acked, and FindRoots refuses one.
const (
	Workspace = "/workspace"
	Home      = "/home/agent"
)

// Is reports whether a workspace-relative, slash-separated path is a control path by its name alone.
func Is(p string) bool {
	segs := strings.Split(strings.Trim(p, "/"), "/")
	for i, s := range segs {
		if slices.Contains(Dirs, s) || (i == len(segs)-1 && slices.Contains(Files, s)) {
			return true
		}
	}
	return false
}

// Changed returns the control paths among changed, in order.
func Changed(changed []string) []string {
	var out []string
	for _, p := range changed {
		if Is(p) {
			out = append(out, p)
		}
	}
	return out
}

// Spend is told what a piece of work takes, in the bytes that it reads or looks through, and the path that it is for: its
// error ends the work. Work that is no reading counts as the bytes that take about as long (#920).
type Spend func(at string, n int) error

// LookCost is what it takes to find out what the entry at rel is, and which of the dirs above it are control paths.
func LookCost(rel string) int { return 1<<10 + len(rel)*(strings.Count(rel, "/")+1)/4 }

// OpenCost is what it takes to open what is at rel, or to find nothing there.
func OpenCost(rel string) int { return 4<<10 + 8*len(rel) }

// Roots are the dirs that are control paths by content, not by name: each venv (a dir holding pyvenv.cfg, whatever its
// name, the workspace root included), each git dir a .git file or link or a commondir file leads to, and each bare repo
// (a dir holding HEAD and either objects and refs or a commondir, links counted). They are workspace-relative; "." is
// the root. Links is every symlink in the workspace (path: target), Docs every regular .md file and Configs every
// git config (the config and config.worktree, a file or a link, of each .git dir and each of GitDirs), for the callers
// that follow links, imports and git's includes from control paths. Leads is each .git file or link and each commondir file that leads
// to a git dir in the workspace (path: the git dir).
type Roots struct {
	Venvs, GitDirs []string
	Links, Leads   map[string]string
	Docs, Configs  []string

	ws       string // the workspace dir
	gitBytes int    // of GitDirs' paths
	// Venvs and GitDirs again: a look at a path takes as long as the path is deep, not as the workspace has git dirs (#920)
	venvs, gitDirs map[string]bool
}

// Is reports whether p is a control path by name or under a root: in a venv its pyvenv.cfg, bin/ (the interpreter
// and activate scripts an IDE runs) and every .pth file (python runs their import lines at startup).
func (r Roots) Is(p string) bool {
	if Is(p) {
		return true
	}
	for v := innermost(p, r.venvs); v != ""; v = innermost(v, r.venvs) {
		if rest, _ := Under(p, v); rest == "pyvenv.cfg" || rest == "bin" || strings.HasPrefix(rest, "bin/") || strings.HasSuffix(rest, ".pth") {
			return true
		}
	}
	return r.GitDir(p) != ""
}

// GitDir returns the innermost git dir root that p is inside, or "": a git dir planted in another one's objects is its
// own git dir, with its own config.
func (r Roots) GitDir(p string) string { return innermost(p, r.gitDirs) }

// innermost returns the innermost of dirs that p is below, or "".
func innermost(p string, dirs map[string]bool) string {
	for i := strings.LastIndexByte(p, '/'); i > 0; i = strings.LastIndexByte(p[:i], '/') {
		if dirs[p[:i]] {
			return p[:i]
		}
	}
	if _, ok := Under(p, "."); ok && dirs["."] {
		return "."
	}
	return ""
}

// IsGitDir reports whether the directory p is a git dir: a .git dir or a root.
func (r Roots) IsGitDir(p string) bool { return path.Base(p) == ".git" || r.gitDirs[p] }

// Inert reports whether p is in the objects, history, refs or index (GitInert) of the innermost git dir it is in, a .git dir
// or a root: the manifest leaves them out.
func (r Roots) Inert(p string) bool {
	_, rest := r.InGit(p)
	return rest != "" && slices.Contains(GitInert, strings.SplitN(rest, "/", 2)[0])
}

// InGit is the innermost git dir that p is in, a .git dir or a root, and p's path below it; both are "" for any other path.
func (r Roots) InGit(p string) (dir, rest string) {
	in, segs := r.GitDir(p), strings.Split(p, "/")
	for i := range len(segs) - 1 {
		if segs[i] == ".git" && (in == "" || i+1 > depth(in)) {
			in = strings.Join(segs[:i+1], "/")
		}
	}
	if rest, ok := Under(p, in); in != "" && ok {
		return in, rest
	}
	return "", ""
}

func depth(p string) int {
	if p == "." {
		return 0
	}
	return strings.Count(p, "/") + 1
}

// Under returns p's path below root, if p is below it. Root "." is the whole workspace.
func Under(p, root string) (string, bool) {
	if root == "." {
		return p, p != "" && p != "."
	}
	rest, ok := strings.CutPrefix(p, root+"/")
	return rest, ok && rest != ""
}

// FindRoots walks the workspace dir ws for Roots. The walk follows no symlink. A .git, commondir or pyvenv.cfg that is
// one, and every gitdir: or commondir path, is resolved as a session's git or kernel would (Resolve), through the
// workspace's links. A git dir outside the workspace is not one (the task can't write there, or it doesn't persist),
// except in session-home, /proc or /dev: FindRoots fails on one there, and on any path to one that passes through them.
// It also fails on a .git or commondir file it can't read in full (gitFileCap) or whose path is not plain (gitPath).
// The agent picks how many of all these the workspace has, so FindRoots fails with a *wsfs.TreeError once what it keeps
// of them passes the walk's bound (wsfs.Entry.Keep), or maxGitDirs.
func FindRoots(ws string, spend Spend) (Roots, error) { return FindRootsIn(nil, ws, spend) }

// FindRootsIn is FindRoots within the limit l.
func FindRootsIn(l *wsfs.Limit, ws string, spend Spend) (Roots, error) {
	r := Roots{Links: map[string]string{}, Leads: map[string]string{}, ws: ws, venvs: map[string]bool{}, gitDirs: map[string]bool{}}
	common := map[string]string{} // dir: the path the commondir file in it names
	head, objects, refs := map[string]bool{}, map[string]bool{}, map[string]bool{}
	type gitfile struct{ g, file, dir string } // a gitdir: line g in file, in the workspace dir dir
	var gitfiles []gitfile
	var linked []string // .git, commondir and pyvenv.cfg entries that are symlinks
	read := func(e wsfs.Entry) ([]byte, error) {
		f, err := e.Open()
		if err != nil {
			return nil, err
		}
		defer f.Close()
		b, err := f.ReadAll(gitFileCap)
		return b, cmp.Or(err, spend(e.Rel, OpenCost(e.Rel)+len(b)))
	}
	err := l.Walk(ws, func(e wsfs.Entry) error {
		if err := spend(e.Rel, LookCost(e.Rel)); err != nil {
			return err
		}
		dir, link := path.Dir(e.Rel), e.Mode&fs.ModeSymlink != 0
		kept := len(e.Rel) + EntryCost
		if link {
			l, err := e.Readlink()
			if err != nil {
				return err
			}
			r.Links[e.Rel] = l
			kept += len(l)
		}
		switch {
		case (e.IsDir() || link) && e.Name == "objects":
			objects[dir] = true
		case (e.IsDir() || link) && e.Name == "refs":
			refs[dir] = true
		case (e.Mode.IsRegular() || link) && e.Name == "HEAD":
			head[dir] = true
		case link && (e.Name == ".git" || e.Name == "commondir" || e.Name == "pyvenv.cfg"):
			linked = append(linked, e.Rel)
			if e.Name == "commondir" {
				kept += PathMax // the path in the file it leads to, read after the walk and kept in common
			}
		case (e.Mode.IsRegular() || link) && (e.Name == "config" || e.Name == "config.worktree"):
			r.Configs = append(r.Configs, e.Rel) // only a git dir's, below
		case link:
		case !e.Mode.IsRegular():
			return nil
		case strings.HasSuffix(e.Name, ".md"):
			r.Docs = append(r.Docs, e.Rel)
			kept = len(e.Rel) + DocCost
		case e.Name == "pyvenv.cfg":
			r.venvs[dir] = true
		case e.Name == ".git" || e.Name == "commondir":
			b, err := read(e)
			if err != nil {
				return r.unread(e.Rel, err)
			}
			g, ok, err := gitPath(b, e.Name == ".git")
			switch {
			case err != nil:
				return r.stop(e.Rel, err)
			case ok && e.Name == ".git":
				gitfiles = append(gitfiles, gitfile{g, e.Rel, dir})
			case ok:
				common[dir] = g
			}
			kept += len(g)
		default:
			return nil
		}
		return e.Keep(kept)
	})
	if err != nil {
		return r, err
	}
	trees := Trees(r.Links, nil)
	for _, g := range gitfiles {
		if err := r.add(trees, spend, g.g, g.file, g.dir); err != nil {
			return r, err
		}
	}
	// a linked .git is the git dir it leads to, or the gitfile there, whose gitdir: git reads relative to the link's
	// dir; a linked commondir or pyvenv.cfg is read the same way
	for _, l := range linked {
		dir, name := path.Dir(l), path.Base(l)
		t, rel, _, err := Resolve(Workspace+"/"+l, trees, l, spend)
		switch {
		case err != nil:
			return r, r.stop(l, err)
		case t > TreeWorkspace:
			return r, fmt.Errorf("%q leads into %s: point it into the workspace", l, trees[t].Why)
		case name == "pyvenv.cfg": // whatever it leads to: python runs the .pth files beside it
			r.venvs[dir] = true
			continue
		case t < 0:
			continue // the session's image: read-only, and nothing in it persists
		}
		b, err := wsfs.ReadFile(ws, rel, gitFileCap)
		if err := spend(l, OpenCost(rel)+len(b)); err != nil {
			return r, err
		}
		switch {
		case errors.Is(err, wsfs.ErrNotRegular) || errors.Is(err, fs.ErrNotExist):
			if name == ".git" { // a dir: the git dir itself
				if err := r.gitDir(l, rel); err != nil {
					return r, err
				}
			}
			continue // a commondir git can't read: git fails
		case err != nil:
			return r, r.unread(l, err)
		}
		g, ok, err := gitPath(b, name == ".git")
		switch {
		case err != nil:
			return r, r.stop(l, err)
		case ok && name == ".git":
			if err := r.add(trees, spend, g, l, dir); err != nil {
				return r, err
			}
		case ok:
			common[dir] = g
		}
	}
	// a bare repo: git finds it from a cwd inside it (safe.bareRepository is explicit only in tasks and attach), with
	// its objects and refs in it or in the dir its commondir names; a .git dir is a control path by name already
	for d := range head {
		if _, c := common[d]; (objects[d] && refs[d] || c) && path.Base(d) != ".git" {
			r.gitDirs[d] = true
		}
	}
	// git reads config, hooks and info from the dir a git dir's commondir names. That dir is then a git dir here too, so
	// which commondir files to follow is settled first: else their order decides it, and two checks can differ (#946)
	maps.DeleteFunc(common, func(d, _ string) bool { return !Is(d) && !r.gitDirs[d] && r.GitDir(d) == "" })
	for _, d := range slices.Sorted(maps.Keys(common)) {
		if err := r.add(trees, spend, common[d], path.Join(d, "commondir"), d); err != nil {
			return r, err
		}
	}
	r.Venvs, r.GitDirs = slices.Sorted(maps.Keys(r.venvs)), slices.Sorted(maps.Keys(r.gitDirs))
	// git reads a git dir's config and config.worktree, not a hook or a branch of that name
	r.Configs = slices.DeleteFunc(r.Configs, func(c string) bool {
		return path.Base(path.Dir(c)) != ".git" && !r.gitDirs[path.Dir(c)]
	})
	return r, nil
}

// RootsOf are the venvs and the bare repos of a tree that nobody checked out, such as a commit's (#956): names gives the path of
// each file, link and submodule in it. There is only the name to go by, so whatever is called HEAD, objects, refs, commondir or
// pyvenv.cfg counts as one, and nothing is followed: a link or a gitdir: line leads somewhere only in a checkout, where FindRoots
// has it. A task picks the names, so RootsOf fails once the dirs that it keeps pass maxGitDirs.
func RootsOf(names iter.Seq[string]) (Roots, error) {
	const (
		head = 1 << iota
		objects
		refs
		common
		venv
	)
	is := map[string]int{"HEAD": head, "objects": objects, "refs": refs, "commondir": common, "pyvenv.cfg": venv}
	has := map[string]int{} // which of them a dir holds
	before, kept := "", 0
	for p := range names {
		at := 0 // the dirs that p shares with the path before it had their look then: one path can have a thousand
		for i := 0; i < min(len(p), len(before)) && p[i] == before[i]; i++ {
			if p[i] == '/' {
				at = i + 1
			}
		}
		for before = p; at < len(p); {
			name, _, isDir := strings.Cut(p[at:], "/")
			what := is[name]
			if isDir && what != objects && what != refs {
				what = 0
			}
			dir := "."
			if at > 0 {
				dir = p[:at-1]
			}
			at += len(name) + 1
			if has[dir]&what == what {
				continue
			}
			if has[dir] == 0 {
				dir = strings.Clone(dir) // the map would keep all of p
				if kept += len(dir) + DocCost; kept > maxGitDirs {
					return Roots{}, errManyDirs
				}
			}
			has[dir] |= what
		}
	}
	r := Roots{venvs: map[string]bool{}, gitDirs: map[string]bool{}}
	for dir, h := range has {
		if h&venv != 0 {
			r.venvs[dir] = true
		}
		if h&head != 0 && (h&objects != 0 && h&refs != 0 || h&common != 0) && path.Base(dir) != ".git" {
			r.gitDirs[dir] = true
		}
	}
	r.Venvs, r.GitDirs = slices.Sorted(maps.Keys(r.venvs)), slices.Sorted(maps.Keys(r.gitDirs))
	return r, nil
}

var errManyDirs = errors.New("has too many directories that could be a venv or a git dir (agentbox holds at most 16 MiB of their paths)")

// add records the git dir that g, a path the git file file in the workspace dir dir names, leads to in a session.
func (r *Roots) add(trees []Tree, spend Spend, g, file, dir string) error {
	p := g
	if !path.IsAbs(g) {
		p = Workspace + "/" + dir + "/" + g // not path.Join: git resolves a ".." after a link from the link's target
	}
	t, rel, _, err := Resolve(p, trees, file, spend)
	switch {
	case err != nil:
		return r.stop(file, err)
	case t > TreeWorkspace:
		return fmt.Errorf("%q names %q, a git dir in %s: point it into the workspace", file, g, trees[t].Why)
	case t == TreeWorkspace:
		return r.gitDir(file, rel)
	}
	return nil // t < 0: the session's image, where nothing a session writes persists
}

// stop is FindRoots' refusal of the file or link at p: err is errGitBig, or one of gitPath's or Resolve's, in fixed words.
func (r *Roots) stop(p string, err error) error {
	return &wsfs.TreeError{Root: r.ws, Path: p, Why: err.Error()}
}

// unread is FindRoots' refusal of the .git or commondir file at p, for the err of reading it.
func (r *Roots) unread(p string, err error) error {
	if errors.Is(err, wsfs.ErrTooLarge) {
		return r.stop(p, errGitBig)
	}
	return fmt.Errorf("%q can't be read in full, so the git dir it names is not known: %v", p, err)
}

// gitDir records rel, the git dir that the .git or commondir file or the link at file leads to.
func (r *Roots) gitDir(file, rel string) error {
	if r.gitBytes += len(rel); r.gitBytes > maxGitDirs {
		return &wsfs.TreeError{Root: r.ws, Path: file, Why: "leads to a git dir, and the git dirs' paths take more than the 16 MiB agentbox holds"}
	}
	r.gitDirs[rel], r.Leads[file] = true, rel
	return nil
}

// EntryCost is what an entry that FindRoots keeps takes beside its strings: a link's place in Links, and in the maps of
// a caller that follows it (internal/rootd/attach). DocCost is the same of one in Docs, of which each npm package has
// one or two.
const (
	EntryCost = 256
	DocCost   = 128
)

// maxGitDirs bounds GitDirs' paths, which the walk can't count: a .git file of ten bytes can lead through the
// workspace's links to one of 64 KiB (a var: a test lowers it).
var maxGitDirs = 16 << 20

// PathMax is the longest path the session's kernel takes (Linux's PATH_MAX), its NUL included. No program there opens a
// longer one as it is written, but one that cleans it first may.
const PathMax = 4096

// gitFileCap is the largest .git or commondir file FindRoots reads: git's own limit for a .git file. A larger one fails
// FindRoots, as one it can't read does: the git dir it names would be no control path.
const gitFileCap = 1 << 20

// errGitBig is a .git or commondir file over gitFileCap.
var errGitBig = errors.New("can't be read in full, as it is over 1 MiB, so the git dir it names is not known")

// errGitPath is a .git or commondir file whose path git and other readers could read differently: git keeps all of
// the line but its trailing CRs and LFs, libgit2 and go-git trim spaces or take the first line, and C code stops at a
// NUL.
var errGitPath = errors.New(`is not one line "gitdir: <path>" (.git) or "<path>" (commondir) with no space at either end and no NUL, ` +
	"as git writes them: git and other readers could take different git dirs from it")

// errGitLong is a .git or commondir file whose path is over PathMax.
var errGitLong = fmt.Errorf("names a path of over %d bytes, which git can't open, but another reader may take a shorter one from it", PathMax-1)

// gitPath is the path a .git file (gitfile) or a commondir file with content b names, as git reads it. ok is false
// for a .git file that does not start "gitdir:": git refuses it.
func gitPath(b []byte, gitfile bool) (string, bool, error) {
	p := string(bytes.TrimRight(b, "\r\n")) // of the trimmed bytes alone: a path is kept, and its file can be 1 MiB
	if gitfile {
		rest, ok := strings.CutPrefix(p, "gitdir:")
		if !ok {
			return "", false, nil
		}
		if p, ok = strings.CutPrefix(rest, " "); !ok {
			return "", false, errGitPath
		}
	}
	if p == "" || strings.ContainsAny(p, "\x00\r\n") || strings.TrimSpace(p) != p {
		return "", false, errGitPath
	}
	if len(p) >= PathMax {
		return "", false, errGitLong
	}
	return p, true, nil
}

// GitIncludes returns the path of each include in b, a git config file (#193): each include.path and each
// includeIf.<condition>.path, whatever the condition, as git's config parser (config.c) reads them, unexpanded. It
// fails where that parser fails, so a line git reads another way can't hide an include, and on a NUL byte, where git
// cuts a value short.
func GitIncludes(b []byte) ([]string, error) {
	s := strings.ReplaceAll(string(b), "\r\n", "\n") // git reads CR LF as LF
	bad := func(i int, why string) error {
		return fmt.Errorf("line %d %s, so what the file includes is not known", 1+strings.Count(s[:min(i, len(s))], "\n"), why)
	}
	if i := strings.IndexByte(s, 0); i >= 0 {
		return nil, bad(i, "has a NUL byte, where git cuts a value short")
	}
	s = strings.TrimPrefix(s, "\ufeff") + "\n" // a UTF-8 BOM; git reads the end of the file as one more LF
	var out []string
	stem := "" // "section." or "section.subsection.": what git puts before each key
	for i := 0; i < len(s); {
		switch c := s[i]; {
		case gitSpace(c):
			i++
		case c == '#' || c == ';':
			i += strings.IndexByte(s[i:], '\n')
		case c == '[':
			sect, j, ok := gitSection(s, i+1)
			if !ok {
				return nil, bad(j, "is not one git parses")
			}
			stem, i = sect+".", j
		case gitAlpha(c):
			j := i + 1
			for gitKeyChar(s[j]) {
				j++
			}
			key := strings.ToLower(s[i:j])
			for s[j] == ' ' || s[j] == '\t' {
				j++
			}
			switch {
			case s[j] == '\n': // no value: true, or an include git refuses
				i = j + 1
				continue
			case s[j] != '=':
				return nil, bad(j, "is not one git parses")
			}
			v, j, ok := gitValue(s, j+1)
			if !ok {
				return nil, bad(j, "is not one git parses")
			}
			if sub, cond := strings.CutPrefix(stem+key, "includeif."); stem+key == "include.path" || cond && strings.HasSuffix(sub, ".path") {
				out = append(out, v)
			}
			i = j
		default:
			return nil, bad(i, "is not one git parses")
		}
	}
	return out, nil
}

// gitSection reads a section header from s[i], after its "[", to its "]", as git's get_base_var does: a name of
// letters, digits, "-" and ".", which git lowercases, then optionally spaces and a quoted subsection, in which "\"
// escapes the next byte. It returns "section" or "section.subsection", and where the header ends.
func gitSection(s string, i int) (string, int, bool) {
	start := i
	for gitKeyChar(s[i]) || s[i] == '.' {
		i++
	}
	name := strings.ToLower(s[start:i])
	switch {
	case s[i] == ']':
		return name, i + 1, name != ""
	case s[i] == '\n' || !gitSpace(s[i]):
		return "", i, false
	}
	for s[i] != '\n' && gitSpace(s[i]) {
		i++
	}
	if s[i] != '"' {
		return "", i, false
	}
	var sub []byte
	for i++; s[i] != '"'; i++ {
		if s[i] == '\\' {
			i++
		}
		if s[i] == '\n' {
			return "", i, false
		}
		sub = append(sub, s[i])
	}
	if s[i+1] != ']' {
		return "", i + 1, false
	}
	return name + "." + string(sub), i + 2, true
}

// gitValue reads a value from s[i], after its "=", to the end of its line, as git's parse_value does: spaces dropped
// at either end unless quoted, "#" or ";" outside quotes starts a comment, and "\" escapes a LF (the value goes on),
// t, b, n, "\" or a quote. It returns the value and where the next line starts.
func gitValue(s string, i int) (string, int, bool) {
	var v []byte
	quote, comment, trim := false, false, 0
	at := func(i int) byte { // past the end, git reads LF again
		if i < len(s) {
			return s[i]
		}
		return '\n'
	}
	for ; ; i++ {
		switch c := at(i); {
		case c == '\n':
			if trim > 0 {
				v = v[:trim]
			}
			return string(v), i + 1, !quote
		case comment:
		case gitSpace(c) && !quote:
			if trim == 0 {
				trim = len(v)
			}
			if len(v) > 0 {
				v = append(v, c)
			}
		case !quote && (c == '#' || c == ';'):
			comment = true
		case c == '"':
			quote, trim = !quote, 0
		case c == '\\':
			i, trim = i+1, 0
			switch e := at(i); e {
			case '\n':
			case 't':
				v = append(v, '\t')
			case 'b':
				v = append(v, '\b')
			case 'n':
				v = append(v, '\n')
			case '\\', '"':
				v = append(v, e)
			default:
				return "", i, false
			}
		default:
			v, trim = append(v, c), 0
		}
	}
}

// gitSpace, gitAlpha and gitKeyChar are git's isspace (no \v or \f), isalpha and iskeychar, all ASCII only.
func gitSpace(c byte) bool   { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }
func gitAlpha(c byte) bool   { return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' }
func gitKeyChar(c byte) bool { return gitAlpha(c) || '0' <= c && c <= '9' || c == '-' }

// Tree is a tree as a session sees it: mounted at Mount, with its symlinks (path in the tree: target). Resolve stops
// at an Opaque tree, whose links are not known, and callers refuse a path into one. Why names the tree in errors.
type Tree struct {
	Mount  string
	Links  map[string]string
	Opaque bool
	Why    string
}

// Abs is rel's path in the session.
func (t Tree) Abs(rel string) string {
	if rel == "." {
		return t.Mount
	}
	return t.Mount + "/" + rel
}

// The trees Trees returns, by index.
const (
	TreeWorkspace = iota
	TreeHome
)

// Trees is what a path an agent wrote can lead to in a session: the workspace and session-home with their links
// (session-home opaque if home is nil), and /proc and /dev, where the kernel resolves names for each process
// (/proc/self/cwd is the workspace), so they are opaque.
func Trees(ws, home map[string]string) []Tree {
	return []Tree{
		{Mount: Workspace, Links: ws, Why: "the workspace"},
		{Mount: Home, Links: home, Opaque: home == nil, Why: "session-home, which a session can change unseen"},
		{Mount: "/proc", Opaque: true, Why: "/proc, where the kernel resolves names for each process"},
		{Mount: "/dev", Opaque: true, Why: "/dev, whose links lead into /proc"},
	}
}

// MaxLinks is how many symlinks Resolve follows for one path, as the kernel does (MAXSYMLINKS).
const MaxLinks = 40

// maxNames and maxResolved are how many names a path that Resolve follows can have, and how many bytes: a walk of a tree
// goes wsfs.MaxDepth dirs deep, below a mount of two names, and a name has at most 255 bytes.
const (
	maxNames    = wsfs.MaxDepth + 2
	maxResolved = maxNames * 256
)

// The two that Resolve can't follow, in words for the link or file that names the path.
var (
	errLinks = fmt.Errorf("leads through more than %d symlinks", MaxLinks)
	errFar   = fmt.Errorf("leads to a path of more than %d names or %d bytes", maxNames, maxResolved)
)

// Resolve follows p, an absolute path in a session, one name at a time through the trees' symlinks, the way the
// session's kernel opens it: a ".." after a link climbs from the link's target. It returns the tree p ends in, or the
// opaque tree it enters first (-1 for neither: the session's image), the path in that tree ("." for its root), and
// the session path of each link it followed. More than MaxLinks links is an error, as it is for the kernel, and so is a
// path that passes through one of more than maxNames names or maxResolved bytes: no tree that a walk took in has it, and
// a link of a few bytes can lead to one of 160 KiB. The work, which spend can end, is for from: a path of a few bytes can
// lead through 40 links of 4 KiB each, below a dir of 64 KiB (#920).
func Resolve(p string, trees []Tree, from string, spend Spend) (int, string, []string, error) {
	todo, cur, names := []string{p}, "/", 0 // todo is what is left of p, then of each link that it leads through
	var via []string
	for len(todo) > 0 {
		if err := spend(from, len(cur)+128); err != nil {
			return -1, "", via, err
		}
		last := len(todo) - 1
		c, rest, more := strings.Cut(todo[last], "/")
		if todo[last] = rest; !more {
			todo = todo[:last]
		}
		switch c {
		case "", ".":
			continue
		case "..":
			cur, names = cur[:max(1, strings.LastIndexByte(cur, '/'))], max(0, names-1)
			continue
		}
		next := strings.TrimSuffix(cur, "/") + "/" + c // cur is clean and c one name: path.Join would read all of cur again
		t, rel := Where(next, trees)
		if t >= 0 && trees[t].Opaque {
			return t, rel, via, nil
		}
		if l, ok := linkAt(trees, t, rel); ok {
			if len(via) == MaxLinks {
				return -1, "", via, errLinks
			}
			via = append(via, next)
			if path.IsAbs(l) {
				cur, names = "/", 0
			}
			todo = append(todo, l)
			continue
		}
		if cur, names = next, names+1; names > maxNames || len(cur) > maxResolved {
			return -1, "", via, errFar
		}
	}
	t, rel := Where(cur, trees)
	return t, rel, via, nil
}

func linkAt(trees []Tree, t int, rel string) (string, bool) {
	if t < 0 {
		return "", false
	}
	l, ok := trees[t].Links[rel]
	return l, ok
}

// Where returns the tree that p, a clean absolute path, is in and p's path there ("." for its root); -1 for none.
func Where(p string, trees []Tree) (int, string) {
	for i, t := range trees {
		if p == t.Mount {
			return i, "."
		}
		if rest, ok := strings.CutPrefix(p, t.Mount+"/"); ok {
			return i, rest
		}
	}
	return -1, ""
}
