package git

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Env is the environment every git command of the service runs with: no system or global config and no prompt, so
// only the repo's own config and the -c and GIT_CONFIG_* settings the service passes apply.
func Env(extra ...string) []string {
	env := []string{"PATH=" + os.Getenv("PATH"), "HOME=/nonexistent", "LC_ALL=C", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0"}
	return append(env, extra...)
}

// gitConfig is set for every git the service runs, but for those that talk to GitHub (Pusher.env). Objects and refs are on
// disk before git reports them written (git's default syncs packs only), so a power cut can't leave a ref or object file
// that git wrote empty. None uses a commit-graph, which git's maintenance writes after some pushes: a commit that a task dates past 2106 gives the next
// one a wrong number there, and git then goes through a history in a wrong order (#956).
var gitConfig = [][2]string{{"core.fsync", "committed,reference"}, {"core.fsyncMethod", "fsync"}, {"core.commitGraph", "false"}}

// configEnv is kv as GIT_CONFIG_* variables, which git takes with the command line's precedence.
func configEnv(kv [][2]string) []string {
	env := []string{"GIT_CONFIG_COUNT=" + strconv.Itoa(len(kv))}
	for i, x := range kv {
		env = append(env, fmt.Sprintf("GIT_CONFIG_KEY_%d=%s", i, x[0]), fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", i, x[1]))
	}
	return env
}

// run runs git with args in repo and returns stdout. A non-zero exit is an error that carries git's stderr, for the
// service's own log only.
func run(ctx context.Context, repo string, env []string, args ...string) ([]byte, error) {
	var stderr bytes.Buffer
	env = append(configEnv(gitConfig), env...)
	c := exec.CommandContext(ctx, "git", append([]string{"-C", repo}, args...)...)
	c.Env, c.Stderr = Env(env...), &stderr
	out, err := c.Output()
	if err != nil {
		return out, fmt.Errorf("git %s: %w: %s", args[0], err, bytes.TrimSpace(stderr.Bytes()))
	}
	return out, nil
}

func git(repo string, args ...string) ([]byte, error) {
	return run(context.Background(), repo, nil, args...)
}

// unmade begins the name of the directory in which CreateRepo makes project. One stays there if the process ends meanwhile.
func unmade(project string) string { return "." + project + ".new-" }

// CreateRepo makes agent's bare repo project under root, idempotently. Its branch is main; every push and fetch
// setting comes from the service at serve time, not from this repo's config.
func CreateRepo(root, agent, project string) error {
	if !reAgent.MatchString(agent) || !ValidProject(project) {
		return errors.New("bad agent or project name")
	}
	repo := Repo(root, agent, project)
	if fi, err := os.Stat(filepath.Join(repo, "HEAD")); err == nil && fi.Mode().IsRegular() {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(repo), 0o700); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(filepath.Dir(repo), unmade(project))
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if _, err := git(tmp, "init", "-q", "--bare", "-b", "main", tmp); err != nil {
		return err
	}
	// a repo appears only complete: a crash leaves a temp dir, never a half-made repo under its name. git init syncs neither of these files,
	// and with an empty one after a power cut the repo could be neither used nor made again
	for _, f := range []string{"HEAD", "config"} {
		if err := syncDir(filepath.Join(tmp, f)); err != nil {
			return err
		}
	}
	if err := os.Rename(tmp, repo); err != nil && !Exists(root, agent, project) {
		return err
	}
	return nil
}

// Exists reports whether agent's repo project is a bare repo under root.
func Exists(root, agent, project string) bool {
	is, err := exists(root, agent, project)
	return is && err == nil
}

// exists is Exists, with an error if the disk doesn't say.
func exists(root, agent, project string) (bool, error) {
	if !reAgent.MatchString(agent) || !ValidProject(project) {
		return false, nil
	}
	fi, err := os.Stat(filepath.Join(Repo(root, agent, project), "HEAD"))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil && fi.Mode().IsRegular(), err
}

// Contains reports whether one of repo's refs that begin with refs contains oid (`git for-each-ref --contains`, §5.3). For refs/heads/, all
// branches: the commit came in through a push the hook accepted, or a person signed for it, so it is the agent's own.
func Contains(repo, oid, refs string) (bool, error) {
	if !ValidOID(oid) {
		return false, nil
	}
	if _, err := git(repo, "cat-file", "-e", oid+"^{commit}"); err != nil {
		return false, nil // no such commit
	}
	out, err := git(repo, "for-each-ref", "--contains", oid, "--format=%(refname)", refs)
	if err != nil {
		return false, err
	}
	return len(bytes.TrimSpace(out)) > 0, nil
}

// Tip is ref's commit in repo, or "" if the ref doesn't exist. git takes the name for a pattern that x/y matches too, so the
// name decides (#956).
func Tip(repo, ref string) (string, error) {
	m, err := tips(context.Background(), repo, ref)
	return m[ref], err
}

// Tips is every branch of repo and its commit.
func Tips(repo string) (map[string]string, error) { return tips(context.Background(), repo, "refs/") }

func tips(ctx context.Context, repo, pattern string) (map[string]string, error) {
	ctx, cancel := context.WithTimeout(ctx, refTime)
	defer cancel()
	out, err := run(ctx, repo, nil, "for-each-ref", "--format=%(objectname) %(refname)", pattern)
	if ctx.Err() != nil {
		err = fmt.Errorf("git for-each-ref took over %v", refTime)
	}
	if err != nil {
		return nil, err
	}
	m := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		oid, ref, ok := strings.Cut(sc.Text(), " ")
		if ok && ValidOID(oid) {
			m[ref] = oid
		}
	}
	return m, sc.Err()
}

// Between is the commits reachable from src and not from dst (all of src's history when dst is "").
func Between(repo, src, dst string) ([]string, error) {
	args := []string{"rev-list", src}
	if dst != "" {
		args = append(args, "--not", dst)
	}
	out, err := git(repo, args...)
	if err != nil {
		return nil, err
	}
	return strings.Fields(string(out)), nil
}

// Ident is who a merge commit names.
var Ident = []string{"GIT_AUTHOR_NAME=agentbox", "GIT_AUTHOR_EMAIL=agentbox@localhost", "GIT_COMMITTER_NAME=agentbox",
	"GIT_COMMITTER_EMAIL=agentbox@localhost"}

// ErrConflict is a merge whose trees conflict: nothing changed.
var ErrConflict = errors.New("the branches conflict")

// MergeCommit makes the commit that merging src into dst gives, without moving any ref: src itself when dst is ""
// (main doesn't exist yet) or an ancestor of src (a fast-forward), else a two-parent commit of `git merge-tree`'s tree.
func MergeCommit(repo, src, dst, msg string, when time.Time) (string, error) {
	if dst == "" {
		return src, nil
	}
	if _, err := git(repo, "merge-base", "--is-ancestor", dst, src); err == nil {
		return src, nil
	}
	out, err := git(repo, "merge-tree", "--write-tree", "--no-messages", dst, src)
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == 1 {
			return "", ErrConflict
		}
		return "", err
	}
	tree := strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0])
	if !ValidOID(tree) {
		return "", fmt.Errorf("merge-tree gave %q", tree)
	}
	date := fmt.Sprintf("%d +0000", when.Unix())
	out, err = run(context.Background(), repo, append(Ident, "GIT_AUTHOR_DATE="+date, "GIT_COMMITTER_DATE="+date), "commit-tree", tree, "-p", dst, "-p", src, "-m", msg)
	if err != nil {
		return "", err
	}
	c := strings.TrimSpace(string(out))
	if !ValidOID(c) {
		return "", fmt.Errorf("commit-tree gave %q", c)
	}
	return c, nil
}

// syncDir fsyncs dir, so the names renamed into it survive a power cut, or a file. A var, for the merge test.
var syncDir = func(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// MoveRef sets ref to oid only if it is still old ("" for a ref that must not exist yet): a compare-and-swap. A ref
// that is elsewhere is errStale; any other refusal (a lock, the disk) is git's error.
func MoveRef(repo, ref, oid, old string) error {
	if old == "" {
		old = strings.Repeat("0", len(oid))
	}
	_, err := git(repo, "update-ref", ref, oid, old)
	if err != nil && (strings.Contains(err.Error(), " but expected ") || strings.Contains(err.Error(), ": reference already exists")) {
		return fmt.Errorf("%w: %v", errStale, err)
	}
	return err
}

// Merged reports whether main already holds the merge of src into dst: main is src (a fast-forward or main created
// from it), or a commit whose parents are dst and src. Reconcile uses it after a restart, so a merge never runs twice.
func Merged(repo, src, dst string) (string, bool, error) {
	main, err := Tip(repo, "refs/heads/main")
	if err != nil || main == "" {
		return "", false, err
	}
	if main == src {
		return main, true, nil
	}
	out, err := git(repo, "rev-list", "--parents", "-n", "1", main)
	if err != nil {
		return "", false, err
	}
	f := strings.Fields(string(out))
	return main, len(f) == 3 && f[1] == dst && f[2] == src, nil
}
