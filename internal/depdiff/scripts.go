package depdiff

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"path"
	"regexp"
	"slices"
	"strings"

	"agentbox/internal/controlpaths"
	"agentbox/internal/wsfs"
)

// Where other tools put a link into a .bin/, pnpm writes a script (#1068). First it finds its own directory. Then it adds the directories with what the
// command needs to NODE_PATH, and runs the file.
//
// pnpm has written both parts in many ways. So a line of the second one counts for what it does. The first one has to be that of a release in heads, or
// of a script that the base has. Then the script is as good as a link.

// heads are the SHA-256 sums of the first part, with the release that began to write it, for each major version of pnpm. No other release from 9.0.0 to
// 12.31.0 and 13.0.0-alpha.1 has another one. testdata/pnpm-scripts.json has their text.
var heads = map[string]bool{
	"ef4b76972f29802edfc9a71c806539e6151027c7063b2505f8af546f0be8ede6": true, // 9.0.0, 10.0.0
	"93a5e7ac9fc9133840b9d0281ee9edf023e75cf2132829f00071283a8ccc86ec": true, // 10.10.0, 11.0.0
	"fd9b53d6b52c384d25311b42431e5d10ce822c0f37bfdc3d436562493e2eec4b": true, // 11.7.0
	"97b4d68b1d6d04f0dd481c1219136a8a3c55e43614a13bcb7c0a477b1ecd3127": true, // 11.21.0, 12.0.0
	"5e1106eed75de43387e4c686f3fb5e9df1d69a09d10529367fb77e5db289c3f7": true, // 11.27.1
	"5c9c1efebb89ef1c6f4aa20fb602e6a1d72efbf5c626c6891a652527e2b8b3a6": true, // 11.28.0
	"87b3b5f3b2ccdad88ff7bbfc7fdd860fe6bcf9aeadb23fc96303d6f51a48ed0d": true, // 11.28.1, 12.8.0
	"1cb071c0aead05ab86046bde7f5aa20d22ab6764c708c7c74ff50a77f38eed5a": true, // 11.28.3, 12.8.2
	"f2bed67905f009bd765190bca2d9b7af9267699d3b909c7502cf0b068adcab58": true, // 11.28.12
	"1dc4bbeb089143c4134ce4b217ec13843fd9669d1205bf8a00c9d8040f556714": true, // 12.4.2
	"0e3b254da4f31b1523529cdeb1bca095c05d40585227cde769b8e12430de7388": true, // 12.5.0
	"0968a436a9144c398bfc3a4d60dbea75138bcad4b1aeb02324ce5812c3b59597": true, // 12.6.0
	"34857a3d9b1c898501d7010d277811cdabc92f4929b5eb54b8724356b7ab2128": true, // 12.7.0
	"244b27a90f07c66741ab85e2799fbd14b2eb7399b1d9af18cff4b45c884a3f12": true, // 12.19.0, 13.0.0-alpha.1
}

// reEnd is the second part, with a letter for each line: Z, P, E, P and F for NODE_PATH, C and L for the "if" and each "elif" that finds the program, and
// R for one that runs the file. X is "exit $?", and T is a comment.
var reEnd = regexp.MustCompile(`(?:ZPEPF)?(?:RX|CR(?:LR)*ERF)T?$`)

// fixed are the lines of it that are always the same.
var fixed = map[string]byte{`if [ -z "$NODE_PATH" ]; then`: 'Z', "else": 'E', "fi": 'F', "exit $?": 'X'}

var (
	// reIf finds a program. That can be any one, because a line that runs another one than it should is no R.
	reIf = regexp.MustCompile(`^(el)?if (?:\[ -n "\$(?:exe|msys)" \] && )?(?:\[ -x "\$basedir/[^"$\\\x60]+" \]|command -v [\w./@+-]+ >/dev/null 2>&1); then$`)

	// reWords is a line that has nothing but words for a shell. What stands in quotes has no blank, and a variable stands in double quotes.
	reWords = regexp.MustCompile(`^(?:"(?:[!#%&(-\[\]-_a-~]|\$(?:\w+|@))+"|'[!#%&(-\[\]-_a-~]+'|[\w@%+=:,./ -])+$`)
	reVar   = regexp.MustCompile(`\$(\w+|@)`)

	// reProgram is the first line of a file that says what program runs it, as pnpm reads it.
	reProgram = regexp.MustCompile(`^\s*#!\s*(?:/usr/bin/env(?:\s+-S\s*)?)?\s*(\S+)(.*)`)
)

// ofDir is the text of a script with one name for all three variables that have its directory. A variable counts only if a line of the script sets it,
// since the older first parts have less of them.
func ofDir(text string) string {
	set := map[string]bool{}
	for _, name := range []string{"basedir_abs", "basedir_win"} {
		set["$"+name] = strings.Contains(text, "\n"+name+"=")
	}
	return reVar.ReplaceAllStringFunc(text, func(name string) string {
		if set[name] {
			return "$basedir"
		}
		return name
	})
}

// words are those of a line, or nil if it has more than words. The name of a variable in them stands between two NUL bytes.
func words(line string) []string {
	if !reWords.MatchString(line) {
		return nil
	}
	return strings.Fields(strings.NewReplacer(`"`, "", "'", "").Replace(reVar.ReplaceAllString(line, "\x00${1}\x00")))
}

// fromOwn is a word of a script as a path from the directory of the script, or "" if it doesn't begin with that, or has another variable too.
func fromOwn(word string) string {
	to, ok := strings.CutPrefix(word, "\x00basedir\x00/")
	if !ok || strings.Contains(to, "\x00") {
		return ""
	}
	return to
}

// runs are the words of a line before the file that it runs, and the way there from the directory of the script. The way is "" if it runs none.
func runs(line []string) (program []string, to string) {
	n := len(line) - 2
	if n < 0 || line[n+1] != "\x00@\x00" {
		return nil, ""
	}
	if n > 0 && line[0] == "exec" {
		return line[1:n], fromOwn(line[n])
	}
	return line[:n], fromOwn(line[n])
}

// script reads the file at rel, one in a .bin/ of tree t. to is the way to the file that it runs, as a link has it. says is what else it says: its first
// part, or all of it if the second one isn't as pnpm writes it. Both are "" if it is no such script.
func (d *diff) script(t int, rel string) (to, says string) {
	b, _ := d.readJS(t, rel)
	if bytes.IndexByte(b, 0) >= 0 {
		return "", ""
	}
	text := strings.TrimSuffix(string(b), "\n")
	lines := strings.Split(text, "\n")
	all := make([][]string, len(lines))
	for i, line := range strings.Split(ofDir(text), "\n") {
		if all[i] = words(line); to == "" {
			_, to = runs(all[i])
		}
	}
	p, ok := d.target(t, rel, to)
	if !ok {
		return "", ""
	}
	file, parts := path.Join(p.dir, p.file), make([]byte, len(lines))
	its := d.program(t, file)
	for i, line := range lines {
		w, m := all[i], reIf.FindStringSubmatch(line)
		program, way := runs(w)
		parts[i] = '.'
		switch {
		case fixed[line] != 0:
			parts[i] = fixed[line]
		case strings.HasPrefix(line, "#"):
			parts[i] = 'T'
		case m != nil && m[1] == "":
			parts[i] = 'C'
		case m != nil:
			parts[i] = 'L'
		case way == to:
			if lines[i] = strings.Join(program, " ") + "\x00file"; isPlainRun(program, its, file) {
				parts[i] = 'R'
			}
		case len(w) == 2 && w[0] == "export" && strings.HasPrefix(w[1], "NODE_PATH="):
			places := strings.Split(strings.TrimPrefix(w[1], "NODE_PATH="), ":")
			if !slices.ContainsFunc(places, func(s string) bool { return s != "\x00NODE_PATH\x00" && !looks(rel, s, file) }) {
				parts[i], lines[i] = 'P', "\x00places"
			}
		}
	}
	n := len(lines)
	if end := reEnd.FindIndex(parts); end != nil {
		n = end[0]
	} else if parts[n-1] == 'T' {
		n-- // it has the path of the file
	}
	return to, strings.Join(append(lines[:n:n], ""), "\n") // each line has an end
}

// program is what the first line of the file at rel in tree t says to run it with, or nil.
func (d *diff) program(t int, rel string) []string {
	f, err := wsfs.Open(d.trees[t], rel)
	if err != nil {
		return nil
	}
	defer f.Close()
	b, _ := f.ReadAll(255) // as much as Linux takes of this line. A longer file is an error, and that is fine
	line, _, _ := bytes.Cut(b, []byte("\n"))
	m := reProgram.FindSubmatch(line)
	if m == nil || bytes.IndexByte(line, 0) >= 0 {
		return nil
	}
	return append([]string{string(m[1])}, strings.Fields(string(m[2]))...)
}

// isPlainRun is whether a script runs the file with program as pnpm does: alone, with node, with what its first line says, or with sh if its name says so.
func isPlainRun(program, its []string, file string) bool {
	if len(program) == 0 {
		return true
	}
	program = slices.Clone(program)
	program[0] = strings.TrimSuffix(strings.TrimPrefix(program[0], "\x00basedir\x00/"), ".exe")
	return slices.Equal(program, its) || slices.Equal(program, []string{"node"}) || slices.Equal(program, []string{"sh"}) && path.Ext(file) == ".sh"
}

// looks is whether the word s of the script at rel is a directory where node looks for what the file needs, whoever runs that, or the one where a store
// has all packages.
func looks(rel, s, file string) bool {
	if !strings.HasPrefix(s, "/") { // before 12.6.0 it is a path from the root
		s = path.Join(controlpaths.Workspace, leads(rel, fromOwn(s)))
	}
	dir, ok := strings.CutSuffix(s, "/node_modules")
	return ok && path.Base(dir) != "node_modules" && strings.HasPrefix(path.Join(controlpaths.Workspace, file), strings.TrimSuffix(dir, "/node_modules/.pnpm")+"/")
}

// knows is whether this is the first part of a script of pnpm's, or all of one that the base has (script).
func (d *diff) knows(says string) bool {
	sum := sha256.Sum256([]byte(says))
	if says == "" || heads[hex.EncodeToString(sum[:])] {
		return says != ""
	}
	for !d.js.known[says] && len(d.js.scripts) > 0 {
		_, says := d.script(0, d.js.scripts[0])
		d.js.known[says], d.js.scripts = true, d.js.scripts[1:]
	}
	return d.js.known[says]
}
