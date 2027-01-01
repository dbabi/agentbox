package depdiff

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/depcheck"
	"agentbox/internal/depreport"
)

// pnpmScripts is testdata/pnpm-scripts.json: what pnpm writes into the .bin/ directories of a project at /workspace. The first part of a script is in
// Heads. The second one is in Ends, by the path of the script. Both go by the first release that writes them like this, and Releases has the two of a
// release.
type pnpmScripts struct {
	Heads    map[string]string
	Ends     map[string]map[string]string
	Releases map[string][2]string
}

func sumOf(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

func readScripts(t testing.TB) (s pnpmScripts) {
	b, err := os.ReadFile("testdata/pnpm-scripts.json")
	if err == nil {
		err = json.Unmarshal(b, &s)
	}
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// of are the scripts of a release, with the packages in this version.
func (s pnpmScripts) of(release, version string) files {
	in := func(text string) string { return strings.ReplaceAll(text, "@1.0.0", "@"+version) }
	w := files{}
	for rel, end := range s.Ends[s.Releases[release][1]] {
		w[in(rel)] = run + s.Heads[s.Releases[release][0]] + in(end)
	}
	return w
}

// scripted is the project with these scripts, without them: its lockfile, and what else pnpm installs, in this version.
func scripted(version string) files {
	const store, node = "node_modules/.pnpm/", "#!/usr/bin/env node\n"
	w := files{"packages/w/package.json": `{"name": "w", "version": "1.0.0", "bin": "cli.js"}`, "packages/w/cli.js": run + node,
		"node_modules/w": link + "../packages/w", "packages/w/node_modules/csh": link + "../../../" + store + "csh@" + version + "/node_modules/csh"}
	var pins []string
	for _, p := range [][4]string{ // the package, its "bin", the file that this names, and what that begins with
		{"@s/c", `{"c": "./cli.js"}`, "cli.js", node},
		{"carg", `"a.js"`, "a.js", "#!/usr/bin/env -S node --no-warnings\n"},
		{"cnat", `"bin/native"`, "bin/native", "\x7fELF"},
		{"cnode", `"cli.js"`, "cli.js", node},
		{"csh", `"bin/run.sh"`, "bin/run.sh", "#!/bin/sh\n"},
		{"kid", `"lib/kid.js"`, "lib/kid.js", node},
		{"par", `{}`, "i.js", ""}, // needs @s/c and kid
	} {
		name := p[0]
		to := strings.Replace(name, "/", "+", 1) + "@" + version + "/node_modules/" + name
		w = w.with(withBin(store+to, version, p[1]), files{store + to + "/" + p[2]: run + p[3] + version})
		if up := strings.Repeat("../", strings.Count(name, "/")); name == "@s/c" || name == "kid" {
			w[store+"par@"+version+"/node_modules/"+name] = link + up + "../../" + to
			w[store+"node_modules/"+name] = link + up + "../" + to
		} else {
			w["node_modules/"+name] = link + ".pnpm/" + to
		}
		pins = append(pins, name+" "+version+" "+version[:1])
	}
	w["pnpm-lock.yaml"] = pnpmLock(pins...)
	return w
}

// inStore is what a row wants, with STORE/ in full.
func inStore(want string) string { return strings.ReplaceAll(want, "STORE/", "node_modules/.pnpm/") }

// What the report says of the scripts of a project that had none.
var firstScripts = inStore(`changed, 1 added (only links to it changed): npm @s/c 1.0.0, STORE/@s+c@1.0.0/node_modules/@s/c: STORE/par@1.0.0/node_modules/par/node_modules/.bin/c
changed, 1 added (only links to it changed): npm carg 1.0.0, STORE/carg@1.0.0/node_modules/carg: node_modules/.bin/carg
changed, 1 added (only links to it changed): npm cnat 1.0.0, STORE/cnat@1.0.0/node_modules/cnat: node_modules/.bin/cnat
changed, 1 added (only links to it changed): npm cnode 1.0.0, STORE/cnode@1.0.0/node_modules/cnode: node_modules/.bin/cnode
changed, 2 added (only links to it changed): npm csh 1.0.0, STORE/csh@1.0.0/node_modules/csh: node_modules/.bin/csh packages/w/node_modules/.bin/csh
changed, 1 added (only links to it changed): npm kid 1.0.0, STORE/kid@1.0.0/node_modules/kid: STORE/node_modules/.bin/kid
changed, 1 added (only links to it changed): npm w, node_modules/w: node_modules/.bin/w
`)

// TestPnpmScripts: what any release of pnpm writes into a .bin/ goes with the package that it runs, whatever the base has there (#1068).
func TestPnpmScripts(t *testing.T) {
	s := readScripts(t)
	sums := map[string]bool{}
	for _, head := range s.Heads {
		sums[sumOf(head)] = true
	}
	if !maps.Equal(sums, heads) {
		t.Errorf("heads isn't of the scripts in testdata/pnpm-scripts.json: they have\n%s", strings.Join(slices.Sorted(maps.Keys(sums)), "\n"))
	}
	releases := slices.SortedFunc(maps.Keys(s.Releases), func(a, b string) int {
		order, _ := depcheck.Compare("npm", a, b)
		return order
	})
	one, two := scripted("1.0.0"), scripted("2.0.0")
	was := s.of(releases[len(releases)-1], "1.0.0")
	for _, release := range releases {
		has, then := s.of(release, "1.0.0"), s.of(release, "2.0.0")
		t.Run(release, func(t *testing.T) {
			row{"a first install", files{"packages/w/package.json": one["packages/w/package.json"], "packages/w/cli.js": one["packages/w/cli.js"]}, one.with(has), inStore(`new, 5 added (new code): npm @s/c 1.0.0, STORE/@s+c@1.0.0/node_modules/@s/c: STORE/@s+c@1.0.0/node_modules/@s/c/cli.js STORE/@s+c@1.0.0/node_modules/@s/c/package.json STORE/node_modules/@s/c STORE/par@1.0.0/node_modules/@s/c STORE/par@1.0.0/node_modules/par/node_modules/.bin/c
new, 4 added (new code): npm carg 1.0.0, STORE/carg@1.0.0/node_modules/carg: node_modules/.bin/carg STORE/carg@1.0.0/node_modules/carg/a.js STORE/carg@1.0.0/node_modules/carg/package.json node_modules/carg
new, 4 added (new code): npm cnat 1.0.0, STORE/cnat@1.0.0/node_modules/cnat: node_modules/.bin/cnat STORE/cnat@1.0.0/node_modules/cnat/bin/native STORE/cnat@1.0.0/node_modules/cnat/package.json node_modules/cnat
new, 4 added (new code): npm cnode 1.0.0, STORE/cnode@1.0.0/node_modules/cnode: node_modules/.bin/cnode STORE/cnode@1.0.0/node_modules/cnode/cli.js STORE/cnode@1.0.0/node_modules/cnode/package.json node_modules/cnode
new, 6 added (new code): npm csh 1.0.0, STORE/csh@1.0.0/node_modules/csh: node_modules/.bin/csh STORE/csh@1.0.0/node_modules/csh/bin/run.sh STORE/csh@1.0.0/node_modules/csh/package.json node_modules/csh packages/w/node_modules/.bin/csh packages/w/node_modules/csh
new, 5 added (new code): npm kid 1.0.0, STORE/kid@1.0.0/node_modules/kid: STORE/kid@1.0.0/node_modules/kid/lib/kid.js STORE/kid@1.0.0/node_modules/kid/package.json STORE/node_modules/.bin/kid STORE/node_modules/kid STORE/par@1.0.0/node_modules/kid
new, 3 added (new code): npm par 1.0.0, STORE/par@1.0.0/node_modules/par: STORE/par@1.0.0/node_modules/par/i.js STORE/par@1.0.0/node_modules/par/package.json node_modules/par
new, 2 added (new code): npm w, node_modules/w: node_modules/.bin/w node_modules/w
`)}.check(t, "")
			row{"an upgrade", one.with(has), one.with(has).removed().with(two, then), inStore(`changed, 4 added, 1 changed (new version, changed code): npm @s/c 1.0.0 to 2.0.0, STORE/@s+c@2.0.0/node_modules/@s/c: STORE/@s+c@2.0.0/node_modules/@s/c/cli.js STORE/@s+c@2.0.0/node_modules/@s/c/package.json STORE/node_modules/@s/c STORE/par@2.0.0/node_modules/@s/c STORE/par@2.0.0/node_modules/par/node_modules/.bin/c
changed, 2 added, 2 changed (new version, changed code): npm carg 1.0.0 to 2.0.0, STORE/carg@2.0.0/node_modules/carg: node_modules/.bin/carg STORE/carg@2.0.0/node_modules/carg/a.js STORE/carg@2.0.0/node_modules/carg/package.json node_modules/carg
changed, 2 added, 2 changed (new version, changed code): npm cnat 1.0.0 to 2.0.0, STORE/cnat@2.0.0/node_modules/cnat: node_modules/.bin/cnat STORE/cnat@2.0.0/node_modules/cnat/bin/native STORE/cnat@2.0.0/node_modules/cnat/package.json node_modules/cnat
changed, 2 added, 2 changed (new version, changed code): npm cnode 1.0.0 to 2.0.0, STORE/cnode@2.0.0/node_modules/cnode: node_modules/.bin/cnode STORE/cnode@2.0.0/node_modules/cnode/cli.js STORE/cnode@2.0.0/node_modules/cnode/package.json node_modules/cnode
changed, 2 added, 4 changed (new version, changed code): npm csh 1.0.0 to 2.0.0, STORE/csh@2.0.0/node_modules/csh: node_modules/.bin/csh STORE/csh@2.0.0/node_modules/csh/bin/run.sh STORE/csh@2.0.0/node_modules/csh/package.json node_modules/csh packages/w/node_modules/.bin/csh packages/w/node_modules/csh
changed, 3 added, 2 changed (new version, changed code): npm kid 1.0.0 to 2.0.0, STORE/kid@2.0.0/node_modules/kid: STORE/kid@2.0.0/node_modules/kid/lib/kid.js STORE/kid@2.0.0/node_modules/kid/package.json STORE/node_modules/.bin/kid STORE/node_modules/kid STORE/par@2.0.0/node_modules/kid
changed, 2 added, 1 changed (new version, changed code): npm par 1.0.0 to 2.0.0, STORE/par@2.0.0/node_modules/par: STORE/par@2.0.0/node_modules/par/i.js STORE/par@2.0.0/node_modules/par/package.json node_modules/par
routine, 4 deleted (removed): npm @s/c 1.0.0, STORE/@s+c@1.0.0/node_modules/@s/c
routine, 2 deleted (removed): npm carg 1.0.0, STORE/carg@1.0.0/node_modules/carg
routine, 2 deleted (removed): npm cnat 1.0.0, STORE/cnat@1.0.0/node_modules/cnat
routine, 2 deleted (removed): npm cnode 1.0.0, STORE/cnode@1.0.0/node_modules/cnode
routine, 2 deleted (removed): npm csh 1.0.0, STORE/csh@1.0.0/node_modules/csh
routine, 3 deleted (removed): npm kid 1.0.0, STORE/kid@1.0.0/node_modules/kid
routine, 2 deleted (removed): npm par 1.0.0, STORE/par@1.0.0/node_modules/par
`)}.check(t, "")
			var want strings.Builder
			for line := range strings.Lines(firstScripts) {
				i := strings.LastIndex(line, ": ") + 1
				all := strings.Fields(line[i:])
				if other := slices.DeleteFunc(slices.Clone(all), func(rel string) bool { return was[rel] == has[rel] }); len(other) > 0 {
					item := strings.Replace(line[:i], fmt.Sprint(len(all), " added"), fmt.Sprint(len(other), " changed"), 1)
					want.WriteString(item + " " + strings.Join(other, " ") + "\n")
				}
			}
			row{"another release of pnpm", one.with(was), has, want.String()}.check(t, "")
		})
		was = has
	}
}

// edits are what a script by hand can have in the place of a part of pnpm's.
var edits = []struct{ old, new string }{
	{` "\$@"`, ` -x "$$@"`}, // one more argument
	{`"\$@"`, `-x`},
	{`exec (\S+) `, `exec $1 -x `},
	{`--no-warnings`, `--require=x`},
	{`(exec \S*?)(?:node|sh)([".]|\s)`, `${1}x$2`},   // another program
	{`cli\.js|a\.js|run\.sh|native`, `package.json`}, // another file
	{`@1\.0\.0`, `@3.0.0`},                           // another package, or another place to look
	{`\.pnpm/node_modules`, `x/node_modules`},
	{`/workspace/`, `/x/`},
	{`\$basedir(?:_abs|_win)?`, `$$HOME`},
	{`NODE_PATH=`, `NODE_OPTIONS=`},
	{`NODE_PATH=`, `NODE_PATH=/workspace/node/node_modules:`}, // node_modules/ starts like this
	{`export`, `x`},
	{`command -v \S+ `, `command -v x; x `},
	{`-x "\$basedir/`, `-x "$$basedir/$$(x)`},
	{`node_modules`, `$$(x)`}, // a command in a path
	{`node_modules`, "`x`"},
	{`node_modules`, `";x;"`},
	{`node_modules`, `';x;'`},
}

// reRun is the way to the file in a line that runs it.
var reRun = regexp.MustCompile(`"\$basedir(?:_abs|_win)?((?:/[^"]*"|"/'[^']*') +"\$@")`)

// TestPnpmScriptEdits: a script with a change in any part of any line has an item of its own, but for one in the comment at its end.
func TestPnpmScriptEdits(t *testing.T) {
	const bin = "node_modules/.bin/"
	// check puts each text into the .bin/ for a command that the package has for this file. The first one is as pnpm writes it.
	check := func(t *testing.T, name, file string, texts []string) {
		commands, then := make([]string, len(texts)), files{}
		for i, text := range texts {
			commands[i] = fmt.Sprintf(`"x%d": %q`, i, file)
			then[fmt.Sprint(bin, "x", i)] = run + text
		}
		was := scripted("1.0.0").with(withBin("node_modules/.pnpm/"+name+"@1.0.0/node_modules/"+name, "1.0.0", "{"+strings.Join(commands, ", ")+"}"))
		base, snap, now := t.TempDir(), t.TempDir(), was.with(then)
		was.put(t, base)
		now.put(t, snap)
		odd := map[string]bool{}
		for _, i := range report(t, base, snap, "", was, now).High {
			for _, p := range i.Paths {
				odd[p] = i.Class == depreport.Drift && i.Dir == path.Clean(bin)
			}
		}
		for i, text := range texts {
			if got, ok := odd[fmt.Sprint(bin, "x", i)]; !ok || got != (i > 0) {
				t.Errorf("x%d: drift is %v:\n%s", i, got, text)
			}
		}
	}
	s, done := readScripts(t), map[string]bool{}
	unset := map[string]bool{}
	for release, parts := range s.Releases {
		head, end := s.Heads[parts[0]], s.Ends[parts[1]]
		if !done["head "+parts[0]] {
			t.Run("the first part of "+release, func(t *testing.T) {
				text := end[bin+"cnode"]
				texts := []string{head + text}
				lines := strings.SplitAfter(head, "\n")
				for i := 1; i < len(lines); i++ {
					texts = append(texts, strings.Join(slices.Insert(slices.Clone(lines), i, "x\n"), "")+text)
				}
				check(t, "cnode", "cli.js", texts)
				if i := strings.LastIndex(text, "\n#"); i >= 0 {
					text = text[:i+1]
				}
				for _, name := range []string{"basedir_abs", "basedir_win", "basedir_abs_win"} { // a variable that this first part doesn't set can lead anywhere, whatever a comment says
					if !strings.Contains(head, "\n"+name+"=") {
						comment := "# " + name + "=\n"
						check(t, "cnode", "cli.js", []string{head + text + comment, head + reRun.ReplaceAllString(text, `"$$`+name+`$1`) + comment})
						unset[name] = true
					}
				}
			})
		}
		done["head "+parts[0]] = true
		for name, file := range map[string]string{"carg": "a.js", "cnat": "bin/native", "cnode": "cli.js", "csh": "bin/run.sh"} {
			if done["end "+parts[1]+name] {
				continue
			}
			done["end "+parts[1]+name] = true
			t.Run("the second part of "+release+" for "+name, func(t *testing.T) {
				text, comment := end[bin+name], ""
				if i := strings.LastIndex(text, "\n#"); i >= 0 {
					text, comment = text[:i+1], text[i+1:]
				}
				texts := []string{head + text + comment}
				lines := strings.SplitAfter(strings.TrimSuffix(text, "\n"), "\n")
				for i, line := range lines {
					for _, l := range []string{"x\n" + line, "", strings.TrimSuffix(line, "\n") + " x\n"} {
						changed := slices.Clone(lines)
						changed[i] = l
						texts = append(texts, head+strings.TrimSuffix(strings.Join(changed, ""), "\n")+"\n"+comment)
					}
				}
				texts = append(texts, head+text+comment+"x\n")
				for _, e := range edits {
					re := regexp.MustCompile(e.old)
					for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
						texts = append(texts, head+text[:m[0]]+string(re.ExpandString(nil, e.new, text, m))+text[m[1]:]+comment)
					}
				}
				check(t, name, file, texts)
			})
		}
	}
	if len(unset) < 3 {
		t.Errorf("only %v aren't set by some first part", slices.Sorted(maps.Keys(unset)))
	}
}

// TestStoreScripts: a script goes with the package that it runs only if that one has this command for this file, as a link does.
func TestStoreScripts(t *testing.T) {
	const bin, store = "node_modules/.bin/", "node_modules/.pnpm/"
	s := readScripts(t)
	odd := func(verb, name string) string {
		return "drift, 1 " + verb + " (files changed, in no lockfile): npm .bin, node_modules/.bin: " + bin + name + "\n"
	}
	linked := func(verb, name, script string) string {
		return "changed, 1 " + verb + " (only links to it changed): npm " + name + " 1.0.0, " + store + name + "@1.0.0/node_modules/" + name + ": " + bin + script + "\n"
	}
	for _, release := range []string{"9.0.0", "12.19.0"} {
		one, has := scripted("1.0.0"), s.of(release, "1.0.0")
		base := one.with(has)
		cnode, carg := has[bin+"cnode"], has[bin+"carg"]
		as := func(text, old, new string) string {
			got := regexp.MustCompile(old).ReplaceAllString(text, new)
			if got == text {
				t.Fatalf("%q isn't in a script of pnpm %s", old, release)
			}
			return got
		}
		head := s.Heads[s.Releases[release][0]]
		newer := func(text string) string { return strings.Replace(text, head, head+"# of a newer pnpm\n", 1) }
		byHand := func(text string) string { return as(text, `exec node `, "exec node -y ") }
		withSh := func(text string) string { return as(text, `\bnode\b`, "sh") }
		const sh, js = store + "csh@1.0.0/node_modules/csh/bin/run.sh", store + "cnode@1.0.0/node_modules/cnode/cli.js"
		entry := store + "cnode@2.0.0/node_modules/cnode"
		upgrade := files{"pnpm-lock.yaml": strings.Replace(one["pnpm-lock.yaml"], "cnode@1.0.0':\n    resolution: {integrity: sha512-"+digest('1', 64), "cnode@2.0.0':\n    resolution: {integrity: sha512-"+digest('2', 64), 1)}.
			with(withBin(entry, "2.0.0", `"cli.js"`), files{entry + "/cli.js": "2", "node_modules/cnode": link + ".pnpm/cnode@2.0.0/node_modules/cnode"})
		t.Run(release, func(t *testing.T) {
			for _, r := range []row{
				{"the first ones", one, has, firstScripts},
				{"they are gone", base, has.removed(), regexp.MustCompile(`(?m)^changed, (\d+) added (.*): .*$`).ReplaceAllString(firstScripts, "routine, $1 deleted $2")},
				{"a link in its place", base, files{bin + "cnode": link + "../.pnpm/cnode@1.0.0/node_modules/cnode/cli.js"}, linked("changed", "cnode", "cnode")},
				{"with its places to look in another order", base, files{bin + "cnode": as(cnode, `(cnode@1\.0\.0/node_modules/cnode/node_modules)(.*?)(cnode@1\.0\.0/node_modules)`, "$3$2$1")}, linked("changed", "cnode", "cnode")},
				{"without its places to look, as pnpm can write it", base, files{bin + "cnode": as(cnode, `(?s)if \[ -z "\$NODE_PATH".*?\nfi\n`, "")}, linked("changed", "cnode", "cnode")},
				{"for a shell script that doesn't say what runs it", base.with(files{sh: run + "x\n"}), files{bin + "csh": withSh(as(as(cnode, "cnode", "csh"), `cli\.js`, "bin/run.sh"))}, linked("changed", "csh", "csh")},
				{"with a place to look that can't be one", base, files{bin + "cnode": as(cnode, `/\.pnpm/node_modules`, "/node_modules")}, odd("changed", "cnode")},
				{"with sh for another file", base, files{bin + "cnode": withSh(cnode)}, odd("changed", "cnode")},
				{"with a variable for a program, as the file has it", base.with(files{js: run + "#!\x00X\x00\n"}), files{bin + "cnode": as(cnode, `exec \S+ `, `exec "$$X" `)}, odd("changed", "cnode")},

				{"for a command that the package doesn't have", base, files{bin + "ls": cnode}, odd("added", "ls")},
				{"for another file", base, files{bin + "cnode": as(cnode, `cli\.js`, "package.json")}, odd("changed", "cnode")},
				{"for another package", base, files{bin + "cnode": carg}, odd("changed", "cnode")},
				{"for a file that isn't there", base, files{bin + "cnode": as(cnode, `cnode/cli\.js`, "none/cli.js")}, odd("changed", "cnode")},
				{"for a file of the project", base.with(files{"cli.js": "x"}), files{bin + "cnode": as(cnode, `\.\./[^"']*cli\.js`, "../../cli.js")}, odd("changed", "cnode")},
				{"with a line more, beside an upgrade", base, upgrade.with(files{bin + "cnode": strings.Replace(as(cnode, "@1.0.0", "@2.0.0"), head, head+"x\n", 1)}), odd("changed", "cnode") + "changed, 2 added, 1 changed (new version, changed code): npm cnode 1.0.0 to 2.0.0, STORE/cnode@2.0.0/node_modules/cnode: STORE/cnode@2.0.0/node_modules/cnode/cli.js STORE/cnode@2.0.0/node_modules/cnode/package.json node_modules/cnode\n"},
				{"one that is too large", base, files{bin + "cnode": strings.TrimSuffix(cnode, "\n") + "\n# " + strings.Repeat("x", maxManifest) + "\n"}, odd("changed", "cnode")},

				{"with a first part that nobody knows", base, files{bin + "cnode": newer(cnode)}, odd("changed", "cnode")},
				{"with a first part that another one has", base.with(files{bin + "cnode": newer(cnode)}), files{bin + "carg": newer(carg)}, linked("changed", "carg", "carg")},
				{"by hand, as another one is", base.with(files{bin + "cnode": byHand(cnode)}), files{bin + "carg": byHand(as(carg, "--no-warnings ", ""))}, linked("changed", "carg", "carg")},
				{"by hand, as another one looks for the report", base.with(files{bin + "cnode": byHand(cnode)}), files{bin + "carg": as(byHand(as(carg, "--no-warnings ", "")), `  exec (node -y)  \S+ "\$@"\nfi\n`, "$1\x00file\nfi\n")}, odd("changed", "carg")},
				{"without a first part, beside a file that is no script", base.with(files{bin + "x": "x"}), files{bin + "cnode": run + s.Ends[s.Releases[release][1]][bin+"cnode"]}, odd("changed", "cnode")},
			} {
				r.want = inStore(r.want)
				r.check(t, "")
			}
		})
	}
}

// TestWords: a line has nothing but words if a shell takes each of them as it stands, but for the variables.
func TestWords(t *testing.T) {
	for line, want := range map[string][]string{
		`exec node  "$basedir/../a/cli.js" "$@"`:        {"exec", "node", "\x00basedir\x00/../a/cli.js", "\x00@\x00"},
		`  "$basedir_abs"/'../@s/a+b/cli.js'   "$@"`:    {"\x00basedir_abs\x00/../@s/a+b/cli.js", "\x00@\x00"},
		`export NODE_PATH="/a/node_modules:$NODE_PATH"`: {"export", "NODE_PATH=/a/node_modules:\x00NODE_PATH\x00"},
	} {
		if got := words(line); !slices.Equal(got, want) {
			t.Errorf("words(%q) = %q, not %q", line, got, want)
		}
	}
	for _, line := range []string{"", `x "$(y)"`, "x \"`y`\"", "x `y`", `x $(y)`, `x $y`, `x "${y}"`, `x "y" ; z`, `x;y`, `x & y`, `x | y`, `x > y`, `x < y`, `x "y`, `x 'y`, `x "y z"`, `x "\y"`, `x \y`, `x *`, `x ?`, `x [y]`, `x ~`, `x #y`,
		`(x)`, `{ x`, `! x`, "x\ty", "x\ry", "x\ny", "x \"\n\"", "x \x00y\x00", "x \"\x00y\x00\"", `x "é"`} {
		if got := words(line); got != nil {
			t.Errorf("words(%q) = %q", line, got)
		}
	}
}
