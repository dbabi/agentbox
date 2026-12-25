package devcontainer

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// template is the dev container project's own file for Ubuntu, with its variant filled in.
const template = `// For format details, see https://aka.ms/devcontainer.json. For config options, see the
// README at: https://github.com/devcontainers/templates/tree/main/src/ubuntu
{
	"name": "Ubuntu",
	// Or use a Dockerfile or Docker Compose file. More info: https://containers.dev/guide/dockerfile
	"image": "mcr.microsoft.com/devcontainers/base:resolute"

	// Features to add to the dev container. More info: https://containers.dev/features.
	// "features": {},

	// Use 'postCreateCommand' to run commands after the container is created.
	// "postCreateCommand": "uname -a",
}
`

// report is a report's text, with the fields given and the others empty.
func report(image, packages, lifecycle, refused string) string {
	return fmt.Sprintf(`{"v":1,"image":%q,"packages":[%s],"lifecycle":[%s],"refused":[%s]}`, image, packages, lifecycle, refused)
}

// step is the report's text of a shell command at a pointer.
func step(at, sh string) string {
	b, _ := json.Marshal(sh)
	return `{"at":"` + at + `","sh":` + string(b) + `}`
}

// good are files that have a report, and it.
var good = []struct{ name, in, want string }{
	{"the project's template", template, report("mcr.microsoft.com/devcontainers/base:resolute", ``, ``, `"/name"`)},
	{"nothing", `{}`, report("", ``, ``, ``)},
	{"comments between any two tokens", "/**/{/*a*/\"image\"//b\n:/***/\"ubuntu:26.04\"/*/ */}//c", report("ubuntu:26.04", ``, ``, ``)},
	{"a comment that ends at a carriage return, as an editor shows it", "{//\r\"image\":\"ubuntu:26.04\"//\r\n}", report("ubuntu:26.04", ``, ``, ``)},
	{"no comment in a string", `{"postCreateCommand":"curl http://x/ /* y */ \"//\" \\"}//"`, report("", ``, step("/postCreateCommand", `curl http://x/ /* y */ "//" \`), ``)},
	{"a comma after the last", "{\"postCreateCommand\":[\"make\",\"-j\", /* all */ ],\n\t// none\n}", report("", ``, `{"at":"/postCreateCommand","argv":["make","-j"]}`, ``)},
	{"no comma in a string", `{"postCreateCommand":["a,]",",}"]}`, report("", ``, `{"at":"/postCreateCommand","argv":["a,]",",}"]}`, ``)},
}

// bad are files that have no report, and why.
var bad = []struct{ name, in, why string }{
	{"an empty file", "", "not JSON with comments, at line 1"},
	{"only a comment", "\n// x", "not JSON with comments, at line 2"},
	{"an array", "[]", "it is no JSON object"},
	{"null", " null", "it is no JSON object"},
	{"a string", `"{}"`, "it is no JSON object"},
	{"two values", "{}\n{}", "not JSON with comments, at line 2"},
	{"a value cut off", "{\"image\":\n", "not JSON with comments, at line 2"},
	{"a comment with no end", "{\n/* }", "not JSON with comments, at line 2"},
	{"a comment with half its end", "{/*/}", "not JSON with comments, at line 1"},
	{"a comment with no end after the object", "{}\n/* x", "not JSON with comments, at line 2"},
	{"a string with no end", "{\n\"image}", "not JSON with comments, at line 2"},
	{"a string over two lines", "{\"image\":\"a\nb\"}", "not JSON with comments, at line 1"},
	{"a number that a comment parts", `{"a":1/**/2}`, "not JSON with comments, at line 1"},
	{"only a comma in an object", "{,}", "not JSON with comments, at line 1"},
	{"only a comma in an array", `{"runArgs":[,]}`, "not JSON with comments, at line 1"},
	{"two commas", `{"runArgs":["a",,]}`, "not JSON with comments, at line 1"},
	{"a comma for a value", `{"a":,}`, "not JSON with comments, at line 1"},
	{"a comma after the object", `{},`, "not JSON with comments, at line 1"},
	{"a name with no quotes", `{image:"ubuntu:26.04"}`, "not JSON with comments, at line 1"},
	{"single quotes", `{'image':'ubuntu:26.04'}`, "not JSON with comments, at line 1"},
	{"a byte order mark", "\ufeff{}", "not JSON with comments, at line 1"},
	{"text that is not UTF-8", "{\"name\":\"\xff\"}", "not JSON with comments, at line 1"},
	{"half a surrogate pair", `{"name":"\ud800"}`, "not JSON with comments, at line 1"},
	{"a repeated key", "{\"image\":\"ubuntu:24.04\",\n\"image\":\"ubuntu:26.04\"}", "a repeated key, at line 2"},
	{"a repeated key, once escaped", "{\"image\":\"ubuntu:24.04\",\n\n\"\\u0069mage\":\"ubuntu:26.04\"}", "a repeated key, at line 3"},
	{"a repeated key after a comment of two lines", "/*\n*/ {\"a\":1,\n\"a\":2}", "a repeated key, at line 3"},
	{"a repeated key further down", `{"customizations":{"vscode":[{"a":1,"a":2}]}}`, "a repeated key, at line 1"},
	{"a file that is too big", "{}" + strings.Repeat(" ", MaxBytes-1), "it is over 65536 bytes"},
	{"a report that would be: one long name, many times", `{"postCreateCommand":{"` + strings.Repeat("n", 1<<14) + `":[` + strings.Repeat(`"${",`, 1<<13) + `""]}}`, "its report would be over 65536 bytes"},
	{"a report that would be: names that JSON has to escape", `{"` + strings.Repeat("\u2028", 1<<14) + `":0}`, "its report would be over 65536 bytes"},
}

// TestJSONC: a file is JSON with comments, as editors read it: a comment is // to the line's end or /* to */, never in a
// string, and a comma may follow a last member or element. Anything else that no JSON has is refused, as is a repeated key
// at any depth, whose second value another reader could take. The refusal names the line and holds no text of the file.
func TestJSONC(t *testing.T) {
	for _, c := range good {
		if r, err := Parse([]byte(c.in)); err != nil || string(r.JSON()) != c.want {
			t.Errorf("%s: %v\n got %s\nwant %s", c.name, err, r.JSON(), c.want)
		}
	}
	for _, c := range bad {
		r, err := Parse([]byte(c.in))
		if want := ErrInvalid.Error() + ": " + c.why; !errors.Is(err, ErrInvalid) || err.Error() != want || r.V != 0 {
			t.Errorf("%s: %v, want %q", c.name, err, want)
		}
	}
	full := []byte("{}" + strings.Repeat(" ", MaxBytes-2))
	if _, err := Parse(full); err != nil {
		t.Errorf("a file of %d bytes: %v", len(full), err)
	}
}

// specKeys are the top-level keys of the format's schema that nothing takes: the ones that name commands for the host, its
// paths, its images or its other containers come first.
var specKeys = []string{"initializeCommand", "runArgs", "mounts", "build", "dockerComposeFile", "service", "runServices", "workspaceMount", "workspaceFolder",
	"privileged", "capAdd", "securityOpt", "appPort", "forwardPorts", "portsAttributes", "otherPortsAttributes", "dockerFile", "context", "containerEnv",
	"remoteEnv", "containerUser", "remoteUser", "updateRemoteUserUID", "userEnvProbe", "secrets", "customizations", "hostRequirements", "init", "name",
	"overrideCommand", "overrideFeatureInstallOrder", "postStartCommand", "postAttachCommand", "waitFor", "shutdownAction", "$schema"}

const (
	apt   = "ghcr.io/rocker-org/devcontainer-features/apt-packages:1"
	tools = "ghcr.io/devcontainers/features/"
)

// TestKeyTable: only the table's keys are taken, each as the table says, and every other part of a file is refused by its
// JSON pointer, with the rest still taken: any other key, an image that is no Ubuntu 26.04 base, a feature or an option
// that isn't in the table, a value of another type, and one with a variable or with text that doesn't print as it is.
func TestKeyTable(t *testing.T) {
	for _, k := range specKeys {
		for _, v := range []string{`"x"`, `["x"]`, `{"image":"ubuntu:26.04"}`, `true`} {
			if r, err := Parse([]byte(`{"` + k + `":` + v + `,"image":"ubuntu:26.04"}`)); err != nil || string(r.JSON()) != report("ubuntu:26.04", ``, ``, `"/`+k+`"`) {
				t.Errorf("%s %s: %s %v", k, v, r.JSON(), err)
			}
		}
	}
	if len(keys) != 5 || slices.ContainsFunc(specKeys, func(k string) bool { return keys[k] != nil }) {
		t.Errorf("the table has %d keys", len(keys))
	}
	refs := func(s string) string { return strings.ReplaceAll(s, "/", "~1") }
	for _, c := range []struct{ name, in, want string }{
		{"a key of another case", `{"Image":"ubuntu:26.04"}`, report("", ``, ``, `"/Image"`)},
		{"keys with the pointer's own characters", `{"a/b~c":1,"":2,"postCreateCommand":{"x/y":"true","~":{}}}`,
			report("", ``, step("/postCreateCommand/x~1y", "true"), `"/a~1b~0c","/","/postCreateCommand/~0"`)},
		{"a variable in the image", `{"image":"ubuntu:${localEnv:RELEASE}"}`, report("", ``, ``, `"/image"`)},
		{"an image of another type", `{"image":["ubuntu:26.04"]}`, report("", ``, ``, `"/image"`)},

		{"packages of two features, each once and sorted", `{"features":{"` + apt + `":{"packages":"jq, curl,g++,"},"ghcr.io/devcontainers-extra/features/apt-get-packages:latest":{"packages":"libc6-dev,jq"}}}`,
			report("", `"curl","g++","jq","libc6-dev"`, ``, ``)},
		{"the image's own tools", `{"features":{"` + tools + `git":{},"` + tools + `node:1":{},"` + tools + `python:1.8.2":{},"` + tools + `go:latest":{},"ghcr.io/anthropics/devcontainer-features/claude-code:1.0":{}}}`,
			report("", ``, ``, ``)},
		{"a version of a tool", `{"features":{"` + tools + `node:1":{"version":"lts","packages":"jq"},"` + tools + `go:1":"1.24"}}`,
			report("", ``, ``, `"/features/`+refs(tools)+`node:1/version","/features/`+refs(tools)+`node:1/packages","/features/`+refs(tools)+`go:1"`)},
		{"another option of an apt feature", `{"features":{"` + apt + `":{"upgradePackages":true,"packages":"jq","aptitude":"vim"},"ghcr.io/devcontainers-contrib/features/apt-packages":{"ppas":"ppa:x/y"}}}`,
			report("", `"jq"`, ``, `"/features/`+refs(apt)+`/upgradePackages","/features/`+refs(apt)+`/aptitude","/features/ghcr.io~1devcontainers-contrib~1features~1apt-packages/ppas"`)},
		{"features that aren't in the table", `{"features":{"` + tools + `docker-in-docker:2":{},"` + tools + `node@sha256:` + strings.Repeat("a", 64) + `":{},"` + tools + `node:next":{},"./local":{},"ghcr.io/x/features/node:1":{},"localhost:5000/devcontainers/features/node":{}}}`,
			report("", ``, ``, `"/features/`+refs(tools)+`docker-in-docker:2","/features/`+refs(tools)+`node@sha256:`+strings.Repeat("a", 64)+`","/features/`+refs(tools)+`node:next","/features/.~1local","/features/ghcr.io~1x~1features~1node:1","/features/localhost:5000~1devcontainers~1features~1node"`)},
		{"packages of another type", `{"features":{"` + apt + `":{"packages":["jq"]},"ghcr.io/devcontainers-extra/features/apt-packages:1":{"packages":null}}}`,
			report("", ``, ``, `"/features/`+refs(apt)+`/packages","/features/ghcr.io~1devcontainers-extra~1features~1apt-packages:1/packages"`)},
		{"features in a list", `{"features":["` + apt + `"]}`, report("", ``, ``, `"/features"`)},

		{"commands in the order they run", `{"postCreateCommand":"c","updateContentCommand":["b","-x"],"onCreateCommand":{"z":"a1","a":["a2"]}}`,
			report("", ``, step("/onCreateCommand/z", "a1")+`,{"at":"/onCreateCommand/a","argv":["a2"]},{"at":"/updateContentCommand","argv":["b","-x"]},`+step("/postCreateCommand", "c"), ``)},
		{"a command of lines", `{"postCreateCommand":"set -e\n\tnpm ci && echo <done>"}`, report("", ``, `{"at":"/postCreateCommand","sh":"set -e\n\tnpm ci && echo <done>"}`, ``)},
		{"no command", `{"onCreateCommand":"","updateContentCommand":[],"postCreateCommand":{}}`, report("", ``, ``, ``)},
		{"commands of another type", `{"onCreateCommand":1,"updateContentCommand":null,"postCreateCommand":{"a":{"b":"c"},"d":true,"e":["f",1,["g"]],"h":["","i"],"j":"k"}}`,
			report("", ``, step("/postCreateCommand/j", "k"), `"/onCreateCommand","/updateContentCommand","/postCreateCommand/a","/postCreateCommand/d","/postCreateCommand/e/1","/postCreateCommand/e/2","/postCreateCommand/h/0"`)},
		{"variables", `{"onCreateCommand":"cd ${containerWorkspaceFolder}","updateContentCommand":["cp","${localEnv:HOME}/.netrc","."],"postCreateCommand":{"a":"echo ${b}","c":"echo $HOME $(id) ${"}}`,
			report("", ``, ``, `"/onCreateCommand","/updateContentCommand/1","/postCreateCommand/a","/postCreateCommand/c"`)},
		{"text that doesn't print as it is", `{"onCreateCommand":"true\u001b[8m; id","updateContentCommand":["a","\u202eb"],"postCreateCommand":{"r":"a\rb","n":"\u0000","w":"\u200b"}}`,
			report("", ``, ``, `"/onCreateCommand","/updateContentCommand/1","/postCreateCommand/r","/postCreateCommand/n","/postCreateCommand/w"`)},
	} {
		if r, err := Parse([]byte(c.in)); err != nil || string(r.JSON()) != c.want {
			t.Errorf("%s: %v\n got %s\nwant %s", c.name, err, r.JSON(), c.want)
		}
	}
	// one bad name refuses its whole list, and one signature adds at most 64 packages
	list := func(n int) string {
		var l []string
		for i := range n {
			l = append(l, fmt.Sprintf("p%02d", i))
		}
		return strings.Join(l, ",")
	}
	for in, n := range map[string]int{"jq": 1, list(64): 64, list(65): 0, "": 0, " , ": 0, "jq curl": 0, "jq,curl=8": 0, "jq,-o": 0, "jq,Curl": 0, "jq,./x.deb": 0, "jq,libc6:i386": 0, "jq,x": 0, "${p}": 0} {
		b, _ := json.Marshal(in)
		r, err := Parse([]byte(`{"features":{"` + apt + `":{"packages":` + string(b) + `}}}`))
		if refused := n == 0 && strings.Trim(in, " ,") != ""; err != nil || len(r.Packages) != n || (len(r.Refused) == 1) != refused {
			t.Errorf("packages %.40q: %q, refused %q, %v", in, r.Packages, r.Refused, err)
		}
	}
	for in, ok := range map[string]bool{"ubuntu:26.04": true, "ubuntu:resolute": true, "library/ubuntu:26.04": true, "docker.io/library/ubuntu:resolute": true, "docker.io/ubuntu:26.04": true,
		"mcr.microsoft.com/devcontainers/base:ubuntu-26.04": true, "mcr.microsoft.com/devcontainers/base:ubuntu26.04": true, "mcr.microsoft.com/devcontainers/base:3.0.14-resolute": true,
		"mcr.microsoft.com/devcontainers/base:3-ubuntu26.04": true, "ubuntu": false, "ubuntu:latest": false, "ubuntu:24.04": false, "ubuntu:26.04.1": false, "ubuntu:26.10": false,
		"ubuntu:26.04@sha256:" + strings.Repeat("a", 64): false, "mcr.microsoft.com/devcontainers/base:ubuntu": false, "mcr.microsoft.com/devcontainers/base:noble": false,
		"mcr.microsoft.com/devcontainers/python:3-resolute": false, "ghcr.io/x/ubuntu:26.04": false, "x/ubuntu:26.04": false, "ubuntu:26.04\n": false, "ubuntu:26x04": false, "": false} {
		b, _ := json.Marshal(in)
		if r, err := Parse([]byte(`{"image":` + string(b) + `}`)); err != nil || (r.Image == in) != (ok || in == "") || (len(r.Refused) == 0) != ok {
			t.Errorf("image %q: %q, refused %q, %v", in, r.Image, r.Refused, err)
		}
	}
}

// TestCheck: rootd takes a report only as Parse writes it. Any other encoding, field, order, name or command is refused,
// since what comes out of the unit is as untrusted as the file.
func TestCheck(t *testing.T) {
	whole := report("ubuntu:26.04", `"curl","jq"`, step("/onCreateCommand/a", "true")+`,`+step("/onCreateCommand/b", "true")+`,{"at":"/postCreateCommand","argv":["make",""]}`, `"/name","/"`)
	if r, err := Check([]byte(whole)); err != nil || string(r.JSON()) != whole {
		t.Fatalf("a good report: %s %v", r.JSON(), err)
	}
	for _, c := range []struct{ old, new string }{
		{`"v":1`, `"v":2`}, {`"v":1`, `"v":1.0`}, {`"v":1`, `"V":1`}, {`"v":1,`, ``}, {`"v":1,`, `"v":1,"v":1,`}, {`"v":1,`, `"v":1,"x":1,`}, {`"v":1,`, `"v":1, `}, {`{"v"`, ` {"v"`},
		{`"ubuntu:26.04"`, `"ubuntu:24.04"`}, {`"ubuntu:26.04"`, `null`}, {`"ubuntu:26.04"`, `"\u0075buntu:26.04"`},
		{`"curl","jq"`, `"jq","curl"`}, {`"curl","jq"`, `"jq","jq"`}, {`"jq"`, `"jq=1"`}, {`"jq"`, `"-o"`}, {`["curl","jq"]`, `null`},
		{`/onCreateCommand/a`, `/onCreateCommand/b`}, {`/onCreateCommand/a`, `/onCreateCommand/a/0`}, {`/onCreateCommand/a`, `/initializeCommand`}, {`/onCreateCommand/a`, `onCreateCommand/a`},
		{`/onCreateCommand/a`, `/postCreateCommand/a`}, {`/onCreateCommand/a`, `/onCreateCommand/~2`}, {`"sh":"true"`, `"sh":""`}, {`"sh":"true"`, `"sh":"echo ${x}"`}, {`"sh":"true"`, `"sh":"\u001b[8m"`},
		{`"sh":"true"`, `"sh":"true","argv":["true"]`}, {`"sh":"true"`, `"argv":[]`}, {`["make",""]`, `["","make"]`}, {`["make",""]`, `["make","\r"]`}, {`["make",""]`, `["make","${x}"]`},
		{`"/name"`, `"name"`}, {`"/name"`, `""`}, {`"/name"`, `"/~"`}, {`["/name","/"]`, `null`}, {`]}`, `]}{}`}, {`"/"]`, `"/"` + strings.Repeat(`,"/x"`, 1<<14) + `]`},
	} {
		in := strings.Replace(whole, c.old, c.new, 1)
		if r, err := Check([]byte(in)); in == whole || err == nil || r.V != 0 {
			t.Errorf("%.40q for %q: taken: %s", c.new, c.old, r.JSON())
		}
	}
}

// TestProject: an import takes a file only where the dev container tools look for one, and its commands run in the dir that
// has it. The path is clean, relative and prints as it is.
func TestProject(t *testing.T) {
	for in, want := range map[string]string{".devcontainer.json": ".", ".devcontainer/devcontainer.json": ".", ".devcontainer/go/devcontainer.json": ".",
		"app/.devcontainer.json": "app", "a/b c/.devcontainer/devcontainer.json": "a/b c", "a/.devcontainer/x/devcontainer.json": "a", "it's/.devcontainer.json": "it's",
		"-a/.devcontainer.json": "-a", "...../.devcontainer.json": ".....", ".devcontainer/.devcontainer.json": ".devcontainer",
		"": "", "devcontainer.json": "", "app/devcontainer.json": "", ".devcontainer": "", "x.devcontainer.json": "", ".devcontainer.json/": "", ".devcontainer.jsonc": "",
		".devcontainer/a/b/devcontainer.json": "", "/.devcontainer.json": "", "/w/.devcontainer.json": "", "../.devcontainer.json": "", "a/../.devcontainer.json": "",
		"a/../../.devcontainer.json": "", "./.devcontainer.json": "", "a//.devcontainer.json": "", ".devcontainer/../devcontainer.json": "", ".devcontainer/./devcontainer.json": "",
		"a\n/.devcontainer.json": "", "\u202ea/.devcontainer.json": "", "\x00/.devcontainer.json": "", "\xff/.devcontainer.json": "", ".devcontainer.json\n": ""} {
		if dir, ok := Project(in); dir != want || ok != (want != "") {
			t.Errorf("%q: %q %v, want %q", in, dir, ok, want)
		}
	}
}

// FuzzDevcontainer: no file makes Parse panic, and the report of each one that it takes passes Check and comes back the
// same, so rootd never refuses what an honest unit wrote. No report makes Check panic, and one that it takes is in its one
// encoding.
func FuzzDevcontainer(f *testing.F) {
	for _, c := range good {
		f.Add([]byte(c.in))
		f.Add([]byte(c.want))
	}
	for _, c := range bad[:len(bad)-3] { // not the big ones
		f.Add([]byte(c.in))
	}
	f.Add([]byte(`{"image":"ubuntu:26.04","features":{"` + apt + `":{"packages":"jq,g++"},"` + tools + `node:1":{"version":"lts"},},"onCreateCommand":{"a":"x","b":["y","${z}"]},"updateContentCommand":["make","-j"],"mounts":[],}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if r, err := Check(b); err == nil && string(r.JSON()) != string(b) {
			t.Fatalf("Check takes %s, whose one encoding is %s", b, r.JSON())
		}
		r, err := Parse(b)
		if err != nil {
			if !errors.Is(err, ErrInvalid) || r.V != 0 {
				t.Fatalf("refused with %v and report %s", err, r.JSON())
			}
			return
		}
		got, err := Check(r.JSON())
		if err != nil || string(got.JSON()) != string(r.JSON()) {
			t.Fatalf("the report %s: %v, and back %s", r.JSON(), err, got.JSON())
		}
	})
}
