//go:build !race

package depcheck

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// readers are the readers of the hostile files, by the name of a file that each one takes.
var readers = map[string]func([]byte) ([]Pin, error){
	"go.mod": GoMod, "go.work": GoWork, "go.sum": GoSum, "modules.txt": ModulesTxt, "x.go": GoImports, "package-lock.json": NPMLock, "package.json": PackageJSON,
	"Cargo.lock": CargoLock, "uv.lock": UVLock, "requirements.txt": Requirements,
	"yarn.lock": YarnLock, "pnpm-lock.yaml": PnpmLock, "bun.lock": BunLock,
	"RECORD": recordOf("a-1.0.dist-info"), "deep RECORD": recordOf(strings.Repeat("d/", 450) + "a-1.0.dist-info"), "pyvenv.cfg": PyVenv,
	"RECORD in a long folder": func(b []byte) ([]Pin, error) {
		return Record("d/"+strings.Repeat("d", 988)+"/a-1.0.dist-info/RECORD", b)
	},
	"go.mod by its Go version": func(b []byte) ([]Pin, error) {
		GoVersion(b)
		return nil, nil
	},
	"modules.txt by package": func(b []byte) ([]Pin, error) {
		GoPackages(b)
		return nil, nil
	},
	"package-lock.json beside its pins": func(b []byte) ([]Pin, error) {
		_, err := NPMRest(b)
		return nil, err
	},
}

// repeated is head, then unit as often as it fits in 16 MiB, then tail.
func repeated(head, unit, tail string) func() string {
	return func() string {
		return head + strings.Repeat(unit, (MaxFile-len(head)-len(tail))/len(unit)) + tail
	}
}

// numbered is head, then up to n units as far as they fit in 16 MiB, then tail. A unit has one %d or %x, its number.
func numbered(head, unit, tail string, n int) func() string {
	return func() string {
		var b strings.Builder
		b.WriteString(head)
		for i := range n {
			s := fmt.Sprintf(unit, i+1)
			if b.Len()+len(s)+len(tail) > MaxFile {
				break
			}
			b.WriteString(s)
		}
		return b.String() + tail
	}
}

// filled is a file just under both limits: head, then n units that fill 16 MiB, then tail. A unit has one %0*d.
func filled(head, unit, tail string, n int) func() string {
	return func() string {
		width := (MaxFile-len(head)-len(tail))/n - len(unit) + len("%0*d")
		var b strings.Builder
		b.WriteString(head)
		for i := range n {
			fmt.Fprintf(&b, unit, width, i+1)
		}
		return b.String() + tail
	}
}

// nested is a lockfile of version 1 with leaves in the dependencies of depth packages, one in the other.
func nested(depth int, name, leaf string, n int) func() string {
	return numbered(`{"lockfileVersion":1,`+strings.Repeat(`"dependencies":{"`+name+`":{`, depth)+`"dependencies":{`, leaf, `"z":{}}`+strings.Repeat("}}", depth)+"}", n)
}

// sixfold is a lockfile with 150,000 packages, and six that ask for each of them.
func sixfold(head, unit, asker, tail string) func() string {
	return func() string {
		s := numbered(head, unit, "", 150_000)()
		for i := range 6 {
			s = numbered(s+fmt.Sprintf(asker, i), `"%d":"1",`, `"z":""}},`, 150_000)()
		}
		return s + tail
	}
}

const (
	lock3 = `{"lockfileVersion":3,"packages":{`
	lock1 = `{"lockfileVersion":1,"dependencies":{`
	other = `{"lockfileVersion":3,"x":`
	all   = MaxFile
)

// outside is the start of a lockfile whose packages lie in a folder with a long name beside the project.
var outside = lock1 + `"l":{"version":"file:../` + strings.Repeat("n", 980) + `","dependencies":{`

// hostile is a file made to take time or memory. want is what the reader gives: the number of its pins, or its error.
type hostile struct {
	reader, what string
	text         func() string
	want         string
}

// inTOML are files for a reader of TOML. The load stands below free, where every name is allowed: a file that is refused in its first line
// is fast. head is the line with the format. The first six take the most memory (#969).
func inTOML(reader, head, free string) []hostile {
	const values = "\"%x\","
	in := func(what, unit, tail string, n int) hostile {
		return hostile{reader, what, numbered(head+free+"=[\n", unit, tail, n), "0 pins"}
	}
	full := func(what, start, unit, end, want string) hostile {
		return hostile{reader, what, repeated(head+start, unit, end), want}
	}
	return []hostile{
		in("lists eight deep", "[[[[[[[]]]]]]], # %d\n", "]\n", 142_000),
		in("a list of numbers", "%d,\n", "]\n", 999_000),
		in("a list of texts", values, "]\n", 999_000),
		in("a list of small tables", "{a=%d},", "]\n", 499_000),
		in("tables of nine names", "{a=%d,b=1,c=1,d=1,e=1,f=1,g=1,h=1,i=1},", "]\n", 99_900),
		in("tables eight deep", "{a={a={a={a={a={a={a=%d}}}}}}},", "]\n", 124_000),
		{reader, "a table with many names", numbered(head+"["+free+"]\n", "a%d=1\n", "", 999_000), "0 pins"},
		{reader, "a table on one line with many names", numbered(head+free+"={", "a%d=1,", "z=1}\n", 999_000), "0 pins"},
		{reader, "headers with seven new names each", numbered(head, "["+free+".a%d.b.c.d.e.f.g]\n", "", 142_000), "0 pins"},
		{reader, "headers of eight names that differ in the last one", numbered(head, "["+free+".a.b.c.d.e.f.g%x]\n", "", 700_000), "0 pins"},
		{reader, "many tables before many of [[a]]", numbered(numbered(head, "["+free+".a%d]\n", "", 400_000)(), "[["+free+".z]] # %d\n", "", 400_000), "0 pins"},
		{reader, "many of [[a]] with a table below each", numbered(head, "[["+free+".z]]\n["+free+".z.y] # %d\n", "", 330_000), "0 pins"},
		full("more values", free+"=[", "1,", "]\n", "too_many at line 2"),
		full("one long text", free+"=\"", "a", "\"\n", "0 pins"),
		full("one long text of escapes", free+"=\"", `\t`, "\"\n", "0 pins"),
		full("one long comment", "#", "a", "\n", "0 pins"),
		full("comments", "", "#\n", "", "0 pins"),
		full("lines", "", "\n", "", "0 pins"),
		full("comments in a list", free+"=[\n", "#\n", "]\n", "0 pins"),
		full("one long key", "["+free+"]\n", "a", "=1\n", "0 pins"),
		full("one long name in a header", "["+free+".", "a", "]\n", "0 pins"),
		full("one long number", free+"=", "1", "\n", "syntax at line 2"),
		full("an open quote", free+"=\"", "a", "", "syntax at line 2"),
		full("an open list", free+"=", "[", "", "syntax at line 2"),
	}
}

var hash64 = strings.Repeat("1a", 32) // the digits of a SHA-256

const (
	crate = "[[package]]\nname=\"a\"\nversion=\"1.0.0\"\n"
	wheel = "version=1\n[[package]]\nname=\"a\"\nversion=\"1\"\nsource={registry=\"http://r\"}\nwheels=[\n"

	yarn  = "# yarn lockfile v1\n"
	asks  = yarn + "a@1:\n  version \"1\"\n  dependencies:\n"
	pnpm  = "lockfileVersion: '9.0'\n"
	packs = pnpm + "packages:\n"
	free  = pnpm + "settings:\n  a: " // where every name and value is allowed
	bun   = `{"lockfileVersion":1,"packages":{`
)

var hostiles = slices.Concat(inTOML("Cargo.lock", "version=3\n", "patch")[:6], inTOML("uv.lock", "version=1\n", "options"), []hostile{
	{"Cargo.lock", "all its pins", filled("", "[[package]]\nname=\"%0*d\"\nversion=\"1.0.0\"\ndependencies=[\"a\"]\n", "", 190_000), "190000 pins"},
	{"Cargo.lock", "all its pins, each with a source", numbered("", "[[package]]\nname=\"%d\"\nversion=\"1.0.0\"\nsource=\"registry+https://e.co/index\"\n", "", 190_000), "190000 pins"},
	{"Cargo.lock", "more pins", numbered("", "[[package]]\nname=\"%d\"\nversion=\"1.0.0\"\n", "", 300_000), "too_many at line 600001"},
	{"Cargo.lock", "one package again and again", numbered("", "[[package]] # %d\nname=\"a\"\nversion=\"1.0.0\"\n", "", 330_000), "1 pins"},
	{"Cargo.lock", "a bad package after many good ones", numbered("", "[[package]] # %d\nname=\"a\"\nversion=\"1.0.0\"\n", "[[package]]\n", 330_000), "syntax at line 990001"},
	{"Cargo.lock", "packages with no name", numbered("", "[[package]] # %d\n", "", 990_000), "syntax at line 1"},
	{"Cargo.lock", "one package that asks for many", numbered(crate+"dependencies=[\n", "\"%x\",\n", "]\n", 990_000), "1 pins"},
	{"Cargo.lock", "one long request", repeated(crate+"dependencies=[\"", "a ", "\"]\n"), "1 pins"},
	{"Cargo.lock", "one long name", repeated("[[package]]\nversion=\"1.0.0\"\nname=\"", "a-", "\"\n"), "syntax at line 1"},
	{"Cargo.lock", "one long version", repeated("[[package]]\nname=\"a\"\nsource=\"x\"\nversion=\"1.0.0-", "a.", "a\"\n"), "syntax at line 1"},
	{"Cargo.lock", "one long source", repeated(crate+"source=\"", "a", "\"\n"), "syntax at line 1"},

	{"uv.lock", "all its pins", filled("version=1\n", "[[package]]\nname=\"%0*d\"\nversion=\"1\"\nsource={registry=\"https://pypi.org/simple\"}\n", "", 190_000), "190000 pins"},
	{"uv.lock", "all its pins, each with a file", numbered("version=1\n", "[[package]]\nname=\"%[1]d\"\nversion=\"1\"\nsource={registry=\"http://r\"}\nwheels=[{url=\"http://r/%[1]d-1-a.whl\"}]\n", "", 124_000), "124000 pins"},
	{"uv.lock", "more pins", numbered("version=1\n", "[[package]]\nname=\"%d\"\nsource={url=\"x\"}\n", "", 249_000), "too_many at line 600002"},
	{"uv.lock", "one package again and again", numbered("version=1\n", "[[package]] # %d\nname=\"a\"\nsource={url=\"x\"}\n", "", 249_000), "1 pins"},
	{"uv.lock", "a project that asks for many", numbered("version=1\n[[package]]\nname=\"a\"\nsource={virtual=\".\"}\ndependencies=[\n", "{name=\"%x\"},\n", "]\n", 490_000), "1 pins"},
	{"uv.lock", "groups of the whole workspace", numbered("version=1\n[manifest.dependency-groups]\n", "a%[1]d=[{name=\"%[1]d\"}]\n", "", 330_000), "0 pins"},
	{"uv.lock", "wheels on many hosts", numbered(wheel, "{url=\"http://%x/a-1-b.whl\"},\n", "]\n", 499_000), "syntax at line 2"},
	{"uv.lock", "packages with wheels on 40 hosts each", numbered("version=1\n", "[[package]]\nname=\"%d\"\nversion=\"1\"\nsource={registry=\"http://r\"}\nwheels=["+
		numbered("", "{url=\"http://h%d/a\"},", "", 40)()+"]\n", "", 11_000), "11000 pins"},
	{"uv.lock", "wheels of a package with a version of 1,000 bytes", numbered(strings.Replace(wheel, `"1"`, `"1`+strings.Repeat(".1", 490)+`"`, 1), "{url=\"http://r/a-2-b.whl\"}, # %d\n", "]\n", 480_000), "1 pins"},
	{"uv.lock", "wheels of a package with a version of 8 MiB", numbered(strings.Replace(wheel, `"1"`, `"1`+strings.Repeat(".1", 4<<20)+`"`, 1), "{url=\"http://r/a-2-b.whl\"},#%d\n", "]\n", 480_000), "syntax at line 2"},
	{"uv.lock", "hashes of many wheels", numbered(wheel, "{url=\"http://r/a-1-b.whl\",hash=\"sha256:%064x\"},\n", "]\n", all), "1 pins"},
	{"uv.lock", "one wheel with a long name", repeated(wheel+"{url=\"http://r/", "a_", "a-1-b.whl\"}]\n"), "syntax at line 2"},
	{"uv.lock", "one wheel with a long version", repeated(wheel+"{url=\"http://r/a-1", ".1", "-b.whl\"}]\n"), "syntax at line 2"},
	{"uv.lock", "one long name", repeated("version=1\n[[package]]\nsource={url=\"x\"}\nname=\"", "a-", "a\"\n"), "syntax at line 2"},
	{"uv.lock", "one long version", repeated("version=1\n[[package]]\nname=\"a\"\nsource={url=\"x\"}\nversion=\"1", ".1", "\"\n"), "syntax at line 2"},
	{"uv.lock", "one long source", repeated("version=1\n[[package]]\nname=\"a\"\nsource={url=\"", "/", "\"}\n"), "syntax at line 2"},

	{"requirements.txt", "all its pins", filled("", "%0*d==1.0\n", "", 190_000), "190000 pins"},
	{"requirements.txt", "all its pins, each with a hash", numbered("", "%d==1 --hash=sha256:"+hash64+"\n", "", 186_000), "186000 pins"},
	{"requirements.txt", "all its pins are files", numbered("", "-r %d.txt\n", "", 190_000), "190000 pins"},
	{"requirements.txt", "one line again and again", repeated("", "a==1\n", ""), "too_many at line 200001"},
	{"requirements.txt", "comments", repeated("", "#\n", ""), "too_many at line 200001"},
	{"requirements.txt", "one requirement over many lines", numbered("a==1", " \\\n--hash=sha256:%064x", "\n", 199_000), "1 pins"},
	{"requirements.txt", "one requirement with many hashes on its line", numbered("a==1", " --hash=sha256:%064x", "\n", all), "1 pins"},
	{"requirements.txt", "one long comment", repeated("#", "a", "\n"), "0 pins"},
	{"requirements.txt", "one long comment of signs", repeated("a==1", " #", "\n"), "1 pins"},
	{"requirements.txt", "one long comment about coding", repeated("#", "coding", "\n"), "0 pins"},
	{"requirements.txt", "white space", repeated("", " ", "\n"), "0 pins"},
	{"requirements.txt", "white space over many lines", repeated("a==1", strings.Repeat(" ", 90)+"\\\n", " \n"), "1 pins"},
	{"requirements.txt", "one line of words", repeated("a==1 ", "a ", "\n"), "syntax at line 1"},
	{"requirements.txt", "one line of options", repeated("a==1 ", "--hash ", "\n"), "syntax at line 1"},
	{"requirements.txt", "one long name", repeated("", "a-", "a==1\n"), "syntax at line 1"},
	{"requirements.txt", "one long version", repeated("a==1", ".1", "\n"), "syntax at line 1"},
	{"requirements.txt", "one long marker", repeated("a==1;", "a", "\n"), "syntax at line 1"},
	{"requirements.txt", "one long value", repeated("-r ", "../", "a\n"), "syntax at line 1"},

	{"go.mod", "all its pins", filled("module m\n", "require e.co/%0*d v1.0.0\n", "", 199_999), "199999 pins"},
	{"go.mod", "replaces", filled("module m\n", "replace e.co/%0*d => ../x\n", "", 199_999), "199999 pins"},
	{"go.mod", "excludes", filled("module m\n", "exclude e.co/%0*d v1.0.0\n", "", 199_999), "0 pins"},
	{"go.mod", "retracts", filled("module m\n", "retract [v1.0.0, v1.0.1] // %0*d\n", "", 199_999), "0 pins"},
	{"go.mod", "retracts in a block with a long comment", numbered("module m\n"+strings.Repeat("//"+strings.Repeat("x", 1021)+"\n", 2048)+"retract (\n", "v1.0.%d\n", ")\n", 1000), "0 pins"},
	{"go.mod", "lines", repeated("module m\n", "\n", ""), "too_many at line 200001"},
	{"go.mod", "comments", repeated("", "//\n", ""), "too_many at line 200001"},
	{"go.mod", "blocks opened again and again", numbered("", "require ( // %d\n", "", 200_000), "syntax at line 200001"},
	{"go.mod", "unknown words", numbered("", "x%d\n", "", 200_000), "syntax at line 1"},
	{"go.mod", "one line of words", repeated("require ", "x ", "\n"), "syntax at line 1"},
	{"go.mod", "one line of brackets", repeated("retract ", "[", "\n"), "syntax at line 1"},
	{"go.mod", "lines of brackets", repeated("module m\n", "retract "+strings.Repeat("[", 4088)+"\n", ""), "syntax at line 2"},
	{"go.mod", "a block of brackets", repeated("module m\nretract (\n", strings.Repeat("[", 4096)+"\n", ")\n"), "syntax at line 3"},
	{"go.mod", "lines of commas", repeated("module m\n", "x "+strings.Repeat(",", 4094)+"\n", ""), "syntax at line 2"},
	{"go.mod", "one long word", repeated("module ", "x", "\n"), "syntax at line 1"},
	{"go.mod", "an open quote", repeated(`module "`, "x", ""), "syntax at line 1"},
	{"go.mod", "an open quote over many lines", repeated("module `", strings.Repeat("x", 99)+"\n", ""), "syntax at line 1"},
	{"go.mod", "white space", repeated("module m\n", strings.Repeat(" ", 4096)+"\n", ""), "0 pins"},

	{"go.work", "all its pins", filled("go 1.26\n", "replace e.co/%0*d => ../x\n", "", 199_999), "199999 pins"},
	{"go.work", "uses", filled("go 1.26\n", "use ./%0*d\n", "", 199_999), "0 pins"},
	{"go.mod by its Go version", "lines without one", repeated("module m\n", "x\n", ""), "0 pins"},
	{"go.mod by its Go version", "a long way to it", repeated("module m\ngo", " ", "1.26\n"), "0 pins"},
	{"go.mod by its Go version", "empty blocks", repeated("module m\n", "go ()\n", ""), "0 pins"},
	{"go.mod by its Go version", "one line of commas", repeated("module m\ngo ", ",", "\n"), "0 pins"},
	{"go.mod by its Go version", "one line of words", repeated("module m\ngo 1.20 ", "x ", "\n"), "0 pins"},
	{"go.mod by its Go version", "one long word", repeated("module m\ngo 1.0x", "*", "\n"), "0 pins"},
	{"go.work", "lines of commas", repeated("go 1.26\n", "x "+strings.Repeat(",", 4094)+"\n", ""), "syntax at line 2"},

	{"go.sum", "all its pins", filled("", "e.co/%0*d v1.0.0 h1:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\n", "", 200_000), "200000 pins"},
	{"go.sum", "more pins", numbered("", "e.co/%d v1.0.0 h1:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\n", "", all), "too_many at line 200001"},
	{"go.sum", "one line again and again", repeated("", "e.co/m v1.0.0 h1:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\n", ""), "1 pins"},
	{"go.sum", "lines", repeated("", "\n", ""), "0 pins"},
	{"go.sum", "one line of words", repeated("", "x ", ""), "syntax at line 1"},
	{"go.sum", "one long word", repeated("", "x", " v1.0.0 h1:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\n"), "syntax at line 1"},

	{"modules.txt", "all its pins", filled("", "# e.co/%0*d v1.0.0\n", "", 200_000), "200000 pins"},
	{"modules.txt", "more pins", numbered("", "# e.co/%d v1.0.0\n", "", all), "too_many at line 200001"},
	{"modules.txt", "packages", numbered("# m v1.0.0\n", "m/%d\n", "", all), "1 pins"},
	{"modules.txt", "packages in the path of another module", numbered("# m/a v1.0.0\nm/a\n# m v1.0.0\n", "m/a/%x\n", "", all), "too_many"},
	{"modules.txt", "packages of a module in two versions", numbered("# m v1.0.0\nm/a\n# m v1.1.0\n", "m/a/%x\n", "", all), "2 pins"},
	{"modules.txt", "packages of a module in two versions, in the path of another module", numbered("# m/a v1.0.0\nm/a\n# m v1.0.0\nm/a/b\n# m v1.1.0\n", "m/a/b/%x\n", "", all), "too_many"},
	{"modules.txt", "deep ones", numbered("# m/a v1.0.0\nm/a\n# m v1.0.0\n", "m/a/"+strings.Repeat("a/", 500)+"%x\n", "", all), "16633 pins"},
	{"modules.txt by package", "packages", numbered("# m v1.0.0\n", "m/%x\n", "", all), "0 pins"},
	{"modules.txt by package", "modules with a package each", numbered("", "# %[1]x v1.0.0\n%[1]x\n", "", 200_000), "0 pins"},
	{"modules.txt by package", "Go versions", repeated("# m v1.0.0\nm\n", "## go 1;go 1\n", ""), "0 pins"},
	{"modules.txt", "one long note", repeated("# m v1.0.0\n## ", "go 1;", "\nm\n"), "syntax at line 2"},
	{"modules.txt", "one line of words", repeated("# ", "x ", ""), "syntax at line 1"},
	{"modules.txt", "one long path", repeated("# ", "x", " v1.0.0"), "syntax at line 1"},
	{"modules.txt", "one long target", repeated("# x v1.0.0 => ./", "x", ""), "syntax at line 1"},

	{"x.go", "all its pins", filled("package p\nimport (\n", "\"e.co/%0*d\"\n", ")\n", 200_000), "200000 pins"},
	{"x.go", "more pins", numbered("package p\n", "import \"e%d\"\n", "", all), "too_many at line 200002"},
	{"x.go", "the shortest imports", repeated("package p;import(", `"e";`, ")\n"), "too_many at line 1"},
	{"x.go", "the shortest imports with a name", repeated("package p;import(", "a\"e\"\n", ")\n"), "too_many at line 200001"},
	{"x.go", "signs that Go doesn't have", repeated("package p\nimport ", "#", "\n"), "syntax at line 2"},
	{"x.go", "bad bytes in a comment", repeated("package p\n/*", "\x00", "*/\n"), "syntax at line 2"},
	{"x.go", "bad escapes in a path", repeated("package p\nimport \"", `\q`, "\"\n"), "syntax at line 2"},
	{"x.go", "comments that name another line", repeated("package p\n", "//line x:1\n", ""), "0 pins"},
	{"x.go", "lines", repeated("", "\n", "package p\n"), "0 pins"},
	{"x.go", "comments", repeated("", "//\n", "package p\n"), "0 pins"},
	{"x.go", "an open comment", repeated("package p\n/*", "\n", ""), "syntax at line 2"},
	{"x.go", "an open quote", repeated("package p\nimport `", "a\n", ""), "syntax at line 2"},
	{"x.go", "brackets", repeated("package p\nimport ", "(", ""), "syntax at line 2"},
	{"x.go", "commas", repeated("package p\nimport ", ",", ""), "syntax at line 2"},
	{"x.go", "one long path", repeated("package p\nimport \"", "a", "\"\n"), "syntax at line 2"},

	{"package-lock.json", "all its pins", filled(lock3, `"node_modules/%0*d":{"version":"1.0.0","integrity":"x"},`, `"":{}}}`, 200_000), "200000 pins"},
	{"package-lock.json", "all its pins, each with a source", numbered(lock3, `"node_modules/%d":{"version":"1.0.0","resolved":"https://e.co/x"},`, `"":{}}}`, 200_000), "200000 pins"},
	{"package-lock.json", "all pins of version 1", filled(lock1, `"%0*d":{"version":"1.0.0","integrity":"x"},`, `"z":{}}}`, 199_999), "200000 pins"},
	{"package-lock.json", "more pins", numbered(lock3, `"node_modules/%d":{},`, `"":{}}}`, all), "too_many"},
	{"package-lock.json", "more pins of version 1", numbered(lock1, `"%d":{},`, `"z":{}}}`, all), "too_many"},
	{"package-lock.json", "links", numbered(lock3, `"node_modules/%d":{"link":true,"resolved":""},`, `"":{}}}`, 200_000), "200000 pins"},
	{"package-lock.json", "all its pins are requests", filled(lock3+`"":{"dependencies":{`, `"%0*d":"/",`, `"z":"/"}}}}`, 199_999), "200000 pins"},
	{"package-lock.json", "all its pins are requests of a package with a path near 1,024 bytes", numbered(lock3+`"`+strings.Repeat("n", 1000)+`":{"dependencies":{`, `"%d":"/",`, `"z":"/"}}}}`, 66_000), "66001 pins"},
	{"package-lock.json", "more requests", numbered(lock3+`"":{"dependencies":{`, `"%x":"/",`, `"z":"/"}}}}`, all), "too_many"},
	{"package-lock.json", "requests for many ranges", numbered(lock3+`"node_modules/a":{},`, `"%d":{"dependencies":{"a":"`+strings.Repeat("1 ", 127)+`1"}},`, `"":{}}}`, all), "1 pins"},
	{"package-lock.json", "six requests for each package", sixfold(lock3+`"node_modules/z":{},`, `"node_modules/%d":{},`, `"%d":{"dependencies":{`, `"":{}}}`), "150001 pins"},
	{"package-lock.json", "six requests for each package of version 1", sixfold(lock1, `"%d":{},`, `"p%d":{"requires":{`, `"z":{}}}`), "150007 pins"},
	{"package-lock.json", "the same with most of the text that fits", sixfold(lock1+`"l":{"version":"file:`+strings.Repeat("n", 380)+`","dependencies":{`,
		`"%d":{"requires":{"1":""}},`, `"p%d":{"requires":{`, `"z":{}}}}}`), "150008 pins"},
	{"package-lock.json", "a request for each package from one with a path of 8 MiB", numbered(numbered(lock3+`"node_modules/z":{"dependencies":{"a":"/"}},`, `"node_modules/%d":{},`,
		`"`+strings.Repeat("p", 8<<20)+`":{"dependencies":{`, 150_000)(), `"%d":"1",`, `"z":""}}}}`, 150_000), "syntax"},
	{"package-lock.json", "optional peers with no entry", numbered(numbered(lock3+`"":{"peerDependenciesMeta":{`, `"%d":{"optional":true},`, `"z":{"optional":true}},"peerDependencies":{`, 399_000)(), `"%d":"1",`, `"z":""}}}}`, 399_000), "0 pins"},
	{"package-lock.json", "one request of each entry", numbered(lock3, `"%d":{"dependencies":{"a":"/"}},`, `"":{}}}`, 199_000), "199000 pins"},
	{"package-lock.json", "four lists of requests in each entry", numbered(lock3+`"node_modules/a":{},`, `"%d":{"dependencies":{"a":""},"devDependencies":{"a":""},"optionalDependencies":{"a":""},"peerDependencies":{"a":""}},`, `"":{}}}`, 79_000), "1 pins"},
	{"package-lock.json", "one long request", repeated(lock3+`"":{"dependencies":{"a":"`, "1", `"}}}}`), "syntax"},
	{"package-lock.json", "entries that are no pins", numbered(lock3, `"%d":{},`, `"":{}}}`, 399_000), "0 pins"},
	{"package-lock.json", "more entries that are no pins", numbered(lock3, `"%d":{},`, `"":{}}}`, all), "too_many"},
	{"package-lock.json", "packages and dependencies", numbered(numbered(`{"lockfileVersion":2,"packages":{`, `"node_modules/%d":{"version":"1.0.0"},`, `"":{}},"dependencies":{`, 100_000)(), `"p%d":{"version":"1.0.0"},`, `"z":{}}}`, 99_999), "200000 pins"},
	{"package-lock.json", "a long way to the target of a link with many packages below it", numbered(`{"lockfileVersion":2,"packages":{"lib":{},"node_modules/l":{"link":true,"resolved":"`+strings.Repeat("./", 4<<20)+
		`lib"}},"dependencies":{"l":{"dependencies":{`, `"%d":{},`, `"z":{}}}}}`, 399_000), "syntax"},
	{"package-lock.json", "links to one folder, each with the same packages", numbered(lock1, `"l%d":{"version":"file:`+strings.Repeat("n", 980)+
		`","dependencies":{`+numbered("", `"%d":{},`, `"z":{}`, 2000)()+"}},", `"z":{}}}`, 199), "too_many"},
	{"package-lock.json", "the same with packages that packages has too", numbered(numbered(`{"lockfileVersion":2,"packages":{`, `"`+strings.Repeat("n", 980)+`/node_modules/%d":{},`,
		`"":{}},"dependencies":{`, 2000)(), `"l%d":{"version":"file:`+strings.Repeat("n", 980)+`","dependencies":{`+numbered("", `"%d":{},`, `"z":{}`, 2000)()+"}},", `"z":{}}}`, 198), "2200 pins"},
	{"package-lock.json", "a folder outside the project with many packages", numbered(outside, `"%d":{"requires":{"1":""}},`, `"z":{}}}}}`, 199_000), "too_many"},
	{"package-lock.json", "the same with most of the paths that fit", numbered(outside, `"%d":{"requires":{"1":""}},`, `"z":{}}}}}`, 66_000), "66002 pins"},
	{"package-lock.json", "all pins below 60 packages", nested(60, "a", `"%d":{"version":"1.0.0"},`, 70_000), "70061 pins"},
	{"package-lock.json", "all pins with a path near 1,024 bytes", nested(4, strings.Repeat("n", 236), `"%d":{"version":"1.0.0","resolved":"https://e.co/%[1]d"},`, 63_000), "63005 pins"},
	{"package-lock.json", "all pins with such a path in upper case", nested(4, strings.Repeat("N", 236), `"%d":{"version":"1.0.0","resolved":"https://e.co/%[1]d"},`, 63_000), "63005 pins"},
	{"package-lock.json", "packages nested in packages", repeated(`{"lockfileVersion":1,`, `"dependencies":{"a":{`, ""), "syntax at line 1"},
	{"package-lock.json", "4,000 packages nested in packages", nested(4000, "a", `"%d":{},`, 1), "syntax"},
	{"package-lock.json", "4,000 packages with long names, nested below a link that leads out", numbered(lock1+`"l":{"version":"file:../x",`+
		strings.Repeat(`"dependencies":{"`+strings.Repeat("n", 900)+`":{`, 4000)+`"dependencies":{`, `"%d":{},`, `"z":{}}`+strings.Repeat("}}", 4000)+"}}}", 1), "syntax"},
	{"package-lock.json", "nested lists", repeated(other, "[", ""), "syntax at line 1"},
	{"package-lock.json", "nested objects", repeated(other, `{"a":`, ""), "syntax at line 1"},
	{"package-lock.json", "one long string", repeated(other+`"`, "a", `"}`), "0 pins"},
	{"package-lock.json", "one long string of escapes", repeated(other+`"`, `\u0041`, `"}`), "0 pins"},
	{"package-lock.json", "an open quote", repeated(other+`"`, "a", ""), "syntax at line 1"},
	{"package-lock.json", "names that nobody reads", numbered(other+"{", `"%x":0,`, `"z":0}}`, all), "0 pins"},
	{"package-lock.json", "commas", repeated(other+"[", "0,", "0]}"), "0 pins"},
	{"package-lock.json", "one long number", repeated(`{"lockfileVersion":`, "1", "}"), "version"},
	{"package-lock.json", "lines", repeated(`{"lockfileVersion":3`, "\n", "}"), "0 pins"},
	{"package-lock.json", "one long key", repeated(lock3+`"node_modules/`, "a", `":{}}}`), "syntax"},
	{"package-lock.json", "one long key of slashes", repeated(lock3+`"`, "a/", `node_modules/a":{}}}`), "syntax"},
	{"package-lock.json", "one long version", repeated(lock3+`"node_modules/a":{"version":"`, "1", `"}}}`), "syntax"},
	{"package-lock.json", "one long source", repeated(lock3+`"node_modules/a":{"resolved":"https://e.co/`, "/.", `"}}}`), "syntax"},
	{"package-lock.json", "one long integrity", numbered(lock3+`"node_modules/a":{"resolved":"https://e.co/","integrity":"`, "sha1-%027d= ", `"}}}`, all), "1 pins"},
	{"package-lock.json", "one integrity of short words", repeated(lock3+`"node_modules/a":{"integrity":"`, "a ", `"}}}`), "1 pins"},

	{"package-lock.json beside its pins", "one entry with many names that nobody reads", numbered(lock3+`"node_modules/a":{`, `"%x":0,`, `"z":0}}}`, all), "0 pins"},
	{"package-lock.json beside its pins", "one package that asks for many", numbered(lock3+`"":{"dependencies":{`, `"%x":"1",`, `"z":"1"}}}}`, all), "0 pins"},
	{"package-lock.json beside its pins", "many packages that ask for one", numbered(lock3, `"%d":{"dependencies":{"a":"1"}},`, `"":{}}}`, 399_000), "0 pins"},
	{"package-lock.json beside its pins", "names that nobody reads", numbered(other+"{", `"%x":0,`, `"z":0}}`, all), "0 pins"},
	{"package-lock.json beside its pins", "packages below 60 packages", nested(60, "a", `"%d":{"bundled":true},`, 70_000), "0 pins"},
	{"package-lock.json beside its pins", "a long list below 67 packages", nested(67, "a", `"%d":{"x":[`+strings.Repeat("0,", 8_380_000)+`0]},`, 1), "0 pins"},

	{"yarn.lock", "all its pins", filled(yarn, "a%0*d@1:\n  version \"1\"\n", "", 200_000), "200000 pins"},
	{"yarn.lock", "all its pins, each with a source", numbered(yarn, "a%d@1:\n  version \"1\"\n  resolved \"http://r/a\"\n", "", 200_000), "200000 pins"},
	{"yarn.lock", "all its pins in one head", numbered(yarn+"a@1", ", a%x@1", ":\n  version \"1\"\n", 199_999), "200000 pins"},
	{"yarn.lock", "all its pins are requests with no answer", numbered(asks, "    b \"%d\"\n", "", 199_999), "200000 pins"},
	{"yarn.lock", "more pins", numbered(yarn, "a%d@1:\n  version \"1\"\n", "", 300_000), "too_many at line 400002"},
	{"yarn.lock", "one package that is asked for in many ways", numbered(yarn+"a@x", ", a@%d", ":\n  version \"1\"\n", 399_000), "1 pins"},
	{"yarn.lock", "more ways to ask for one package", numbered(yarn+"a@x", ", a@%d", ":\n  version \"1\"\n", all), "too_many at line 2"},
	{"yarn.lock", "many ways to ask for one package with a long integrity", repeated(numbered(yarn+"a@x", ", a@%d", ":\n  version \"1\"\n  integrity \"", 399_000)(), "sha1-x ", "\"\n"), "syntax at line 2"},
	{"yarn.lock", "many ways to ask for one package with a long address", repeated(numbered(yarn+"a@x", ", a@%d", ":\n  version \"1\"\n  resolved \"file:", 399_000)(), "a", "\"\n"), "syntax at line 2"},
	{"yarn.lock", "more requests of one package", repeated(asks, "    a \"1\"\n", ""), "too_many at line 400005"},
	{"yarn.lock", "many requests of a package with a long name", repeated(yarn+strings.Repeat("a", 8<<20)+":\n  version \"1\"\n  dependencies:\n", "    b c\n", ""), "syntax at line 2"},
	{"yarn.lock", "permissions", repeated(yarn+"a@1:\n  version \"1\"\n  permissions:\n", "    a \"1\"\n", ""), "1 pins"},
	{"yarn.lock", "one long name", repeated(yarn+"\"", "a", "@1\":\n  version \"1\"\n"), "syntax at line 2"},
	{"yarn.lock", "one long version", repeated(yarn+"a@1:\n  version \"1.0.0-", "a.", "a\"\n"), "syntax at line 2"},
	{"yarn.lock", "one long address", repeated(yarn+"a@1:\n  version \"1\"\n  resolved \"http://r/", "a/", "\"\n"), "syntax at line 2"},
	{"yarn.lock", "one long request", repeated(yarn+"a@", "1 ", "1:\n  version \"1\"\n"), "syntax at line 2"},
	{"yarn.lock", "one long request with no answer", repeated(asks+"    b \"", "1 ", "1\"\n"), "syntax at line 5"},
	{"yarn.lock", "one long line of blanks", repeated(yarn, " ", "\n"), "syntax at line 2"},
	{"yarn.lock", "an open quote", repeated(yarn+"\"", "a", ""), "syntax at line 2"},
	{"yarn.lock", "notes", repeated("", "#\n", yarn), "0 pins"},
	{"yarn.lock", "one long note", repeated(yarn+"#", "a", "\n"), "0 pins"},
	{"yarn.lock", "lines", repeated(yarn, "\n", ""), "0 pins"},

	{"pnpm-lock.yaml", "all its pins", filled(packs, "  a%0*d@1:\n    resolution: {tarball: 'http://r/a'}\n", "", 200_000), "200000 pins"},
	{"pnpm-lock.yaml", "more pins", numbered(packs, "  a%d@1:\n    resolution: {tarball: 'http://r/a'}\n", "", 300_000), "too_many at line 400003"},
	{"pnpm-lock.yaml", "all its pins in two documents", numbered(numbered("---\n"+packs, "  a%d@1:\n    resolution: {tarball: 'http://r/a'}\n", "---\n"+packs, 100_000)(),
		"  b%d@1:\n    resolution: {tarball: 'http://r/a'}\n", "", 100_000), "200000 pins"},
	{"pnpm-lock.yaml", "more pins in two documents", numbered(numbered("---\n"+packs, "  a%d@1:\n    resolution: {tarball: 'http://r/a'}\n", "---\n"+packs, 100_000)(),
		"  b%d@1:\n    resolution: {tarball: 'http://r/a'}\n", "", 100_001), "too_many at line 400007"},
	{"pnpm-lock.yaml", "documents", repeated("---\n", "---\n", ""), "version"},
	{"pnpm-lock.yaml", "lines in its first document", repeated("---\n"+free+"1\n", "\n", ""), "0 pins"},
	{"pnpm-lock.yaml", "one long line of dashes", repeated("", "-", ""), "syntax at line 1"},
	{"pnpm-lock.yaml", "packages with no resolution", numbered(packs, "  a%d@1:\n    os: []\n", "", all), "syntax at line 3"},
	{"pnpm-lock.yaml", "snapshots", numbered(pnpm+"snapshots:\n", "  a%x: {}\n", "", all), "0 pins"},
	{"pnpm-lock.yaml", "snapshots with names of their own", numbered(pnpm+"snapshots:\n", "  a%x:\n    optional: true\n", "", all), "0 pins"},
	{"pnpm-lock.yaml", "names in one map", numbered(pnpm+"settings:\n", "  a%x: 1\n", "", all), "0 pins"},
	{"pnpm-lock.yaml", "maps in maps, each one step deeper", func() string {
		var b strings.Builder
		b.WriteString(pnpm + "settings:\n")
		for i := 1; b.Len() < MaxFile-2*i-10; i++ {
			b.WriteString(strings.Repeat("  ", i) + "a:\n")
		}
		s := strings.TrimSuffix(b.String(), "\n")
		return s + " 1\n"
	}, "0 pins"},
	{"pnpm-lock.yaml", "a name behind one long line of blanks", repeated(packs, " ", "a:\n"), "syntax at line 3"},
	{"pnpm-lock.yaml", "one long line of blanks", repeated(pnpm, " ", "\n"), "syntax at line 2"},
	{"pnpm-lock.yaml", "one long name", repeated(packs+"  ", "a", "@1:\n    resolution: {tarball: 'http://r/a'}\n"), "syntax at line 3"},
	{"pnpm-lock.yaml", "one long key", repeated(packs+"  a@1.0.0-", "a.", "a:\n    resolution: {tarball: 'http://r/a'}\n"), "1 pins"},
	{"pnpm-lock.yaml", "one long address", repeated(packs+"  a@1:\n    resolution: {tarball: 'http://r/", "a/", "'}\n"), "syntax at line 3"},
	{"pnpm-lock.yaml", "one long hash", repeated(packs+"  a@1:\n    resolution: {integrity: sha512-", "a", "}\n"), "syntax at line 3"},
	{"pnpm-lock.yaml", "one long text", repeated(free, "a ", "a\n"), "0 pins"},
	{"pnpm-lock.yaml", "one long number", repeated(free+"1", "_", "\n"), "0 pins"},
	{"pnpm-lock.yaml", "one long text of quotes", repeated(free+"'", "''", "'\n"), "0 pins"},
	{"pnpm-lock.yaml", "one long text of escapes", repeated(free+"\"", `\"`, "\"\n"), "0 pins"},
	{"pnpm-lock.yaml", "an open quote", repeated(free+"'", "a", ""), "syntax at line 3"},
	{"pnpm-lock.yaml", "one long list", repeated(free+"[", "1, ", "1]\n"), "0 pins"},
	{"pnpm-lock.yaml", "one long list of lists", repeated(free+"[", "[], ", "[]]\n"), "0 pins"},
	{"pnpm-lock.yaml", "one long list of maps", repeated(free+"[", "{a: b}, ", "{}]\n"), "0 pins"},
	{"pnpm-lock.yaml", "one long map", numbered(free+"{", "a%x: 1, ", "z: 1}\n", all), "0 pins"},
	{"pnpm-lock.yaml", "an open list", repeated(free, "[", ""), "syntax at line 3"},
	{"pnpm-lock.yaml", "lines of a text", repeated(free+"|-\n", "    a\n", ""), "0 pins"},
	{"pnpm-lock.yaml", "items", repeated(pnpm+"settings:\n  a:\n", "    - a\n", ""), "0 pins"},
	{"pnpm-lock.yaml", "lines", repeated(free+"1\n", "\n", ""), "0 pins"},

	{"bun.lock", "all its pins", filled(bun, `"%0*d":["a@1","",{},""],`, "}}", 199_998), "199998 pins"},
	{"bun.lock", "more pins", numbered(bun, `"%d":["a@1","",{},""],`, "}}", 300_000), "too_many"},
	{"bun.lock", "all pins with a path near 1,024 bytes", numbered(bun, `"`+strings.Repeat("a/", 500)+`%d":["a@1","",{},""],`, "}}", all), "16378 pins"},
	{"bun.lock", "one long key", repeated(bun+`"`, "a/", `a":["a@1","",{},""]}}`), "syntax"},
	{"bun.lock", "one long version", repeated(bun+`"a":["a@1.0.0-`, "a.", `a","",{},""]}}`), "syntax"},
	{"bun.lock", "one long address", repeated(bun+`"a":["a@1","http://r/`, "a/", `",{},""]}}`), "syntax"},
	{"bun.lock", "one long hash", repeated(bun+`"a":["a@1","",{},"sha512-`, "a", `"]}}`), "syntax"},
	{"bun.lock", "one long tag", repeated(bun+`"a":["a@github:x/a#1",{},"`, "a", `"]}}`), "syntax"},
	{"bun.lock", "one package with many values", repeated(bun+`"a":[`, `"",`, `]}}`), "syntax at line 1"},
	{"bun.lock", "one package that asks for many", numbered(bun+`"a":["a@1","",{"dependencies":{`, `"%x":"",`, `}},""]}}`, all), "1 pins"},
	{"bun.lock", "commas", repeated(`{"lockfileVersion":1,"a":[`, "1,", "]}"), "0 pins"},
	{"bun.lock", "commas with nothing before them", repeated(`{"lockfileVersion":1,"a":[`, ",", "]}"), "syntax at line 1"},
	{"bun.lock", "commas at the ends of lists", repeated(`{"lockfileVersion":1,"a":[`, "[1,],", "]}"), "too_many"},
	{"bun.lock", "nested lists", repeated(`{"lockfileVersion":1,"a":`, "[", ""), "syntax at line 1"},
	{"bun.lock", "one long text", repeated(`{"lockfileVersion":1,"a":"`, "a", `"}`), "0 pins"},
	{"bun.lock", "one long text of escapes", repeated(`{"lockfileVersion":1,"a":"`, `\\`, `"}`), "0 pins"},
	{"bun.lock", "an open quote", repeated(`{"lockfileVersion":1,"a":"`, "a", ""), "syntax at line 1"},
	{"bun.lock", "lines", repeated(`{"lockfileVersion":1`, "\n", "}"), "0 pins"},

	{"package.json", "all its pins", filled(`{"dependencies":{`, `"%0*d":"",`, `"z":""}}`, 199_999), "200000 pins"},
	{"package.json", "more pins", numbered(`{"dependencies":{`, `"%x":0,`, `"z":0}}`, all), "too_many"},
	{"package.json", "one long name", repeated(`{"dependencies":{"`, "a", `":0}}`), "syntax"},
	{"package.json", "nested lists", repeated(`{"dependencies":{"a":`, "[", ""), "syntax at line 1"},

	{"RECORD", "all its pins", filled("", "%0*d,,\n", "", 200_000), "200000 pins"},
	{"RECORD", "more pins", numbered("", "%d,,\n", "", all), "too_many at line 200001"},
	{"RECORD", "an open quote", repeated(`"`, "a\n", ""), "syntax at line 1"},
	{"RECORD", "quotes", repeated("", `"`, ""), "syntax at line 1"},
	{"RECORD", "lines of quotes", repeated("", strings.Repeat(`"`, 4096)+"\n", ""), "syntax at line 1"},
	{"RECORD", "commas", repeated("", ",", ""), "syntax at line 1"},
	{"RECORD", "lines of commas", repeated("", strings.Repeat(",", 4096)+"\n", ""), "syntax at line 1"},
	{"RECORD", "commas in quotes over many lines", repeated(`"`, "\n\""+strings.Repeat(",", 4000)+`"`, ""), "syntax at line 1"},
	{"RECORD", "paths that leave", repeated("", "../../../../x,,\n", ""), "too_many at line 200001"},
	{"RECORD", "lines", repeated("", "\n", ""), "syntax at line 1"},
	{"deep RECORD", "all its pins", numbered("", "%d,,\n", "", 71_000), "71000 pins"},
	{"RECORD in a long folder", "paths that leave", repeated("", "../..,,\n", ""), "too_many at line 200001"},
	{"RECORD in a long folder", "all its pins, each with a short path", filled("", "..,%0*d,\n", "", 200_000), "200000 pins"},

	{"pyvenv.cfg", "all its pins", repeated("home = /usr/bin\n", "a=b\n", ""), "1 pins"},
	{"pyvenv.cfg", "lines", repeated("home = /usr/bin\n", "\n", ""), "1 pins"},
	{"pyvenv.cfg", "one long value", repeated("home = ", "a", "\n"), "syntax"},
	{"pyvenv.cfg", "one long name", repeated("", "a", " = b\n"), "syntax"},
})

// TestHostileFiles: each reader ends within 10 s of CPU time and below 1 GiB on files of up to 16 MiB that are made to
// take more. Each file is read in a process of its own with two CPUs, which reports the memory that it took from the
// system. The race build leaves this test out (#952).
func TestHostileFiles(t *testing.T) {
	if name := os.Getenv("DEPCHECK_READER"); name != "" { // this is the process that reads
		b, err := os.ReadFile(os.Getenv("DEPCHECK_FILE"))
		if err != nil {
			t.Fatal(err)
		}
		ps, err := readers[name](b)
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		got := fmt.Sprintf("%d pins", len(ps))
		if err != nil {
			got = err.Error()
		}
		fmt.Printf("%d MiB, %s\n", m.Sys>>20, got)
		return
	}
	file := filepath.Join(t.TempDir(), "file")
	for _, h := range hostiles {
		text := h.text()
		if len(text) > MaxFile {
			t.Fatalf("%s: %s: %d bytes", h.reader, h.what, len(text))
		}
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute) // for a reader that never ends
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestHostileFiles$")
		cmd.Env = append(os.Environ(), "GOMAXPROCS=2", "DEPCHECK_READER="+h.reader, "DEPCHECK_FILE="+file)
		cmd.Stderr = os.Stderr
		out, err := cmd.Output()
		cancel()
		if err != nil {
			t.Errorf("%s: %s: %v: %.500s", h.reader, h.what, err, out)
			continue
		}
		cpu := cmd.ProcessState.UserTime() + cmd.ProcessState.SystemTime()
		line, _, _ := strings.Cut(string(out), "\n")
		var memory int
		size, got, _ := strings.Cut(line, " MiB, ")
		fmt.Sscan(size, &memory)
		// %q, because GitHub makes an error of each line that has "x.go: " in it
		t.Logf("%q: %s: %.1f MiB, %.2f s, %s", h.reader, h.what, float64(len(text))/(1<<20), cpu.Seconds(), line)
		if got != h.want || memory == 0 || memory >= 1024 || cpu >= 10*time.Second {
			t.Errorf("%s: %s: %q after %v with %d MiB, want %q within 10 s and below 1 GiB", h.reader, h.what, got, cpu, memory, h.want)
		}
	}
}

// TestNPMRestOnePass: NPMRest doesn't read a text again for each package around it. It takes a few copies of the file, not
// one for each of the 60 packages.
func TestNPMRestOnePass(t *testing.T) {
	b := []byte(nested(60, "a", `"%d":{"x":"`+strings.Repeat("a", 1<<20)+`"},`, 1)())
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if _, err := NPMRest(b); err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&after)
	if n := (after.TotalAlloc - before.TotalAlloc) / uint64(len(b)); n >= 20 {
		t.Errorf("NPMRest took %d times the memory of the file", n)
	}
}
