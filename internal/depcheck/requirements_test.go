package depcheck

import (
	"cmp"
	"strings"
	"testing"
)

// TestRequirements: each line of a requirements file is a pin, or an item with its own text. A line that pip and uv read in two ways is refused,
// because nobody can say which one read the file (#969).
//
// The answers of both in this table are those of pip 25.1.1 ("pip install --dry-run") and uv 0.14.0 ("uv pip install --dry-run") for a folder with a few
// small wheels. "One" is the pin of line 5.
func TestRequirements(t *testing.T) {
	const one, first = `One_Two==1.0`, "# what the tests need\n"
	sample{"python", Requirements, first + `--index-url https://pypi.org/simple
-r other.txt
-c sub/limits.txt
` + one + ` --hash=sha256:{x2} \
    --hash=sha256:{x1}  # two files
three[x, y] === 2.0 ; python_version > "3"
four>=2, <3
five
Six @ https://e.example/six-1.0.zip ; sys_platform == "linux"
./local
https://e.example/seven-1.0.tar.gz
-e git+https://e.example/x.git@v1#egg=eight
--pre
nine==9.0
`, `--index-url|=> https://pypi.org/simple|||direct
--requirement|=> other.txt|||direct
--constraint|=> sub/limits.txt|||direct
one-two|1.0|sha256:{x1} sha256:{x2}||direct
three|2.0|||direct
four|=> >=2,<3|||direct
five|=> *|||direct
six|=> https://e.example/six-1.0.zip ; sys_platform == "linux"|||direct
./local|=> ./local|||direct
https://e.example/seven-1.0.tar.gz|=> https://e.example/seven-1.0.tar.gz|||direct
--editable|=> git+https://e.example/x.git@v1#egg=eight|||direct
--pre||||direct
nine|9.0|||direct
`}.check(t, []change{
		// pins
		{"white space", "nine==9.0\n", " \tnine\t == \t9.0 \t\n", "", ""},
		{"no line end at the end", "nine==9.0\n", "nine==9.0", "", ""},
		{"a line end of Windows", "nine==9.0\n", "nine==9.0\r\n", "", ""},
		{"three =", "nine==9.0", "nine===9.0", "", ""},
		{"extras", "nine==9.0", "nine[a.b_c-1]==9.0", "", ""},
		{"no extras", "[x, y] ", "", "", ""},
		{"no marker", ` ; python_version > "3"`, "", "", ""},
		{"a marker without spaces", ` ; python_version > "3"`, `;python_version>"3"`, "", ""},
		{"a marker that is false", `"3"`, `"4"`, "", ""},
		{"a local version", "nine==9.0", "nine==9.0+cu118", "nine|9.0", "nine|9.0+cu118"},
		{"a version with a v", "nine==9.0", "nine==v9.0", "nine|9.0", "nine|v9.0"},
		{"a name in another form", "nine==9.0", "Ni.-_Ne==9.0", "nine|9.0", "ni-ne|9.0"},
		{"a line twice", "nine==9.0\n", "nine==9.0\nnine == 9.0\n", "", ""},
		{"a package in two versions", "nine==9.0\n", "nine==9.0\nnine==9.1\n", "nine|9.0|||direct\n", "nine|9.0|||direct\nnine|9.1|||direct\n"},
		{"a name of 1,024 bytes", "nine==9.0", long(1024) + "==9.0", "nine|", long(1024) + "|"},
		{"a name of 1,025 bytes", "nine==9.0", long(1025) + "==9.0", "", "syntax at line 15"},

		// hashes
		{"a space for the =", "--hash=sha256:{x1}", "--hash sha256:{x1}", "", ""},
		{"a hash twice", "sha256:{x1}", "sha256:{x2}", "sha256:{x1} sha256:{x2}", "sha256:{x2}"},
		{"SHA-384 and SHA-512", "nine==9.0", "nine==9.0 --hash=sha512:{x64} --hash=sha384:{x48}", "nine|9.0||", "nine|9.0|sha384:{x48} sha512:{x64}|"},
		{"a hash of a file", "./local\n", "./local.whl --hash=sha256:{x1}\n", "./local|=> ./local||", "./local.whl|=> ./local.whl|sha256:{x1}|"},
		{"a hash after a tab: pip refuses it", "nine==9.0", "nine==9.0\t--hash=sha256:{x1}", "nine|9.0||", "nine|9.0|sha256:{x1}|"},
		{"MD5", "sha256:{x1}", "md5:" + strings.Repeat("5e", 16), "", "syntax at line 5"},
		{"BLAKE2b: both refuse it", "sha256:{x1}", "blake2b:{x64}", "", "syntax at line 5"},
		{"a hash of 63 digits", "sha256:{x1}", "sha256:" + strings.Repeat("1a", 31) + "1", "", "syntax at line 5"},
		{"a hash in capitals: pip never finds it, uv does", "sha256:{x1}", "sha256:" + strings.Repeat("1A", 32), "", "syntax at line 5"},
		{"a hash with no value", "--hash=sha256:{x1}", "--hash=", "", "syntax at line 5"},
		{"a hash option at the end", "nine==9.0", "nine==9.0 --hash", "", "syntax at line 15"},
		{"a hash in quotes: uv refuses it", "--hash=sha256:{x1}", `--hash="sha256:{x1}"`, "", "syntax at line 5"},
		{"a short name of the option: uv refuses it", "--hash=sha256:{x1}", "--has=sha256:{x1}", "", "syntax at line 5"},
		{"a hash alone on a line: pip ignores it", "nine==9.0\n", "nine==9.0\n--hash=sha256:{x1}\n", "", "syntax at line 16"},
		{"another option: uv refuses it", "nine==9.0", "nine==9.0 --config-settings=a=b", "", "syntax at line 15"},
		{"an option of the whole file on a package's line: both ignore it", "nine==9.0", "nine==9.0 --hash=sha256:{x1} --pre", "", "syntax at line 15"},

		// other lines
		{"a star", "nine==9.0", "nine==9.*", "nine|9.0", "nine|=> ==9.*"},
		{"two clauses", "nine==9.0", "nine==9.0,<10", "nine|9.0", "nine|=> ==9.0,<10"},
		{"brackets", "nine==9.0", "nine (==9.0)", "nine|9.0", "nine|=> (==9.0)"},
		{"a line of 4,095 bytes", "nine==9.0", "nine==9.0 ;" + strings.Repeat(" x", 2042), "", ""},
		{"a line of 4,097 bytes", "nine==9.0", "nine==9.0 ;" + strings.Repeat(" x", 2043), "", "syntax at line 15"},
		{"white space in them", "nine==9.0", "nine ( >= 9.0 , < 10 )", "nine|9.0", "nine|=> (>=9.0,<10)"},
		{"another comparison", "nine==9.0", "nine~=9.0", "nine|9.0", "nine|=> ~=9.0"},
		{"not a version", "nine==9.0", "nine==x", "nine|9.0", "nine|=> ==x"},
		{"a name of a file for the version: pip takes a file", "nine==9.0", "nine==9.0+x.zip", "nine|9.0", "nine==9.0+x.zip|=> nine==9.0+x.zip"},
		{"the same with extras and in capitals", "nine==9.0", "nine==9.0+x.Tar.GZ[y]", "nine|9.0", "nine==9.0+x.Tar.GZ[y]|=> nine==9.0+x.Tar.GZ[y]"},
		{"a / in the extras: pip takes a folder, if there is one", "nine==9.0", "nine[a/b]==9.0", "nine|9.0", "nine[a/b]==9.0|=> nine[a/b]==9.0"},
		{"a # without a space before it: both refuse it", "nine==9.0", "nine==9.0# x", "nine|9.0", "nine|=> ==9.0# x"},
		{"two packages: both refuse them", "nine==9.0", "nine==9.0 ten==1.0", "nine|9.0", "nine|=> ==9.0 ten==1.0"},
		{"an address without spaces", "Six @ https", "Six@https", "", ""},
		{"an empty address: both refuse it", `Six @ https://e.example/six-1.0.zip ; sys_platform == "linux"`, "Six @", "", "syntax at line 10"},
		{"a range for an address: pip refuses it, uv takes a file of that name", `https://e.example/six-1.0.zip ; sys_platform == "linux"`, ">=2", "", "syntax at line 10"},
		{"a star for an address: pip refuses it, uv takes a file of that name", `https://e.example/six-1.0.zip ; sys_platform == "linux"`, "*", "", "syntax at line 10"},
		{"an address that starts with a ~: pip refuses it, uv takes a file of that name", `https://e.example/six-1.0.zip ; sys_platform == "linux"`, "~/six-1.0.zip", "", "syntax at line 10"},
		{"an address with a hash", `six-1.0.zip ; sys_platform == "linux"`, "six-1.0.zip#sha256={x1}", `six-1.0.zip ; sys_platform == "linux"`, "six-1.0.zip#sha256={x1}"},
		{"a folder with no ./", "./local", "local/", "./local|=> ./local", "local/|=> local/"},
		{"a git address alone", "./local", "git+https://e.example/x.git", "./local|=> ./local", "git+https://e.example/x.git|=> git+https://e.example/x.git"},
		{"a => in a line that is its own name", "./local", "./lo=>cal", "", "syntax at line 11"},

		// options
		{"-rfile: uv refuses it", "-r other.txt", "-rother.txt", "", ""},
		{"--requirement=", "-r other.txt", "--requirement=other.txt", "", ""},
		{"--requirement and a space", "-r other.txt", "--requirement other.txt", "", ""},
		{"a tab after an option", "-r other.txt", "-r\tother.txt", "", ""},
		{"--constraint", "-c sub/limits.txt", "--constraint=sub/limits.txt", "", ""},
		{"--editable", "-e git", "--editable git", "", ""},
		{"-i", "--index-url https", "-i https", "", ""},
		{"-f", "--pre\n", "-f https://e.example/\n", "--pre|", "--find-links|=> https://e.example/"},
		{"every other option with a value", "--pre\n", "--find-links=a\n--extra-index-url b\n--trusted-host c\n--no-binary=:all:\n--only-binary d,e\n--use-feature f\n", "--pre||||direct\n",
			"--find-links|=> a|||direct\n--extra-index-url|=> b|||direct\n--trusted-host|=> c|||direct\n--no-binary|=> :all:|||direct\n--only-binary|=> d,e|||direct\n--use-feature|=> f|||direct\n"},
		{"every other option without one", "--pre\n", "--no-index\n--prefer-binary\n--require-hashes\n", "--pre||||direct\n", "--no-index||||direct\n--prefer-binary||||direct\n--require-hashes||||direct\n"},
		{"-r=file: pip opens =other.txt, and uv other.txt", "-r other.txt", "-r=other.txt", "", "syntax at line 3"},
		{"--requirement==", "-r other.txt", "--requirement==other.txt", "", "syntax at line 3"},
		{"a value that starts with =", "-r other.txt", "-r =other.txt", "", "syntax at line 3"},
		{"a # in a value: pip opens other.txt#x, and uv other.txt", "-r other.txt", "-r other.txt#x", "", "syntax at line 3"},
		{"white space in a value: pip opens other, and uv other file.txt", "-r other.txt", "-r other file.txt", "", "syntax at line 3"},
		{"a value in quotes", "-r other.txt", `-r "other.txt"`, "", "syntax at line 3"},
		{"a value in single quotes", "-r other.txt", `--requirement='other.txt'`, "", "syntax at line 3"},
		{"a word after an option: uv refuses it", "-r other.txt", "-r other.txt nine==9.0", "", "syntax at line 3"},
		{"a word after a value: pip opens other.txt, and uv other.txt nine==9.0", "-r other.txt", "--requirement=other.txt nine==9.0", "", "syntax at line 3"},
		{"two options on a line: uv refuses it", "-r other.txt", "-r other.txt --pre", "", "syntax at line 3"},
		{"no value: both refuse it", "-r other.txt", "-r", "", "syntax at line 3"},
		{"an empty value", "-r other.txt", "--requirement=", "", "syntax at line 3"},
		{"a word after an option that takes no value: both ignore it", "--pre\n", "--pre ten==1.0\n", "", "syntax at line 14"},
		{"a value for an option that takes none: pip refuses it", "--pre\n", "--pre=x\n", "", "syntax at line 14"},
		{"a short name of an option: both refuse it", "--pre\n", "--pr\n", "", "syntax at line 14"},
		{"--no-deps: both refuse it", "--pre\n", "--no-deps\n", "", "syntax at line 14"},
		{"an unknown letter", "--pre\n", "-x\n", "", "syntax at line 14"},
		{"a dash: pip ignores it", "--pre\n", "-\n", "", "syntax at line 14"},
		{"two dashes: pip ignores the line", "--pre\n", "-- ten==1.0\n", "", "syntax at line 14"},
		{"two dashes after a package: pip ignores them", "nine==9.0", "nine==9.0 --", "", "syntax at line 15"},

		// comments, and lines over more than one line of the file
		{"no comment", "  # two files", "", "", ""},
		{"a comment after a tab", "  # two files", "\t# two files", "", ""},
		{"a line of a comment with white space before it", first, "\n \t\n  # x\n", "", ""},
		{"a line of a comment that ends in a backslash", first, "# x \\\n", "", ""},
		{"a line of a comment after a word that ends in a backslash", "nine==9.0\n", "nine==9.0\\\n# x\n", "", ""},
		{"a comment in a joined line", "nine==9.0\n", "nine==9.0 \\\n# x\nten==1.0\n", "nine|9.0|||direct\n", "nine|9.0|||direct\nten|1.0|||direct\n"},
		{"an empty line in a joined line: uv refuses it", "nine==9.0\n", "nine==9.0 \\\n\nten==1.0\n", "nine|9.0|||direct\n", "nine|9.0|||direct\nten|1.0|||direct\n"},
		{"an option over two lines: uv refuses it", "-r other.txt", "-r \\\nother.txt", "", ""},
		{"a comment that ends in a backslash: pip takes the next line for a part of it, and uv doesn't", "nine==9.0\n", "nine==9.0 # x \\\nten==1.0\n", "", "syntax at line 15"},
		{"a hash after a comment in a joined line: pip ignores it, and uv refuses it", "nine==9.0\n", "nine==9.0 \\\n# x\n--hash=sha256:{x1}\n", "", "syntax at line 17"},
		{"a word over two lines: uv refuses it", "nine==9.0\n", "nine==9.0\\\n.post1\n", "", "syntax at line 16"},
		{"the same with a space after it: uv refuses it", "nine==9.0\n", "nine==\\\n 9.0\n", "", ""},
		{"a line of only a backslash", "nine==9.0\n", "\\\nnine==9.0\n", "", "syntax at line 16"},
		{"a backslash on the last line: uv refuses it", "nine==9.0\n", "nine==9.0 \\\n", "", "syntax at line 15"},
		{"a backslash at the end: uv refuses it", "nine==9.0\n", "nine==9.0 \\", "", "syntax at line 15"},
		{"two backslashes: uv refuses them", "nine==9.0\n", "nine==9.0 \\\\\n--hash=sha256:{x1}\n", "", "syntax at line 16"},
		{"a backslash and a space: both refuse it", "nine==9.0\n", "nine==9.0 \\ \n--hash=sha256:{x1}\n", "", "syntax at line 15"},
		{"a backslash in a word", "-r other.txt", `-r oth\er.txt`, "", "syntax at line 3"},

		// the text of the file
		{"a coding comment", first, "# -*- coding: latin-1 -*-\n", "", "syntax at line 1"},
		{"a coding comment that hides a line: pip reads one more package in UTF-7", first + "--index", "#coding=utf-7\n#+AAo-ten==1.0\n--index", "", "syntax at line 1"},
		{"a coding comment in the second line", first, "\n# vim: set fileencoding=utf-8 :\n", "", "syntax at line 2"},
		{"a coding comment in the third line", first, "\n\n# coding: utf-8\n", "", ""},
		{"a coding comment with white space before it", first, " # coding: utf-8\n", "", ""},
		{"a comment about coding", first, "# coding\n", "", ""},
		{"a byte order mark", first, "\ufeff" + first, "", "syntax at line 1"},
		{"text that isn't UTF-8: both refuse it", "two files", "two fil\xe9s", "", "syntax at line 6"},
		{"other letters in a comment", "two files", "deux été", "", ""},
		{"a variable", "https://pypi.org/simple", "https://${USER}@pypi.org/simple", "", "syntax at line 2"},
		{"a $ without {", "https://pypi.org/simple", "https://$USER@pypi.org/simple", "https://pypi.org/simple", "https://$USER@pypi.org/simple"},
		{"a variable in a comment", "two files", "${x}", "", ""},
		{"a lone CR", "two files", "two\rten==1.0", "", "syntax at line 6"},
		{"a form feed: a line end for pip, and none for uv", "two files", "two\ften==1.0", "", "syntax at line 6"},
		{"a file separator: a line end for pip, and none for uv", "two files", "two\x1cten==1.0", "", "syntax at line 6"},
		{"U+0085: a line end for pip, and none for uv", "two files", "two\u0085ten==1.0", "", "syntax at line 6"},
		{"U+2028: a line end for pip, and none for uv", "two files", "two\u2028ten==1.0", "", "syntax at line 6"},
		{"a space outside ASCII: uv refuses it", "nine==9.0", "nine==9.0\u00a0# x", "", "syntax at line 15"},
	})
	for _, text := range []string{"", "\n", "# x", " \t\r\n"} {
		if ps, err := Requirements([]byte(text)); ps != nil || err != nil {
			t.Errorf("%q gives %v, %v", text, ps, err)
		}
	}
}

// TestInclude: the file that -r or -c names, from the folder of the file that has the line, and none that pip and uv could look for in two places (#969).
func TestInclude(t *testing.T) {
	for _, c := range []struct{ file, line, want string }{
		{"requirements.txt", "-r other.txt", "other.txt"},
		{"requirements.txt", "-c other.txt", "other.txt"},
		{"requirements.txt", "-r ./a//b/./c.txt", "a/b/c.txt"},
		{"a/requirements.txt", "-r other.txt", "a/other.txt"},
		{"a/b/requirements.txt", "-r ../other.txt", "a/other.txt"},
		{"a/b/requirements.txt", "-r ./../../other.txt", "other.txt"},
		{"a/requirements.txt", "-r ..x/other.txt", "a/..x/other.txt"},

		{"requirements.txt", "-r ../other.txt", ""},
		{"a/requirements.txt", "-r ../../other.txt", ""},
		{"requirements.txt", "-r /other.txt", ""},
		{"requirements.txt", "-r https://e.example/other.txt", ""},
		{"requirements.txt", "-r file:other.txt", ""},
		{"requirements.txt", "-r a/../other.txt", ""},
		{"a/requirements.txt", "-r ../b/../other.txt", ""},
		{"requirements.txt", "-r .", ""},
		{"requirements.txt", "-e other.txt", ""},
		{"requirements.txt", "-f other.txt", ""},
		{"requirements.txt", "./other.txt", ""},
		{"requirements.txt", "other==1.0", ""},
	} {
		ps := pinsOf(t, Requirements, c.line+"\n")
		if got, ok := Include(c.file, ps[0]); got != c.want && ok || ok != (c.want != "") {
			t.Errorf("%s with %q gives %q, %v, want %q", c.file, c.line, got, ok, c.want)
		}
	}
	if got, ok := Include("requirements.txt", Pin{Eco: "npm", Name: "--requirement", Version: "=> other.txt"}); ok {
		t.Errorf("a pin of npm names %s", got)
	}
}

// TestIsRange: with a package's name and anything but one version on a line, the tool picks the version (#969).
func TestIsRange(t *testing.T) {
	for line, want := range map[string]bool{
		"a": true, "a[x]": true, "a>=2": true, "a (==9.0)": true, "a==9.*": true, "a~=9.0": true, "a!=9.0": true, "a==9.0,<10": true, "a==x": true, "a ; python_version > '3'": true,
		"a==9.0": false, "a===9.0": false, "a @ https://e.example/a.zip": false, "a @ ./a": false, "a==9.0+x.zip": false, ">=2": false, "./a": false, "~/a": false, "a/": false,
		"https://e.example/a.zip": false, "-e ./a": false, "-f ~/a": false, "-r (x)": false, "-r *": false, "--pre": false, "*": false,
	} {
		if p := pinsOf(t, Requirements, line+"\n")[0]; IsRange(p) != want {
			t.Errorf("%q, %+v: %v", line, p, !want)
		}
	}
}

// TestPythonOrder: Compare orders two versions of a Python package as Python's packaging 26.0 does. That one also gave the order of 1,964 random versions,
// all pairs of which are the same here. Two versions have one Key if neither is the older one (#969).
func TestPythonOrder(t *testing.T) {
	// each line is older than the next one, and the versions of a line are the same
	order := `
0.dev1
0 0.0 v0 0!0
0.1
1.dev0 1.dev 1.0dev0 1.0.dev00
1.dev1
1.a1.dev1 1.0-alpha-1-dev-1
1.a1 1.0a1 1.0alpha1 1.0.ALPHA.1 1.0_a_01
1.a2
1.a10
1.b1 1.0beta1
1.rc1 1.0c1 1.0pre1 1.0-preview_1 1.0RC1
1.rc1.post1.dev2
1.rc1.post1
1.rc2
1 1.0 1.0.0 v1.0 01.0 0!1.0
1+a
1+a.1 1.0+a-1 1.0+A_01
1+b
1+1 1.0+01
1+1.1
1+2
1+10
1.post0.dev1
1.post0 1.post 1.0-0 1.0.rev 1.0r0
1.post0+x
1.post1 1.0-1 1.0-r1
1.0.1
1.9
1.10
1.10.99999999999999999999
1.10.100000000000000000000
2
20261230
1!0.1 1!0.1.0
2!0
`
	var versions []string
	var rank []int
	for i, line := range strings.Split(strings.TrimSpace(order), "\n") {
		for _, v := range strings.Fields(line) {
			versions, rank = append(versions, v), append(rank, i)
		}
	}
	for i, a := range versions {
		for j, b := range versions {
			if got, ok := Compare("python", a, b); !ok || got != cmp.Compare(rank[i], rank[j]) {
				t.Errorf("%s and %s: %d, %v, want %d", a, b, got, ok, cmp.Compare(rank[i], rank[j]))
			}
			if same := Key("python", a) == Key("python", b); same != (rank[i] == rank[j]) {
				t.Errorf("%s and %s have one key: %v", a, b, same)
			}
		}
	}
	for _, v := range []string{strings.Repeat("1", 1025), "", "x", "1.", ".1", "1..0", "1.x", "1.0-", "1.0+", "1.0+a..b", "1.0+a+b", "1!", "!1", "1!!1", "1.0 rc1", "1.0a1a2", "1.0.post1.post2", "1.0dev1rc1", "1.0-1-2", "vv1", "1.0\n", "1.\u0661", "1.0+\u0131", "1.0+\u212a", "2004d", "1.0.*"} {
		if got, ok := Compare("python", v, "1.0"); ok {
			t.Errorf("%q has an order: %d", v, got)
		}
	}
}
