// Package procedural is procedural memory (ARCHITECTURE.md §8): the one standing text that every task and every
// interactive session starts with. Only a human sets it, with rootd's procedural.set.
package procedural

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Max is the longest text, in bytes. Codex warns about an AGENTS.md that is longer, though it sends all of it.
const Max = 32 << 10

// Path is where the box keeps the text. No file, or an empty one, is no text.
var Path = File("/var/lib/agentbox/control")

// File is the text's file in a control directory.
func File(control string) string { return filepath.Join(control, "procedural", "INSTRUCTIONS.md") }

// Read is the text in the file p. It doesn't check it again: a text that an earlier release took must not stop every
// start after an update.
func Read(p string) (string, error) {
	b, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	return string(b), err
}

// Check refuses a text that procedural.set doesn't store, and names the line and the reason.
func Check(text string) error {
	if len(text) > Max {
		return fmt.Errorf("line %d: the text is longer than %d bytes", 1+strings.Count(text[:Max], "\n"), Max)
	}
	n := 0
	for line := range strings.SplitSeq(text, "\n") {
		n++
		if strings.ContainsRune(line, utf8.RuneError) { // a request's JSON turns such a byte into U+FFFD
			return fmt.Errorf("line %d: a byte that is not UTF-8, or U+FFFD in its place", n)
		}
		if i := strings.IndexFunc(line, hidden); i >= 0 {
			r, _ := utf8.DecodeRuneInString(line[i:])
			return fmt.Errorf("line %d: U+%04X is a control or hidden character", n, r)
		}
		if p := workspaceImport(line); p != "" {
			return fmt.Errorf("line %d: %.80s imports a file that an agent can write: write the path without the @", n, p)
		}
	}
	return nil
}

// hidden reports a character that a person who reads the text can miss. Persian and many emoji need the two joiners.
func hidden(r rune) bool {
	return unicode.In(r, unicode.Cc, unicode.Cf) && r != '\t' && r != '\u200c' && r != '\u200d'
}

// comment is an HTML comment, which Claude Code takes out of a line before it looks for imports there.
var comment = regexp.MustCompile(`<!--.*?-->`)

// workspaceImport is the first import in line that leads into the workspace, or "". Claude Code loads the file at the
// path after an "@" as a part of the text, and an agent can write what is in the workspace. Each "@" counts, whatever
// stands before it: whether Claude Code takes one depends on the Markdown around it (#921).
func workspaceImport(line string) string {
	for {
		_, rest, ok := strings.Cut(line, "@")
		if !ok {
			return ""
		}
		line = rest
		if p := importPath(rest); inWorkspace(p) {
			return "@" + p
		}
		if strings.Contains(rest, "<!--") {
			if p := importPath(comment.ReplaceAllString(rest, "")); inWorkspace(p) {
				return "@" + p
			}
		}
	}
}

// importPath is the path that s starts with: up to white space, with "\ " for a space.
func importPath(s string) string {
	s = strings.ReplaceAll(s, `\ `, "\x00") // hidden refused each NUL
	if i := strings.IndexFunc(s, unicode.IsSpace); i >= 0 {
		s = s[:i]
	}
	return strings.ReplaceAll(s, "\x00", " ")
}

// inWorkspace reports whether p passes through a file or directory in the workspace. That it only ends elsewhere is not
// enough, because Markdown can end an import before the end of p. /proc leads there too, by a task's working directory, and
// so does /dev/fd, a link to /proc/self/fd: Claude Code keeps the workspace open.
func inWorkspace(p string) bool {
	at := []string{"opt", "agentbox", "exports"} // a relative path starts at the directory of INSTRUCTIONS.md in a task
	if rest, ok := strings.CutPrefix(p, "~/"); ok {
		at, p = []string{"home", "agent"}, rest
	} else if strings.HasPrefix(p, "/") {
		at = nil
	}
	for name := range strings.SplitSeq(p, "/") {
		switch name {
		case "", ".":
		case "..":
			at = at[:max(0, len(at)-1)]
		default:
			at = append(at, name)
			if len(at) > 1 && (at[0] == "workspace" || at[0] == "proc") || len(at) > 2 && at[0] == "dev" && at[1] == "fd" {
				return true
			}
		}
	}
	return false
}
