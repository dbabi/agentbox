package githistory

import (
	"os"
	"strings"
	"testing"
)

// #964: no file of the workspace changes what the review finds, and none starts a program. Each row first shows that plain git goes by it.
func TestNothingSteers(t *testing.T) {
	const old, hidden = "one\n", "hidden\n"
	marked := func(b *box) bool {
		_, err := os.Stat(b.ws + "-mark")
		return err == nil
	}
	for _, x := range []struct {
		name string
		do   func(b *box, id, program string) (steered bool) // of a repo at whose HEAD~1 the commit id is
	}{
		{"a graft", func(b *box, id, _ string) bool {
			b.put(".git/info/grafts", []byte(b.git("", "rev-parse", "HEAD")+" "+b.git("", "rev-parse", "HEAD~2")+"\n"))
			return !strings.Contains(b.git("", "rev-list", "HEAD"), id)
		}},
		{"a shallow line", func(b *box, id, _ string) bool {
			b.put(".git/shallow", []byte(b.git("", "rev-parse", "HEAD")+"\n"))
			return !strings.Contains(b.git("", "rev-list", "HEAD"), id)
		}},
		{"a replaced file", func(b *box, id, _ string) bool {
			b.git("", "replace", b.git("", "rev-parse", id+":b"), b.git("", "rev-parse", "HEAD:a"))
			return b.git("", "show", id+":b")+"\\n" != hidden
		}},
		{"attributes", func(b *box, id, _ string) bool {
			b.put(".git/info/attributes", []byte("* -diff\n"))
			return !strings.Contains(b.git("", "show", id), "+hidden")
		}},
		{"a textconv", func(b *box, id, program string) bool {
			b.put(".git/info/attributes", []byte("* diff=x\n"))
			b.git("", "config", "diff.x.textconv", program)
			b.git("", "show", id)
			return marked(b)
		}},
		{"an external diff", func(b *box, id, program string) bool {
			b.git("", "config", "diff.external", program)
			b.git("", "diff", id+"~1", id)
			return marked(b)
		}},
		{"a signature", func(b *box, id, program string) bool {
			b.git("", "config", "gpg.program", program)
			b.git("", "config", "log.showSignature", "true")
			signed := strings.Replace(b.git("", "cat-file", "commit", "HEAD"), "\n\n", "\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n x\n -----END PGP SIGNATURE-----\n\n", 1)
			b.try("", "", "log", "-1", b.feed("", signed, "hash-object", "-w", "-t", "commit", "--stdin"))
			return marked(b)
		}},
		{"an object to fetch", func(b *box, id, program string) bool {
			b.git("", "config", "core.repositoryFormatVersion", "1")
			b.git("", "config", "extensions.partialClone", "o")
			b.git("", "config", "remote.o.url", "file://"+b.ws)
			b.git("", "config", "remote.o.uploadpack", program)
			b.no(os.Remove(b.at(".git/" + loose(b.git("", "rev-parse", "HEAD:c")))))
			b.try("", "", "show", "HEAD:c")
			return marked(b)
		}},
		{"a file system monitor", func(b *box, id, program string) bool {
			b.git("", "config", "core.fsmonitor", program)
			b.git("", "status")
			return marked(b)
		}},
	} {
		t.Run(x.name, func(t *testing.T) {
			t.Parallel()
			b := newBox(t)
			b.repo("")
			b.reviewed()
			id := b.commit("", "b", hidden)
			top := b.commit("", "c", "on top\n")
			patches := []string{b.says("", id, added("b", hidden)), b.says("", top, added("c", "on top\n"))}
			program := b.ws + "-program"
			b.no(os.WriteFile(program, []byte("#!/bin/sh\ntouch '"+b.ws+"-mark'\necho\n"), 0o755))
			if !x.do(b, id, program) {
				t.Fatal("plain git doesn't go by it either")
			}
			os.Remove(b.ws + "-mark")
			h, _ := b.report()
			text := h.Dirs[0].Other.Text
			if x.name == "an object to fetch" {
				patches[1] = strings.Replace(patches[1], ", 7 bytes: c\n"+strings.SplitN(patches[1], ": c\n", 2)[1], ", its content isn't here: c\n", 1)
			}
			if text != patches[0]+patches[1] || marked(b) {
				t.Errorf("a program ran: %v, and the page has\n%s\nwant\n%s", marked(b), text, patches[0]+patches[1])
			}
		})
	}
}
