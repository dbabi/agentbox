package rootd

import (
	"encoding/base64"
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"

	"agentbox/internal/secrets"
	"agentbox/internal/wsfs"
)

// maxShown is the longest path wayOut puts in a command: a shell takes one of up to 4095 bytes, and a person has to read it.
const maxShown = 1000

// slowScan is the error of a credential scan of the workspace ws that its time limit ended: there is too much to read.
func slowScan(ws string) error {
	return &wsfs.TreeError{Root: ws, Path: ".", Why: fmt.Sprintf("takes the credential scan longer than %v", scanTimeout)}
}

// wayOut is err, of a reader of agent's workspace or session-home, as an admin sees it (escaped). For a *wsfs.TreeError,
// something in the tree that agentbox doesn't take in, it also says how to get rid of it, which works while the agent's
// tasks are blocked too, and what to do next. The command runs as the agent's user, so a link that the agent swaps in
// can't make it delete anything that isn't the agent's. Its du and chmod are GNU's, as Ubuntu's rm and find are: the
// uutils ones call themselves for each level, and crash in a tree of a few thousand.
func wayOut(err error, agent, next string) string {
	var te *wsfs.TreeError
	if !errors.As(err, &te) {
		return escaped(err.Error())
	}
	// up to a dir with a path that fits, and that shows no name holding a credential (#224)
	p, below := te.Path, ""
	for p != "." && (len(te.Root)+1+len(p) > maxShown || secrets.Clean(p) != p) {
		p, below = path.Dir(p), "something below "
	}
	what, abs, as := strconv.QuoteToASCII(p), te.Root+"/"+p, "sudo -u ag-"+agent
	do, cmd := "take out what it doesn't need, or delete it", as+" rm -rf -- '"+abs+"'"
	switch {
	case p == ".": // never the whole tree; find can't start in the admin's home dir as the agent's user
		what = "'" + te.Root + "'"
		// cat -v: the agent wrote the names, and du prints a terminal control in one as it is
		do = "delete what it doesn't need (to find what has the most files, or with --apparent-size in place of --inodes the most KiB: " +
			"sudo gnudu -ald1 --inodes " + what + " | sort -n | tail | cat -v)"
		cmd = "cd / && " + as + " find " + what + " -mindepth 1 -maxdepth 1 -name 'PATTERN' -exec rm -rf {} +"
	case strings.ContainsFunc(abs, func(r rune) bool { return r < ' ' || r > '~' || strings.ContainsRune(`'"\`, r) }):
		// a reply's JSON, or a terminal that doesn't decode UTF-8, would show another name than this one
		cmd = "echo " + base64.StdEncoding.EncodeToString([]byte(abs)) + " | base64 -d | " + as + " xargs -0 rm -rf --"
	}
	return fmt.Sprintf("%s%s %s: %s, from a shell on the box, also while the agent's tasks are blocked: %s "+
		"(if it says permission denied, run it with gnuchmod -R u+rwX in place of rm -rf first), then %s", below, what, te.Why, do, cmd, next)
}
