package attach

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"agentbox/internal/keys"
	"agentbox/internal/task"
	"agentbox/internal/wsfs"
)

// LoginSchema is which agents have a saved Claude login (#370). The login itself is in session-home alone, in
// task.LoginFile: a row holds its SHA-256, and keys checks a session's requests against that. A session can write the
// file but not the row, so a login it swaps for another makes the next attach refuse: the person's work would go to
// somebody else's account.
const LoginSchema = `
CREATE TABLE IF NOT EXISTS attach_logins(agent TEXT PRIMARY KEY, sha256 TEXT NOT NULL, saved_ms INTEGER NOT NULL) STRICT;
`

// LoginRow is one agent's saved login, as attach status lists it: whose and since when, never what.
type LoginRow struct {
	Agent string `json:"agent"`
	Saved int64  `json:"saved_ms"`
	Hash  string `json:"-"` // keys.LoginHash
}

// LoginCLIs are the CLIs whose sessions use a saved login: Claude Code, and the shell the admin starts it from by hand.
// A codex session doesn't get what it has no use for.
var LoginCLIs = []string{"claude", "bash"}

// SaveLogin puts token in agent's session-home, in a new file of the agent's own, then its row.
func SaveLogin(db *sql.DB, home, agent, token string, uid, gid int, now time.Time) error {
	if err := homeOwned(home, uid); err != nil {
		return err
	}
	b, _ := json.Marshal(task.Login{Token: token})
	err := writeHome(home, task.LoginFile, b, uid, gid)
	if err == nil {
		_, err = db.Exec(`INSERT INTO attach_logins(agent, sha256, saved_ms) VALUES(?,?,?)
			ON CONFLICT(agent) DO UPDATE SET sha256=excluded.sha256, saved_ms=excluded.saved_ms`, agent, keys.LoginHash(token), now.UnixMilli())
	}
	if err != nil {
		removeHome(home, task.LoginFile) // no login that its row doesn't name
	}
	return err
}

// RemoveLogin takes agent's saved login away, the file first: a row without its file refuses an attach, a file without
// its row would be a login that nobody knows is there. It is no error if there is none, or no session-home.
func RemoveLogin(db *sql.DB, home, agent string) error {
	if err := removeHome(home, task.LoginFile); err != nil {
		return err
	}
	_, err := db.Exec(`DELETE FROM attach_logins WHERE agent=?`, agent)
	return err
}

// SavedLogin is agent's saved login, or ok false for none. A login whose file is gone, unreadable or not the one that
// was saved is an error: the caller must not go on with the box's key instead.
func SavedLogin(db Querier, home, agent string) (l LoginRow, ok bool, err error) {
	l.Agent = agent
	err = db.QueryRow(`SELECT sha256, saved_ms FROM attach_logins WHERE agent=?`, agent).Scan(&l.Hash, &l.Saved)
	if errors.Is(err, sql.ErrNoRows) {
		return l, false, nil
	}
	if err != nil {
		return l, false, err
	}
	b, err := wsfs.ReadFile(home, task.LoginFile, 1<<20)
	token := ""
	if err == nil {
		token, err = task.ParseLogin(b)
	}
	if err == nil && keys.LoginHash(token) != l.Hash {
		err = errors.New("it holds another login than the one that was saved")
	}
	if err != nil {
		return l, false, fmt.Errorf("the saved Claude login in session-home's %s: %v", task.LoginFile, err)
	}
	return l, true, nil
}

// Logins is every saved login.
func Logins(db *sql.DB) ([]LoginRow, error) {
	rows, err := db.Query(`SELECT agent, saved_ms FROM attach_logins ORDER BY agent`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LoginRow
	for rows.Next() {
		var l LoginRow
		if err := rows.Scan(&l.Agent, &l.Saved); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// UseLogin has s use the agent's saved login. Claude Code finds no gateway token, which it would send in the login's
// place, and attachrun hands it the login from session-home. The login itself is in no argument and no variable that
// rootd passes on: others on the box can read those of the session's unit.
func (s *Session) UseLogin() {
	s.Env = slices.DeleteFunc(slices.Clone(s.Env), func(e string) bool { return strings.HasPrefix(e, "ANTHROPIC_AUTH_TOKEN=") })
	s.Argv = slices.Insert(slices.Clone(s.Argv), slices.Index(s.Argv, "--"), "--login")
}
