package ntfy

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"agentbox/internal/rootd/gens"
)

// SetupPhone is phone setup's ntfy step (ARCHITECTURE.md §5.4, #344), run as root in the transient unit rootd starts
// (agentbox ntfy phone): PhoneUser reads the alert topic alone, and the base URL names box, where the phone reaches
// ntfy through tailscale serve. It returns PhoneUser's token: a new one with rotate, else the one it has. Neither the
// token nor the topic goes in an argument, the environment, an error or a log line. It returns the topic too: the
// phone subscribes to it.
func SetupPhone(box string, rotate bool) (topic, token string, err error) {
	if !BoxOK(box) {
		return "", "", fmt.Errorf("ntfy phone: %q is not a box name", box)
	}
	if topic, err = ReadTopic(TopicPath); err != nil {
		return "", "", err
	}
	cfg := "--config=" + ConfigPath
	out, err := ntfyCLI(nil, "user", cfg, "list") // it lists the phone user's grant, so its errors are redacted
	if err != nil {
		return "", "", errors.New(Redact(err.Error()))
	}
	if !regexp.MustCompile(`(?m)^user ` + regexp.QuoteMeta(PhoneUser) + ` `).Match(out) {
		pw := rand.Text() // the token authenticates: the password is never used, so it is random and never stored
		if _, e, err := ntfyRunIn(pw+"\n"+pw+"\n", nil, "ntfy", "user", cfg, "add", "--role=user", PhoneUser); err != nil {
			return "", "", fmt.Errorf("ntfy user add %s: %v: %s", PhoneUser, err, Redact(string(bytes.TrimSpace(e))))
		}
	}
	exe, err := os.Executable()
	if err != nil {
		return "", "", err
	}
	args := []string{exe, "ntfy", "phone-db"}
	if rotate {
		args = append(args, "--rotate-token")
	}
	tok, e, err := ntfyRunIn(topic+"\n", nil, args...)
	if err != nil {
		return "", "", fmt.Errorf("ntfy phone-db: %v: %s", err, Redact(string(bytes.TrimSpace(e))))
	}
	token = strings.TrimSpace(string(tok))
	if !TokenOK(token) {
		return "", "", errors.New("ntfy phone-db printed no token")
	}
	changed, err := gens.WriteIfChanged(ConfigPath, ServerYML(BaseURL(box)), 0o644)
	if err != nil {
		return "", "", err
	}
	if changed { // ntfy reads its base URL at start
		if _, err := run("systemctl", "try-restart", Unit); err != nil {
			return "", "", err
		}
	}
	return topic, token, nil
}

// phoneInserts add PhoneUser's grant and token as ntfy's own CLI does, by the version of ntfy's user schema: 5 is ntfy
// 2.11 to 2.13, and 6 is 2.14 to 2.20, which marks what its config file made (provisioned). ntfy migrates user.db when a
// new version first opens it, so an update can bring the next schema.
var phoneInserts = map[int]struct{ grant, token string }{
	5: {`INSERT INTO user_access (user_id, topic, read, write, owner_user_id) VALUES (?, ?, 1, 0, NULL)`,
		`INSERT INTO user_token (user_id, token, label, last_access, last_origin, expires) VALUES (?, ?, 'agentbox phone', ?, '0.0.0.0', 0)`},
	6: {`INSERT INTO user_access (user_id, topic, read, write, owner_user_id, provisioned) VALUES (?, ?, 1, 0, NULL, 0)`,
		`INSERT INTO user_token (user_id, token, label, last_access, last_origin, expires, provisioned) VALUES (?, ?, 'agentbox phone', ?, '0.0.0.0', 0, 0)`},
}

// PhoneDB is SetupPhone's part as _ntfy (agentbox ntfy phone-db, with the topic on stdin) on ntfy's user.db at path.
// In one transaction PhoneUser gets read-only access to topic and no other grant, with rotate loses every token, and
// gets a new token if it has none; PhoneDB returns its token. ntfy's CLI takes a topic, or a token to remove, only
// as an argument, which any uid on the box can read in /proc. So this writes ntfy's tables itself, and refuses a schema
// that phoneInserts doesn't know.
func PhoneDB(path, topic string, rotate bool) (string, error) {
	if !topicRE.MatchString(topic) {
		return "", errors.New("ntfy phone-db: no alert topic on stdin")
	}
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(10000)&_pragma=foreign_keys(1)&_txlock=immediate")
	if err != nil {
		return "", err
	}
	defer db.Close()
	var v int
	if err := db.QueryRow(`SELECT version FROM schemaVersion WHERE id = 1`).Scan(&v); err != nil {
		return "", fmt.Errorf("ntfy phone-db: the schema version of %s: %v", path, err)
	}
	insert, ok := phoneInserts[v]
	if !ok {
		return "", fmt.Errorf("ntfy phone-db: %s has user schema version %d: this release writes 5 and 6, of ntfy 2.11 to 2.20", path, v)
	}
	tx, err := db.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var uid string
	if err := tx.QueryRow(`SELECT id FROM user WHERE user = ? AND deleted IS NULL`, PhoneUser).Scan(&uid); err != nil {
		return "", fmt.Errorf("ntfy phone-db: no %s user: %v", PhoneUser, err)
	}
	if _, err := tx.Exec(`DELETE FROM user_access WHERE user_id = ?`, uid); err != nil {
		return "", fmt.Errorf("ntfy phone-db: %v", err)
	}
	if _, err := tx.Exec(insert.grant, uid, topic); err != nil {
		return "", fmt.Errorf("ntfy phone-db: %v", err)
	}
	if rotate {
		if _, err := tx.Exec(`DELETE FROM user_token WHERE user_id = ?`, uid); err != nil {
			return "", fmt.Errorf("ntfy phone-db: %v", err)
		}
	}
	var tok string
	err = tx.QueryRow(`SELECT token FROM user_token WHERE user_id = ? AND expires = 0 ORDER BY last_access DESC, token LIMIT 1`, uid).Scan(&tok)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		tok = newToken()
		if _, err := tx.Exec(insert.token, uid, tok, time.Now().Unix()); err != nil {
			return "", fmt.Errorf("ntfy phone-db: %v", err)
		}
	case err != nil:
		return "", fmt.Errorf("ntfy phone-db: %v", err)
	case !TokenOK(tok):
		return "", errors.New("ntfy phone-db: the phone user's token is not one ntfy makes: run agentbox phone setup --rotate-token")
	}
	return tok, tx.Commit()
}

// newToken is a token as ntfy makes one, tk_ and 29 lowercase letters and digits, here from crypto/rand.
func newToken() string {
	const cs = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 0, 29)
	for len(b) < cap(b) {
		var x [1]byte
		rand.Read(x[:])
		if x[0] < 252 { // 7 times 36: every letter and digit as likely
			b = append(b, cs[x[0]%36])
		}
	}
	return "tk_" + string(b)
}
