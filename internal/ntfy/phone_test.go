package ntfy

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// ntfyUserDB is the part of ntfy 2.11's user.db (user schema version 5, user/manager.go) that PhoneDB writes, as
// ntfy creates it, with the anonymous user, agentbox-notify's grant and the phone user ntfy's CLI added.
const ntfyUserDB = `
CREATE TABLE tier (id TEXT PRIMARY KEY);
CREATE TABLE user (id TEXT PRIMARY KEY, tier_id TEXT, user TEXT NOT NULL, pass TEXT NOT NULL,
	role TEXT CHECK (role IN ('anonymous', 'admin', 'user')) NOT NULL, prefs JSON NOT NULL DEFAULT '{}', sync_topic TEXT NOT NULL,
	created INT NOT NULL, deleted INT, FOREIGN KEY (tier_id) REFERENCES tier (id));
CREATE UNIQUE INDEX idx_user ON user (user);
CREATE TABLE user_access (user_id TEXT NOT NULL, topic TEXT NOT NULL, read INT NOT NULL, write INT NOT NULL, owner_user_id INT,
	PRIMARY KEY (user_id, topic), FOREIGN KEY (user_id) REFERENCES user (id) ON DELETE CASCADE,
	FOREIGN KEY (owner_user_id) REFERENCES user (id) ON DELETE CASCADE);
CREATE TABLE user_token (user_id TEXT NOT NULL, token TEXT NOT NULL, label TEXT NOT NULL, last_access INT NOT NULL,
	last_origin TEXT NOT NULL, expires INT NOT NULL, PRIMARY KEY (user_id, token), FOREIGN KEY (user_id) REFERENCES user (id) ON DELETE CASCADE);
CREATE TABLE schemaVersion (id INT PRIMARY KEY, version INT NOT NULL);
INSERT INTO schemaVersion VALUES (1, 5);
INSERT INTO user (id, user, pass, role, sync_topic, created) VALUES ('u_everyone', '*', '', 'anonymous', '', 1),
	('u_notify', 'agentbox-notify', 'x', 'user', 's1', 1), ('u_phone', 'agentbox-phone', 'x', 'user', 's2', 1);
INSERT INTO user_access VALUES ('u_notify', 'agentbox-%', 0, 1, NULL), ('u_phone', 'agentbox-%', 1, 1, NULL);
INSERT INTO user_token VALUES ('u_notify', 'tk_notifynotifynotifynotifynotif', '', 1, '0.0.0.0', 0);
`

// ntfyTo6 is what ntfy 2.14's migration to user schema 6 does to the tables that PhoneDB writes (user/manager.go,
// migrate5To6UpdateQueries): provisioned is NOT NULL with no default.
const ntfyTo6 = `
PRAGMA foreign_keys=off;
ALTER TABLE user_access RENAME TO user_access_old;
CREATE TABLE user_access (user_id TEXT NOT NULL, topic TEXT NOT NULL, read INT NOT NULL, write INT NOT NULL, owner_user_id INT,
	provisioned INTEGER NOT NULL, PRIMARY KEY (user_id, topic), FOREIGN KEY (user_id) REFERENCES user (id) ON DELETE CASCADE,
	FOREIGN KEY (owner_user_id) REFERENCES user (id) ON DELETE CASCADE);
INSERT INTO user_access SELECT *, 0 FROM user_access_old;
DROP TABLE user_access_old;
ALTER TABLE user_token RENAME TO user_token_old;
CREATE TABLE user_token (user_id TEXT NOT NULL, token TEXT NOT NULL, label TEXT NOT NULL, last_access INT NOT NULL,
	last_origin TEXT NOT NULL, expires INT NOT NULL, provisioned INT NOT NULL, PRIMARY KEY (user_id, token),
	FOREIGN KEY (user_id) REFERENCES user (id) ON DELETE CASCADE);
INSERT INTO user_token SELECT *, 0 FROM user_token_old;
DROP TABLE user_token_old;
UPDATE schemaVersion SET version = 6;
PRAGMA foreign_keys=on;
`

// #344: in one transaction the phone user gets read-only access to the alert topic and no other grant, and one token
// that a rerun keeps and --rotate-token replaces; agentbox-notify's grant and token stay. A bad topic, another user
// schema, no phone user and a token ntfy can't have made each fail, naming neither the token nor the topic. #573: the
// same on ntfy 2.14's user schema 6, where no row is one of its config file's.
func TestPhoneDB(t *testing.T) {
	for v, migrate := range map[int]string{5: "", 6: ntfyTo6} {
		t.Run(fmt.Sprintf("schema %d", v), func(t *testing.T) { testPhoneDB(t, v, migrate) })
	}
}

func testPhoneDB(t *testing.T, version int, migrate string) {
	const topic = "agentbox-alerts-ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	p := filepath.Join(t.TempDir(), "user.db")
	db, err := sql.Open("sqlite", "file:"+p)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(ntfyUserDB + migrate); err != nil {
		t.Fatal(err)
	}
	rows := func(q string) []string {
		t.Helper()
		r, err := db.Query(q)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		var out []string
		for r.Next() {
			var a, b, c string
			if err := r.Scan(&a, &b, &c); err != nil {
				t.Fatal(err)
			}
			out = append(out, a+" "+b+" "+c)
		}
		return out
	}
	grants := func() []string {
		return rows(`SELECT user_id, topic, read || write FROM user_access ORDER BY user_id, topic`)
	}
	tokens := func() []string {
		return rows(`SELECT user_id, token, last_origin || ' ' || expires FROM user_token ORDER BY user_id, token`)
	}
	t1, err := PhoneDB(p, topic, false)
	if err != nil || !TokenOK(t1) {
		t.Fatalf("first run: %q, %v", t1, err)
	}
	wantGrants := []string{"u_notify agentbox-% 01", "u_phone " + topic + " 10"}
	if g := grants(); !slices.Equal(g, wantGrants) {
		t.Errorf("grants %q, want %q", g, wantGrants)
	}
	if tk := tokens(); !slices.Equal(tk, []string{"u_notify tk_notifynotifynotifynotifynotif 0.0.0.0 0", "u_phone " + t1 + " 0.0.0.0 0"}) {
		t.Errorf("tokens %q", tk)
	}
	if t2, err := PhoneDB(p, topic, false); err != nil || t2 != t1 || !slices.Equal(grants(), wantGrants) {
		t.Errorf("a rerun: %q (first %q), %v, grants %q", t2, t1, err, grants())
	}
	t3, err := PhoneDB(p, topic, true)
	if err != nil || t3 == t1 || !TokenOK(t3) || len(tokens()) != 2 || !slices.Contains(tokens(), "u_phone "+t3+" 0.0.0.0 0") {
		t.Errorf("rotated: %q (old %q), %v, tokens %q", t3, t1, err, tokens())
	}
	fail := func(name, wantErr string, prep func()) {
		t.Helper()
		g, tk := grants(), tokens()
		prep()
		_, err := PhoneDB(p, topic, false)
		if err == nil || !strings.Contains(err.Error(), wantErr) || strings.Contains(err.Error(), topic) || strings.Contains(err.Error(), "tk_") {
			t.Errorf("%s: %v", name, err)
		}
		if name != "a token ntfy can't have made" && (!slices.Equal(grants(), g) || !slices.Equal(tokens(), tk)) {
			t.Errorf("%s changed the grants or tokens", name)
		}
	}
	for _, v := range []int{4, 7} { // ntfy 2.21's is 7
		fail("another schema", fmt.Sprintf("user schema version %d: this release writes 5 and 6", v), func() { db.Exec(`UPDATE schemaVersion SET version = ?`, v) })
	}
	fail("no schema version", "the schema version of", func() { db.Exec(`DELETE FROM schemaVersion`) })
	db.Exec(`INSERT INTO schemaVersion VALUES (1, ?)`, version)
	if version == 6 {
		if n := rows(`SELECT count(*), '', '' FROM (SELECT provisioned FROM user_access UNION ALL SELECT provisioned FROM user_token) WHERE provisioned != 0`); !slices.Equal(n, []string{"0  "}) {
			t.Errorf("rows that ntfy would take for its config file's: %q", n)
		}
	}
	fail("a token ntfy can't have made", "--rotate-token", func() { db.Exec(`UPDATE user_token SET token = 'tk_short' WHERE user_id = 'u_phone'`) })
	fail("no phone user", "no agentbox-phone user", func() { db.Exec(`UPDATE user SET deleted = 1 WHERE id = 'u_phone'`) })
	if _, err := PhoneDB(p, "agentbox-alerts-abc", false); err == nil || !strings.Contains(err.Error(), "no alert topic") {
		t.Errorf("a bad topic: %v", err)
	}
}

// #344: Redact hides every token and alert topic in an error before it can reach a log.
func TestRedact(t *testing.T) {
	in := "x tk_abcdefghijklmnopqrstuvwxyz012, y agentbox-alerts-ABCDEFGHIJKLMNOPQRSTUVWXYZ: z tk_notatoken agentbox-alerts-abc"
	if got := Redact(in); got != "x <redacted>, y <redacted>: z tk_notatoken agentbox-alerts-abc" {
		t.Errorf("Redact: %q", got)
	}
	if !TopicOK("agentbox-alerts-ABCDEFGHIJKLMNOPQRSTUVWXYZ") || TopicOK("agentbox-alerts-ABCDEFGHIJKLMNOPQRSTUVWXYZ\n") || TokenOK("tk_x") {
		t.Error("TopicOK or TokenOK")
	}
	seen := map[string]bool{}
	for range 1000 {
		tk := newToken()
		if !TokenOK(tk) || strings.ToLower(tk) != tk || seen[tk] {
			t.Fatalf("newToken: %q", tk)
		}
		seen[tk] = true
	}
}

// #344: phone.json holds the box alone, root-only, and only a box name in the grammar is written.
func TestWritePhone(t *testing.T) {
	p := filepath.Join(t.TempDir(), "phone.json")
	if err := WritePhone(p, Phone{Box: "box"}); err == nil {
		t.Error("wrote a name outside the grammar")
	}
	if err := WritePhone(p, Phone{Box: "box.tail1234.ts.net"}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	fi, _ := os.Stat(p)
	if r, err := ReadPhone(p); err != nil || r.Box != "box.tail1234.ts.net" || string(b) != `{"box":"box.tail1234.ts.net"}`+"\n" || fi.Mode().Perm() != 0o600 {
		t.Errorf("read back %+v, %v; file %q %v", r, err, b, fi.Mode())
	}
}
