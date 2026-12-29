package rootd

import (
	"context"
	"database/sql"
	"path/filepath"
	"regexp"
	"testing"

	"agentbox/internal/bus"
	"agentbox/internal/memory"
)

// A time that is text compares as text, and then an approval or a delegation that has ended can count as live. So each
// table of rootd.db, state.db and memory.db is STRICT, and each column that holds a time is an INTEGER.
func TestTimesAreIntegers(t *testing.T) {
	d := t.TempDir()
	db, err := OpenDB(filepath.Join(d, "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	state, err := bus.Open(filepath.Join(d, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	if err := state.Write(context.Background(), bus.Create); err != nil {
		t.Fatal(err)
	}
	facts, err := memory.Open(filepath.Join(d, "memory.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer facts.Close()
	isTime := regexp.MustCompile(`(^|_)(at|ms|since|deadline|day|unstored)$`)
	for f, some := range map[string][]string{
		"rootd.db":  {"pending.expires_at", "approvers.revoked_at", "passkeys.confirmed_at", "delegations.expires_at", "task_registry.deadline", "alert_outbox.unstored"},
		"state.db":  {"tasks.deadline", "tasks.ended_at", "messages.created_at"},
		"memory.db": {"facts.expires_at", "purges.at"},
	} {
		x, err := sql.Open("sqlite", filepath.Join(d, f))
		if err != nil {
			t.Fatal(err)
		}
		defer x.Close()
		rows, err := x.Query(`SELECT l.name, l.strict, c.name, c.type FROM pragma_table_list l, pragma_table_info(l.name) c
			WHERE l.type = 'table' AND l.name NOT LIKE 'sqlite_%'`)
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		for rows.Next() {
			var table, col, typ string
			var strict bool
			if err := rows.Scan(&table, &strict, &col, &typ); err != nil {
				t.Fatal(err)
			}
			if !strict {
				t.Errorf("%s: %s is not STRICT", f, table)
			}
			if isTime.MatchString(col) {
				seen[table+"."+col] = true
				if typ != "INTEGER" {
					t.Errorf("%s: %s.%s is %s", f, table, col, typ)
				}
			}
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		for _, c := range some {
			if !seen[c] {
				t.Errorf("%s has no %s", f, c)
			}
		}
	}
}
