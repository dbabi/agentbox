package hack

import (
	"os/exec"
	"strings"
	"testing"
)

// TestIdforms runs the last check of the milestone 8 suites (#910, C-G1), idforms of workspace-gate/lib.sh, under dash,
// CI's /bin/sh. It passes one id of each kind in its form, and it names an id in another form and a kind with no id. The
// tables have only the columns that it reads; the suites run it on the box's own.
func TestIdforms(t *testing.T) {
	for _, tool := range []string{"dash", "python3"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not installed")
		}
	}
	const db = `import json, os, sqlite3, sys
u = "_01JZ9ABCDEFGHJKMNPQRSTVWXY"
os.mkdir(sys.argv[1] + "/state")
os.mkdir(sys.argv[1] + "/memory")
s = sqlite3.connect(sys.argv[1] + "/state/state.db")
m = sqlite3.connect(sys.argv[1] + "/memory/memory.db")
m.executescript("create table facts(id); insert into facts values('fact%s');" % u)
s.executescript("create table tasks(id); create table messages(id); insert into tasks values('task%s'); insert into messages values('msg%s');" % (u, u))
c = sqlite3.connect(sys.argv[1] + "/rootd.db")
c.executescript("""create table task_registry(task); create table pending(id); create table workspace_snapshots(id);
insert into task_registry values('task%s'); insert into pending values('pnd%s'); insert into workspace_snapshots values('snap%s');""" % (u, u, u))
deny, asks = "dn" + u, "pnd" + u
exec(sys.argv[2])
c.commit()
s.commit()
m.commit()
recs = [{"type": "INTENT", "body": {"opId": "op" + u}}]
recs += [{"type": "DENY", "body": {"code": code, "id": i}} for code, i in (("CAP_REACHED", deny), ("NEEDS_SIGNATURE", asks)) if i]
with open(sys.argv[1] + "/seg-1.jsonl", "w") as f:
    f.writelines(json.dumps(r) + "\n" for r in recs)`
	for _, c := range []struct{ name, edit, kinds, want string }{
		{"every id has its form", "", "task msg fact pnd snap dn", ""},
		{"a task's id in lower case", `c.execute("update task_registry set task = lower(task)")`, "task", "not a task id: 'task_01jz9"},
		{"a bus task's id with a dash", `s.execute("update tasks set id = replace(id, '_', '-')")`, "task", "not a task id: 'task-01JZ9"},
		{"a message with a task's id", `s.execute("update messages set id = 'task' || ?", (u,))`, "msg", "not a msg id: 'task_01JZ9"},
		{"a fact with a message's id", `m.execute("update facts set id = 'msg' || ?", (u,))`, "task", "not a fact id: 'msg_01JZ9"},
		{"a pending id of another kind", `c.execute("insert into pending values('op' || ?)", (u,))`, "pnd", "not a pnd id: 'op_01JZ9"},
		{"a snapshot id with one character more", `c.execute("update workspace_snapshots set id = id || 'X'")`, "snap", "not a snap id: 'snap_01JZ9"},
		{"a denial id that is no ULID", `deny = "dn_8" + u[2:]`, "dn", "not a dn id: 'dn_81JZ9"},
		{"a denial with a pending op's id", `deny = "pnd" + u`, "dn", "not a dn id: 'pnd_01JZ9"},
		{"an ask with a denial id of its own", `asks = "dn" + u`, "dn", "not a pnd id: 'dn_01JZ9"},
		{"a bad id of a kind that the call doesn't name", `c.execute("update task_registry set task = 7")`, "snap", "not a task id: 7"},
		{"no pending id at all", `asks = c.execute("delete from pending") and ""`, "task pnd snap dn", "no pnd id"},
		{"no pending id, and none asked for", `asks = c.execute("delete from pending") and ""`, "task snap dn", ""},
		{"no denial", `deny = ""`, "dn", "no dn id"},
		{"no message", `s.execute("delete from messages")`, "msg", "no msg id"},
		{"no fact", `m.execute("delete from facts")`, "fact", "no fact id"},
		{"no fact, and none asked for", `m.execute("delete from facts")`, "msg", ""},
		{"a kind that nothing reads", "", "rule", "no rule id"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			if out, err := exec.Command("python3", "-c", db, dir, c.edit).CombinedOutput(); err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			out, err := exec.Command("dash", "-euc", `sed -n '/^recs() /p;/^idforms() {/,/^}/p' workspace-gate/lib.sh > "$0/idforms.sh"
				AU=$0 M=$0 DB=$0/rootd.db; . "$0/idforms.sh"; idforms `+c.kinds, dir).CombinedOutput()
			if (err == nil) != (c.want == "") || !strings.Contains(string(out), c.want) || !strings.Contains(string(out), "task: 2, msg: ") {
				t.Errorf("idforms %s: %v, want %q in:\n%s", c.kinds, err, c.want, out)
			}
		})
	}
}
