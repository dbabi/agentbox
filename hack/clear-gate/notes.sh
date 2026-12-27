#!/bin/sh
# One run by hand of the notes of a tainted task, for #961: the box half. It isn't meant for main: #965 brings the suite m8-memory.
. /run/cg/lib.sh
AS="agentbox-auditd-rootd.socket agentbox-auditd-agentboxd.socket agentbox-auditd-proxy.socket agentbox-auditd-keys.socket agentbox-auditd-git.socket"
CLEAN='"taint":{"tainted":false,"workspaceBound":false} "cost":"run"' BOUND='"taint":{"tainted":true,"workspaceBound":true} "cost":"run"'
# is WANT GOT: they are equal; it prints both
is() { echo "want: $1"; echo "got:  $2"; [ "$1" = "$2" ]; }
# mq SQL ARGS...: the rows of memory.db, read-only, one a line
mq() { python3 -c 'import sqlite3, sys
for r in sqlite3.connect("file:/var/lib/agentbox/memory/memory.db?mode=ro", uri=True).execute(sys.argv[1], sys.argv[2:]): print(*["-" if c is None else c for c in r])' "$@"; }
# note AGENT TASK TITLE: TASK's memory.write to its own agent; what the answer says: the state and bound, or the code of the denial
note() { rpc "$1" "$2" memory.write "{\"scope\":\"agent/$1\",\"title\":\"$3\",\"body\":\"the kestrel $3\"}" > $G/note.out; cat $G/note.out >&2; python3 -c 'import json, sys
r = json.load(sys.stdin); d = (r.get("error") or {}).get("data") or {}
print(d["code"] if "code" in d else "%(state)s %(bound)s" % r["result"]["result"])' < $G/note.out; }
# finds AGENT TASK [PARAMS]: the titles that TASK's memory.read of its own agent's scope gives, each with * if the answer says bound
finds() { rpc "$1" "$2" memory.read "{\"scope\":\"agent/$1\"${3:+,$3}}" > $G/finds.out; cat $G/finds.out >&2; python3 -c 'import json, sys
print(" ".join(f["title"] + "*" * f["bound"] for f in json.load(sys.stdin)["result"]["result"]["facts"]) or "none")' < $G/finds.out; }
# all AGENT TASK: the same if a read with words, one without and both with raise agree, else what each gives
all() { a=$(finds "$1" "$2"); for p in '"query":"kestrel"' '"raise":true' '"query":"kestrel","raise":true'; do b=$(finds "$1" "$2" "$p"); [ "$a" = "$b" ] || a="$a / $p: $b"; done; echo "$a"; }
# facts WS: each fact in the scope of the agent of workspace subject WS: its title, state, taint and binding; rowis TITLE WANT: those of one
facts() { mq "select title, state, taint, ws_subject, ws_epoch from facts where scope = ? order by n" "agent/${1#workspace:}"; }
rowis() { is "$2" "$(mq "select state, taint, ws_subject, ws_epoch from facts where title = ?" "$1")"; }
# factof TITLE: the id of the fact; opsof TITLE: the id of the operation that wrote it
factof() { mq "select id from facts where title = ?" "$1"; }
opsof() { mq "select json_extract(meta, '\$.opId') from facts where title = ?" "$1"; }
# view AGENT TASK: the taint object of ask.status, if ask.quote has the same bytes, which prices a note; then that price
view() {
  s=$(rpc "$1" "$2" ask.status '{}' | grep -o '"taint":{[^}]*}'); rpc "$1" "$2" ask.quote "{\"ops\":[{\"name\":\"memory.write\",\"args\":{\"scope\":\"agent/$1\",\"title\":\"t\",\"body\":\"b\"}}]}" > $G/quote.out
  cat $G/quote.out >&2; q=$(grep -o '"taint":{[^}]*}' $G/quote.out); [ "$s" = "$q" ] || s="$s / $q"; echo "$s $(grep -o '"cost":"[a-z]*"' $G/quote.out)"
}
# readintents TASK: how many READ_INTENTs of TASK the audit chain has
readintents() { recs "task:$1" <<'PY'
import glob, json, sys
print(sum(r["type"] == "READ_INTENT" and r["body"].get("reader") == sys.argv[2] for f in glob.glob(sys.argv[1] + "/seg-*.jsonl") for r in map(json.loads, open(f, encoding="utf-8"))))
PY
}
# since SUBJECT: the ms since SUBJECT became tainted, by auditd's time
since() { python3 -c 'import sqlite3, sys, time; print(int(time.time() * 1000) - sqlite3.connect("file:" + sys.argv[1] + "?mode=ro", uri=True).execute("select since from taint where subject = ?", sys.argv[2:]).fetchone()[0])' $TDB "$1"; }
# release TITLE: the pending id of a person's release of the fact
release() { $B memory review --id "$(factof "$1")" --release | grep -o 'pnd_[0-9A-Z]*' | head -n 1; }
# sorted WORDS: the words in order, for facts of two lists
sorted() { echo "$1" | tr ' ' '\n' | sort | tr '\n' ' '; }
