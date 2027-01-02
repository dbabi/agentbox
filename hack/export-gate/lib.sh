#!/bin/sh
# The box half of hack/export-gate.sh: helpers it sources, as root on the VM, before each of its calls. The bus gate's come first, and
# with them the clear, the pending and the workspace gates'. Test VMs only.
. /run/bus/lib.sh
MDB=$M/memory/memory.db
# grows: ea's user writes to two files in its workspace, again and again
grows() { runuser -u ag-ea -- sh -c 'while sleep 0.05; do date >> "$1"; cp "$1" "$1.2"; done' sh $WS/ea/grows; }
# copies: an export's snapshots are there; bare: they are gone, within 10 s
copies() { ls -d $M/.export/*; }
bare() { within 10 sh -c "! test -e $M/.export"; }
# calm: the disk quotas are consistent, and rootd's log of this boot has no word about them: no agent was frozen, and no check failed
calm() { cat /sys/fs/btrfs/*/qgroups/inconsistent; [ "$(cat /sys/fs/btrfs/*/qgroups/inconsistent)" = 0 ] && ! journalctl -b -u agentbox-rootd.service -o cat --no-pager | grep 'quota: '; }
# rootd: its PID; again PID: it runs, as another process than PID
rootd() { systemctl show -p MainPID --value agentbox-rootd.service; }
again() { [ "$(rootd)" != "$1" ] && systemctl is-active -q agentbox-rootd.service; }
# follows SEQ HASH: the audit log's record after record SEQ names HASH as the one before it
follows() { grep -hF "\"prev\":\"$2\"" $AU/seg-*.jsonl | grep "\"seq\":$(($1 + 1)),"; }

# --- the import ---
# odd AGENT: files of all sorts in AGENT's workspace: its own, one of a user of its containers, and one of 200 MB, big
odd() {
  runuser -u "ag-$1" -- python3 - "$WS/$1" <<'PY' && u=$(sed -n "s/^ag-$1:\([0-9]*\):.*/\1/p" /etc/subuid) && [ -n "$u" ] && chown "$u:$u" "$WS/$1/odd/theirs"
import os, sys
os.chdir(sys.argv[1])
os.makedirs("odd/dir")
def write(name, data):
    with open(name, "wb") as f:
        f.write(data)
write("odd/run", b"#!/bin/sh\n")
os.chmod("odd/run", 0o4755)
os.setxattr("odd/run", "user.note", b"kept")
os.link("odd/run", "odd/twin")
os.symlink("../../../../../../etc/shadow", "odd/link")
os.mkfifo("odd/pipe", 0o600)
write("odd/theirs", b"of a container's user\n")
write(b"odd/two\nlines \xff", b"")
os.chmod("odd/dir", 0o1777)
os.utime("odd/dir", ns=(1, 1234567890123456789))
with open("odd/holes", "wb") as f:
    f.seek(50000000)
    f.write(b"end")
write("big", os.urandom(200000000))
PY
}
# unread WHAT: the line for what can't be read. No two are the same, so it passes neither for nothing nor for the same as on the other box
unread() { echo "$1 can't be read: $(cat /proc/sys/kernel/random/uuid)"; }
# dbrows USER DB SQL: what SQL gives in the database DB, read-only, as USER, whose file it is: a line of JSON for each row
dbrows() { runuser -u "$1" -- python3 -c 'import json,sqlite3,sys; [print(json.dumps(r)) for r in sqlite3.connect("file:"+sys.argv[1]+"?mode=ro",uri=True,timeout=10).execute(sys.argv[2])]' "$2" "$3" || unread "$2"; }
# quotaof AGENT FIELD: what btrfs says in that field of AGENT's qgroup
quotaof() { qg "1/$(($(id -u "ag-$1") - 70000))" "$2"; }
# files DIR: what is in DIR, a line each: type and mode, owner, links, size, time, extended attributes, and what it holds or points to
files() {
  python3 - "$1" <<'PY' || unread "$1"
import hashlib, os, stat, sys
top = sys.argv[1]
names = [top] + [os.path.join(d, n) for d, ds, fs in os.walk(top) for n in ds + fs]
for p in sorted(names):
    s, what = os.lstat(p), "-"
    if stat.S_ISLNK(s.st_mode):
        what = os.readlink(p)
    elif stat.S_ISREG(s.st_mode):
        with open(p, "rb") as f:
            what = hashlib.file_digest(f, "sha256").hexdigest()
    attrs = {k: os.getxattr(p, k, follow_symlinks=False).hex() for k in sorted(os.listxattr(p, follow_symlinks=False))}
    print(ascii(os.path.relpath(p, top)), oct(s.st_mode), s.st_uid, s.st_gid, s.st_nlink, s.st_size, s.st_mtime_ns, attrs, what)
PY
}
# inventory AGENT...: all that an import has to bring back as it was, a line each. A task that is open shows as the import ends it. What
# ix knew isn't in it, as the new box deletes that
inventory() {
  dbrows root $DB "select 'agent', n, name, state, created_at, retired_at, (select bytes from agent_disk d where d.n = ids.n) from ids where kind = 'agent' order by n"
  dbrows root $DB "select 'remote', id, project, owner, remote_url, gh_node_id, visibility from remotes order by id"
  for one; do
    echo "$one has uid $(id -u "ag-$one"), the sub-ids $(grep "^ag-$one:" /etc/subuid) and the limit $(quotaof "$one" max_exclusive)"
    files "$WS/$one" | sed "s/^/$one /"
    for repo in "$GIT/$one"/*.git; do
      git --git-dir="$repo" fsck --strict --no-dangling >&2 && git --git-dir="$repo" for-each-ref --format="${repo#"$GIT/"} %(refname) %(objectname)" || unread "$repo"
    done
  done
  dbrows agentbox-git $GIT/.state.db "select 'unreviewed', repo, oid from tainted_commits order by repo, oid"
  dbrows agentbox $SDB "select 'task', id, trace_id, chain, parent_id, hop, executor, skill, originator_kind, originator_id, cli, prompt, a2a, result, deadline, created_at,
    iif(ended_at is null, 'failed agentboxd_restart', state || ' ' || coalesce(reason, '-')) from tasks order by id"
  dbrows agentbox $SDB "select 'message', id, task_id, sender, recipient, a2a, created_at, acked_at from messages order by n"
  dbrows agentbox $MDB "select 'fact', id, scope, state, author, first, approved_by, title, body, json_remove(meta, '\$.imported'), created_at, expires_at from facts
    where author not like 'ix#%' order by n"
}
# clean AGENT...: which of the agents' workspaces, branches, answers, messages and facts are not tainted, and which tasks are open, a line each
clean() {
  for one; do
    [ "$(taint "$(wsub "$one")")" = 1 ] || echo "the workspace of $one"
    for repo in "$GIT/$one"/*.git; do
      name=${repo#"$GIT/"} name=${name%.git}
      git --git-dir="$repo" for-each-ref --format='%(refname)' | while read -r ref; do [ "$(taint "ref:$name:$ref")" = 1 ] || echo "$name $ref"; done
    done
  done
  dbrows agentbox $SDB "select 'task', id from tasks where result is not null and result_taint = 0 union all select 'message', id from messages where taint = 0
    union all select 'open task', id from tasks where ended_at is null"
  dbrows agentbox $MDB 'select id from facts where taint = 0'
  dbrows agentbox $MDB 'select id from facts' | tr -d '[]"' | while read -r fact; do [ "$(taint "fact:$fact")" = 1 ] || echo "auditd has $fact as clean"; done
}
# blank: this box has no agent, and nothing of an import, whether that is done, has failed or still runs
blank() {
  [ -s $AU/seg-000001.jsonl ] || { echo "there is no audit log to look at"; return 1; }
  for thing in $M/.import $GIT/.import $M/state/.import $M/memory/.import $AU/prior $GIT/[a-z]* $WS/* $AG/*; do [ ! -e "$thing" ] || { echo "there is $thing"; return 1; }; done
  thing=$(dbrows root $DB "select name from ids union all select id from remotes"; dbrows agentbox $SDB 'select id from tasks union all select id from messages'
    dbrows agentbox $MDB 'select id from facts'; dbrows agentbox-git $GIT/.state.db 'select repo from tainted_refs union all select repo from tainted_commits'; chain IMPORT)
  [ -z "$thing" ] || { echo "$thing"; return 1; }
}
# half: a part of big has come in with an import. waiting TASK: one op of TASK waits for a signature
half() { [ "$(stat -c %s $M/.import/parts/workspace-*/*/big 2>/dev/null || echo 0)" -gt 1000000 ]; }
waiting() { [ "$(rowsof "$1")" = 1 ]; }
# imported MANIFEST: the audit log has one record of an import, of that manifest. ends SEQ HASH: the log of the old box, as it came with the
# import, ends with record SEQ, whose hash is HASH
imported() { [ "$(chain IMPORT | wc -l)" = 1 ] && [ "$(chain IMPORT "manifest=$1" signer=boxadmin:ssh | wc -l)" = 1 ]; }
ends() { cat $AU/prior/1/seg-*.jsonl | tail -n 1 > $G/last && grep -F "\"seq\":$1," $G/last && [ "$(tr -d '\n' < $G/last | sha256sum | cut -c 1-64)" = "$2" ]; }
# commits SUBJECT: how many commits the last review shows of the branch SUBJECT. facts: the title and the state of each fact
commits() { awk -v s="$1 is tainted since " 'index($0, s) == 1 {on = 1} on && /^== commits: / {print $3; exit}' $RV; }
facts() { dbrows agentbox $MDB 'select title, state from facts order by title' | tr -d '[]",' | tr '\n' ' '; }
# keeps AGENT: memory.db on this box refuses to delete what AGENT wrote, until frees. An import takes the facts from it, and not this.
# owes AGENT: agentbox status says that agentboxd has still to delete what the removed AGENT left. forgot AGENT: memory.db has no fact of
# AGENT. tidied: no clean-up after a removed agent is left to do
keeps() { runuser -u agentbox -- python3 - $MDB "$1" <<'PY'
import sqlite3, sys
sqlite3.connect(sys.argv[1], timeout=10).execute("create trigger kept before delete on facts when old.author like '%s#%%' begin select raise(abort, 'kept'); end" % sys.argv[2])
PY
}
frees() { runuser -u agentbox -- python3 -c 'import sqlite3, sys; sqlite3.connect(sys.argv[1], timeout=10).execute("drop trigger kept")' $MDB; }
owes() { $B status | grep "^  $1#[0-9]*: removed .*, but agentboxd has not confirmed that its facts and messages are deleted"; }
forgot() { [ -z "$(dbrows agentbox $MDB "select id, title from facts where author like '$1#%'")" ]; }
tidied() { $B status > $G/status && ! grep -x cleanup $G/status; }
# digests: ntfy's messages about new notes, a line each. digested: there is one
digests() { dbrows root /var/lib/ntfy/cache.db "select title, message from messages where title like 'agentbox: new facts of %'"; }
digested() { [ -n "$(digests)" ]; }

# --- the update ---
# norepo: a task of ib can't make a repo, as the box's own policy says
norepo() {
  run ib norepo <<'S' && grep -F '"code":"DENIED_POLICY"' $G/norepo.out | grep -F '"rule":"cedar.custom"'
call repo.create '{"name":"late"}'
S
}
# columns: whether each database that an update copies has the column that the newer release adds, 0 or 1 for each
columns() {
  for one in "root $DB ids" "agentbox $SDB tasks" "agentbox $MDB facts" "agentbox-keys $M/keys/spend.db spend" "agentbox-git $GIT/.state.db tainted_commits"; do
    # shellcheck disable=SC2086 # three words
    set -- $one; dbrows "$1" "$2" "select count(*) from pragma_table_info('$3') where name = 'of_the_new_release'"
  done | tr -d '[]' | xargs
}
# stays AGENT...: what an update leaves as it was and the inventory lacks, a line each: every subvolume but the systems', the settings, the
# approvers, the approvals, the push policies, the workspaces' snapshots, and what of these agents isn't tainted
stays() {
  btrfs subvolume list / | sed 's/.* path //' | grep -v '^@gen-' | sort
  (cd $M/control && find . -type f ! -path './exports/*' ! -path './xdg/*' ! -name 'seccomp-task.json*' -print0 | sort -z | xargs -0 sha256sum)
  dbrows root $DB "select 'approver', name, fingerprint from approvers union all select 'approval', id, state from pending
    union all select 'push policy', remote, signer from push_policies union all select 'snapshot', id, kind from workspace_snapshots order by 1, 2"
  clean "$@"
}
# sole RELEASE: the box has kept that release. Its system is the only one, on the disk and for GRUB, and so are its programs. No copy of the
# data is left
sole() {
  within 300 sh -c "! test -e $M/os/pending.json" || { echo "the update is still on trial"; return 1; }
  g=$(findmnt -no FSROOT / | tr -d /@); echo "$g"; cat $M/os/data-release; ls $M/releases /bootpart/agentbox/gens
  [ "$(cat $M/os/data-release)" = "release=$1" ] && [ "$(readlink $M/current) $(ls $M/releases)" = "releases/$1 $1" ] && [ "$(ls /bootpart/agentbox/gens)" = "$g" ] &&
    grep -q "^agentbox-$g-" /bootpart/agentbox/committed && ! btrfs subvolume list / | grep 'path @gen-' | grep -vE "@$g(/|\$)" && [ ! -e $M/os/before ]
}
