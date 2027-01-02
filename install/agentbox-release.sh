#!/bin/sh
# agentbox-release.service runs this in each boot, before every other unit of the release (ARCHITECTURE.md §3.2, #1167). Each
# root file system is for one release, which /etc/agentbox-release names. The data on the disk is one release's too, and
# os/data-release says whose. No service may open a database unless the two are the same. An update starts the new release on
# trial, in a clone of the system, and its services bring the databases to a new form. So before they start, this script
# copies all that they may change. If the trial fails, the system from before starts again, and this script puts the copies
# back.
#
# Each root file system has its own copy of this script, so a boot needs nothing of a release that doesn't start. The power
# may go after each command here. os/data-release is replaced as a whole, and says what the next boot has to do:
#   release=A                       the data is A's. A copy in os/before is left over
#   release=B from=A gen=M          the data is B's, on trial in generation M. os/before has A's, whole
#   release=B from=A gen=M back=1   the copies are going back: the data is half one and half the other
set -u
A=/var/lib/agentbox
ETC=/etc
BOOT=/bootpart/agentbox
ISSUE=/run/issue.d/agentbox-release.issue
REC=$A/os/data-release
OLD=$A/os/before
SUBS="state memory git"
DIRS="keys control"

field() { sed -n "s/^$1=//p" "$REC"; }
# a field of the trial that is armed, or that runs
trial() { [ ! -e "$A/os/pending.json" ] || sed -n "s/.*\"$1\":\"\([^\"]*\)\".*/\1/p" "$A/os/pending.json"; }
# what the PC's screen says above its login prompt
screen() { mkdir -p "${ISSUE%/*}" && printf '%s\n' "$@" '' > "$ISSUE"; }
# use: each unit runs the programs of the release that the link current names, so that is this system's release, whatever the
# data is. The firewall starts also after a failed check
use() {
  [ "$(readlink "$A/current")" = "releases/$own" ] ||
    { ln -sfn "releases/$own" "$A/.current.new" && mv -T "$A/.current.new" "$A/current"; }
}

# no WHY: nothing that needs agentbox-release.service starts
no() {
  echo "agentbox-release: $1" >&2
  if [ -z "$kept" ] || [ "$kept" = "$entry" ]; then
    set -- "$1" 'Log in here, or over SSH from your own network, and run:' '  sudo journalctl -b -u agentbox-release'
  else # the boot deadline (§3.3)
    set -- "$1" 'This PC restarts by itself within 15 minutes, into the system that it kept.'
  fi
  screen 'agentbox did not start.' "$@"
  exit 1
}

# put LINE...: replaces the record, once all that it speaks of is on the disk
put() {
  echo "agentbox-release: $*" >&2
  sync && printf '%s\n' "$@" > "$REC.new" && sync && mv -T "$REC.new" "$REC" && sync
}

# snap FROM TO [-r]: git/ and its copy are in quota group 2/0. A snapshot that shares data with it from outside makes the
# kernel count all groups anew, which takes minutes. But that is better than no way back
snap() {
  case $1 in */git) btrfs subvolume snapshot ${3:-} -i 2/0 "$1" "$2" >&2 && return ;; esac
  btrfs subvolume snapshot ${3:-} "$1" "$2" >&2
}
gone() { [ ! -e "$1" ] || btrfs subvolume delete "$1" >&2; }
drop() {
  for s in $SUBS; do gone "$OLD/$s" || return; done
  rm -rf "$OLD"
}
copy() {
  drop && mkdir -m 0700 "$OLD" || return
  for s in $SUBS; do snap "$A/$s" "$OLD/$s" -r || return; done
  for f in rootd.db rootd.db-wal; do [ ! -e "$A/$f" ] || cp -a --reflink=auto "$A/$f" "$OLD/$f" || return; done
  for d in $DIRS; do cp -aT --reflink=auto "$A/$d" "$OLD/$d" || return; done
}
restore() {
  for x in $SUBS rootd.db $DIRS; do [ -e "$OLD/$x" ] || { echo "agentbox-release: $OLD/$x is missing" >&2; return 1; }; done
  for s in $SUBS; do gone "$A/$s" && snap "$OLD/$s" "$A/$s" || return; done
  # the log of the other release goes too: SQLite would play it into the old file
  rm -f "$A/rootd.db" "$A/rootd.db-wal" "$A/rootd.db-shm" || return
  for f in rootd.db rootd.db-wal; do [ ! -e "$OLD/$f" ] || cp -a --reflink=auto "$OLD/$f" "$A/$f" || return; done
  for d in $DIRS; do rm -rf "${A:?}/$d" && cp -aT --reflink=auto "$OLD/$d" "$A/$d" || return; done
}

here=$(findmnt -no FSROOT /)
here=${here#/@}
entry=agentbox-$here-$(uname -r)
kept=$(cat "$BOOT/committed")
own=$(cat "$ETC/agentbox-release")
again=
[ ! -e "$ISSUE" ] || again=1 # an earlier check of this boot failed
trap 'no "The check of the data was stopped before its end."' HUP INT TERM
[ -n "$own" ] || no "$ETC/agentbox-release doesn't name this system's release."
[ -x "$A/releases/$own/bin/agentbox" ] || no "agentbox $own isn't on the disk."
use # if the disk is too full for that link, it no longer is once the way back has deleted something
while :; do
  release=$(field release) from=$(field from) gen=$(field gen) back=$(field back)
  if [ -z "$release" ]; then
    no "$REC doesn't say whose data this is."
  elif [ -n "$back" ]; then
    restore && put "release=$from" || no "The data of agentbox $from could not be put back."
  elif [ "$release" = "$own" ]; then
    break
  elif [ -z "$from" ] && [ "$(trial release)" = "$own" ] && [ "$(trial entry)" = "$entry" ]; then
    copy && put "release=$own" "from=$release" "gen=$here" || no "The data of agentbox $release could not be copied."
  elif [ "$from" = "$own" ] && [ -n "$gen" ] && [ -n "$kept" ] && [ "${kept#"agentbox-$gen-"}" = "$kept" ]; then
    put "release=$release" "from=$from" "gen=$gen" back=1 || no "The data of agentbox $from could not be put back."
  else
    no "The data is agentbox $release's, and this system is for $own."
  fi
done

use || no "$A/current could not be set."
p=control/seccomp-task.json # the tasks' seccomp profile (§4.2)
cmp -s "$A/current/seccomp/seccomp-task.json" "$A/$p" ||
  { install -m 0644 "$A/current/seccomp/seccomp-task.json" "$A/$p.new" && mv -f "$A/$p.new" "$A/$p"; } || no "$A/$p could not be written."
[ -n "$from" ] || [ ! -e "$OLD" ] || drop || echo "agentbox-release: $OLD could not be deleted. The next boot tries again" >&2

new=$(trial release)
if [ -n "$new" ] && [ "$new" != "$own" ]; then
  screen "The update to agentbox $new failed." "agentbox $own runs again, with its data." \
    'To see why, log in and run:' '  sudo journalctl -b -1 -u agentbox-release -u agentbox-health'
else
  rm -f "$ISSUE"
fi
# systemd gave up what needs this check when it failed in the boot. Health, which asked for it again, starts only rootd
[ -z "$again" ] || systemctl --no-block start multi-user.target
exit 0 # the data is right, whatever came of the text and of that start
