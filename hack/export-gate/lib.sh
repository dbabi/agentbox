#!/bin/sh
# The box half of hack/export-gate.sh: helpers it sources, as root on the VM, before each of its calls. The clear gate's come first,
# and with them the pending and the workspace gates'. Test VMs only.
. /run/cg/lib.sh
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
