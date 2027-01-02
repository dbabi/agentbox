#!/bin/sh
# The host half that hack/box-update-gate.sh and the stage update of hack/export-gate.sh share: a newer release for the box. The gate
# that sources it has VM, LOG and die, and is in the checkout's root.
# newer RELEASE [CMD]: this commit as that release, in $VM/release, signed with the test key of the box's installation. It has a unit
# and a user more, and what CMD changes in its tree, which is CMD's working directory. A release that is there already stays
newer() {
  [ ! -s "$VM/release/agentbox-$1.tgz.minisig" ] || return 0
  d=$(mktemp -d "$VM/newer.XXXXXX")
  { git archive HEAD | tar -x -C "$d" && (cd "$d" && printf '%s\n' '[Unit]' 'Description=what only the newer release has' '[Service]' Type=oneshot RemainAfterExit=yes \
      User=agentbox-gate-new ExecStart=/usr/bin/id '[Install]' WantedBy=multi-user.target > systemd/agentbox-gate-new.service && echo 'u agentbox-gate-new - "box update gate"' >> sysusers.d/agentbox.conf && "${2:-:}" &&
      git init -q && git add -A -f && git -c user.name=gate -c user.email=gate@example.com commit -q -m gate && make -s release VERSION="$1" MINISIGN_KEY="$VM/keys/minisign.key" DIST="$VM/release"); } >>"$LOG" 2>&1 ||
    die "release $1 was not built (see $LOG)"
  rm -rf "$d"
}
