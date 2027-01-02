#!/bin/sh
# agentbox release installer (ARCHITECTURE.md §3.1 firstboot step 3, §3.2 Binaries). It runs from the extracted tarball of a
# release whose signature was checked:
#   --from-firstboot   installs the release on this box. agentbox-firstboot runs it
#   --check            says whether this box has what the release needs of Ubuntu, and changes nothing
#   --into ROOT        installs the release in ROOT, a clone of the system that runs, for its next boot. This system, the link
#                      current and the data stay the older release's: agentbox update runs both (#1167)
# Safe to re-run: a release dir appears only complete (staged, synced, then renamed), and links switch by rename.
set -eu
die() { echo "install.sh: $*" >&2; exit 1; }
mode=${1-} ROOT=
case "$# $mode" in
  '1 --from-firstboot'|'1 --check') ;;
  '2 --into') ROOT=$2; [ -n "$ROOT" ] || die "--into needs the clone's directory" ;;
  *) die "usage: install.sh --from-firstboot (agentbox-firstboot runs it), or --check, or --into ROOT (agentbox update runs these)" ;;
esac
[ "$(id -u)" -eq 0 ] || die "run as root"
umask 022 # firstboot runs with umask 077, but agentbox services run as their own uids and exec current/bin/agentbox
S=$(cd "$(dirname "$0")" && pwd)
ARCH=$(dpkg --print-architecture)
BIN="$S/bin/linux-$ARCH/agentbox"
[ -f "$BIN" ] || die "the release has no linux-$ARCH binary"
VER=$("$BIN" version) || die "$BIN does not run on this box"
case $VER in ''|[!0-9A-Za-z]*|*[!0-9A-Za-z._~-]*) die "bad release version '$VER'" ;; esac
A=/var/lib/agentbox
ETC=$ROOT/etc
L=$ROOT/usr/lib
SB=$ROOT/usr/local/sbin
RCD=/usr/sbin/policy-rc.d
# The Ubuntu packages that agentbox needs. The installer has put those of the first line there, as its first steps use them,
# so only an update can find one missing.
pkgs="btrfs-progs minisign nftables podman crun systemd-container systemd-zram-generator curl openssl \
  ntfy uidmap dbus-user-session catatonit git llama.cpp-tools"
missing() {
  for p in $pkgs; do dpkg -s "$p" 2>/dev/null | grep -qxE 'Status: (install|hold) ok installed' || printf ' %s' "$p"; done
}
packaged() {
  getent passwd _ntfy >/dev/null || die "the ntfy package made no _ntfy user"
  # the instances' flags are 8681's (ARCHITECTURE.md §2): another llama.cpp could read them otherwise, or need others
  case $(dpkg-query -W -f '${Version}' llama.cpp-tools 2>/dev/null) in
    8681+*) ;;
    *) die "llama.cpp-tools is not 8681, the version whose llama-server flags the local LLM units fix" ;;
  esac
}
if [ "$mode" != --from-firstboot ]; then
  need=$(missing)
  [ -z "$need" ] || die "this box lacks Ubuntu packages that agentbox $VER needs:$need. The release's notes say how to get them"
  packaged
  [ "$mode" != --check ] || exit 0
  [ -d "$ETC/systemd/system" ] && [ -d "$A/current/systemd" ] || die "$ROOT is no clone of a system with agentbox"
  export SYSTEMD_LOG_LEVEL=warning # what this writes to stderr is the update's reason if it fails, so no word of what went well
fi
R=$A/releases
N=$R/.$VER.new
mkdir -p "$R"
rm -rf "$N"
mkdir -p "$N/bin" "$N/apt/trusted.gpg.d" "$N/systemd" "$N/sysusers.d" "$N/tmpfiles.d" "$N/gen" "$N/seccomp" "$N/image/task" "$N/git-hooks" "$N/kernel"
install -m 0755 "$BIN" "$N/bin/agentbox"
# agentbox-git's core.hooksPath: the only hook a local push runs (§6.3)
install -m 0755 "$S/git-hooks/pre-receive" "$N/git-hooks/pre-receive"
# what the kernel runs in modprobe's place (agentbox-modprobe.service, #995)
install -m 0755 "$S/kernel/modprobe" "$N/kernel/modprobe"
# the build context of the task image, which rootd builds on the box (#757). rootd checks each of these files against the
# release's SHA256SUMS before it reads it (#102)
install -m 0644 "$S"/image/task/* "$N/image/task/"
install -m 0644 "$S/SHA256SUMS" "$N/SHA256SUMS"
# the OS planner's apt config, under SHA256SUMS: osbuild-fetch@ and the build read it as their apt config (#739); the
# sources are this box's architecture's
install -m 0644 "$S/apt/apt.conf" "$S/apt/preferences" "$N/apt/"
install -m 0644 "$S/apt/sources.list.$ARCH" "$N/apt/sources.list"
install -m 0644 "$S"/apt/trusted.gpg.d/* "$N/apt/trusted.gpg.d/"
install -m 0644 "$S"/systemd/* "$N/systemd/"
install -m 0644 "$S"/sysusers.d/* "$N/sysusers.d/"
install -m 0644 "$S"/tmpfiles.d/* "$N/tmpfiles.d/"
install -m 0644 "$S"/gen/* "$N/gen/" # rootd refuses to start unless these match its op registry
install -m 0644 "$S"/seccomp/* "$N/seccomp/"
if [ -d "$R/$VER" ]; then
  diff -r "$N" "$R/$VER" >/dev/null || { rm -rf "$N"; die "release $VER is already installed with different content"; }
  rm -rf "$N"
else
  sync # btrfs can commit the rename before the staged data: a cut would leave a short release that every rerun refuses
  mv "$N" "$R/$VER"
fi
# enabled DIR: the units of the release in DIR that links start, one name per line
enabled() { grep -l '^\[Install\]' "$1"/systemd/* | sed 's|.*/||'; }
if [ -z "$ROOT" ]; then
  # A relative target, so the link also resolves where rescue media mounts @var_lib_agentbox.
  [ "$(readlink "$A/current")" = "releases/$VER" ] || { ln -sfn "releases/$VER" "$A/.current.new" && mv -T "$A/.current.new" "$A/current"; }
else
  # What the older release has and this one doesn't must not stay: first the links of its units, then its files. disable
  # stops at a unit whose file is gone, so one that somebody has deleted comes back first.
  install -m 0644 "$A"/current/systemd/* "$ETC/systemd/system/"
  # shellcheck disable=SC2046 # one unit name per word
  systemctl --root="$ROOT" disable $(enabled "$A/current")
  for f in "$A"/current/systemd/*; do rm -f "$ETC/systemd/system/${f##*/}"; done
  for f in "$A"/current/tmpfiles.d/*; do rm -f "$L/tmpfiles.d/${f##*/}"; done
fi
# Users and dirs before any unit that names them: the firewall names every service user and ntfy's packaged _ntfy
# (ARCHITECTURE.md Appendix B), and socket units resolve SocketUser= when they start (§2.1). Copies on the root file
# system, like the units: systemd-tmpfiles reads them at every boot, and systemd-sysusers at the one after an update of /usr.
install -m 0644 "$R/$VER/sysusers.d/agentbox.conf" "$L/sysusers.d/agentbox.conf"
systemd-sysusers ${ROOT:+"--root=$ROOT"} agentbox.conf
# agentbox-disk.conf limits the data that waits for the disk (§9, #878).
install -m 0644 "$R/$VER"/tmpfiles.d/* "$L/tmpfiles.d/"
# The system log takes at most 2 GiB (§9). journald reads this when it starts.
mkdir -p "$L/systemd/journald.conf.d"
printf '%s\n' '# written by agentbox install.sh' '[Journal]' SystemMaxUse=2G > "$L/systemd/journald.conf.d/agentbox.conf"
if [ -z "$ROOT" ]; then
  systemd-tmpfiles --create "$L"/tmpfiles.d/agentbox*.conf
  systemctl restart systemd-journald.service
  # The brokers' credentials (#108): rootd encrypts each secret.set value with systemd-creds, using this host key in
  # none mode (the TPM2 in the tpm2 modes); setup makes the key once and leaves an existing one as it is.
  systemd-creds setup >/dev/null || die "systemd-creds setup failed"
  # The task seccomp profile (§4.2): every task launch names this path.
  install -d -m 0711 "$A/control"
  install -m 0644 "$R/$VER/seccomp/seccomp-task.json" "$A/control/.seccomp-task.json.new"
  mv -f "$A/control/.seccomp-task.json.new" "$A/control/seccomp-task.json"
fi
# Packaged ntfy (§2): agentbox-reconcile then writes its config, tmpfiles, ACLs and firewall drop-in, and enables it.
# Rootless podman runs the tasks (§4.2); uidmap brings newuidmap, dbus-user-session the user bus rootd launches over;
# catatonit is the infra container of each app's pod, which podman builds its pause image from (§4.2); git brings git
# http-backend for agentbox-git (§6.3).
# policy-rc.d keeps the postinst from starting ntfy on its default config (HTTP on :80, every interface).
# llama.cpp-tools brings llama-server for the local LLM instances (#287), CPU only: the GPU backends are only suggested,
# and --no-install-recommends leaves them out. Its own unit would run llama-server with the flags of the package's
# defaults file, so it is masked before the package lands and never starts; agentbox-llm@task and @decide run it with
# fixed flags. The seed masks the others, and says why: an update gets each new one from here.
mkdir -p "$ETC/systemd/system"
for u in llama-server.service debug-shell.service apt-daily.timer apt-daily-upgrade.timer nftables.service snapd.socket snapd.service \
  snapd.seeded.service snapd.snap-repair.timer lxd-installer.socket secureboot-db.service grub2-common.service \
  grub-initrd-fallback.service apport.service; do
  ln -sfn /dev/null "$ETC/systemd/system/$u"
done
if [ -z "$ROOT" ]; then
  # This exact file is install.sh's own: a run that a power cut or SIGKILL stopped before its trap left it (#218).
  rcd() { printf '#!/bin/sh\n# agentbox install.sh: no service starts during its apt step\nexit 101\n'; }
  if rcd | cmp -s - "$RCD"; then rm -f "$RCD"; fi
  need=$(missing)
  if [ -n "$need" ]; then
    [ ! -e "$RCD" ] || die "$RCD exists; remove it and rerun"
    # synced before the apt step, the long one: a cut there leaves the whole file, which a rerun removes, not 0 bytes
    rcd > "$RCD" && chmod 0755 "$RCD" && sync
    trap 'rm -f "$RCD"' EXIT
    trap 'exit 1' HUP INT TERM # dash runs no EXIT trap for a signal that kills it, such as systemd's TERM at a stop
    apt() { DEBIAN_FRONTEND=noninteractive apt-get -q -y -o DPkg::Lock::Timeout=300 --no-install-recommends "$@"; }
    # after an apt step cut off mid-dpkg, apt-get refuses until dpkg configures what it unpacked
    DEBIAN_FRONTEND=noninteractive dpkg --configure -a || die "dpkg --configure -a failed"
    # shellcheck disable=SC2086 # one package name per word
    apt install $need || { apt update && apt install $need; } || die "apt-get install$need failed"
    rm -f "$RCD"; trap - EXIT HUP INT TERM
  fi
  packaged
  # The ruleset names those users; it must pass nft -c before any unit is enabled (§2).
  "$R/$VER/bin/agentbox" fw load -c || die "the firewall ruleset does not pass nft -c"
fi
# No podman auto-update for any user (#109): an image label must never restart a unit. Agent and app uids have no
# login to start it, and the admin has no use for it on this box.
mkdir -p "$ETC/systemd/user"
for u in podman-auto-update.timer podman-auto-update.service; do ln -sfn /dev/null "$ETC/systemd/user/$u"; done
# Which release this root file system is for, and whose data the disk has: agentbox-release.service compares them in each boot,
# before the release's other units (§3.2). Both before that unit is enabled. In an update the data stays the older release's:
# the trial's first boot copies it first.
if [ -z "$ROOT" ]; then
  install -d -m 0700 "$A/os"
  printf 'release=%s\n' "$VER" > "$A/os/.data-release.new"
  mv -f "$A/os/.data-release.new" "$A/os/data-release"
fi
printf '%s\n' "$VER" > "$ETC/.agentbox-release.new"
mv -f "$ETC/.agentbox-release.new" "$ETC/agentbox-release"
install -m 0755 "$S/agentbox-release.sh" "$SB/agentbox-release"
# PID 1 loads units before /var/lib/agentbox is mounted, so the units are copies on the root file system.
install -m 0644 "$R/$VER"/systemd/* "$ETC/systemd/system/"
# Enables every shipped unit that has an [Install] section; agentbox-firstboot itself starts agentbox-reconcile.service.
# shellcheck disable=SC2046 # split on purpose: one unit name per word, and unit names have no spaces
if [ -z "$ROOT" ]; then
  systemctl daemon-reload
  systemctl enable $(enabled "$R/$VER")
else # reenable: an update that failed can have left a link of the check's own unit, which the older release may lack
  systemctl --root="$ROOT" reenable $(enabled "$R/$VER")
fi
sync # firstboot marks itself done next; a power cut must not leave it done with 0-byte unit copies
