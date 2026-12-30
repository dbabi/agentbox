#!/bin/sh
# A seed made without --disk-serial starts this in the live installer before anything else (ARCHITECTURE.md §3.1). It lists
# the PC's internal disks on the PC's screen, and a person types the end of a serial number to say which disk to erase. No
# disk is written before that, and there is no time limit. The seed holds one install for each kind of PC: UEFI or BIOS,
# and with --encryption auto also with a TPM or without. This takes the one that fits, puts the disk's udev ID_SERIAL into
# it, and writes it where the installer reads it next.
# $1: the seed's --encryption. $2: the root of the file system, which only a test names.
set -eu
export LC_ALL=C
if [ $# = 1 ]; then # the installer gives its commands no terminal: take the one that the person sits at
  T=/dev/$(sed 's/.* //; s/^tty0$/tty1/' /sys/class/tty/console/active)
  echo "agentbox: asking on $T which disk to erase" >&2 # every console shows this, for a PC with a second one
  stty sane < "$T"
  sleep 2 # the installer is still writing there
  exec sh "$0" "$1" "" < "$T" > "$T"
fi
enc=$1 R=$2 S=$2/run/agentbox-seed boot=bios
umask 077
say() { printf '%s\n' "$@"; }
fail() { echo "agentbox: $*" >&2; exit 1; } # into the installer's log, which every console shows
up() { printf '%s' "$1" | tr a-z A-Z; }

[ ! -d "$R/sys/firmware/efi" ] || boot=uefi
if [ -c "$R/dev/tpmrm0" ]; then [ "$enc" != auto ] || enc=tpm2
else case $enc in
  auto|none) enc=none ;;
  *) fail "no TPM2 (/dev/tpmrm0): enable it in firmware or use --encryption=none" ;;
  esac
fi
case $1/$enc in
*/tpm2+tang) how="The disk will be encrypted. This PC's TPM and your Tang server together
unlock it at each start." ;;
*/tpm2) how="The disk will be encrypted. This PC's TPM unlocks it at each start." ;;
auto/none) how="This PC has no TPM 2.0, or it is switched off. So the disk will NOT be
encrypted: anyone who gets the disk can read it. To encrypt it, switch the PC
off, turn on the TPM in the firmware's settings (its name can be PTT or fTPM),
and start again." ;;
*) how="The disk will NOT be encrypted: anyone who gets the disk can read it." ;;
esac

# One line for each internal disk: udev's ID_SERIAL, the serial number as the disk's label has it, GB, model. What a disk
# says about itself goes to a terminal and into the installer's configuration, so only plain characters pass. The first two
# are empty for a disk whose serial number the installer can't use
p() { udevadm info --query=property --property="$1" --value "$b" 2>/dev/null || :; }
udevadm settle || :
some=
for b in "$R"/sys/block/*; do
  case ${b##*/} in loop*|ram*|zram*|sr*|fd*|nbd*|dm-*|md*) continue ;; esac
  # by its path: udev's ID_BUS is ata for a disk in a USB case
  case $(readlink -f "$b") in */usb[0-9]*) continue ;; esac
  # hidden: one path of several to an NVMe disk, which is in the list itself
  [ "$(cat "$b/removable" "$b/ro" "$b/hidden" | tr -d '\n')" = 000 ] || continue
  gb=$(($(cat "$b/size") / 1953125)) id=$(p ID_SERIAL) sn=$(p ID_SERIAL_SHORT)
  [ "$gb" -gt 0 ] || continue
  model=$(p ID_MODEL | tr _ ' ' | tr -cd 'A-Za-z0-9 .+()-')
  case $id in *[!A-Za-z0-9._:#+=@-]*) id= ;; esac
  case $sn in ''|*[!A-Za-z0-9._:#+=@-]*) sn=$id ;; esac
  [ -n "$id" ] && some=1 || sn=
  printf '%s|%s|%s|%s\n' "$id" "$sn" "$gb" "${model:-${b##*/}}"
done > "$S/disks"

list() {
  say "" "agentbox: which disk do you want to install on?" "The install erases that whole disk." ""
  while IFS='|' read -r id sn gb model; do
    printf '%7s GB  %-30.30s  %s\n' "$gb" "$model" "${sn:+serial number }${sn:-no serial number: cannot be used}"
  done < "$S/disks"
  say "" "USB disks are not in this list." "$how" ""
}
if [ -z "$some" ]; then list; fail "no internal disk has a serial number that the installer can use"; fi

why= # what was wrong with the last answer
while :; do
  list
  say ${why:+"$why" ""} "Type the last 4 or more characters of its serial number, then press Enter." \
    "Nothing is erased before that. To stop, switch the PC off."
  printf '> '
  read -r a || fail "the screen's keyboard gave no answer"
  a=$(up "$a" | tr -cd ' -~') ends=0 same=0 # the screen shows it again: an arrow key's bytes would move the cursor there
  while IFS='|' read -r id sn gb model; do
    [ -n "$id" ] || continue
    u=$(up "$sn")
    case $u in "$a") same=$((same + 1)) ;; *"$a") ends=$((ends + 1)); [ "$same" = 0 ] || continue ;; *) continue ;; esac
    D=$id W="$model, $gb GB, serial number $sn"
  done < "$S/disks"
  if [ "$same" = 1 ]; then break
  elif [ "$same" -gt 1 ]; then why="Two disks have the serial number $a.
Switch the PC off, unplug one of them, and start again."
  elif [ ${#a} -lt 4 ]; then why="That was too short: type at least 4 characters."
  elif [ "$ends" = 1 ]; then break
  elif [ "$ends" -gt 1 ]; then why="More than one serial number ends with $a. Type more of it."
  else why="No serial number in this list ends with $a.
Nothing was erased. Please check it and type it again."
  fi
done
sed "s|@AGENTBOX_DISK@|$D|g" "$S/$boot-$enc.yaml" > "$R/autoinstall.yaml"
sed "s|@AGENTBOX_DISK@|$D|g" "$S/$boot-$enc.sh" > "$S/early.sh"
echo "agentbox: installing on $W, and erasing it (--boot=$boot --encryption=$enc)" >&2
