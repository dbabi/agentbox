# Generations and Updates

agentbox keeps the operating system in numbered generations.
A change of packages or units never touches the running generation.
It is built offline into a new generation, booted once as a trial, and kept only if the box comes up healthy.
A rollback to an older generation is one such trial too, with nothing to build.
If the trial does not boot, or does not pass the health check within 15 minutes, the box goes back to the committed generation on its own.
Nobody has to type anything at the console.

> **Status:** built, and tested in QEMU virtual machines only.
> OS changes through rootd passed their gates on amd64 UEFI with Secure Boot on. Their power cuts also pass in CI on amd64 legacy BIOS.
> On arm64 UEFI, the gates passed with milestone 1's `os apply`, which built the generation itself.
> No real hardware has run it yet.
> agentbox is early alpha. Do not use it in production.

On this page:

- [In short](#in-short)
- [Words used on this page](#words-used-on-this-page)
- [Where generations live](#where-generations-live)
- [How GRUB boots a generation](#how-grub-boots-a-generation)
- [Change packages](#change-packages)
- [Update the OS](#update-the-os)
- [Enable or disable a unit](#enable-or-disable-a-unit)
- [Roll back to an older generation](#roll-back-to-an-older-generation)
- [Changes that an agent asks for](#changes-that-an-agent-asks-for)
- [Unattended fallback](#unattended-fallback)
- [Retention](#retention)
- [An old kernel](#an-old-kernel)
- [The boot loader](#the-boot-loader)
- [Check the state](#check-the-state)
- [Power-cut safety](#power-cut-safety)
- [Not built yet](#not-built-yet)
- [Command reference](#command-reference)

## In short

1. You ask for a package change on the box, with `agentbox os plan`. An agent can ask for one too.
2. You read the change on your laptop and sign it with `agentbox approve`. Nothing is built before that.
3. rootd, the box's root daemon, builds a new generation offline, sets it to boot once, and reboots.
4. On that boot, rootd commits the new generation as soon as the health check passes. It has 15 minutes.
5. If the trial fails to boot or stays unhealthy, the box boots the last committed generation again.

You [update the whole OS](#update-the-os), [enable or disable a unit](#enable-or-disable-a-unit), or [go back to an older generation](#roll-back-to-an-older-generation) in the same steps.
The box can also update itself at night, once you have signed a policy for that. It never does so by default.

Root on the box can also change the OS at once, with no signature. Each such change sends an alert ([below](#change-packages-as-root-with-no-signature)).

A low-risk first test, as root on the box: re-install one small package at its current version, or upgrade it if a newer version exists.
**The box reboots by itself once the new generation is built.**

```sh
sudo /var/lib/agentbox/current/bin/agentbox maint
sudo /var/lib/agentbox/current/bin/agentbox os apply --reinstall --install base-files
# the box reboots into the trial; about a minute after it is up:
/var/lib/agentbox/current/bin/agentbox os status
```

`maint` fetches the package lists, which a new box does not have yet.
After the commit, `booted` and `committed` both name the new generation, and the OS lock is free.

## Words used on this page

| Word | Meaning |
|---|---|
| generation | One OS root, the btrfs subvolume `@gen-N`, plus its own boot directory `/bootpart/agentbox/gens/gen-N/`. Generation 1 is the install. |
| entry | One GRUB menu entry: one generation with one kernel. Its id is `agentbox-gen-N-<kernel>`. |
| committed | The entry the box boots by default. Its id is in `/bootpart/agentbox/committed` and in GRUB's `saved_entry`. |
| plan | A package change worked out in full: every package, version and file, and the generation it was made on. You sign exactly that. |
| OS lock | rootd's record of the change under way. A change holds it from its build until its trial commits or fails. |
| trial | One boot of a new generation, or of an older one that you roll back to. |
| previous | The generation that the committed one replaced. The box keeps it, so you can go back to it. |
| fallback | Booting the committed entry again after a trial fails. |

## Where generations live

The root file system is btrfs, inside LUKS2 in the encrypted modes.
Its top level holds only subvolumes whose names start with `@`:

```
@gen-1, @gen-2, ...      one OS root per generation: /, /etc, /usr, /var/lib/dpkg, ...
@home                    /home
@var_log                 /var/log
@var_lib_agentbox        /var/lib/agentbox
@var_lib_agentbox_data   /var/lib/agentbox/data
@var_lib_tailscale       /var/lib/tailscale
@var_lib_ntfy            /var/lib/ntfy
@srv                     /srv
@snapshots               /.snapshots
```

Everything outside `@gen-N` persists across generations.
There is one exception: the state of ntfy and Tailscale, when a change that has either package fails its trial ([After a fallback](#after-a-fallback)).
ntfy is installed from its Ubuntu package (milestone 2) and keeps its state in `@var_lib_ntfy`. agentbox never installs Tailscale. If you install it for the phone ([Phone](Phone.md)), it keeps its state in `@var_lib_tailscale`.

Kernels and GRUB's files live on a separate 4 GiB ext4 partition, mounted at `/bootpart`.
It is not encrypted. GRUB reads it directly.

```
/bootpart/grub/                   GRUB's files, including grub.cfg and grubenv; shared by every generation (bound at /boot/grub)
/bootpart/agentbox/gens/gen-N/    kernels and initrds of generation N (bound at /boot)
/bootpart/agentbox/committed      the committed entry id
/bootpart/agentbox/recovery.bin   the LUKS key, encrypted to your recovery public key (encrypted modes only)
```

Each generation's `/etc/fstab` binds its own boot directory at `/boot`:

```
/bootpart/agentbox/gens/gen-N /boot none bind,x-systemd.requires-mounts-for=/bootpart 0 0
/bootpart/grub /boot/grub none bind,x-systemd.requires-mounts-for=/boot 0 0
```

So a kernel update in a new generation writes only to that generation's boot directory.
Older generations keep the kernels and initrds they booted with.
On UEFI, the EFI system partition is mounted at `/boot/efi`. It holds the boot loader, and every generation shares it. On BIOS, the boot loader is on the boot disk outside any file system, and shared too ([The boot loader](#the-boot-loader)).

The kernel command line picks the generation with `rootflags=subvol=@gen-N`.
To see which generation runs:

```sh
cat /proc/cmdline            # has rootflags=subvol=@gen-N
findmnt -n -o FSROOT /       # prints /@gen-N
findmnt -n -o FSROOT /boot   # prints /agentbox/gens/gen-N
```

## How GRUB boots a generation

### The 09_agentbox script

`/etc/grub.d/09_agentbox` is a `grub-mkconfig` script.
The installer puts it in generation 1, and every later generation inherits it.
It runs before Ubuntu's `10_linux`, so its entries come first in the menu.

- It writes one entry per generation and kernel. The title is `agentbox gen-N <kernel>`. The id is `agentbox-gen-N-<kernel>`.
- Generations come oldest first. Inside a generation, kernels come newest first.
- An entry needs both `vmlinuz-<kernel>` and `initrd.img-<kernel>`. A kernel name with any character outside `[0-9A-Za-z.+~_-]` is skipped.
- Each entry boots `root=UUID=<btrfs uuid> ro`, then the GRUB command line, then `rd.luks.uuid=<uuid>` in the encrypted modes, then `rootflags=subvol=@gen-N`.

Three extra kinds of line make fallback work with no input:

- First: `agentbox_known` is cleared. GRUB loads every value in `grubenv` before this script's lines run, so a stray value can't count.
- After each entry: if `saved_entry` names this entry, `agentbox_known` is set. On a one-time boot, GRUB's `fallback` is also set to the entry's position. GRUB's `fallback` takes only numbers, so the script counts the entries.
- At the end: if this is not a one-time boot and `saved_entry` named no entry, the default is the committed entry. That covers an empty `saved_entry` and a damaged one. The script reads the committed id from `/bootpart/agentbox/committed` each time `grub.cfg` is made.

The generated part of `grub.cfg` looks like this. Values in angle brackets vary, and the second entry is shortened:

```
set agentbox_known=
menuentry 'agentbox gen-1 <kernel>' --id 'agentbox-gen-1-<kernel>' {
 insmod part_gpt
 insmod ext2
 insmod gzio
 search --no-floppy --fs-uuid --set=root <bootpart uuid>
 linux /agentbox/gens/gen-1/vmlinuz-<kernel> root=UUID=<btrfs uuid> ro <kernel args> rootflags=subvol=@gen-1
 initrd /agentbox/gens/gen-1/initrd.img-<kernel>
}
if [ "${saved_entry}" = "agentbox-gen-1-<kernel>" ]; then set agentbox_known=1; if [ -n "${boot_once}" ]; then set fallback=0; fi; fi
menuentry 'agentbox gen-2 <kernel>' --id 'agentbox-gen-2-<kernel>' {
 ...
}
if [ "${saved_entry}" = "agentbox-gen-2-<kernel>" ]; then set agentbox_known=1; if [ -n "${boot_once}" ]; then set fallback=1; fi; fi
if [ -z "${boot_once}" ]; then if [ -z "${agentbox_known}" ]; then set default="agentbox-gen-2-<kernel>"; fi; fi
```

`<kernel args>` includes `panic=10 rd.emergency=reboot rd.shell=0 rd.timeout=600`, plus `ip=dhcp rd.neednet=1` in `tpm2+tang` mode and `rd.luks.uuid=<uuid>` in the encrypted modes.
The menu also shows Ubuntu's stock entries after agentbox's. agentbox does not use them.

### What GRUB boots

agentbox uses two values in `/bootpart/grub/grubenv`: `next_entry` and `saved_entry`.
The seed sets `GRUB_DEFAULT=saved`.

| State | GRUB boots |
|---|---|
| `next_entry` is set | That entry, once. GRUB clears `next_entry` before it boots. |
| `saved_entry` names an entry | That entry, normally the committed one. |
| `grubenv` is empty, lost or damaged | The committed entry, through the last line of 09_agentbox. |
| `saved_entry` names no entry in `grub.cfg`, for example a damaged value | The committed entry, through the last line of 09_agentbox. |
| Neither `saved_entry` nor the committed id names an entry | Entry 0: the oldest generation's newest kernel, never the newest trial. |

To see the values:

```sh
sudo grub-editenv /boot/grub/grubenv list
cat /bootpart/agentbox/committed
```

## Change packages

The `agentbox` binary is at `/var/lib/agentbox/current/bin/agentbox`. It is also on `PATH`, so the name `agentbox` alone works.
Firstboot installs it from the agentbox release and starts the health timer. Before that step, there is no `os` command and no health timer.

rootd does all of the work below. The commands only ask it.
rootd plans from package lists that it fetches every night at 03:00. A new box has none until then.
The first request then starts a fetch and answers `busy`: ask again a minute later. To fetch them now, run `sudo /var/lib/agentbox/current/bin/agentbox maint`.

### Step 1: ask for the change

On the box, as its admin, with no `sudo`:

```sh
/var/lib/agentbox/current/bin/agentbox os plan --install <package>
/var/lib/agentbox/current/bin/agentbox os plan --install <package>=<version> --install <other-package>
/var/lib/agentbox/current/bin/agentbox os plan --remove <package>
```

| Flag | Meaning |
|---|---|
| `--install PKG` or `--install PKG=VER` | Install or upgrade a package. Repeatable. |
| `--remove PKG` | Remove a package. Repeatable. No change purges a package. |

One change installs or removes, not both.

What rootd does:

1. It checks that no other OS change is under way.
2. It works out the change with apt, which runs only in short-lived `osbuild-fetch@` units, never on the host. A plan unit, with no network, runs the dry run, `apt-get -s install`, and `apt-get --print-uris`. Each package to install takes its origin from the signed lists: a suite and the key that signed it, `resolute-security` first when two pockets hold the same file.
3. It refuses a change that touches a [protected package](../../docs/ops.md#protected-floor), such as the kernel, systemd, `openssh-server` or `podman`. Only an [update of the OS](#update-the-os) upgrades those. It also refuses every downgrade and every purge. No signature allows one.
4. It stores the change as a pending operation: the running generation, the SHA-256 of its dpkg status, every package with its versions and origin, every `.deb` with its size and hash, and the package set the change ends with.

Nothing is downloaded, built or changed yet. The request ends after 15 minutes if nobody signs it.

Example output, with shortened ids:

```
{"h":"4c1d...","ok":true,"pending":"pnd_01MA..."}
pnd_01MA... waits for an approver's signature: on the laptop, run agentbox approve pnd_01MA...
```

A refusal prints rootd's reply, whose `error` says why:

| `error` starts with | Meaning |
|---|---|
| `busy: no apt lists snapshot, or one over 7 days old` | rootd fetches the lists now. Ask again in a minute. If the answer stays the same, `sudo journalctl -u agentbox-rootd.service \| grep 'lists refresh'` says why: no network, a list its origin's key did not sign, or a mirror with older lists than the box has seen. |
| `busy: pnd_<id> holds the OS lock for gen-N (<state>)` | Another change is under way. Wait until it has ended ([below](#one-os-change-at-a-time)). |
| `busy: the quota fence is up` | rootd repairs the disk quota counts, for example after a commit deleted an old generation. Ask again once `agentbox quota check` reports `"fenced":false`. |
| `INVALID_ARGS: <package>: the apt lists have no such package or version` | No signed list has that package, or that version of it. |
| `INVALID_ARGS: <package>: no such package is installed` | A `--remove` names a package the running generation does not have. |
| `INVALID_ARGS: nothing to install or remove` | The package is already at its newest version. |
| `FLOOR_NEVER: <action> <package> <versions>: a protected package` | The change would touch a package that the box needs to run or to guard itself. |

How rootd fetches the lists:

- It gives a lists unit a copy of the release's apt config, `/var/lib/agentbox/current/apt/`. That config names the three Ubuntu pockets and Tailscale's stable repository, and the one signing key of each. It takes only `tailscale` from Tailscale's repository. It reads no `apt.conf.d` file and no source of the running generation.
- The unit runs `apt-get update` into its own work directory, with apt's downloads running as `_apt`. rootd then checks each `InRelease` file with `gpgv` against its origin's key, and each `Packages` file against the hashes in its `InRelease`.
- The units can't reach private addresses: each denies the private ranges of the firewall, but for resolved's DNS stub.
- They can't see agentbox's state, the brokers' API keys and GitHub token, Tailscale's state, the SSH host keys or the password hashes. They see no process but their own.
- They can open no Unix socket, so they can't reach any socket that trusts root, such as rootd's admin socket.

### Step 2: sign it on your laptop

```sh
agentbox approve --box <box> --key ~/.ssh/id_ed25519 pnd_<id>
```

[Approvals](Approvals.md#approve-on-your-laptop) explains the command and its values.
It shows the whole change: the generation it was planned on, each package with its old and new version and its origin, and each file with its size and hash.
Read it, then type the first 8 hex digits of the closure hash, which stands for that package set. With other digits, nothing is signed.

**The box reboots as soon as the new generation is built.** That stops every task, session and app until it is back.

### Change packages as root, with no signature

Root can change the box anyway, so root's own change needs no signature.
It goes through the same plan, protected packages, build, trial and health check. rootd runs it at once.
Each one leaves an `os_root_apply` alert in the audit log and sends one ntfy alert.

```sh
sudo /var/lib/agentbox/current/bin/agentbox os apply --install <package>
sudo /var/lib/agentbox/current/bin/agentbox os apply --remove <package>
sudo /var/lib/agentbox/current/bin/agentbox os apply --reinstall --install <package>
```

| Flag | Meaning |
|---|---|
| `--install`, `--remove` | As for `os plan`. |
| `--reinstall` | With `--install`: also re-install a named package that already has that version. |
| `--no-reboot` | Leave the reboot to you. The trial then waits for the next boot, whatever causes it. Until then, every other OS change is refused as busy, and rootd sends an ntfy alert once a day. |

The command prints the change's id and its generation, then follows the build. rootd carries on if you stop the command.

### The build

Once a change is signed, or root ran it, rootd does the rest:

1. It checks again that no other OS change is under way, that the disk has room, and that the box still runs what the change was planned on. If not, the change ends `refused` with `BUSY` or `STALE`, and nothing was downloaded.
2. It takes the OS lock, and keeps it until the change ends, also across the reboot.
3. It downloads the `.deb` files in an `osbuild-fetch@` unit, and checks each against the hash in the plan.
4. It builds the new generation in a unit named `osbuild-apply@gen-N.service`. The unit checks the plan and every `.deb` against their hashes again.
5. If the change has `ntfy` or `tailscale`, it stops both services and saves their state, in case the trial fails.
6. It checks once more that the box did not change.
7. It sets the one-time boot up, and reboots.

rootd's own sandbox can't write to `/bootpart`. It starts such a unit for each step that writes there.

To follow a build, take its generation from `agentbox os status` and read its journal:

```sh
sudo journalctl -f -u osbuild-apply@gen-N.service -u gen-N.scope
```

The first unit logs the build's steps. The second is the container, and has what apt and the packages' own scripts print.
`os apply` prints only the first unit's lines. Each step has one:

| Progress line | What happens |
|---|---|
| `os: base check` | The booted entry must be the committed one. Its generation and dpkg status must match the plan, or the build stops with `stale_base`. |
| `os: prune gen-N` | Retention runs first. What a power cut left of an earlier build is deleted. |
| `os: clone gen-CUR -> gen-M` | The running generation's subvolume is snapshotted to `@gen-M`. Its boot directory is copied to `gens/gen-M/`. |
| `os: fstab: /boot -> ...` | The new generation's `/boot` line is pointed at its own boot directory. Exactly one line must match. |
| `os: systemctl enable <unit>` or `disable` | Only for a [change of a unit](#enable-or-disable-a-unit), in place of the next three steps. |
| `os: nspawn: apt-get -s` | Inside a `systemd-nspawn` container, apt's dry run must match the plan's actions. |
| `os: nspawn: apt-get install` | apt installs the plan's `.deb` files, checked again by SHA-256. The container has no network and a fixed private user-ID range. It sees the new generation's root and boot directory; the `.deb` files and package lists are read-only. Service starts are blocked, and `update-grub` and `grub-install` are diverted to no-ops. |
| `os: scaffolding check` | Those blockers must be gone. The installed packages must equal the plan's end state. |
| `os: unit check` | The units that guard the box must be as they were before apt ran: each one's name, its mask and what enables it. These are agentbox's own units, `nftables.service`, `ssh.service`, `ssh.socket`, `tailscaled.service`, `systemd-journald.service`, `systemd-resolved.service`, and every unit the install masks, such as `debug-shell.service`. [`docs/ops.md`](../../docs/ops.md#protected-floor) lists them. The check reads what enables a unit, not what its file or drop-ins say. |
| `os: GRUB writer check` | No unit or SysV script in the new generation may run a tool that rewrites GRUB's files in place: `grub-editenv`, `grub-reboot`, `grub-set-default`, `update-grub`, `update-grub2`, `grub-mkconfig` or `grub-install`. Units are judged by what their `Exec` lines and drop-ins run, not by name. Only a masked unit passes. A disabled one still counts, because another unit can start it. The check reads unit files and scripts, not the programs they start. |
| `os: name check` | Every file name in the new boot directory must match `[0-9A-Za-z.+~_-]`. |
| `os: initrd gate` | Every kernel's initrd must hold `btrfs.ko` and the disk and watchdog drivers recorded at install. The box is in an encrypted mode while its root's LUKS mapping, `croot`, is open, whatever `/etc/crypttab` says. A driver that a newer kernel renamed counts under its new name, if the kernel lists the old one as an alias. Those modes also need a `croot` line in the initrd's `etc/crypttab`, `clevis-luks-askpass`, `systemd-cryptsetup` and `clevis-decrypt-tpm2`. `tpm2+tang` also needs `clevis-decrypt-sss` and `clevis-decrypt-tang`. Each must be a file of that name. A module may have a compression suffix, such as `.zst`. A systemd unit or a link of the same name does not count. |
| `os: snapshot ntfy-pre-gen-M`, then `os: snapshot tailscale-pre-gen-M` | Only for a change that has `ntfy` or `tailscale`. Both services are stopped, and `/.snapshots` gets a read-only snapshot of each one's state. With `--no-reboot`, nothing stops here: the trial's own boot takes both snapshots, before either service starts. |
| `os: update-grub` | `grub.cfg` is regenerated and must list the new entry. It is made from the running generation's GRUB settings, so the trial boots with those. |
| `os: boot once: <entry>` | Everything is flushed to disk, the pending trial is recorded, and `next_entry` is set. |

The trial boots the newest kernel in the new generation.
If any step fails, rootd deletes the new generation, and the running generation is unchanged. The box does not reboot.
The unit's journal has `agentbox: ALERT: build gen-M discarded: <reason>`, an ntfy alert goes out, and the change ends `failed`.
If only the reboot fails to come, rootd takes the one-time boot back and deletes the generation too.
Whatever ends the change before the reboot, ntfy and Tailscale start again. That includes a crash of rootd: its next start does it.

Example, from root's `os apply --no-reboot`. The numbers jump from 12 to 18 because earlier test trials failed.

```
pnd_01MA... builds gen-18
os: base check
os: clone gen-12 -> gen-18
os: fstab: /boot -> /bootpart/agentbox/gens/gen-18
os: nspawn: apt-get -s
os: nspawn: apt-get install
os: scaffolding check
os: unit check
os: GRUB writer check
os: name check
os: initrd gate
os: update-grub
os: boot once: agentbox-gen-18-<kernel>
built gen-18: the next boot tries agentbox-gen-18-<kernel> once; it commits once healthy, anything else falls back
```

Errors you may see from `os apply`. Each one starts with `agentbox: os apply: `. A refusal of the request itself reads as in [step 1](#step-1-ask-for-the-change).

| Message | What to do |
|---|---|
| `busy: the closure takes <n> bytes, and the pool has <n> free ...` | The disk has no room for the change on top of its reserve ([below](#room)). Free some space, then run it again. |
| `booted <entry> is not the committed "<entry>"` | The box is not running its committed entry. Reboot into it first. |
| `pnd_<id> ended failed EFFECT_FAILED: journalctl ... says why` | The build failed. Run the command it names. For what apt or a package's script printed, read the build's journal as above. |

Lines you may see in the unit's journal:

| Message | What to do |
|---|---|
| `ALERT: retention refused: kept gen-K's fstab still binds /bootpart/agentbox/gens/gen-D` | A kept generation's fstab still mounts a boot directory that retention would delete. Nothing was deleted. Remove the extra line that mounts that boot directory. If gen-K is the running generation, its fstab is `/etc/fstab`. For any other generation, its fstab is `etc/fstab` inside the `@gen-K` subvolume, which is not mounted on the box. Do not delete a `/boot` line: it must point at gen-K's own boot directory, `/bootpart/agentbox/gens/gen-K`. Then ask for the change again. |
| `ALERT: gen-N can't start any more, but it could not be deleted: ...` | Somebody made a subvolume in that generation, so btrfs keeps it. It only takes space. To free that, [delete both by hand](#a-generation-that-cant-be-deleted). |
| `ALERT: build gen-M discarded: unit check: <unit> was <state> and is now <state>` | A package's install script disabled, enabled, masked or unmasked a unit that guards the box, or added or removed one. Ask for a change without that package. |
| `ALERT: build gen-M discarded: GRUB writer check: <unit> runs <tool> (<file>:<line>); ...` | A unit in the new generation would rewrite `grubenv` or `grub.cfg` in place at boot. The message ends with the units to mask. Masking stops a unit from ever starting, so check what each one does first. On the running box, run `sudo systemctl mask <unit>` for each, then ask for the change again. The build copies the running generation, masks included, and a mask also covers a unit file that the change installs. `systemctl mask` refuses a unit whose own file is in `/etc/systemd/system`: move that file away first. A drop-in that reaches more than one unit, such as one in `service.d`, has no mask: remove it, or ask for a change without the package that ships it. |

### Step 3: the trial boot

GRUB finds `next_entry`, clears it, and boots the trial. This is the only boot that tries the trial.

- If the trial fails inside GRUB, for example because its kernel file is missing, GRUB's `fallback` boots the committed entry in the same boot.
- Once the kernel starts, `next_entry` is already gone. Any reboot from then on boots the committed entry.

### Step 4: health check and commit

`agentbox-health.timer` runs `agentbox os health` 1 minute after boot, then every 50 seconds.
On the trial, it makes these checks:

| Check | Passes when |
|---|---|
| System state | The boot has finished and no unit failed: `systemctl is-system-running` prints `running`. One unit may have failed, `systemd-networkd-wait-online.service`. It waits for the network at boot, and fails on a box that is offline. |
| `/boot` | `/boot` is the booted generation's own boot directory. |
| Kernel modules | `/lib/modules/$(uname -r)` exists. |
| Units | Every unit of the agentbox release is loaded and not masked. The enabled ones run, unless systemd skipped one because its condition was not met. No agentbox unit has failed. ntfy runs, and so does `tailscaled` if it is enabled. |
| Firewall | The firewall is as rootd recorded it, and this boot needed no repair of it. |
| Free space | The disk has `disk.reserve_bytes` free: 2 GiB, unless `budgets.toml` sets another value. |
| Network | The trial has each of these that the generation before it had: a default route (IPv4 or IPv6), an answer from DNS, a running Tailscale. |
| Commit deadline | `agentbox-boot-deadline.service` runs. |
| Phone path | rootd's check of the Tailscale serve config answers and is not `bad` ([Phone](Phone.md)). With no Tailscale on the box, the phone path is `off` and passes. |
| ntfy and Tailscale | Nothing holds either one down: this boot owes it no snapshot and no restore of its state, and ntfy's setup ended well. |

rootd records the network's state with the trial, just before it sets up the one-time boot.
So a box that was offline before a change, or has only IPv6, still commits it. A trial that loses the tailnet does not commit.

A service that systemd restarts counts as down until it has stayed up for 10 seconds.
While rootd has ntfy and Tailscale stopped for a reboot into a trial, health does not count either as down.

If the commit deadline does not run in a trial, nothing else would bring the box back.
Health then sends one alert and reboots into the committed generation at once.

Health also restarts the box when [its disk turned read-only](Architecture.md#a-disk-that-turned-read-only).
Apart from these two, health changes nothing itself. The first run that passes every check tells rootd, and rootd starts `osbuild-apply@gen-M.service` to commit the trial.
In the test gates, that came about a minute after boot. If rootd does not run, nothing commits the trial, and the box falls back.
The commit does this, in order:

1. It makes a `grub.cfg` from the trial's own GRUB settings, without installing it. GRUB must be able to read it, and the trial's entry in it must have the kernel command line the trial booted with. `/bootpart` must have 16 MiB free.
2. It sets `saved_entry` to the trial, then reads `grubenv` back to confirm it.
3. It writes the trial's id to `/bootpart/agentbox/committed`, then the generation it replaces, and the one before that, to `/var/lib/agentbox/os/previous`.
4. It regenerates `grub.cfg`, so the empty-`grubenv` fallback names the new generation.
5. If there is a new shim or GRUB to install, it writes [the boot loader](#the-boot-loader).
6. It deletes the saved state of ntfy and Tailscale, if there is any.
7. If the change is an update of agentbox itself, which no command starts yet, it deletes the older generations and [what else is left of the older release](Release-Pipeline.md#the-release-check-of-each-boot).
8. It clears the pending record. A power cut before this step runs the commit again.
9. It applies [retention](#retention).

The unit's journal shows `os: committed agentbox-gen-M-<kernel>`, and one `os: prune gen-N` line for each generation that it deletes. Those lines come after it, but for an update of agentbox itself: step 7 deletes the older generations first.

Step 1 is there because the trial booted with the running generation's GRUB settings, and step 4 uses the trial's own, for every entry.
A package can change those settings, for example with a file in `/etc/default/grub.d` that adds a kernel argument, or with a script in `/etc/grub.d`.
Without step 1, that change would reach every entry, the older generations included, and no boot would have tested it.
If step 6 can't delete a snapshot, the commit stands. The unit prints `agentbox: ALERT: <entry> is committed, but not all of its service snapshots went: ...` and sends an ntfy alert. The snapshot takes some space until the next build deletes it.
If step 1 finds something wrong, the unit does not commit. It prints a line that says what, at each health run that finds the trial healthy. For another command line it is:

```
agentbox: ALERT: not committing agentbox-gen-M-<kernel>: with its own GRUB settings, grub.cfg boots agentbox-gen-M-<kernel> with "<arguments>", not with the booted "<arguments>"; the boot deadline falls back
```

It sends one ntfy alert per boot. `grub.cfg` and `grubenv` stay as they were, and the commit deadline falls back.
Step 1 compares only the trial's command line. Other GRUB settings, such as `GRUB_DEFAULT`, are not checked.

If a check fails, health logs the problem and tries again 50 seconds after the last run started:

```
agentbox: health: system is starting, not running (boot unfinished or a unit failed)
agentbox: health: trial agentbox-gen-17-<kernel> not committed yet; the boot deadline falls back unless it gets healthy
```

On the committed generation, health leaves out the network and the commit deadline, and a firewall that `fwcheck` repaired counts as right.
A failed check there only alerts: `agentbox: ALERT: the committed generation is unhealthy (see above)`.
It sends one ntfy alert, and the next only after the generation is healthy again or the box reboots.

After each of those runs, rootd looks at the boot state and repairs it in an `osbuild-apply@` unit:

- If `grubenv` was emptied, or its `saved_entry` names another entry, it writes the committed entry back.
- If `grub.cfg` lists an entry whose kernel or initrd is gone, it regenerates `grub.cfg`.
- If an earlier boot wrote a new boot loader, it looks at whether this boot came through it ([The boot loader](#on-uefi)).

The same holds while a trial built with `os apply --no-reboot` waits for its boot.
If such a repair fails, rootd sends one ntfy alert.

Before these checks, `agentbox-health.service` runs `agentbox fwcheck --repair`, which restores an altered firewall table.

Each run also reads how full the disk is. Health sends one alert at 85%, and the next only after the disk was below 80%. From 92% on, rootd starts no new task and answers `disk_full`.

### How a change ends

| What happens | How the change ends |
|---|---|
| The trial commits. | `executed`, with the generation's number |
| The trial falls back. | `failed` with `EFFECT_FAILED`, once the box is back. rootd then deletes the generation, unless it is an older one that you rolled back to. |
| The download or the build fails, rootd stops, or the power is cut before the reboot. | `failed` with `EFFECT_FAILED`. The box keeps its committed generation, with no further reboot. rootd takes back a one-time boot that was set up, and deletes the new generation. A generation to roll back to stays. |

`agentbox pending get --id pnd_<id>` on the box shows a change and how it ended.
rootd never runs a change a second time. To try again, ask for it again.

### One OS change at a time

While a change holds the OS lock, every other one is refused with `BUSY`: another ask, one that you had already signed, and root's `os apply`. No [nightly update](#at-night) starts that night.
A nightly update holds the lock too, from its build soon after 03:00 until its trial ends. To get the lock back before the reboot, [turn nightly updates off](#turn-it-off).
`agentbox os status` shows the lock. So do `agentbox status` and the login banner:

```
os
  lock: pnd_<id> (os.pkg.install) holds it for gen-7: build, since <time>
  warning: edits in /etc and manual apt runs made now are lost when gen-7 commits
```

### Room

The disk must hold the `.deb` files and what they install, on top of its reserve (`disk.reserve_bytes`, 2 GiB by default), and `/bootpart` two more boot directories.
The build also stops if the packages' own scripts write so much that free space falls below that reserve.
A change of a unit needs room for one more boot directory. A rollback needs none.

### What the new generation carries

- The new generation starts as a snapshot of the running one, taken when its build starts.
- Edits to `/etc` made after that stay in the old generation only. The new generation does not have them. `agentbox status` and the login banner warn you while a change is under way.
- Running `apt` by hand changes the running generation in place, outside A/B. It also changes the dpkg status, so a change planned before it is refused with `STALE`. Use `os plan` instead.
- The seed masks apt's daily timers and snapd, because they would change the OS in place.

## Update the OS

An update installs the newer version of every package on the box, from Ubuntu's `resolute`, `resolute-updates` and `resolute-security` repositories.
That includes the [protected packages](../../docs/ops.md#protected-floor), such as the kernel and `openssh-server`. No other agentbox command can upgrade those.
You can ask for an update by hand, and you can have the box update itself at night.
Either way it is a new generation with a trial boot, like any other change.

agentbox never updates Tailscale. Keep it up to date yourself ([Phone](Phone.md#not-built-yet)).

### By hand

1. On the box, as its admin, ask for the update:

   ```sh
   /var/lib/agentbox/current/bin/agentbox os update
   ```

   If it answers `INVALID_ARGS: nothing to update`, the box is up to date.
   Ubuntu gives some updates to a growing share of all boxes over several days. This box then gets them when its turn comes.

2. On your laptop, read the change and sign it with `agentbox approve`, as in [step 2](#step-2-sign-it-on-your-laptop) above.

**The box reboots as soon as the new generation is built.** It does not wait for the night.

apt works the change out as its `dist-upgrade`, so it can also add and remove packages. The text that you sign lists each one.
Old kernels go too, all but the two newest.
rootd refuses an update that would remove any other protected package.
A very large update comes in parts, with the security updates first. After the first part, ask again.

As root, at once and with no signature: `sudo /var/lib/agentbox/current/bin/agentbox os apply update`. It takes `--no-reboot` too.

### At night

Nightly updates are off until an approver signs a policy for them.

1. On the box, as its admin, ask for the policy:

   ```sh
   /var/lib/agentbox/current/bin/agentbox os update-policy --policy delta
   ```

2. On your laptop, sign it with `agentbox approve`. You type `delta`.

From then on, no update inside the policy needs a signature. **The box reboots by itself on each night that has one.** The times are in the box's own time zone:

| Time | What happens |
|---|---|
| 03:00 | The box fetches the package lists, works out the update and builds the new generation. Everything else keeps running. |
| 04:00 | No new task or session starts: each is refused with `os_reboot_pending`. The box waits for those that run, and reboots as soon as none does. |
| 05:50 | The box stops the tasks and sessions that still run, and reboots. |

If no task or session runs at 04:00, the reboot comes right then. It stops every app until the box is back.
Just before it, the box checks once more that the policy still holds and that nothing else has changed the OS.
If the reboot can't come by 06:00, the box deletes the new generation, and builds again the next night.
A box that is off at 03:00 skips that night.

A nightly update can install a new shim or GRUB package. [The boot loader](#the-boot-loader) itself changes only with the next change that you sign.

### What the policy covers

- Newer versions of packages that the box already has, from Ubuntu's three `resolute` repositories.
- New packages that such an upgrade or a new kernel needs.
- The removal of old kernels, all but the two newest.

The rules come with the agentbox release. You sign them as they are, and can't change them.

### What waits for you

The box never installs anything else by itself. What it leaves waits for `agentbox os update` and your signature.
On each night that something waits, you get one alert with the packages and the reason. `agentbox os status` shows them too:

| Reason | Why it waits |
|---|---|
| `outside_delta` | The policy doesn't cover it. An example is an upgrade that would remove another package. |
| `disk` | The disk or `/bootpart` has no room for the build. |
| `fallback` | The box fell back from two nightly updates that had this version of the package. No nightly update runs until a newer version is out, or until you install this one by hand. |
| `rollback` | You rolled the OS back after you signed the policy. No nightly update runs until you sign the policy again. |

### Turn it off

On the box, as its admin:

```sh
/var/lib/agentbox/current/bin/agentbox os update-policy --policy off
```

It needs no signature and works at once. An update that waits for its reboot is dropped too.

The policy also ends by itself in these cases:

- The approver who signed it is removed.
- An OS rollback commits, so that the next night does not undo it.
- The box gets another agentbox release, whose rules you have not signed.

The box then reminds you at night, until you sign the policy again or turn it off.

## Enable or disable a unit

`os unit` enables or disables one systemd unit in a new generation.
Nothing starts or stops on the running one: the unit starts, or stays off, from the trial boot on.

1. On the box, as its admin, ask for the change:

   ```sh
   /var/lib/agentbox/current/bin/agentbox os unit enable <unit>
   /var/lib/agentbox/current/bin/agentbox os unit disable <unit>
   ```

2. On your laptop, sign it with `agentbox approve`, as for a [package change](#step-2-sign-it-on-your-laptop). You type the unit's name.

rootd then builds a copy of the running generation, runs `systemctl enable` or `disable` in it, and tries it.
**The box reboots as soon as the new generation is built.**
A unit that fails at boot fails the trial, because health commits only a system with no failed unit.

Give the unit's full name, such as `fstrim.timer`. A refusal starts with one of these:

| `error` starts with | Meaning |
|---|---|
| `FLOOR_NEVER: the protected floor refuses to disable <unit>` | The unit guards the box, or the install masks it ([the list](../../docs/ops.md#protected-floor)). No signature allows the change, and root can't make it either. An alias of such a unit gets the same answer. |
| `INVALID_ARGS: <unit> is an alias of <other-unit>` | Ask for the other name. |
| `INVALID_ARGS: <unit> is <state>: nothing to enable` | The change would do nothing. The state is `systemctl`'s: already `enabled`, `static` for a unit that nothing can enable, `masked`, or `not there`. |
| `INVALID_ARGS: <unit> is a template` | Name an instance, such as `<name>@tty1.service`. |
| `INVALID_ARGS: <unit> is a link in /etc/systemd/system` | The unit's file is outside systemd's unit directories. Put the file itself there, in place of the link. |

A unit file can also name other units to enable with it, or take another unit's name.
The build allows only links of the unit you asked for. If `systemctl` changes any other, nothing reboots, and the unit's journal says so:

```
agentbox: ALERT: build gen-M discarded: systemctl enable <unit> also changes links that are not the unit's own: ["multi-user.target.wants/<other-unit>"]
```

To make such a change, take the other name out of the unit file's `[Install]` section, then ask again.

As root, at once and with no signature: `sudo /var/lib/agentbox/current/bin/agentbox os apply unit enable <unit>`. It takes `--no-reboot` too.

## Roll back to an older generation

`os rollback` boots an older generation that the box still keeps. If it is healthy, it becomes the committed one.
If not, the box goes back to where it was, and keeps both.

1. On the box, list the generations, and pick one that is not committed:

   ```sh
   /var/lib/agentbox/current/bin/agentbox os status
   ```

2. Ask for it:

   ```sh
   /var/lib/agentbox/current/bin/agentbox os rollback gen-<n>
   ```

3. On your laptop, sign it with `agentbox approve`. You type the generation's number.

**The box reboots as soon as you sign.** Nothing is built, so it takes one boot and the health check.

What comes back is everything in that generation: its packages, its `/etc`, its enabled units and its kernel.

- **Older packages can have security holes that later ones fixed.** Upgrade them again once you have what you came for.
- Edits you made in `/etc` since then stay in the generation you leave. That includes a new password, and the networks that SSH accepts (`/etc/agentbox/ssh-from`). Make them again.
- Everything outside the generations stays as it is now, such as `/home`, `/srv` and agentbox's own state.
- The state of ntfy and Tailscale stays too. An older ntfy refuses a database that a newer one changed. Then ntfy fails, the trial is not healthy, and the box goes back.
- The box keeps the generation you left. To return to it, run `os rollback` with its number.

| `error` starts with | Meaning |
|---|---|
| `INVALID_ARGS: gen-<n>: the committed generation` | The box boots it already. |
| `INVALID_ARGS: gen-<n>: not kept` | The box has no such generation. [Retention](#retention) deleted it, or its trial failed. |
| `INVALID_ARGS: gen-<n>: no kernel`, `no initrd.img-<kernel>` or `no menu entry` | Its boot files are not complete. Pick another one. |
| `FLOOR_NEVER: gen-<n>: kernel <kernel> is below this release's floor <version>` | No agent may run on that kernel ([why](#the-oldest-kernel-for-agents)), so no signature allows this rollback, and root can't make it either. Pick another one. |

If the GRUB settings of the two generations give that kernel different arguments, the rollback is not committed ([why](#step-4-health-check-and-commit)).

As root, at once and with no signature: `sudo /var/lib/agentbox/current/bin/agentbox os apply rollback gen-<n>`. It takes `--no-reboot` too.

## Changes that an agent asks for

A task can ask for each of these changes:

| Operation | What it asks for |
|---|---|
| `os.pkg.install`, `os.pkg.remove` | To install, upgrade or remove packages |
| `os.unit.enable`, `os.unit.disable` | To enable or disable a unit |
| `os.rollback` | To go back to an older generation |

rootd checks the request as it checks yours, and refuses a protected package or unit. The agent gets only the refusal's code, not the reason behind it.
You approve the rest on your laptop like any other ask ([Approvals](Approvals.md)).
From there on, the change runs as your own does. **The box reboots as soon as it is ready.**

rootd never runs an ask a second time. To try again, the agent asks again, and you sign the new ask.

## Unattended fallback

No path back needs console input.

| What fails | What brings the box back | Time in the arm64 QEMU gates |
|---|---|---|
| The trial fails inside GRUB, for example a missing kernel | GRUB's `fallback` boots the committed entry in the same boot. | under 1 minute |
| The kernel panics | `panic=10` reboots after 10 s. `next_entry` is already used up, so the committed entry boots. | not measured |
| The disk cannot unlock, for example clevis missing from the initrd | The LUKS prompt gives up after 300 s, dracut retries, then `rd.emergency=reboot` reboots. | about 9 minutes |
| The initrd cannot find root, for example btrfs missing from the initrd | The initrd gives up after `rd.timeout=600` and reboots. | about 10.5 minutes |
| A mount fails and systemd enters emergency mode | The emergency shell reboots after 120 s. | about 4 minutes |
| The trial boots but never gets healthy, or a unit blocks boot forever | The commit deadline reboots after 900 s. | the deadline plus one reboot |
| The trial's own GRUB settings change its kernel command line, or make a `grub.cfg` that GRUB can't read | It is not committed, and the commit deadline reboots after 900 s. | the deadline plus one reboot |
| rootd does not run in the trial | Nothing commits it, and the commit deadline reboots after 900 s. | the deadline plus one reboot |
| The commit deadline does not run in the trial | The first health check, about a minute after boot, reboots. | not measured |
| PID 1 hangs | The watchdog resets the box after 60 s (`RuntimeWatchdogSec=60s`). | not measured |
| Power is cut during an OS change | See [Power-cut safety](#power-cut-safety). | |
| `grubenv` is empty or lost | The last line of 09_agentbox boots the committed entry. | passed |

Times are from QEMU VMs, at the time of writing. The gates shorten the commit deadline to 300 s.
The amd64 BIOS VM runs under software emulation and took longer, for example 70 s for the GRUB case.
The initrd gate stops a build whose initrd lacks these files, before any reboot. The gates break an initrd on purpose, after the build, to test these paths. They also have a build make an initrd without clevis, or without btrfs in `none` mode, and check that the gate refuses it.

The watchdog driver is detected at install. A box with no hardware watchdog uses `softdog`, which cannot recover from every kernel hang.

In `tpm2+tang` mode, a Tang outage stops every generation from unlocking, the committed one included. See [Encryption and Recovery](Encryption-and-Recovery.md).

### The commit deadline

`agentbox-boot-deadline.service` comes from the seed. It is plain shell, so it works before the agentbox release is installed.
It starts early in every boot (`DefaultDependencies=no`, `WantedBy=sysinit.target`), so a unit that blocks boot cannot stop it.

It sleeps 900 s (15 minutes). Then it builds the booted entry id from the root subvolume and `uname -r`.
If `saved_entry` or `/bootpart/agentbox/committed` names that entry, it exits.
If not, it waits up to 300 s for a unit that is writing to `/bootpart`, such as a commit, and looks once more.
If the entry is still not committed, it logs this line and runs `systemctl reboot --force`:

```
agentbox: boot deadline: <entry> is not committed; rebooting into the committed generation
```

This applies to any uncommitted entry, however it was booted.
The script reads `AGENTBOX_BOOT_DEADLINE_SEC`. The test gates set it to 300 with a systemd drop-in.

### After a fallback

As soon as rootd runs on the committed entry again, it starts a unit that records the failure:

- If `grubenv` still names the trial in `next_entry` or `saved_entry`, the unit puts those values back first.
- It writes `/var/lib/agentbox/os/failed/gen-M.json`.
- It logs `agentbox: ALERT: trial <entry> failed: the box booted <entry> instead; it stays uncommitted`, and sends an ntfy alert.

rootd then deletes the failed generation, and the change ends `failed`. An older generation that you rolled back to stays.
Nothing needs cleaning up by hand.
Everything outside `@gen-N`, such as `/home`, `/var/log` and `/var/lib/agentbox`, survives the fallback.
Anything the trial wrote there stays too, except the state of ntfy and Tailscale (below).
The trial's boot logs stay in the journal.

### ntfy and Tailscale after a fallback

ntfy and Tailscale keep their state outside the generations.
A new version can change that state to a form that the old version can't read.
ntfy, for example, refuses a user database that a newer ntfy has changed.
So for a change that has `ntfy` or `tailscale`, agentbox saves the state of both before the trial, and puts it back after a fallback.
A change of a unit and a rollback save nothing and put nothing back.

`agentbox-reconcile` does that at the start of the boot, before either service starts:

- `/var/lib/ntfy` and `/var/lib/tailscale` are again as they were before the trial.
- What the failed trial left is in `/.snapshots/ntfy-failed-gen-M` and `/.snapshots/tailscale-failed-gen-M`, readable by root. The next build deletes all but the newest of each.
- What changed in them during the trial is gone from the box's state. If you set up a phone in that time, or gave it a new token, run `agentbox phone setup` again ([Phone](Phone.md)).

A power cut during the swap does no harm. The next boot finds out how far it got, and finishes it.

If the state can't be saved or put back, only that service stays down.
Its unit logs one of these lines, and `sudo journalctl -b -u agentbox-reconcile.service` has the cause:

| Message | What it means |
|---|---|
| `<unit> stays down: it owes a snapshot of its state from before the trial, <entry>: ...` | A trial that root built with `--no-reboot` could not save the state in its own boot. The trial does not commit, and the box falls back with the state unchanged. |
| `<unit> stays down: it owes the restore of its state from before the failed trial, <entry>: ...` | The state could not be put back. Other OS changes are refused as busy until it is. Fix the cause, then reboot: each boot tries again. |
| `ntfy.service stays down: its setup did not end well in this boot (...): ...` | agentbox could not set ntfy up, for example because `/var/lib/ntfy/user.db` comes from a newer ntfy or is damaged. Alerts wait in rootd's queue until ntfy is back. Fix the cause, then reboot. |

If you start another generation by hand from the GRUB menu, nothing saves or puts back this state.
A newer ntfy or Tailscale in it can then change the state so that the committed generation can't read it.

## Retention

Retention runs after every commit and at the start of every build. It keeps:

- the committed generation;
- the previous one, which the committed one replaced. After a rollback, that is the newer generation you left;
- the one that the box ran before those two;
- any generation that is booted, named by `saved_entry`, or pending.

One case deletes a generation sooner: a new boot loader that would refuse its kernel ([below](#a-new-shim-that-refuses-a-kernel)).

Everything else is deleted, including failed trials and builds that a power cut interrupted.
The start of a build also deletes the saved states of ntfy and Tailscale that no trial needs any more, and what failed trials left of them, but the newest of each. A rollback deletes those saved states too. The journal shows `os: delete <name>` for each one.
A generation's boot directory goes first, then its subvolume. Then `grub.cfg` is regenerated. If the subvolume can't be deleted, see [below](#a-generation-that-cant-be-deleted).
Linux frees a deleted subvolume in the background, and the last step can leave the disk quota counts inconsistent, so that no quota limits anything.
So retention then waits until Linux has freed the deleted subvolumes, and asks rootd to check the quota counts at once (`agentbox quota check`).
The journal shows `os: qgroups checked after deleting subvolumes <ids>: <rootd's reply>`.
If rootd can't be reached, the unit prints `agentbox: ALERT: qgroups not checked after deleting subvolumes ...`, sends an ntfy alert and fails; rootd's own check, every 5 minutes, still runs.
For example, with generations 1 to 4 on disk, committing gen-4 deletes gen-1.
Rollbacks between gen-2, gen-3 and gen-4 then delete none of them. The next new generation deletes the one that you left longest ago.
After a commit, three generations normally remain. During a trial there is one more.

Before it deletes anything, retention reads the fstab of every kept generation.
If one still mounts a boot directory that would be deleted, it deletes nothing, sends an ntfy alert and stops with `ALERT: retention refused: ...`.
If `/var/lib/agentbox/os/previous` is damaged, retention deletes nothing, and each OS change fails with `os/previous names no generation: ...`. To go on, delete that file as root: the next commit writes a new one. Without the file, retention keeps the committed generation and the two newest that are older than it.
If an error or a power cut leaves `grub.cfg` listing a deleted generation, rootd has it regenerated at its next start or after the next health run.

A new generation's number is above every generation on disk and every failed trial on record.
rootd also keeps the last number that any build took, a discarded one's too. So no number is used twice, and gaps in the numbers are normal.

### A generation that can't be deleted

btrfs doesn't delete a subvolume that has another one inside. So if somebody made a subvolume in the running system, for example with `btrfs subvolume create /root/scratch`, that generation stays on the disk when its turn comes.
It can't start any more and a rollback can't pick it, because its boot directory is gone. It only takes space.
The unit prints `agentbox: ALERT: gen-N can't start any more, but it could not be deleted: ...` and sends one ntfy alert. Everything else goes on. Each later OS change tries again.

agentbox doesn't delete what you put there. To free the space, do this on the box, with the number from the alert in place of `N`:

1. Mount the whole file system below `/mnt`:

   ```sh
   sudo mount -o subvolid=5 "$(findmnt -nvo SOURCE /)" /mnt
   ```

2. List the subvolumes inside that generation. The path of each one comes last in its line:

   ```sh
   sudo btrfs subvolume list -o /mnt/@gen-N
   ```

3. Copy what you still need out of them.
4. **The next commands delete for good.** Delete each listed subvolume, then the generation:

   ```sh
   sudo btrfs subvolume delete /mnt/<path from the list>
   sudo btrfs subvolume delete /mnt/@gen-N
   sudo umount /mnt
   ```

## An old kernel

All tasks share the box's one kernel, so a bug in it can give a task root on the box.
Ubuntu fixes such bugs often and quickly. A box that doesn't take the fixes is open to them.
So rootd counts for how many days Ubuntu has had a newer kernel than the one that runs:

| Days behind | What happens |
|---|---|
| 7 | You get one alert. |
| More than 14 | No new task or attach session starts. `task new`, `workbench setup` and `attach` are refused with `kernel_stale`. What runs already goes on. |

The `kernel` line of `agentbox os status` shows the count.

rootd reads Ubuntu's signed list of security updates every night at 03:00.
The count starts when rootd first sees a newer kernel there, by the box's own clock. It ends once the box runs the newest one.

### Get a newer kernel

[Update the OS](#update-the-os): ask for it on the box with `agentbox os update`, and sign it on your laptop.
It brings Ubuntu's newest kernel. The box reboots by itself once the new generation is built, and rootd commits it if the box is healthy.

With [nightly updates](#at-night) on, the box takes each new kernel by itself. If it is still behind, `agentbox os status` says why, in its `last maint` and `held` lines.

If you need new tasks before that, give the box more time, at most 90 days. Run this on the box, as an admin:

```sh
agentbox budget set kernel.stale_deny_days=90
```

Until you get the newer kernel, every task can then use the bugs that it fixes.
Once you have it, `agentbox budget set kernel.stale_deny_days=default` takes the limit back.
`kernel.stale_alert_days` moves the day of the alert in the same way.

### If the list is too old

Once the newest list that the box has is over 7 days old, the box can't tell how old its kernel is. You get one alert. Tasks still start.
To see what fails, run `sudo journalctl -u agentbox-rootd.service | grep 'lists refresh'` on the box.

### The oldest kernel for agents

Each agentbox release names the oldest kernel that its agents may run on. This release names 7.0.0-30, the one that the Ubuntu Server 26.04.1 installer brings.
A later release can name a newer one, to shut out a kernel with a bad bug.

After a boot, agents start only on the committed generation or on a trial, and only on that kernel or a newer one.
On any other boot, such as a fallback to a generation with an older kernel, the box comes up with its agents stopped.
Everything else runs, so you can log in and change the OS. You get one alert, `Agents are stopped: <why>`, and `agentbox status` shows why too:

| Why | What to do |
|---|---|
| `kernel <kernel> is below this release's floor <version>` | [Get a newer kernel](#get-a-newer-kernel), or [roll back](#roll-back-to-an-older-generation) to a generation that has one. |
| `kernel "<kernel>" is no Ubuntu kernel` | Agents run only on a kernel that Ubuntu built. [Roll back](#roll-back-to-an-older-generation) to a generation that has one. |
| `the box booted <entry>, not the committed <entry>` | Wait. The box reboots into the committed entry by itself, about 15 minutes after the boot. |
| `the boot can't be checked: <error>` | The error names what rootd can't read, such as `/bootpart/agentbox/committed`. Reboot, and look again. |

## The boot loader

shim and GRUB run before any generation does. On UEFI, shim checks GRUB's signature and the kernel's. GRUB shows the menu and starts the kernel.
All generations share them, so no trial can test a new one.
A commit writes a new boot loader instead, and on UEFI the old one stays on the disk until the new one has started the box.

> **Status:** built and tested in VMs. A new shim or GRUB comes only with an [update of the OS](#update-the-os), since both are protected packages.

### When it is written

- A build never writes the boot loader. The commit does, once the new generation is the default.
- Only a change that you signed writes it. Nothing but the old boot loader catches a new one that fails at its first boot, so a person has to agree to that boot.
- A change with no signature, such as a nightly update or root's `os apply`, leaves the boot loader as it is and sends one alert. The next change that you sign writes the new one, whatever else it changes.
- A rollback never writes it. The newer boot loader stays, and starts the older generations too. A new one that still waits for your signature then waits until a change brings its packages back.
- If the write fails, the change stays committed and the old boot loader stays. The next change that you sign tries again.

### On UEFI

The firmware's boot entry starts the files in `EFI/ubuntu` on the EFI system partition.
If they fail, the firmware starts the ones in `EFI/BOOT`, the path that it looks for on any disk.

1. The commit copies the boot loader that started the box to `EFI/BOOT`.
2. It writes the new one to `EFI/ubuntu`. Each file is written under a temporary name and renamed, then read back from the disk. If one is wrong, the old files go back.
3. The next boot shows whether the new one works. If it started the box, it goes to `EFI/BOOT` too.
4. If the box came up through `EFI/BOOT`, the old boot loader goes back to `EFI/ubuntu`. You get an alert, and the same new files are not tried again.

A new GRUB that starts and then hangs does not fall back by itself. A PC's own firmware may also stop after a boot entry that fails: only VMs have been tested.
In both cases, pick the disk itself in the firmware's boot menu. That starts the old boot loader, unless the new shim has revoked it.

If the EFI system partition can't be mounted, the box still boots. The mount is then a failed unit, so no change commits until you repair it.

### A new shim that refuses a kernel

A new shim can refuse the kernel of an older generation, because the key that signed it was revoked.
Before it writes anything, the commit checks the kernel of each generation that stays, with `is-not-revoked` from Ubuntu's `shim-signed` package.

| The new shim refuses | What happens |
|---|---|
| no kernel | It is installed. |
| the kernel that runs now | Nothing is written. |
| only the kernels of other generations | The box gets the shim before the new one instead, which Ubuntu ships beside it. A box that has run a newer shim often no longer starts that one. In that case the new shim is installed, and those generations are deleted: they could not boot any more. |

If the check fails for any other reason, nothing is written, no generation is deleted, and you get an alert.

The check looks at the kernel that a generation starts by itself. GRUB's menu also lists that generation's older kernels, and the new shim may refuse one of those when you pick it.

### On BIOS

GRUB is in the first sector of the boot disk and in a 1 MiB partition of its own.

1. The commit writes the new GRUB to the half of that partition that is not in use, and reads it back.
2. One write of the first sector then switches to it.

It writes only to the disk that the installer recorded in `/var/lib/agentbox/control/boot-disk`, by its link in `/dev/disk/by-id` and its serial.
If that disk has another serial, or the `grub-pc` package is set to install to another one, nothing is written and you get an alert.

BIOS has no second path to the old GRUB. If a new one does not start the box, you need rescue media.

### Boot loader alerts

ntfy sends each of these, and the audit log has it under this reason:

| Reason | What happened |
|---|---|
| `bootchain_deferred` | A change that nobody signed has a new boot loader. The next change that you sign writes it. |
| `bootchain_refused` | The new shim refuses the kernel that runs now, so nothing was written. |
| `bootchain_retired` | A generation was deleted, because the new shim refuses its kernel. |
| `bootchain_failed` | A kernel could not be checked, the boot loader could not be written, or the new one did not start the box. The one before it boots the box. |
| `grubenv_reset` | `grubenv` was damaged. A fresh one took its place, with the committed entry as its default. |

For the cause of a failed write, on the box as its admin:

```sh
sudo journalctl -u 'osbuild-apply@*' --grep 'boot-chain step'
```

## Check the state

On the box, as its admin:

```sh
/var/lib/agentbox/current/bin/agentbox os status
```

Example, right after root's `os apply --no-reboot`:

```
booted:      agentbox-gen-1-<kernel>
committed:   agentbox-gen-1-<kernel>
kernel:      <kernel>, no newer signed one seen
OS lock:     pnd_<id> (os.pkg.install) for gen-2: armed, since <time>
updates:     off: no approver has signed it
last maint:  <time>: off: no approver has signed it
gen-1   kernel=<kernel>
gen-2   kernel=<kernel>
```

| Line | Meaning |
|---|---|
| `booted` | The entry running now. |
| `committed` | The entry the box boots by default. |
| `kernel` | The running kernel, and for how many days it has been [behind Ubuntu's newest](#an-old-kernel). |
| `OS lock` | `free`, or the change under way, its generation and its step: `build`, `built`, or `armed` once its one-time boot is set up. |
| `updates` | The policy for [nightly updates](#at-night): `delta`, or `off` and why. |
| `last maint` | The last nightly maintenance: its time, and what it did about updates. That is `started`, with the update's id and how it ended, `held`, `nothing` when the box is up to date, `off`, `busy` when another change held the OS lock, `outside_window` when it ran too late for a reboot by 06:00, or `failed`. |
| `held` | The packages that [wait for you](#what-waits-for-you), and the reason. An update would remove each one with a `-` after its name. |
| `gen-N` | Each generation, with the kernel that it boots. |

The failure record of each trial is `/var/lib/agentbox/os/failed/gen-M.json`, readable by root:

```
{"at":"<time>","booted":"agentbox-gen-1-<kernel>","entry":"agentbox-gen-6-<kernel>","op":"pnd_<id>","plan":"<closure hash>"}
```

The journal keeps every build, commit, prune and alert, and every deadline reboot, across all generations. To read it:

```sh
sudo journalctl -u 'osbuild-apply@*' -u agentbox-health.service -u agentbox-boot-deadline.service
```

Lines from a test run, with the kernel names replaced:

```
agentbox: boot deadline: agentbox-gen-17-<kernel> is not committed; rebooting into the committed generation
agentbox: ALERT: trial agentbox-gen-17-<kernel> failed: the box booted agentbox-gen-12-<kernel> instead; it stays uncommitted
os: committed agentbox-gen-18-<kernel>
os: prune gen-10
```

rootd's own journal, `sudo journalctl -u agentbox-rootd.service`, says why it started each of these units.

If one of those units holds the lock when the health timer fires, health prints `busy: another agentbox os command is running` and skips that run.
Any other error on the lock, such as a read-only `/var`, fails `agentbox-health.service`.

To see when health runs next:

```sh
systemctl list-timers agentbox-health.timer
```

You never have to write `grubenv` back by hand. If it was emptied or lost, the box still boots its committed entry, and rootd restores `saved_entry` within about a minute.

## Power-cut safety

The aim: a power cut at any moment leaves a box that boots on its own, into the committed entry or into a complete trial.

### What a cut leaves behind

- The build writes the new subvolume `@gen-M`, its boot directory, `grub.cfg`, `grubenv` and agentbox's state files. It never writes to the running generation's root.
- A cut before `next_entry` is set boots the committed entry. rootd deletes the unfinished build at its next start, and the change ends `failed`. If the pending record was already written, that trial is first marked failed.
- A cut after rootd stopped ntfy and Tailscale for the reboot, and before `next_entry` is set, boots the committed entry, where both start as in any boot.
- A cut after `next_entry` is set boots the trial once. Everything was flushed to disk before the trial was recorded, so it is complete. It commits if it is healthy.
- A cut while a commit writes [the boot loader](#the-boot-loader) leaves the old one or the new one to start the box. The commit then runs again.
- agentbox writes `committed`, `pending.json`, the failure records and the new fstab with a temp file, fsync, rename, then a directory fsync.

### How GRUB reads the disk

GRUB reads `/bootpart`, an ext4 file system, directly. Its ext4 driver does not replay the journal.
After a cut, GRUB sees each metadata block as it was last written to its home location.
Linux replays the journal when it mounts the partition, so Linux can see newer data than GRUB.

That breaks the usual "write a temp file, fsync, rename" pattern for files that GRUB reads.
Linux sees the rename as atomic. GRUB can see the new name before the new file's inode is home, or the old name after the old inode was freed.

So agentbox replaces `grub.cfg` and `grubenv` in this order:

1. Write the new file under a temporary name and fsync it.
2. Checkpoint the ext4 journal (`EXT4_IOC_CHECKPOINT`, Linux 5.13 or later). This writes every journaled block home and flushes the disk. The new file is now complete where GRUB reads, before the real name points at it.
3. Hard-link the current file to `<name>.agentbox-old`, so its inode and blocks stay allocated.
4. Rename the new file over the old name, then fsync the directory.
5. Checkpoint again. The rename is now home too.
6. Remove `<name>.agentbox-old`.

At every point, GRUB finds either the old file or the new one.

Other rules:

- `grub.cfg` is generated into a temp file with `grub-mkconfig -o`, checked with `grub-script-check`, then replaced as above. Plain `update-grub` rewrites `grub.cfg` in place.
- `grubenv` is changed on a copy with `grub-editenv`, replaced as above, then read back with `grub-editenv list`. If `grub-editenv` can't read the file, a fresh one takes its place, with the committed entry as its default, and you get one alert.
- agentbox never calls `grub-reboot` or `grub-set-default`. They rewrite `grubenv` in place, and a cut can leave it empty.
- The seed masks `grub2-common.service` and `grub-initrd-fallback.service`. Both would rewrite `grubenv` in place at every boot.
- Unit names change between releases, so every build also looks for such units by what they run. A unit, drop-in or SysV script in the new generation that runs a GRUB tool fails the build until its unit is masked (`os: GRUB writer check` above).
- GRUB itself still writes `grubenv` in place when it clears `next_entry`. That is upstream GRUB behavior.
- If `grubenv` ends up empty or damaged anyway, the last line of 09_agentbox boots the committed entry.

A cut in the middle of a `grubenv` replace can still leave GRUB reading the old values while Linux reads the new ones.
When that happens and the trial did not boot, rootd's unit puts `next_entry` and `saved_entry` back before it records the failure.
So no later boot runs the failed trial.

### How it was tested

At the time of writing, in QEMU VMs:

- QMP resets cut the power at five points during `os apply`, plus one right after it returns. The five points are clone, package install, initrd gate, `update-grub`, and boot once. Each time, the box booted the committed entry or the complete trial, with `grub.cfg` and `grubenv` intact. After the cut right after `os apply` returned, the trial booted and committed. That last cut has run only on development branches so far.
- One `os apply`, trial and commit was logged and replayed one write at a time. After each of more than 1,000 writes to `/bootpart`, a reader that skips the journal, as GRUB does, found a bootable entry with its kernel and initrd.
- The newest harness also boots the disk at each point where GRUB and Linux read different `grubenv` values. Each one settled on the committed entry. Those runs passed on development branches before they merged.
- The `breaks` scenario breaks trials on purpose: in GRUB, in the initrd, in fstab, and with a unit that blocks boot forever. Each one fell back with no console input.
- The initrd gate refused a build that made its own initrd without clevis, or without btrfs in `none` mode. It sent one alert and left nothing of the new generation.
- The `cycles` scenario removes a kernel, then upgrades it back together with systemd, and a third cycle prunes the oldest generation. The initrd built inside the container unlocked LUKS.
- The `bootchain` scenario logs a commit that writes a new boot loader, and boots the disk as it was at each flush of that write. On UEFI it also cuts the new GRUB file in half: the box then boots the old one.
- A separate suite logs a VM's disk writes and runs `btrfs check --readonly` on the disk as it was at each flush (`none` mode only). None failed.

Limits:

- QMP power cuts during a build ran in `tpm2` mode only.
- A replay keeps every write up to the cut, in order. A real disk can also lose or reorder writes made since its last flush. That is not tested.
- Torn sectors, disks that ignore flushes, discards, and firmware or TPM state are not modeled.
- No power cut has been tested on real hardware.

[Testing and Gates](Testing-and-Gates.md) explains the harness: `hack/apply-gate.sh` and `hack/powercut.sh`.

## Not built yet

Control:

- There is no command to cancel a pending trial. It runs at the next boot.

Protection:

- A/B fallback covers crashes and bad builds, not hostile code. A signed but malicious package in a change you approve runs as root at the trial boot. See [Security Model](Security-Model.md).

Upkeep:

- You can't choose other hours for the nightly reboot.
- Nothing updates the firmware, or Secure Boot's list of revoked keys (dbx).
- An OS change updates Ubuntu packages, not agentbox itself. A new agentbox release means a reinstall. [An export](Encryption-and-Recovery.md#export-the-agents-work) carries the agents' work over. See [Release Pipeline](Release-Pipeline.md).

[Roadmap](Roadmap.md) lists when these are planned.

## Command reference

These commands run on the box. The binary is `/var/lib/agentbox/current/bin/agentbox`. The name `agentbox` alone works too, unless you keep a file of your own at `/usr/local/bin/agentbox`.
The commands in the first group run as the box's admin, with no `sudo`.

| Command | What it does |
|---|---|
| `agentbox os plan --install PKG[=VER] ...` or `--remove PKG ...` | Asks for a package change, which an approver signs on the laptop. |
| `agentbox os unit enable\|disable UNIT` | Asks for one [unit](#enable-or-disable-a-unit) to be enabled or disabled. |
| `agentbox os rollback GEN` | Asks for a [rollback](#roll-back-to-an-older-generation) to an older generation. |
| `agentbox os update` | Asks for an [update of the whole OS](#update-the-os), which an approver signs on the laptop. |
| `agentbox os update-policy --policy delta\|off` | Asks for [nightly updates](#at-night), or turns them off at once. |
| `agentbox os status` | Prints the booted and committed entries, how far behind the kernel is, the OS lock, the update policy, the last nightly maintenance and every generation with its kernel. |

As root:

| Command | What it does |
|---|---|
| `agentbox os apply --install PKG[=VER] ...` or `--remove PKG ...`, with `[--reinstall] [--no-reboot]` | Makes a change at once, with no signature and one alert, and follows its build. Reboots unless `--no-reboot` is given. |
| `agentbox os apply unit enable\|disable UNIT`, `rollback GEN` or `update`, with `[--no-reboot]` | The same, for a unit, an older generation or an update of the whole OS. |
| `agentbox maint` | Runs the nightly maintenance now: it fetches the package lists, then checks [how old the kernel is](#an-old-kernel). With nightly updates on, it also starts an update, unless it is too late in the day for a reboot by 06:00. |
| `agentbox os health` | Checks the box and tells rootd what it found. `agentbox-health.timer` runs it every 50 seconds. |
| `agentbox os mark-last-good` | Firstboot's own command, for generation 1. It refuses once firstboot is done. |
| `agentbox os service-state check ntfy\|tailscale` | Says whether that service may start in this boot. Each one's unit runs it first ([above](#ntfy-and-tailscale-after-a-fallback)). It changes nothing. |

Related pages: [Getting Started](Getting-Started.md), [Encryption and Recovery](Encryption-and-Recovery.md), [Testing and Gates](Testing-and-Gates.md), [Security Model](Security-Model.md), [Architecture](Architecture.md).
