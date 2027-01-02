The release pipeline packs the `agentbox` binary, its installer and its systemd units into one signed tarball. At first boot, the box downloads that release, checks it, and installs it. It also packs the `agentbox` CLI for your laptop, which signs approvals, into one signed archive per platform.

> **Early alpha. Not for production use.** No AI agent has done real work on agentbox yet. It has run only in QEMU virtual machines, never on real hardware.

The project signs its own releases and publishes them on GitHub. Do not install the only one so far, v0.1.0: [The release key](#the-release-key) says why. Until the next one, you build, sign and host your own release.

## How the pieces fit

1. You make a minisign key pair once.
2. `make release` builds one tarball for amd64 and arm64 and signs it with your key.
3. You host the tarball and its `.minisig` file side by side on one HTTPS server.
4. The seed pins three values: the URL, the tarball's SHA-256 and your public key.
5. At first boot, the box downloads the tarball. It checks the SHA-256 first, then the signature. Only then does it install the release.

One seed installs exactly one release. [An update](#8-update-the-release-on-a-box) brings an installed box to a later one.

For a release that the project publishes, only step 5 is left: its [laptop CLI](#the-laptop-cli) makes a seed with the three values already in it. No published release has such a CLI yet.

| Part | State at the time of writing |
|---|---|
| `make release` | Built. Run on macOS and on Linux. |
| Firstboot checks and install | Built. Proven in QEMU VM gates. |
| `install.sh` link switch and re-run | Built. Proven in QEMU VM gates. |
| Release download over HTTPS | Built. The release gate downloads releases from GitHub at first boot, but has not yet installed one that way. See [Testing and Gates](Testing-and-Gates.md). |
| [The release check of each boot](#the-release-check-of-each-boot) | Built. Proven in QEMU VM gates. |
| [Release update on an installed box](#8-update-the-release-on-a-box) | Built. Proven in a QEMU VM gate, which doesn't cut the power during one yet. No published release has the command. |
| Real hardware | Not run. |

## What you need

- Go 1.26 or later.
- `make`.
- `minisign`. On a Mac, run `brew install minisign`. On Debian or Ubuntu, run `sudo apt install minisign`.
- `git`, and a git checkout of the repo. Run the build commands from the repo root.

## 1. Make a signing key (once)

```sh
minisign -G -p ~/agentbox-keys/minisign.pub -s ~/agentbox-keys/minisign.key
```

- minisign asks for a password twice. Set one. `make release` asks for it each time it signs.
- minisign creates `~/agentbox-keys` if it is missing. It refuses to overwrite key files that already exist.
- `minisign.key` is the secret key. Keep it private and outside the repo. Never commit it.
- `minisign.pub` is the public key. Its second line is the key itself: 56 characters that start with `RW`.

Print that line:

```sh
sed -n 2p ~/agentbox-keys/minisign.pub
```

The seed needs this line, not the path of the file.

If the secret key leaks, make a new key pair for your next seed. A leaked key cannot change a release that a seed already pins, because firstboot also checks the SHA-256.

`hack/gate.sh` makes its own throwaway keys in `.vm/keys`. Never use those keys for a real box.

## 2. Build a release

```sh
make release VERSION=0.0.1 MINISIGN_KEY="$HOME/agentbox-keys/minisign.key"
```

Write `$HOME` in `MINISIGN_KEY=`, not `~`. zsh, the default shell on macOS, does not expand `~` after `=` in a command argument. The build then fails with `release: stat ~/agentbox-keys/minisign.key: no such file or directory`.

First, `make` prints the `go run` line it runs. minisign asks for the key's password five times, once for each file it signs. The output then ends with lines like these:

```
wrote dist/agentbox-cli-0.0.1-darwin-arm64.tar.gz and dist/agentbox-cli-0.0.1-darwin-arm64.tar.gz.minisig
wrote dist/agentbox-cli-0.0.1-darwin-amd64.tar.gz and dist/agentbox-cli-0.0.1-darwin-amd64.tar.gz.minisig
wrote dist/agentbox-cli-0.0.1-linux-arm64.tar.gz and dist/agentbox-cli-0.0.1-linux-arm64.tar.gz.minisig
wrote dist/agentbox-cli-0.0.1-linux-amd64.tar.gz and dist/agentbox-cli-0.0.1-linux-amd64.tar.gz.minisig
wrote dist/agentbox-0.0.1.tgz and dist/agentbox-0.0.1.tgz.minisig
seed flags: --release-url https://<host>/<path>/agentbox-0.0.1.tgz --release-sha256 <64 hex digits>
```

| Variable | Required | Rule |
|---|---|---|
| `VERSION` | yes | 1 to 64 characters. The first one is a letter or a digit. The rest are letters, digits, `.`, `_`, `~` or `-`. No `+`. The version names the release directory on the box. |
| `MINISIGN_KEY` | yes | The path of your minisign secret key file. |
| `DIST` | no | The output directory. The default is `dist`, which git ignores. Use the default, or a directory outside the repo. An output directory that git does not ignore makes the next build's tree dirty, and its hash changes. |

What `make release` does:

1. It builds `agentbox` for linux/amd64, linux/arm64, darwin/amd64 and darwin/arm64, with the version built in. The binaries are static (`CGO_ENABLED=0`) and target baseline CPUs (`GOAMD64=v1`, `GOARM64=v8.0`).
2. It keeps your own Go settings out of the build, such as `GOFLAGS` and values set with `go env -w`. It still uses the Go version you run.
3. It takes `install/install.sh`, `install/agentbox-release.sh`, `git-hooks/pre-receive`, `kernel/modprobe`, `LICENSE` and the files in `apt/`, `image/task/`, `systemd/`, `sysusers.d/` and `tmpfiles.d/` from git, so only committed files ship. It stops if `git status` shows anything in those paths, even an ignored file. It also stops at a symlink there, or at anything else that is not a regular file.
4. It packs one tarball. Every entry is a regular file owned by root. The entries are sorted and share one fixed timestamp.
5. It refuses a tarball over 64 MiB, because firstboot downloads no more than that. At the time of writing, the tarball is about 14 MB.
6. It packs the laptop CLI: `agentbox-cli-<ver>-<os>-<arch>.tar.gz` for darwin and linux, arm64 and amd64. Each archive holds `agentbox`, `LICENSE`, a `THIRD-PARTY-NOTICES` for that binary's modules, and two pages for a new install: `PLAYBOOK.md` (`setup/PLAYBOOK.md`) and `PROBLEMS.md` (`docs/wiki/Install-Problems.md`). The linux ones hold the same binary as the tarball. Each `THIRD-PARTY-NOTICES` comes from the module cache that the build used, and the build stops if a linked module ships no license file.
7. It signs the tarball and each archive with minisign. Each signature also covers a trusted comment: `agentbox <ver>` for the tarball, and `agentbox-cli <ver> <os>/<arch>`, which names the archive's platform, for each archive.
8. It prints the seed flags.

A rebuild with the same `VERSION` replaces all ten files in `DIST`. Any new commit gives a new hash, even one that changes only docs. Outside the paths in step 3, any uncommitted change also gives a new hash, and so does any new file that git does not ignore. A box that was seeded with the old hash refuses the new file.

The tarball holds these entries:

| Entry | What it is |
|---|---|
| `bin/linux-amd64/agentbox`, `bin/linux-arm64/agentbox` | The `agentbox` binary for each architecture |
| `install.sh` | The installer that firstboot runs |
| `agentbox-release.sh` | The script that checks at each boot that the system and the data on the disk are for the same release. See `agentbox-release.service` [below](#units-on-the-box) |
| `git-hooks/pre-receive` | The hook that the box's local git repos run on every push |
| `kernel/modprobe` | The script that the kernel runs in place of `modprobe`. See `agentbox-modprobe.service` [below](#units-on-the-box) |
| `apt/` | The OS planner's apt config: `apt.conf`, `preferences`, a `sources.list.<arch>` for each architecture and, in `trusted.gpg.d/`, the keyrings of the Ubuntu archive and Tailscale's repository. install.sh installs the box's own `sources.list`. |
| `systemd/` | Every file that git tracks in the repo's `systemd/`: the services, sockets and timers |
| `sysusers.d/agentbox.conf` | The users and groups that the services run as |
| `tmpfiles.d/agentbox.conf` | The runtime and state directories that systemd creates at boot |
| `tmpfiles.d/agentbox-disk.conf` | The limit on data that waits for the disk, which systemd sets at each boot |
| `gen/` | The files generated from the [operation registry](Architecture.md#the-operation-registry), which rootd checks at start |
| `seccomp/seccomp-task.json` | The seccomp profile for tasks |
| `image/task/` | The build context of the task image, which each box builds after the install: the `Containerfile`, the pins of every input, and the policy files that the image holds |
| `LICENSE` | agentbox's license, Apache-2.0 |
| `THIRD-PARTY-NOTICES` | The license and notice files of each Go module linked into the two binaries |
| `SHA256SUMS` | The SHA-256 of every other entry |

One tarball holds both architectures because the seed has only one release URL. `install.sh` picks the binary that matches the box.

### Reproducible builds

Two builds from clean git checkouts of the same commit, with the same Go version and `VERSION`, give the same tarball and the same CLI archives, byte for byte. With the same key, the `.minisig` files are identical too. Ed25519 signatures are deterministic, and the trusted comment is fixed.

Anyone can rebuild a commit and compare the hash with the one a seed pins. Four rules apply:

- Build from a git checkout. Go records the commit id in the binary, so a source copy without `.git` gives a different hash.
- Keep the tree clean. Go also records whether the tree had changes. An uncommitted edit, or even a new file that git does not ignore, gives a different hash.
- Use the same Go version.
- Use the same `VERSION`. It is built into the binaries.

A CI build on Linux (ubuntu-26.04) and a rebuild on an Apple Silicon Mac, both with go1.26.11, gave byte-identical tarballs (v0.0.1-rc.2, 2026-11-20).

## 3. Check and host the release

Check the files before you upload them. These are the same two checks that firstboot makes.

```sh
shasum -a 256 dist/agentbox-0.0.1.tgz
minisign -Vm dist/agentbox-0.0.1.tgz -p ~/agentbox-keys/minisign.pub
```

On Linux, `sha256sum dist/agentbox-0.0.1.tgz` prints the same hash. The hash must equal the one that `make release` printed. minisign prints:

```
Signature and comment signature verified
Trusted comment: agentbox 0.0.1
```

To list the tarball's contents, run `tar -tzf dist/agentbox-0.0.1.tgz`.

Upload both files side by side. The signature's URL must be the tarball's URL plus `.minisig`:

```
https://<host>/<path>/agentbox-0.0.1.tgz
https://<host>/<path>/agentbox-0.0.1.tgz.minisig
```

The host must meet these rules:

| Rule | Why |
|---|---|
| The URL is `https://host[:port]/path`, with a port from 1 to 65535 and no query string. The path uses only letters, digits, `.`, `_`, `~`, `/` and `-`. | `agentbox seed` refuses any other URL. |
| The box trusts the certificate. A certificate from a public CA meets this rule. | curl on the box checks the certificate. |
| Any redirect goes to an `https` URL. | curl on the box follows redirects only to `https`. |
| Each file is at most 64 MiB. | curl on the box stops a bigger download. |
| The box can reach the host at first boot. | Firstboot downloads both files then. |

GitHub release asset URLs, such as `https://github.com/dbabi/agentbox/releases/download/<tag>/agentbox-0.0.1.tgz`, meet the URL rules if the tag uses only letters, digits, `.`, `_`, `~` and `-`. At the time of writing, they redirect to an `https` download URL with a query string. That is fine: only the URL in the seed must have none. In the release gate, firstboot downloads them through that redirect.

The release gate downloads only from GitHub. Treat your first install from a host of your own as the test of that host.

## 4. Pin the release in the seed

Add these three flags to your `agentbox seed` command. Replace each `<...>` with your value, and keep the single quotes. The [laptop CLI](#the-laptop-cli) of a published release needs none of them.

```
--minisign-pubkey "$(sed -n 2p ~/agentbox-keys/minisign.pub)"
--release-url 'https://<host>/<path>/agentbox-0.0.1.tgz'
--release-sha256 '<64 hex digits from make release>'
```

| Flag | What the seed accepts |
|---|---|
| `--minisign-pubkey` | The 56-character Ed25519 minisign public key that starts with `RW`. |
| `--release-url` | A URL that meets the rules above. With `--dev` only, also `http://10.0.2.2:PORT/path` (see [Testing in a VM](#testing-in-a-vm)). |
| `--release-sha256` | Exactly 64 lowercase hex digits. |

A seed needs all three, or none with the laptop CLI of a published release. The full seed command is in [Getting Started](Getting-Started.md) and [Installing on Real Hardware](Installing-on-Real-Hardware.md).

The seed pins the SHA-256 as well as the key for one reason. A minisign check alone accepts any release that the same key signed, including an older one. An attacker who controls the host could then serve an old release with known bugs. The pin allows exactly one tarball.

The seed writes the three values to `/etc/agentbox-firstboot.env` on the box. They are not secret.

`agentbox seed` lists every problem at once and writes nothing. These are the release errors:

- `release url "...": https://host[:port]/path without query string required, port 1-65535 (with --dev, also http://10.0.2.2:PORT/path)`
- `release sha256 "...": the tarball's SHA-256 is required, 64 lowercase hex digits (make release prints it); minisign alone would accept any older signed release`
- `minisign public key: expected the 56-char Ed25519 minisign key starting with RW`. You see this one when you pass the path of `minisign.pub` instead of its second line.

## 5. What firstboot does

The seed installs `agentbox-firstboot.service` into generation 1. The unit runs `/usr/local/sbin/agentbox-firstboot`. It works in this order:

1. It cleans the btrfs top level. The installer leaves files there, outside every subvolume. Firstboot deletes every top-level entry whose name does not start with `@`.
2. It downloads the tarball and the `.minisig` file with curl.
3. It checks the tarball's SHA-256 against the seed's pin.
4. It checks the minisign signature with the seed's public key.
5. It unpacks the tarball and runs `install.sh --from-firstboot`.
6. It starts the firewall and the health timer. They need nothing from the next steps. If a later step fails, the box still has its inbound firewall, and the health timer checks it, while firstboot retries.
7. It starts `agentbox-reconcile.service`.
8. It runs `agentbox os mark-last-good`. This confirms generation 1 as the committed generation. The command is firstboot's only: it refuses once step 10 has run. While an OS change's trial is pending, firstboot skips this step: only rootd commits a trial, once its health checks pass.
9. It starts the rest of the units a boot starts: rootd, then the limit on the kernel's `modprobe`, auditd, agentboxd, the keys broker, ntfy, the sockets and the timers. It also starts decide's local LLM, which systemd skips until the model is there. The boot planned its units before `install.sh` enabled these, so without steps 6 and 9 they would wait for the next reboot.
10. It writes `/var/lib/agentbox/.firstboot-done`.

If the check in step 3 or step 4 fails, firstboot installs nothing. It logs one of these lines:

```
agentbox-firstboot: release sha256 <hash> does not match the seed's <pin>; nothing installed
agentbox-firstboot: release signature does not verify with the seed's minisign key; nothing installed
```

Every step is safe to repeat. A retry after a failure at any step does no harm.

curl runs with these options:

```
-fsSL --proto-redir =https --connect-timeout 20 --max-time 900 --retry 5 --retry-all-errors --max-filesize 64M
```

The downloads go into a work directory in `/run`, which is in memory. The 64 MiB cap limits what a bad release host can make the box store.

These unit settings control when firstboot runs:

| Setting | Effect |
|---|---|
| `After=network-online.target`, `Wants=network-online.target` | It waits for the network. |
| `ConditionPathExists=!/var/lib/agentbox/.firstboot-done` | It never runs again after step 10. |
| `Restart=on-failure`, `RestartSec=60`, `StartLimitIntervalSec=0` | After a failure, it tries again every 60 seconds, with no limit. |
| `WantedBy=multi-user.target` | Until step 10, it also runs at every boot. |
| `TimeoutStartSec=45min` | One attempt can take up to 45 minutes. |
| `RuntimeDirectory=agentbox-firstboot`, `RuntimeDirectoryMode=0700` | Each attempt starts in a fresh, empty, root-only directory, `/run/agentbox-firstboot`. systemd removes it when the attempt ends. |
| `PrivateMounts=yes` | Its mount of the btrfs top level stays private to the unit. |

### When firstboot fails

The health timer ships in the release. Until firstboot installs and starts it, nothing else reports a failing firstboot. The failure shows on the console and in these commands on the box:

```sh
sudo systemctl status agentbox-firstboot
sudo journalctl -u agentbox-firstboot
```

To see the values the box expects, run:

```sh
sudo cat /etc/agentbox-firstboot.env
```

If the release URL does not work, the OS install still completes. Firstboot then retries forever. The `agentbox` binary comes from the release, so it is not on the box, and `agentbox os` commands are not available.

## 6. What install.sh does

`install.sh` must run as root. Nobody has to run it by hand. It has three modes:

| Call | What it does | Who runs it |
|---|---|---|
| `install.sh --from-firstboot` | Installs the release on this box. | firstboot |
| `install.sh --check` | Says whether the box has the Ubuntu packages that the release needs. Changes nothing. | [An update](#8-update-the-release-on-a-box), before its question |
| `install.sh --into ROOT` | Puts the release into `ROOT`, a copy of the running system, for its next boot. | An update, while it builds the new system |

Anything else stops it with:

```
install.sh: usage: install.sh --from-firstboot (agentbox-firstboot runs it), or --check, or --into ROOT (agentbox update runs these)
```

With `--from-firstboot` it works in this order:

1. It picks `bin/linux-<arch>/agentbox` for the box's architecture, as `dpkg --print-architecture` reports it.
2. It runs that binary as `agentbox version`. The output names the release. This also proves that the binary runs on the box.
3. It stages the release in `/var/lib/agentbox/releases/.<ver>.new` and syncs it to disk. Then it renames the directory to `/var/lib/agentbox/releases/<ver>`. So a release directory only ever appears complete.
4. It points the `current` link at the new release. The link switches by rename.
5. It gives the system log at most 2 GiB, and restarts journald.
6. It writes the release's version to two files, and installs the script that [compares them at each boot](#the-release-check-of-each-boot).
7. It copies the units to `/etc/systemd/system/`. systemd reads units before `/var/lib/agentbox` is mounted, so the copies must be on the root file system.
8. It runs `systemctl daemon-reload`. Then it enables every shipped unit that has an `[Install]` section: the services, their sockets and the health timer. Firstboot starts them.
9. It syncs again. A power cut then cannot leave firstboot marked done with empty unit files.

`install.sh` is safe to re-run. The same version with the same content changes nothing. Its package step holds service starts back with its own `/usr/sbin/policy-rc.d`, which it syncs to disk before the step starts. A run that a power cut or a kill stops there leaves that whole file, so the next run removes it and lets `dpkg --configure -a` finish the cut-off package step first. Any other `policy-rc.d` stops the package step. `install.sh` refuses the same version with different content:

```
install.sh: release <ver> is already installed with different content
```

The release directory takes its name from the binary's own version, not from the tarball's file name.

With `--into ROOT` it changes only files below `ROOT`, and adds the release to `releases/`. It installs no package, starts nothing, and leaves the link `current` and the record of whose data the disk has as they are. Units and users of the new release come in. Units that only the older release has go out.

After firstboot, the box has these release files:

```
/etc/agentbox-release
/usr/local/sbin/agentbox-release
/var/lib/agentbox/current -> releases/0.0.1
/var/lib/agentbox/os/data-release
/var/lib/agentbox/releases/0.0.1/bin/agentbox
/var/lib/agentbox/releases/0.0.1/systemd/agentbox-health.service
/var/lib/agentbox/releases/0.0.1/systemd/agentbox-health.timer
/var/lib/agentbox/releases/0.0.1/systemd/agentbox-reconcile.service
/var/lib/agentbox/.firstboot-done
```

The link targets are relative. They still resolve when rescue media mounts the subvolume at another path.

`/var/lib/agentbox` is its own btrfs subvolume, outside the OS generations. Every generation runs the same release, so an OS fallback does not change it. See [Generations and Updates](Generations-and-Updates.md).

### The release check of each boot

In each boot, `agentbox-release.service` runs before every other unit of the release. It compares two files:

| File | The release that it names |
|---|---|
| `/etc/agentbox-release` | The one that this system is for. Each OS generation has its own file. |
| `/var/lib/agentbox/os/data-release` | The one whose data is on the disk. All generations share this file. |

- A release can give its databases a new form, which an older release can't read. So its services start only if both files name the same release.
- If the names differ, or one is missing, no service that opens agentbox's data starts. The firewall still loads, and SSH still works.
- The PC's screen and each login over SSH then say `agentbox did not start.`, the reason, and what to do. The whole log is in `sudo journalctl -b -u agentbox-release`.
- The box checks again about every 50 seconds. Once both files name the same release, everything starts, with no restart of the box.
- The check is a shell script, and each generation has its own copy. So it needs nothing of a release that doesn't start.

The two names differ only during [an update](#8-update-the-release-on-a-box), or after a fault. The script also does the part of an update that runs at boot:

1. The update puts the new release into a new OS generation, which starts once, on trial. In that start the script first copies the data to `/var/lib/agentbox/os/before`.
2. If the trial fails, the older generation starts again. The script puts the copies back before any service starts.
3. If the trial goes well, the box keeps the new release. It deletes the older generations, the older release and the copies, so there is no way back from then on. If a power cut leaves some of the copies, the script deletes those at the next start.

While the new release is on trial, which takes about two minutes, the box takes nothing new. A failed trial would undo it without a word. `agentbox status` and the login banner say so, and a command that would change something is refused:

```text
agentbox 0.0.2 is on trial after the update, and takes nothing new until it is kept: try again in two minutes
```

### Check the installed release

Run these commands on the box:

```sh
readlink /var/lib/agentbox/current
/var/lib/agentbox/current/bin/agentbox version
```

For release `0.0.1`, they print `releases/0.0.1` and `0.0.1`. `agentbox version` prints the same as the second, because `/usr/local/bin/agentbox` is a link to that binary.

## 7. The reconcile unit

`agentbox-reconcile.service` ships in the release. It runs `/var/lib/agentbox/current/bin/agentbox reconcile`.

- Today it does these things, in this order. After a failed change of ntfy or Tailscale, it puts their state back ([Generations and Updates](Generations-and-Updates.md#ntfy-and-tailscale-after-a-fallback)). It turns off SSH agent forwarding ([Security Model](Security-Model.md)). It sets up the btrfs quota groups (the `2/0` reserve, the content-store cap and ntfy's own cap). It gives `git/` to the `agentbox-git` user, and `state/` and `memory/`, the directories of agentboxd's databases, to the `agentbox` user. It rebuilds the agent and app accounts from rootd's `ids` and `apps` tables. It adds the PAM `login` line that skips the message-of-the-day scripts for agent and app users. It writes the login banner's script. It makes `/usr/local/bin/agentbox` a link to `/var/lib/agentbox/current/bin/agentbox`, so `agentbox` is on `PATH`. Any other file of that name stays, with a line in the journal. It gives each systemd-networkd network a drop-in that keeps the NAT64 prefix routers announce (`UsePREF64=yes`), which rootd's address checks read. Last, it writes ntfy's config, ACLs and alert topic, then enables ntfy. Each run gives the same result.
- The unit drop-ins of ntfy and tailscaled come with the first step. With them, each service asks before it starts whether its state is ready.
- Just before the accounts, it writes `/etc/cron.allow`, so [only root can use `crontab`](Architecture.md#accounts).
- Once firstboot is done, a failure in ntfy's setup keeps only ntfy down. Any other failure keeps every agentbox unit but the firewall down.
- Every agentbox unit waits for it, so no quota may stop it. While it runs, the kernel holds root to no quota limit (`quota_override`), and a box whose agents filled the disk still starts.
- It has `Type=oneshot` and `RemainAfterExit=yes`, so it runs once per boot. A second start in the same boot does nothing.
- Firstboot starts it on the first boot. After that, `multi-user.target` starts it at every boot (`WantedBy=multi-user.target`).
- Never order it `After=multi-user.target` or `After=agentbox-firstboot.service`. Firstboot starts it from inside the boot. With either ordering, firstboot waits for that start, and the start waits for firstboot. The boot hangs until systemd stops the firstboot attempt at its 45-minute `TimeoutStartSec`.
- `systemd-analyze verify` does not catch that mistake. The install gate checks the unit's `After=` list and then boots the box for real.

It runs at every boot, so whichever generation boots gets the same setup. Every daemon that opens agentbox's data requires it, directly or through another unit, and starts after it. It needs [the release check](#the-release-check-of-each-boot) itself.

## 8. Update the release on a box

`agentbox update` brings an installed box to a later release, and keeps its data. No published release has this command yet.

You need:

- the later release's `agentbox-<ver>.tgz` and its `.minisig` file, side by side in one folder on the box;
- a signature by the same key as the installed release's. The installer left the public key in `/etc/agentbox-firstboot.env`;
- a time when no task has to run. The box restarts, and that ends each task and session.

On the box, run this, with the release's version in place of `<ver>`:

```sh
sudo agentbox update agentbox-<ver>.tgz
```

1. The release that runs checks the signature. It takes only a later release than itself.
2. The new release's own program checks the box. If something stands in the way, it names all of it and ends, and nothing has changed. If not, it says what will happen, and asks you to type `yes`.
3. It builds the new system beside the one that runs, as [a package change](Generations-and-Updates.md#the-build) does. This takes a few minutes. Then the box restarts by itself.
4. The new release is on trial for about two minutes. In that time [the box takes nothing new](#the-release-check-of-each-boot).
5. If the health check passes, the box keeps the new release. From then on there is no way back. If not, the box restarts once more, within about 15 minutes, with the older release and its data from before. Then it deletes the new system.

From step 3 on, the work goes on without you, also if you press Ctrl-C or the connection breaks. `sudo journalctl -fu update-agentbox` shows it.

To see how it ended, run `agentbox status`. Its part `release` has the version that runs. After an update that failed, its part `os` has this line:

```text
  update: the update to agentbox 0.0.2 failed at 2027-01-02T10:31:07Z, and the release from before runs again, with its data
```

ntfy also gets a message when the box restarts for an update, when it keeps the new release, and when an update has failed. The audit log has `update_kept` or `update_failed`.

An update does not change Ubuntu packages. `agentbox os update` does that, and no agentbox release ([Generations and Updates](Generations-and-Updates.md#update-the-os)).

| The command says | What to do |
|---|---|
| `... has no good signature by the key in /etc/agentbox-firstboot.env: ...` | Copy both files to the box again. A box takes only releases that are signed with the key of its installation. |
| `this box runs agentbox <a>, which is not older than <b>: an update can't go back` | Take a later release. |
| `it can't be told which is newer, ...` | One of the two is a build of your own whose version isn't of the form `1.2.3`. Give the next build a later version of that form. |
| `this box lacks Ubuntu packages that agentbox <ver> needs: ...` | The release's notes say how to get them. |
| `... holds the OS lock ...`, or `busy: an os.apply trial is pending (...)` | Another change of the OS is under way. `agentbox os status` shows it. Wait until it has ended. |
| `it stopped (...), and agentbox <ver> runs on` | The box runs on as before. `sudo journalctl -u update-agentbox.service` says why. |

## Units on the box

| Unit | Comes from | Job |
|---|---|---|
| `agentbox-firstboot.service` | the seed | Installs the release once. |
| `agentbox-boot-deadline.service` | the seed | Reboots the box if the booted generation is still not committed after 900 seconds. See [Generations and Updates](Generations-and-Updates.md). |
| `agentbox-release.service` | the release | [Checks](#the-release-check-of-each-boot) at the start of each boot that the system and the data are for the same release. |
| `agentbox-reconcile.service` | the release | Runs reconcile once per boot: the state of ntfy and Tailscale after a failed change of either, quotas, the owners of `git/`, `state/` and `memory/`, agent and app accounts, the PAM `login` line, networkd's PREF64 drop-ins and ntfy's setup. |
| `agentbox-firewall.service` | the release | Loads the `inet agentbox` nftables table, before the network comes up. Every service that agents and apps use requires it. |
| `agentbox-modprobe.service` | the release | Has the kernel run each `modprobe` in this unit, with a small share of the CPU and a memory limit. See [Architecture](Architecture.md). |
| `agentbox-health.timer` | the release | Starts `agentbox-health.service` 1 minute after the timer starts (at boot, or at firstboot's step 8), then every 50 seconds. |
| `agentbox-health.service` | the release | Runs `agentbox fwcheck --repair`, then `agentbox os health`. See [Generations and Updates](Generations-and-Updates.md). |
| `agentbox-auditd.service`, `agentbox-rootd.service` and their sockets | the release | The audit daemon and the root daemon skeleton. See [Architecture](Architecture.md). |
| `ntfy.service` | the `ntfy` package | `install.sh` installs the package, with its postinst start held back; reconcile configures and enables it. |

## Testing in a VM

`agentbox seed --dev` is for QEMU test VMs only.

- With `--dev`, the seed also accepts a plain-HTTP release URL of the form `http://10.0.2.2:PORT/path`. The port is required.
- The test VM reaches the host's `127.0.0.1:7600+ID` as `10.0.2.2:7600+ID`. `hack/vm.sh` forwards only that port and Tang's.
- Even with `--dev`, the seed refuses every other plain-HTTP address.
- `--dev` changes nothing else in the seed. Firstboot runs the same code and still checks the SHA-256 pin and the signature.

`hack/gate.sh` uses `--dev` like this:

1. It makes throwaway keys in `.vm/keys`.
2. It runs `make release` for two test versions: `0.0.1-gate`, and an older `0.0.0-gate`.
3. It serves the releases with `hack/release-serve` on `127.0.0.1`, port `7600` plus `AGENTBOX_VM_ID` (default 0).
4. It renders a seed with `--dev --release-url http://10.0.2.2:<port>/agentbox-0.0.1-gate.tgz`.

Then the gate checks firstboot against four releases:

| The gate serves | Firstboot must |
|---|---|
| A tampered tarball (its `install.sh` changed) with the real signature | Refuse it. The SHA-256 does not match the pin. |
| The older release, validly signed with the same key | Refuse it. Only the pin catches this one. |
| The right tarball, signed with another key | Refuse it. The signature does not verify. |
| The right tarball and its signature | Install it, start reconcile, finish, and let the boot complete. |

After each refusal, the gate checks that nothing was installed: no `releases/` directory, no `current` link and no reconcile unit. It also checks that `install.sh` switches `current` and the two files that name the release, re-runs cleanly and refuses changed content.

Run the gate on an Apple Silicon Mac that is set up as in [Testing and Gates](Testing-and-Gates.md):

```sh
hack/gate.sh none
```

At the time of writing, this takes about 9-17 minutes. The results go to `.vm/gate-none.txt`.

`hack/release-serve` listens on `127.0.0.1` only. The VM reaches it through a forward. It reaches no other port on the Mac's loopback interface.

## Not built yet

- [An update](#8-update-the-release-on-a-box) can't bring new Ubuntu packages along, and the phone can't start one. The box doesn't look for a later release by itself.
- v0.1.0 can't be updated. It needs a reinstall with a new seed.
- No published release is ready to install yet. The first one is planned for milestone 9, the last one. See [Roadmap](Roadmap.md).

Changes to the OS's packages use a different path, `agentbox os plan` and your signature. See [Generations and Updates](Generations-and-Updates.md).

## Troubleshooting

| You see | Cause | Fix |
|---|---|---|
| `release: stat ~/agentbox-keys/minisign.key: no such file or directory` | Your shell passed `~` to `make` without expanding it. | Write `MINISIGN_KEY="$HOME/agentbox-keys/minisign.key"`. |
| `release: minisign not installed (brew install minisign / apt install minisign)` | minisign is not on your `PATH`. | Install minisign. |
| `release: VERSION="...": need [0-9A-Za-z][0-9A-Za-z._~-]*, at most 64 chars (it names the release dir on the box)` | `VERSION` is missing, or it has a character such as `+`. | Pick a version that follows the rule. |
| `minisign public key: expected the 56-char Ed25519 minisign key starting with RW` | You passed the path of `minisign.pub`, or the whole file. | Pass `"$(sed -n 2p ~/agentbox-keys/minisign.pub)"`. |
| On the box: `release sha256 ... does not match the seed's ...` | The host serves another tarball than the one you pinned. A rebuild from another commit has a new hash, even if only docs changed. | Upload the exact tarball you pinned, or make a new seed with the new hash. |
| On the box: `release signature does not verify with the seed's minisign key` | The `.minisig` file is old, or another key made it. | Upload the `.minisig` file that `make release` wrote next to the tarball. |
| On the box: a `curl:` error in `journalctl -u agentbox-firstboot` | The box cannot download one of the two files. | Check the URL, the certificate, and that both files are uploaded. |

## Where the code lives

| Path | What it holds |
|---|---|
| `Makefile` | The `release` target. |
| `hack/release/main.go` | The tool that builds, packs and signs a release. |
| `install/install.sh` | The installer that firstboot and an update run. |
| `cmd/agentbox/update.go` | `agentbox update`. |
| `systemd/` | The units that ship in the release. |
| `internal/seed/` | The seed generator. `seed.go` checks the release flags. `user-data.tmpl` holds the firstboot script and its unit. |
| `hack/release-serve/main.go` | The plain-HTTP server for VM tests. |

## Releases on GitHub

A release is made in two halves. CI builds it, and the owner signs it. The minisign secret key never goes to GitHub. Official releases are signed with [the release key](#the-release-key), and `hack/sign-release.sh` publishes no signature by another key.

The owner first makes the build user, once on the machine that signs ([The build user](#the-build-user)). Then:

1. Push a tag: `git tag v<ver> && git push origin v<ver>`. Tag a commit that was pushed to `main` or to a `release/` branch: `ci` runs on those pushes, and step 3 needs its run.
2. `.github/workflows/release.yml` runs two jobs.
   - `build` runs the tests and builds `agentbox-<ver>.tgz` and the four CLI archives with `go run ./hack/release -unsigned -repo dbabi/agentbox`. `-repo` writes the tarball's URL on GitHub, its SHA-256 and the release key into the laptop CLI. It records the commit and the Go version in `BUILDINFO` and writes `SHA256SUMS` of the five archives. Its token can only read the repository.
   - `publish` runs none of the repository's code. It takes only those seven files, checks them against the tag and its commit, adds a GitHub build-provenance attestation for each archive, and drafts the release.

   Only `publish` can write to the repository or get the token that signs the attestation. A step can change the environment of the later steps in its job, so the tested code never shares a job with those permissions. `build` can still hand over a tarball that its tests changed. The rebuild in step 3 catches that.
3. The owner runs `hack/sign-release.sh v<ver>` from a clone of `main`. It publishes only if every check below passes, and stops before any upload at the first one that fails:
   - `SHA256SUMS` lists exactly the tarball and the four CLI archives, and the draft's files match it.
   - `gh attestation verify` shows each of them was built by `release.yml` from the tag's commit.
   - The `ci` and `release` workflows both have a successful push run on that commit. Wait for `ci`, including its BIOS gates, to finish before you sign.
   - A rebuild of that commit with the same Go version and the same flags is byte-identical to CI's five archives. The script hashes CI's files before the rebuild starts, and again after it. The rebuild is the only place the tagged code runs, and it runs as the build user (below), not as you.
   - The script then signs each of CI's archives with `minisign`, which asks for the password each time. Each signature must have the key ID of `keys/release-minisign.pub`, verify with that key and carry its trusted comment: `agentbox <ver>`, or `agentbox-cli <ver> <os>/<arch>`. The key comes from the clone you run the script from, not from the tagged commit.

   Then it uploads the five `.minisig` files and publishes the release.
4. The script prints how to make a seed for the release. Its [laptop CLI](#the-laptop-cli) needs no release flags. An `agentbox` built from the same tag needs `--release-url https://github.com/dbabi/agentbox/releases/download/v<ver>/agentbox-<ver>.tgz --release-sha256 <sum>` and the release key. Never use one built from `main`: [The release key](#the-release-key) gives the reason.
5. Run the `release-gate` workflow by hand with `gh workflow run release-gate.yml -R dbabi/agentbox`, or wait for its weekly run. It installs the latest release in the amd64 VM, from that release's own tag, as [Testing and Gates](Testing-and-Gates.md) describes.

`MINISIGN_KEY` defaults to `~/agentbox-keys/minisign.key`. It must be the secret half of `keys/release-minisign.pub`. A draft stays unsigned, and a seed refuses it, until step 3 runs.

### The build user

The rebuild runs code from the tag, so `hack/sign-release.sh` runs it as another user on your machine, through `sudo`. That user is `agentbox-build`, or the one that `AGENTBOX_BUILD_USER` names. Make it once, as a standard user, not an admin:

- On a Mac: `sudo sysadminctl -addUser agentbox-build -password -`. It asks for a password for the new user.
- On Linux: `sudo useradd --system --no-create-home agentbox-build`.

Before the rebuild starts, the script checks three things as that user. It builds nothing if one fails:

- The user can't read your secret key.
- The user can't write any directory on your `PATH`. A fake `minisign` or `gh` there would run with your key. On a Mac, an admin can write `/opt/homebrew/bin`.
- `sudo` runs the user's commands on a terminal of their own, so they can't read what you type. That is `Defaults use_pty`, on by default since `sudo` 1.9.14.

The rebuild gets the clone on its standard input. Of your environment it gets only `PATH`, `GOPROXY` and `GOSUMDB`. It builds in a temp dir of its own, with its own Go caches, and uses `~/sdk/<goversion>` if it can run the `go` there. Otherwise it needs a `go` on your `PATH` that it can run, which downloads that Go version. The build user can still read any file that other users on your machine can, and it can reach the network.

## The release key

Official releases are signed with this minisign key (key ID `6D16B43B32D11140`), also in [`keys/release-minisign.pub`](../../keys/release-minisign.pub):

```
RWRAEdEyO7QWbdF1dnHQ3YdfMIDTWPP1KF4ZoQB22/ICPAqWLI6Z5e1f
```

The laptop CLI of a release puts it into the seed by itself. For another `agentbox`, pass it with `--minisign-pubkey RWRAEdEyO7QWbdF1dnHQ3YdfMIDTWPP1KF4ZoQB22/ICPAqWLI6Z5e1f`. Check a downloaded release by hand with:

```sh
minisign -Vm agentbox-<ver>.tgz -P RWRAEdEyO7QWbdF1dnHQ3YdfMIDTWPP1KF4ZoQB22/ICPAqWLI6Z5e1f
```

Make the seed with the release's [laptop CLI](#the-laptop-cli), or with an `agentbox` built from the release's tag, not from `main`. To build one, run `git checkout v<ver>` in your checkout, then `go build -o bin/agentbox ./cmd/agentbox`. The seed's firstboot starts the units that the release of its own commit ships. A seed from another commit can name a unit that the release lacks, and firstboot then fails and retries forever. For example, a seed from `main` names `agentbox-keys.service`, which v0.1.0 does not ship.

> **Do not install v0.1.0.** Its firewall has no inbound rules, so anything that listens on the box, SSH included, is open to the network. Its first boot also starts none of the services it installs, so they stay off until the box reboots. Wait for a later release, or build your own.

## The laptop CLI

Releases after v0.1.0 also ship the `agentbox` CLI for your laptop. You need it twice:

- `agentbox seed` makes the seed and the stick's image for a new box ([Installing on Real Hardware](Installing-on-Real-Hardware.md#step-7-make-the-seed-and-the-image)). The CLI holds its release's URL and SHA-256 and the release key, so leave out `--release-url`, `--release-sha256` and `--minisign-pubkey`. The archives that your own `make release` writes don't have these: it can't know where you will host the tarball.
- The same archive holds a playbook, with which [your own coding agent](Installing-on-Real-Hardware.md#with-a-coding-agent) takes you through that install, and a page of problems and what to do about them. Your check of the archive's signature covers both.
- `agentbox approve` signs approvals ([Git and GitHub](Git-and-GitHub.md#approve-or-deny)). Use the CLI of your box's release: it signs only operations from the same list of operations as the box.

On a Mac with Apple Silicon, for release `v<ver>`, download it with curl into an empty directory, check it, and unpack it:

```sh
curl -fsSLO https://github.com/dbabi/agentbox/releases/download/v<ver>/agentbox-cli-<ver>-darwin-arm64.tar.gz
curl -fsSLO https://github.com/dbabi/agentbox/releases/download/v<ver>/agentbox-cli-<ver>-darwin-arm64.tar.gz.minisig
minisign -Vm agentbox-cli-<ver>-darwin-arm64.tar.gz -P RWRAEdEyO7QWbdF1dnHQ3YdfMIDTWPP1KF4ZoQB22/ICPAqWLI6Z5e1f
tar -xzf agentbox-cli-<ver>-darwin-arm64.tar.gz agentbox
./agentbox version
```

minisign must print `Trusted comment: agentbox-cli <ver> darwin/arm64`. Don't run the CLI if it doesn't: this check also covers the release that your seed will name. For an Intel Mac, use `darwin-amd64`, and on Linux `linux-arm64` or `linux-amd64`.

The macOS binary is not notarized by Apple. macOS lets a binary that curl downloaded run, but it blocks one that a browser downloaded, so use curl.
