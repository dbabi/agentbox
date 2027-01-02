# Architecture

> **Early alpha. Not for production use.** No AI agent has done real work on agentbox yet: a task reaches a model only through the keys broker, which has never run with a real API key. Milestones 1 to 4 of 9 are built: the installer, the OS layer, the first host services (the firewall, the audit daemon and the root daemon), the operation registry and the request checks, agent accounts, task containers and interactive sessions. Milestone 5's brokers are built and tested against stand-ins; the runs with real credentials are pending. Milestone 6, Cedar policy and signed approvals, is built and tested against stand-ins for Tailscale and the phone. Its runs with a real tailnet, phones and a hardware security key are pending. Milestone 7, apps and OS updates by agents, is built and tested against stand-ins too. Its runs with an app on a real tailnet and on a real PC are pending. Milestone 8, the agent bus and shared memory, is built and tested in VMs. So are two parts of milestone 9: the benchmark, with a script as the agent, and the export and import of the agents' work. A benchmark run with real models, an external review and the first signed release are open. What this page marks as designed or planned is not built yet.

This page explains the target design of agentbox for newcomers.
The full design is in [`docs/design/`](../design/).

Two words mark the state of each part:

- **Built:** the code is on `main`, and its test gates have passed in QEMU VMs ([Testing and Gates](Testing-and-Gates.md) says where and when). No real hardware has run it yet.
- **Designed:** the design in `docs/design/` describes it, but there is no code yet.

Milestone numbers refer to the ordered list on the [Roadmap](Roadmap.md). The plan can change.
[Testing and Gates](Testing-and-Gates.md) says what each test gate proves.

## At a glance

| Part | Status | Milestone |
|---|---|---|
| Unattended install, disk encryption, recovery key | Built | 1 |
| btrfs A/B OS generations: offline builds, a one-time trial boot, a commit only once healthy, unattended fallback | Built | 1 |
| Signed release pipeline and firstboot install | Built | 1 |
| The image for the install stick, QEMU test harness, power-cut tests | Built | 1 |
| Firewall, disk quotas, audit daemon, root daemon and its resolver, ntfy | Built | 2 |
| Operation registry, the agentboxd request gate, denial codes, the socket layout as code | Built | 3 |
| Agent accounts, task containers, interactive sessions | Built | 4 |
| Brokers: proxy and its Go module cache, keys, git | Built (not yet run with a real API key or GitHub token) | 5 |
| Cedar policy, rootd floor, signed approvals | Built (not yet run on a real tailnet, phone or hardware key) | 6 |
| Apps, file writes, workspace ops, OS ops for agents, nightly updates, decide | Built, except [decide](#decide)'s other uses: the content store, app deploys, app pods with no network, apps on the tailnet, an app's logs, rollback and removal, file writes, workspace snapshots and restores, signed OS changes and rollbacks, nightly updates, the local models and decide's risk check | 7 |
| Agent bus and shared memory, and clearing taint | Built. A board for open work, leases, and an agent's list of its own operations are planned | 8 |
| Projects and files that you bring in and get back, and the export and import of the agents' work | Built | 9 |
| Benchmark, external threat-model review, the first signed release | Built in part: the benchmark, with a script as the agent. The review and the release are planned | 9 |

## The big picture

agentbox aims to be a headless OS that is a home for AI coding agents.
It is built on stock Ubuntu Server 26.04.
In the design, an agent has full freedom inside a disposable task container.
The container has no network and holds no credentials.
Anything that touches the host, secrets, the network, other agents or shared memory goes through a typed operation.
Policy checks each operation, and an audit log records it.
Risky operations wait for a human to sign them.

```
 laptop: agentbox CLI, your SSH signing key       phone: passkey
                 |                                       |
                 | SSH                                   | ntfy link, tailnet HTTPS
                 v                                       v
+----------------------------------- the box -----------------------------------+
|  agentbox-rootd      root. The only executor: pending ops, tasks, generations |
|  agentboxd           task gate, Cedar policy, agent bus, memory, decide       |
|  agentbox-auditd     hash-chained audit log and taint ledger                  |
|  agentbox-approvald  phone approval page. Holds no keys                       |
|  brokers             proxy (no secrets), keys (LLM keys), git (GitHub token)  |
|                                                                               |
|  +--- task container, one per task ---+                                       |
|  |  agent CLI, no network             |--> its own Unix sockets:              |
|  |  fresh HOME, workspace mounted     |    gate, proxy, keys, git             |
|  +------------------------------------+                                       |
+-------------------------------------------------------------------------------+
|  OS layer (Built): Ubuntu Server 26.04, encrypted disk, btrfs A/B generations |
+-------------------------------------------------------------------------------+
```

The design has two layers:

1. **The OS layer (Built).** It installs Ubuntu, encrypts the disk and keeps the OS in btrfs A/B generations.
2. **The agent runtime (Mostly built).** It runs each task in its own container. A few small services decide what the task may do outside that container.

Every part in the diagram is built. [The services](#the-services) names the milestone of each one.
Of [decide](#decide), only its risk check is built.

## Principles

These eight rules shape the whole design.

1. **Models propose, code decides.**
   No model output grants a permission.
   A model can only add friction, such as an extra approval.
   *Built in part: Cedar policies and rootd's floor decide every request (milestone 6). decide, the helper on a local model, can only turn a run into an ask (milestone 7).*
2. **Agents never change the running OS.**
   OS changes are installed offline into a copy of the OS, called a generation.
   The box boots the new generation once, and keeps it only if a health check passes.
   *Built for package changes, by the admin (milestone 1) and by agents (milestone 7), and for unit changes, rollbacks and nightly updates (milestone 7).*
3. **No network for agents or apps.**
   Task containers have no network at all.
   Traffic leaves only through the task's own Unix sockets, to the brokers.
   Brokers may connect only to addresses that rootd resolved for allowlisted names.
   *Built: the firewall and rootd's resolver (milestone 2), task containers with no network (milestone 4), the proxy, the keys broker and the git service (milestone 5), and app pods with no network (milestone 7).*
4. **The executor owns the floor.**
   `agentbox-rootd` stores every pending operation, bound to its exact inputs, such as commit IDs and package hashes.
   When an operation needs approval, rootd runs only the stored copy that a human signed.
   It checks the state again before it runs.
   *Built (milestone 6) for GitHub writes, merges, egress grants, approver keys, passkeys, standing push policies and workspace restores, (milestone 7) for apps, file writes and changes to the OS or to an agent's own image, and (milestone 8) for the clear of a taint and the release of a note.*
5. **No credentialed writes outside the registry.**
   Tasks hold no credentials.
   Every write that needs one, such as a git push or a pull request, is a registry operation that a broker carries out.
   *Built for GitHub (milestones 5 and 6): `repo.push`, `gh.pr.create` and the `gh.*` comments are registry operations that the git service runs once an approver signs them on the laptop.*
6. **Tasks are disposable.**
   Each task gets its own container, home directory and sockets.
   Nothing the task writes outside its workspace survives the task.
   *Built (milestone 4).*
7. **Taint is sticky.**
   Content from an untrusted source marks, or taints, the task that reads it.
   The mark spreads to what the task touches.
   Only a human can clear it.
   *Built: auditd's taint ledger, where only rootd's admin path clears a subject (milestone 2), taint that spreads from a task to its workspace and the next task (milestone 4), the taint the proxy, the keys broker and the git service set (milestone 5), and the taint of what agents send each other and of their notes (milestone 8).*
8. **Honest guarantees.**
   The design states what each operation's rollback covers.
   It states the limits of disk encryption and of phone approvals.
   *Built in part: `agentbox seed` prints a warning for the weaker `tpm2` and `none` modes.*

## The OS layer

**Status:** Built, except where a line says Designed.

At the time of writing, it has run in QEMU VMs on arm64 and amd64 UEFI with Secure Boot on, and on amd64 legacy BIOS.
OS changes through rootd have passed their gates on amd64 UEFI with Secure Boot on.
On arm64 UEFI, the gates passed with milestone 1's `os apply`, which built the generation itself.
Power cuts while a generation is built were tested in `tpm2` mode only. In `none` mode, the tests cut the power only after the build. In `tpm2+tang` mode, no test cuts the power.
Real hardware has not run yet.

### Install

- `agentbox seed` validates every input, then writes an autoinstall seed.
  The stock Ubuntu Server installer reads it and installs unattended once `autoinstall` is on its kernel command line.
- The seed can name the target disk by its exact udev `ID_SERIAL`.
  Then the install stops before any disk write unless exactly one disk matches.
- Without one, the installer lists the machine's internal disks on its screen, and a person types the end of one serial number.
  The seed then holds one install for each kind of machine: UEFI or BIOS, and with `--encryption auto` also with a TPM 2.0 or without.
  The installer takes the one that fits, with the chosen disk in it.
- It also stops before any disk write when the Ubuntu archive does not answer (not yet tested in a VM), or when an encrypted mode finds no TPM 2.0 (not yet tested in a VM).
- Disk encryption has three modes: `tpm2+tang` (the default), `tpm2` and `none`.
  The encrypted modes use LUKS2, unlocked by clevis in the initramfs.
- The LUKS key is 48 random digits.
  The installer encrypts it to your offline RSA-4096 recovery key and writes the result to `/bootpart/agentbox/recovery.bin`.
- `agentbox seed --usb` makes one image for one USB stick. It copies Ubuntu's pinned installer, puts the seed in it, and adds `autoinstall` to the installer's kernel command line.
  With a disk serial in the seed, the install needs no keyboard input.
  With the plain stock ISO, you add `autoinstall` at its GRUB menu.

More: [Encryption and Recovery](Encryption-and-Recovery.md) and [Installing on Real Hardware](Installing-on-Real-Hardware.md).

### Storage

| Partition | UEFI | BIOS |
|---|---|---|
| 1 | 1 GiB ESP at `/boot/efi` | 1 MiB `bios_grub` |
| 2 | 4 GiB ext4 at `/bootpart`, not encrypted | same |
| 3 | btrfs on the rest of the disk, inside LUKS2 in the encrypted modes | same |

- The btrfs subvolume `@gen-N` is the OS root (`/`, `/etc`, `/usr`) of generation N.
- These subvolumes stay the same across generations: `@home`, `@var_log`, `@var_lib_agentbox`, `@var_lib_agentbox_data`, `@var_lib_tailscale`, `@var_lib_ntfy`, `@srv` and `@snapshots`.
  Persistent data is outside the generations, so it survives a fallback.
  The one exception is the state of ntfy and Tailscale: a failed change of either package gets it back as it was before the trial.
- Each generation keeps its kernels and initrds in `/bootpart/agentbox/gens/gen-N/`, bind-mounted at `/boot`.
- *Built (milestone 2):* btrfs quotas. One parent quota group, `2/0`, caps every store that agents and apps can fill. Its limit leaves max(10%, 4 GiB) of the file system free, and it moves with the space the OS, agentbox's control state and the generations use. Those stay outside `2/0`, so they always keep the reserve. agentboxd's databases stay outside it too, with a limit of 1 GiB each *(milestone 8)*, so agents that fill the disk can't stop agentboxd. The content store (`cas`) has its own cap, `cas.max_bytes` in `budgets.toml`, 10% of the pool by default. Per-agent quota groups come with agent accounts (milestone 4).

### Generations

- A package change is one operation, whoever starts it.
  An agent asks for it with `os.pkg.install` or `os.pkg.remove`, and a human on the box with `agentbox os plan`.
  rootd works it out against a copy of the running generation's package state, from package lists whose signatures it checked.
  It refuses a change that touches a package the box needs to run or to guard itself.
- You sign the change on your laptop with `agentbox approve`. Until then nothing is downloaded or built.
  rootd then builds a new generation from exactly what you signed:
  1. It downloads each `.deb` and checks it against its hash.
  2. It snapshots the committed generation into a new subvolume, `@gen-M`.
  3. It installs the `.deb` files offline, in `systemd-nspawn` with a private user range and no network.
  4. It checks that every new initrd has the drivers and tools to unlock and mount the root.
  5. It sets GRUB to boot the new generation once, then reboots.
- After the reboot, `agentbox-health.timer` runs `agentbox os health` every 50 seconds.
  Health only checks the box. When the trial is healthy, it tells rootd, and rootd starts the unit that commits it.
  Anything else falls back to the last committed generation, with no console input.
- Fallback has several paths:
  - GRUB's fallback entry, for a trial that fails inside GRUB;
  - a one-shot boot entry, so the boot after a failed trial is the committed generation;
  - reboots from kernel panics and emergency shells;
  - a commit deadline, 900 s by default;
  - a 60 s watchdog.
- A trial is healthy only when all of these hold:
  - systemd reports `running`, `/boot` is the trial's own boot dir, and the booted kernel's modules exist;
  - every unit of the release is loaded, the enabled ones run, and so does ntfy;
  - the firewall is as rootd recorded it, and this boot needed no repair of it;
  - the disk has its reserve free (`disk.reserve_bytes`, 2 GiB by default);
  - the trial has each of these that the generation before it had: a default route, an answer from DNS, a running Tailscale;
  - the commit deadline runs;
  - rootd's check of the Tailscale serve config answers and is not `bad` ([Phone](Phone.md));
  - nothing holds ntfy or Tailscale down (next item).
- *Built (milestone 7):* a change that has `ntfy` or `tailscale` can alter their state so that the old version can't read it.
  So rootd stops both before the reboot and saves their state. After a fallback, reconcile puts it back before either starts.
  A service whose state can't be saved or put back stays down alone ([Generations and Updates](Generations-and-Updates.md#ntfy-and-tailscale-after-a-fallback)).
- Before those checks, `agentbox-health.service` runs `fwcheck --repair`, which restores an altered firewall table.
- The box keeps the committed generation, the one it replaced and one more, plus any generation that is booted or pending.
- Only one OS change runs at a time.
  A row in `rootd.db` is the OS lock, from the last check before the build to the end of the trial, across the reboot.
  The trial's own records and the package lists are in `/var/lib/agentbox/os/`. A change's `.deb` files are in the content store.
- rootd starts every unit that writes to `/bootpart`, GRUB's files included: its own sandbox can't write there.
  After a fallback, or when `grubenv` was emptied, it starts one that puts the boot files right.
- *Built (milestone 7):* `agentbox os update` upgrades every package, the ones that no other change may touch included.
  With a policy that you signed, the box does it by itself at night, between 03:00 and 06:00 ([Generations and Updates](Generations-and-Updates.md#update-the-os)).
- *Built (milestone 7):* shim and GRUB are on the EFI system partition, or in a BIOS disk's boot area, which all generations share.
  A commit writes a new version of either only for a change that you signed.
  On UEFI, the old one stays until the new one has started the box ([Generations and Updates](Generations-and-Updates.md#the-boot-loader)).

On the box, as its admin:

```sh
/var/lib/agentbox/current/bin/agentbox os plan --install <package>
```

On the laptop, with the id that `os plan` printed. The box builds the change and reboots:

```sh
agentbox approve --box <box> --key ~/.ssh/id_ed25519 pnd_<id>
```

On the box, about a minute after it is up again:

```sh
/var/lib/agentbox/current/bin/agentbox os status
```

Use `os plan` instead of `apt`.
Changes made to the running generation after a build's snapshot are lost when the new generation commits.
Installing, upgrading or removing a package with `apt` after `os plan` makes rootd refuse the change with `STALE`.

More: [Generations and Updates](Generations-and-Updates.md).

### Release and firstboot

- `make release` builds one tarball with `agentbox` for linux/amd64 and linux/arm64, plus a minisign signature.
  Two builds of the same commit with the same Go version give the same tarball.
  A CI build on Linux and a rebuild on a Mac did so.
- The seed pins the release URL, the tarball's SHA-256 and the minisign public key.
- At first boot, `agentbox-firstboot.service` downloads the release.
  It checks the pinned SHA-256 first, then the signature.
  It installs nothing unless both checks pass.
- It installs the release into `/var/lib/agentbox/releases/<ver>/` and points the `current` link at it.
- There is no supported way to update the agentbox release on an installed box.
  A new release means a reinstall. [An export](Encryption-and-Recovery.md#export-the-agents-work) carries the agents' work over.
  A release-update operation is out of scope for v1.

More: [Release Pipeline](Release-Pipeline.md).

### Units on the box today

| Unit | Comes from | Job |
|---|---|---|
| `agentbox-firstboot.service` | the seed | Installs the signed release once. Retries every 60 s until it succeeds. |
| `agentbox-screen.service` | the seed | At the end of each start, shows on the PC's screen how to log in: the `ssh` command with the box's address, and its SSH key. |
| `agentbox-boot-deadline.service` | the seed | Reboots an uncommitted generation after 900 s. |
| `agentbox-release.service` | the release | Runs in each boot before every other unit of the release. Checks that the system and the data on the disk are for the same release. If not, no service that opens agentbox's data starts, and the PC's screen and each SSH login say why. The firewall still loads. See [Release Pipeline](Release-Pipeline.md#the-release-check-of-each-boot). |
| `agentbox-reconcile.service` | the release | First, after a failed change of ntfy or Tailscale, puts their state back. Then re-applies agentbox's control state to the booted generation: the quota groups, the owners of the git service's repos and of agentboxd's databases, the agent and app accounts, ntfy's config, ACLs, alert topic and unit drop-in, tailscaled's unit drop-in, and a systemd-networkd drop-in for every network config that records the NAT64 prefixes routers announce. If only ntfy can't be set up, ntfy stays down and the rest starts. |
| `agentbox-accounts.service` | the release | Writes the agent and app accounts from rootd's `ids` and `apps` tables into `/etc`: users, groups, sub-id lines and the systemd drop-ins. |
| `agentbox-firewall.service` | the release | Loads the `inet agentbox` nftables table before the network comes up. Every service that agents and apps use `Requires=` it, directly or through another unit. It needs nothing from reconcile, so a failed reconcile keeps the agents down but not the firewall. |
| `agentbox-modprobe.service` | the release | Holds each `modprobe` that the kernel starts itself. All of them together have a tenth of the CPU weight that all agents or all services have, and at most 256 MB of memory. |
| `agentbox-health.service`, `agentbox-health.timer` | the release | Every 50 s: `agentbox fwcheck --repair`, then `agentbox os health`. |
| `agentbox-maint.service`, `agentbox-maint.timer` | the release | At 03:00 each night: fetches Ubuntu's package lists and checks how old the kernel is. With [nightly updates](Generations-and-Updates.md#at-night) on, it also starts an update. |
| `agentbox-auditd.service` and its sockets | the release | The audit daemon. Socket-activated: one socket per producer (agentboxd, rootd, proxy, keys, git). |
| `agentbox-rootd.service` and its sockets | the release | The root daemon: agent accounts, task start and stop, attach sessions, pending operations and approvals, the resolver sockets for the three brokers, the admin socket, the approve socket approvald calls, and the seal socket auditd calls. It starts after auditd and stops before it. At a stop it finishes the requests in flight, for up to 60 s, so their audit records still reach auditd. |
| `agentboxd.service` and its socket | the release | The task gate: one socket per task, with no network. It keeps each task's prompt and answer in `/var/lib/agentbox/state/state.db`, for 7 days after the task's end. |
| `agentbox-proxy.service` and its socket | the release | The egress proxy, as `agentbox-proxy`: one socket per task, and one per running app that may reach a host. The first task or app starts it. |
| `agentbox-ingress@.service` and its socket | the release | One per app: the way in to the app. PID 1 listens on the app's port on `127.0.0.1`, and the firewall lets only root and the box's admins connect. |
| `agentbox-keys.service` and its socket | the release | The LLM keys broker, as `agentbox-keys`: one socket per task. It starts at boot, and `agentbox secret set` restarts it. |
| `agentbox-git.service` and its socket | the release | The git service, as `agentbox-git`: the agents' local repos, one socket per task, and the GitHub writes an approver signed. Its socket starts it at the first task or `remote set`, and `agentbox secret set --name github-token` restarts it. |
| `agentbox-model-fetch.service`, `agentbox-model-fetch.timer` | the release | Fetches the pinned local model, 676 MB, as `agentbox-model`. It can reach only public addresses, and keeps the file only if its size and SHA-256 match the pin. A root step then copies it to `/var/lib/agentbox/models`, read-only. The timer runs it 15 min after boot, then every 15 min until the model is in place. |
| `agentbox-llm@task.service`, `agentbox-llm@decide.service` | the release | llama-server from the Ubuntu `llama.cpp-tools` package, on the CPU, as `agentbox-llm` and `agentbox-llm-decide`. Each runs in its own network namespace with only loopback, and of agentbox's files sees only the model and the agentbox binary. Neither starts until the model is in place. The decide instance starts at boot. Between two requests it keeps the fixed start of decide's prompt, and nothing else. The task instance keeps nothing. `install.sh` masks the package's own `llama-server.service`. |
| `agentbox-llm-proxy@task.socket`, `agentbox-llm-proxy@decide.socket` and their services | the release | PID 1 listens on `/run/agentbox-llm/llama.sock`, which only the keys broker can open, and `/run/agentbox-llm-decide/llama.sock`, which only agentboxd can open. A connection starts `systemd-socket-proxyd` inside the instance's network namespace, after the instance is up. |
| `ntfy.service` | the Ubuntu `ntfy` package | Notifications, as `_ntfy`, on a Unix socket only. `install.sh` installs the package; reconcile configures and enables it. It starts after rootd, once rootd has filled the firewall sets that ntfy's `fwcheck` compares. A `systemctl restart` of rootd, or a firewall repair, restarts it too. It has no systemd start limit, so many rootd restarts in a row can't leave it failed. It runs in a file-system sandbox. It can write only its own state, which has a 256 MiB limit, and its socket directory. Its `/tmp` and `/var/tmp` are private, in memory. `fwcheck` fails if the unit loses the sandbox. Alerts go to a topic with 26 random characters, which reconcile makes once per box. For phone push, `ntfy.sh` publishes a hash of the topic, so a guessable topic would let anyone see when alerts arrive. ntfy's own log lines that name the topic never reach the journal; one of them is its warning when a push to `ntfy.sh` fails. |
| `agentbox-approvald.socket`, `agentbox-approvald.service` | the release | The phone's approval page, as `agentbox-approve`, with no network: PID 1 listens on `127.0.0.1:43100` once the firewall is up, and the firewall lets only root connect. The first connection starts approvald, which relays three calls to rootd. [Phone](Phone.md) |
| `agentbox-ntfy-front.socket`, `agentbox-ntfy-front.service` | the release | The ntfy front, for the phone: PID 1 listens on `127.0.0.1:43200` once the firewall is up, and the firewall lets only root connect. Each connection starts a relay to ntfy's Unix socket, as a throwaway user with no network of its own. `tailscale serve` sends the box's port 8443 there after `agentbox phone setup`. [Phone](Phone.md) |
| `agentbox-agent-stub.service` | the release | A stand-in for an agent unit, for the gates. Not enabled. |

Each release unit that runs as a non-root user gets its own `/tmp` and `/var/tmp` in memory, counted against that unit's memory.
They are not on the disk, where they would sit outside every quota.

### OS operations for agents

- **Package changes** (*built, milestone 7*). An agent may request `os.pkg.install` and `os.pkg.remove`. Each one needs a signature on the laptop, as an admin's `agentbox os plan` does. rootd then builds the change as a new generation, reboots into it once, and records how the trial ended ([Generations and Updates](Generations-and-Updates.md#changes-that-an-agent-asks-for)).
- **Unit changes and rollbacks** (*built, milestone 7*). An agent may also request `os.unit.enable` and `os.unit.disable`, which change one systemd unit in a new generation, and `os.rollback`, which boots an older one. They need the same signature, and take the same trial ([units](Generations-and-Updates.md#enable-or-disable-a-unit), [rollbacks](Generations-and-Updates.md#roll-back-to-an-older-generation)).
- **A protected floor** (*built, milestone 7*). `os.pkg` operations can't touch protected packages, even when signed or started by root. These include the kernel, systemd, GRUB, shim, cryptsetup, clevis, nftables, podman, openssh-server and sudo. `os.unit` operations can't touch protected units, such as `nftables.service`, `ssh.service` and agentbox's own. rootd refuses such a request before a human sees it. Only `os.update` upgrades protected packages, and no agent can request it.
- **A limit on the kernel's age** (*built, milestone 7*). All tasks share one kernel. The box alerts you once it is 7 days behind Ubuntu's newest signed one, and past 14 days it starts no new task. Each release also names the oldest kernel its agents may run on. After a boot into an older one, such as a fallback, the agents stay stopped ([An old kernel](Generations-and-Updates.md#an-old-kernel)).

## The services

**Status:** Mostly built. `agentbox-auditd` and the packaged ntfy are built (milestone 2), `agentbox-proxy`, `agentbox-keys` and `agentbox-git` (milestone 5), and `agentbox-approvald` (milestone 6). So are most of `agentbox-rootd` and `agentboxd` (milestones 2-9). The table says which parts. So are the two local-model instances (milestone 7). You install tailscaled yourself. [Units on the box today](#units-on-the-box-today) lists what runs today.

In the design, rootd, agentboxd, auditd, approvald and the three brokers are all subcommands of the one `agentbox` binary.
The local-model units run llama-server, and ntfy and tailscaled come from their own packages.
Each service runs as its own Linux user, with only the access it needs.

| Service | Runs as | Job | Status |
|---|---|---|---|
| `agentbox-rootd` | root | The only executor. Stores pending operations, starts tasks, creates accounts, builds OS generations and fills the firewall's address sets. | Built: the resolver, the brokers' firewall sets, `egress` allowlist edits and audit sealing (milestone 2); agent accounts, task start and stop, and attach sessions (milestone 4); the brokers' encrypted credentials, the agents' daily LLM shares and the pending operations for the git service's writes (milestone 5); the floor, pending operations bound to their inputs and signed approvals (milestone 6); apps, file writes, workspace snapshots, and changes to the OS, each built and tried as a generation (milestone 7); the review and the clear of a taint (milestone 8); exports of the agents' work (milestone 9). |
| `agentboxd` | `agentbox` | The front door for agents: the task gate, Cedar policy, the agent bus, memory and decide. Has no network. | Task gate built (milestone 3): one socket per task, argument and caller checks, typed denials. Cedar policy built (milestone 6). decide's risk check built (milestone 7). The agent bus and shared memory built (milestone 8): the store of prompts and answers, the tasks that one agent sends to another, the messages about them, and the agents' notes with your decisions about them. |
| `agentbox-auditd` | `agentbox-audit` | Writes the hash-chained audit log and the taint ledger. Has no network. | Built (milestones 2 and 3), including the per-field audit classes. |
| `agentbox-proxy` | `agentbox-proxy` | Tunnels tasks' and apps' traffic to allowlisted hosts, and keeps each agent's read-only Go module cache. Holds no secrets. | Built (milestone 5; apps, milestone 7) |
| `agentbox-keys` | `agentbox-keys` | Holds the LLM API keys and budgets. Checks every model request, then adds the key. | Built (milestone 5). The local model behind it is built (milestone 7). |
| `agentbox-git` | `agentbox-git` | Hosts local git repos. Holds the GitHub token and runs the remote writes a human approved. | Built (milestone 5): local repos, the push hook, the remotes registry, `repo.push`, `gh.*` writes and `repo.merge`, taint and the canary. Each write waits for an approver's signature from the laptop (milestone 6). It also takes in a project from your own clone (milestone 9). [Git and GitHub](Git-and-GitHub.md) |
| `agentbox-approvald` | `agentbox-approve` | Serves the phone approval page. Holds no keys. Has no network: it gets its one listener, `127.0.0.1:43100`, from systemd. | Built (milestone 6): the page and its relay of three calls to rootd, tested in headless Chrome, not yet on a phone. [Phone](Phone.md) |
| `agentbox-llm@task`, `agentbox-llm@decide` | `agentbox-llm`, `agentbox-llm-decide` | Local models (llama-server) for tasks and for decide. Have no network. | Built (milestone 7): both instances, on the CPU only, with one pinned model the box fetches. decide, in `agentboxd`, calls the second instance. |
| ntfy, tailscaled | `_ntfy`, root | Phone notifications. Tailnet access to the approval page. | ntfy: built (milestone 2). tailscaled: you install it; rootd writes and checks its serve config (milestone 6). [Phone](Phone.md) |

- rootd is the only agentbox daemon that runs as root. The process of `agentbox-modprobe.service` is a `sleep`, which only keeps the unit's cgroup.
  For OS builds, rootd starts short-lived helper units: `osbuild-fetch@` downloads packages, `osbuild-apply@` installs them in nspawn, and `osbuild-image@` builds [the task image](#the-task-image) and [an agent's own](#adding-packages-to-an-agents-image), with no network.
  For app bases, `osbuild-pull@` fetches an image by its pinned digest, as the unprivileged user `agentbox-pull`, and rootd checks every byte before it keeps the image.
- `osbuild-apply@` also saves the state of ntfy and Tailscale before a trial that changes either, sets up the trial's one-time boot, takes it back if the reboot never comes, commits a healthy trial, and puts the boot files right after a fallback. The commit of a signed change also writes [the boot loader](Generations-and-Updates.md#the-boot-loader).
  rootd's own sandbox can't write to `/bootpart`, so it starts such a unit for every write there. The `agentbox os` commands only ask rootd.
- `update-agentbox.service` runs only during [an update of agentbox](Release-Pipeline.md#8-update-the-release-on-a-box). The command starts it, not rootd. It builds the new system, sets up its one-time boot and restarts the box.
- agentboxd parses untrusted input from agents, so it runs unprivileged and with no network.
  An attacker who takes it over can drive tasks that are not tainted.
  They still can't run any operation that needs a signature.
- Services talk to each other over Unix sockets, each with an explicit owner, group and mode.
  Every Unix-socket server checks the caller's uid with `SO_PEERCRED`.
  Between services, the only TCP listeners are loopback ports for the phone page, ntfy and apps.
  The firewall lets only listed (uid, port) pairs reach them.
  No server accepts file descriptors from a client.
- Humans reach rootd's admin socket over SSH.
  Members of the `agentbox-admin` group may run admin operations.
  The admin account is root-equivalent anyway: the installer adds it to `sudo`.

## Task containers

**Status:** Built (milestone 4), except where a bullet says otherwise. The proxy behind the egress forwarder, the keys broker behind the LLM forwarder and the git service behind the git forwarder are built (milestone 5).

### Accounts

- `agentbox agent add --name <name>` makes a Linux user `ag-<name>` with uid `70000+N`.
  Each app gets a Linux user `app-<M>` with uid `71000+M`, named by its number alone, so no app name is in the user list (milestone 7). An app's first deploy makes it.
- rootd allocates N from its `ids` table and never reuses it, so a removed agent's uid and sub-id range never come back.
- Each agent gets its own 65536-wide sub-uid range, its own disk quota (a btrfs qgroup) and its own CPU, memory and IO limits.
- The agents share 75% of the box's RAM in equal parts, with no swap. With two agents, each can hold 37.5%.
  While any app exists, the agents share 60% and the apps 15%.
  A task that goes past its agent's part is killed whole, which frees its tmpfs, and other agents' tasks run on.
  Adding an agent shrinks every agent's part at once, so a task already past its new part is killed.
  `agentbox os health` alerts when the box itself runs short of memory.
- Its workspace, its podman storage and its session-home are subvolumes inside that quota.
- Only root can use `crontab` (milestone 7). cron runs each job in its own service, outside the limits of the agent or the app whose job it is.
  For a job of your own, run `sudo crontab -e`, or add a file to `/etc/cron.d`, where each job names the user it runs as.
  `sudo crontab -u <user>` is refused too. A crontab that your own user already has still runs: move its jobs to one of those two places, then delete `/var/spool/cron/crontabs/<user>`.
  agentbox writes `/etc/cron.allow` at every boot, and `/etc/at.allow` in case you install `at`. A change you make to either is lost at the next boot.
- If btrfs marks the quota counts inconsistent, for example after a snapshot delete or a generation prune, rootd freezes every running agent and app, the proxy and the git service.
  It refuses new tasks, attaches, task writes, approvals and `agentbox remote set` with `BUSY`.
  It also refuses `agentbox cache purge`, `agentbox agent remove` and an `agentbox agent add` of a removed agent's name, since each needs the frozen proxy or git service.
  Run them again once `agentbox quota check` reports `"fenced":false`.
  A task stop does not wait for the frozen services.
  No agent or app starts meanwhile. A restart of rootd or of the firewall stops the frozen ones, and rootd starts them again after the repair.
  It rescans the quotas, and thaws them only once the counts are consistent again and a test write of 1 MiB is counted. `agentbox quota check` runs this check at once.
  Every 5 minutes rootd also makes that test write, and fences the same way if btrfs did not count it.
- rootd reads the workspace before a task, an attach or a restore, and holds at most 64 MiB of its file names and links.
  That is about 230,000 files with the longest names in one folder, or a million with short names.
  A workspace with more, or with folders more than 256 levels deep, is refused: no task, attach or restore starts there.
  Other agents run on. Only `agentbox egress allow` without `--agent`, which scans every workspace, is refused too.
  The refusal names the folder and prints the command that deletes it, `sudo -u ag-<name> rm -rf -- '<path>'`.
  That deletes the folder for good, so look at what it holds first.
  Run it in a shell on the box. It works while the agent's tasks are blocked, too.
  A few million files, or many large ones, can also take the credential scan before a task longer than its 45 seconds.
  Then the agent's tasks are refused, and the refusal says how to find what takes the most.
- `agentbox agent remove` deletes the account and moves its data to an archive. It refuses while the workspace holds a nested subvolume.
  The agent's tasks end, and so does the work that they sent to other agents.
  The agent's copy of the task image is no data of its own: it goes, and frees its 2.3 GB.
  An image that you [added packages to](#adding-packages-to-an-agents-image) goes too.
  The archive also gets the agent's own allowlist and its private module paths (`agentbox goprivate set`), and the git service moves the agent's repos aside.
  The agent's remotes and open asks go, so a new agent with the same name starts with none of them.
  The new agent also starts with none of the old agent's model spend for the day or GitHub reads for the hour.
  The old agent's asks and quotes of the last 24 hours don't count for it either.
  The old agent's spend still counts toward the box's daily cap.
- The removal can end with an error though the account is gone: a task of the agent didn't stop, the git service couldn't move the repos, or the agent's [facts](#shared-memory) and [messages](#messages-between-agents) couldn't be deleted.
  The box then keeps trying on its own: first after a minute, then less and less often.
  Until it works, `agentbox status` has a `cleanup` part. It names the agent and says what isn't confirmed yet: the move of its repos, the deletion of its facts and messages, or both.
  After an [import](Encryption-and-Recovery.md#import-it-on-the-new-box) that part also names agents that the old box had removed, because some of their facts and messages can have come along. The box deletes these facts and messages after about a minute.
- `agentbox agent add` deletes an allowlist or private module paths that a removed agent of the same name left, so write an agent's own allowlist after you add it.
  It is refused while the git service can't move a removed agent's repos aside, or that agent's work can't be ended or its facts and messages deleted.

### One container per task

- rootd starts one rootless podman container per task.
  The container is removed when the task ends.
- The container has no network, a read-only root filesystem, no capabilities and `no-new-privileges`.
- Its home directory is a fresh tmpfs.
  The workspace is the only writable mount that outlives the task.
- A seccomp profile blocks btrfs ioctls.
  So a task can't create a subvolume that escapes its quota or the workspace snapshots.
- The same profile allows only Unix sockets, routing netlink sockets, and TCP, MPTCP, UDP and ICMP over IPv4 and IPv6. It blocks new namespaces.
  It starts from a pinned copy of podman's upstream default profile, not the one the distro ships.
- For some calls the kernel starts a program itself, as root and outside every agent's CPU and memory limits: `modprobe`, to look for a module, or a crash handler.
  The profile refuses the calls that are known to start `modprobe` again and again. Each `modprobe` gets a small share of the CPU, and a crash starts no program.
  So one agent can't take the CPU from the others that way.
- An admin starts a task with `agentbox task new --agent <name>`, with the prompt on stdin.
  The task records the admin's user name, so an admin with no entry in `/etc/passwd` can't start or undo a task.
- A top-level task has a 2-hour deadline by default.
  Of what its CLI prints, the task holds at most the newest 50 MB in memory. Its answer is the end of what the agent said, at most 64 KiB.
  A task with more to say writes a file in its workspace. [Files in and out](Files.md) says how to get that.
  A child task never outlives its parent's deadline.

### Inside the container

- `agentbox taskrun` runs as PID 1.
  It copies generated CLI configs into the home directory, starts local forwarders, and runs the agent CLI with the prompt on stdin.
- Before the CLI starts, taskrun checks its own boundary from inside.
  The task must see no network device but `lo`, no default route, `ENETUNREACH` for a public IP, only `127.0.0.1` in `resolv.conf`, no other task's sockets and no abstract socket.
  A tunnel device that the kernel adds, switched off, to every network namespace doesn't count until it is switched on.
  Any failure stops the task with `TASK_ISOLATION_PROBE`, an audit record and an ntfy alert.
- Then taskrun asks the agent CLI for its version.
  Each release has a floor for each CLI: the lowest version it runs. The floor is part of the binary, so no file or setting lowers it.
  A CLI below its floor doesn't run, and neither does one whose version taskrun can't read.
  The task's result says why, starting with `cli_below_floor`. For each CLI, the first such task of a release also gets an audit record and an ntfy alert.
  An interactive session makes the same check, and says why on your screen.
  A CLI that you start yourself in a `bash` session isn't checked.
- Tasks run three agent CLIs: Claude Code, Codex and opencode.
  Their configs, flags and system policy files are built.
  The policy files sit in the image's read-only `/etc`, so a CLI started by hand in a task obeys them too.
  They turn off workspace hooks, every MCP server but `agentbox mcp`, plugins, web search, updates and telemetry.
  The [task image](#the-task-image) holds all three, each at a pinned version.
- Each CLI's one MCP server is `agentbox mcp`, which offers the box's operations as tools.
  It speaks MCP 2026-07-28 and 2025-11-25 on stdio.
  The policy files admit only that command, so a server that a workspace names starts nothing.
  Every reply from the gate passes the in-task check before the CLI sees it.
  A CLI whose tool calls can't wait 25 s runs `agentbox ask wait <id>` in the shell instead.
- opencode's policy file is `/etc/opencode/opencode.json`, which user and project config can't override.
  It denies every plugin, MCP server, skill, web search and model provider, then allows `agentbox mcp`, Anthropic and OpenAI.
  A policy can't stop a formatter, or an instruction file that a config names by URL.
  So formatters are off, and opencode reads no config from the workspace or the home directory.
  It still reads the repo's `AGENTS.md`, at the top of the workspace only: the policy file names it.
  An opencode task runs Claude Opus 5.5, so the box needs an Anthropic API key for it.
  Interactive sessions run Claude Code or Codex, not opencode.
- The forwarders listen on `127.0.0.1:8080` for egress, `:8081` for LLM APIs and `:8082` for git.
  A CONNECT on `:8081` or `:8082` gets a plain `405`, which names the egress forwarder: only `:8080` opens tunnels.
- The forwarders lead to the task's own Unix sockets for the proxy, keys and git.
  A fourth socket reaches the gate in agentboxd.
  rootd creates these sockets for this task only, and revokes them when the task ends.
- If a broker restarts, the forwarders retry for up to 5 s, then answer `503 BROKER_UNAVAILABLE`.
  A CONNECT that the proxy refuses because the task's socket is full gets the same 5 s.
- The task has no DNS: its `resolv.conf` names only `127.0.0.1`, so a direct lookup fails in under 1 s.
- Go's settings follow the agent's allowlist. npm and pip skip their update checks, and npm skips its audit.
- `agentbox why`, run inside the task, explains a recent denial and what would unblock it.
  Some remedies name `agentbox task show`, which a human runs on the box ([Stopping a task](#stopping-a-task)).
  [Git and GitHub](Git-and-GitHub.md#approve-or-deny) says what happens to an operation that ends `indeterminate`, and how `agentbox op resolve` settles it.
  The remedy for a deputy host is `agentbox egress allow --agent <name>`, which only a human runs. [The Go module cache](#the-go-module-cache) says how to allow `proxy.golang.org` and `sum.golang.org` for one agent.

### The task image

- Tasks and interactive sessions run in one image. An agent can have [its own, with more packages](#adding-packages-to-an-agents-image).
  It holds Claude Code, Codex, opencode, Go, Python with `uv`, Node.js, git, a C compiler, search tools such as `ripgrep`, SQLite, a headless Chromium, and tools that read documents, images and audio.
  Nothing of the host's `/usr` is in it.
- Each box builds this image itself: at 1.4 GB, it is too large to ship in a release.
  The release holds the build's `Containerfile` and a pin for every input. Your signature on the release covers them.
- The box fetches the inputs first: the `ubuntu:26.04` base, about 400 packages and about 50 archives.
  Units with no access to agentbox's state download them, from public addresses only.
  rootd checks each one's SHA-256. The packages' pins are Ubuntu's own signed lists of one fixed date.
  A fetch that fails goes on later from the files that came.
- Then `osbuild-image@` runs `podman build` with no network.
  Of the box, that unit sees only its inputs, its work directory and `/usr`: no state, password hash, credential or socket.
  Install scripts run as root of a user namespace that maps no user of the box.
- rootd checks the finished image before it keeps it, and records its SHA-256.
  It checks that hash again before each agent's podman reads the image.
- The first build starts once the box is up and online.
  Until it ends, `task new` and `attach` answer that the box has not built its first task image yet.
  `agentbox status` shows the state of the build, and why the last one failed.
- A failed build runs again after 5 minutes, then less and less often, at least once a day.
  To try at once, run `sudo systemctl restart agentbox-rootd`, which also ends every running task.
  The first failure of a release sends an alert.
  After an upgrade, tasks keep the older image until the new one is built.
  If one of its agent CLIs is below the new release's floor, tasks and sessions of that CLI end before it starts until then.
- The image pins one version of each agent CLI. Their vendors often fix security holes in them.
  So a nightly check on GitHub reads the advisories that the three vendors publish, and GitHub's own database of them.
  It fails when a high or critical one about Linux is fixed in a version above the pin or above the floor.
  It also fails when a pinned version came out less than 72 hours ago, so a bad release has time to be found. Only the lowest version with every fix doesn't have to wait.
  `agentbox status` lists each CLI's floor, and the version that the newest task found.
- The build needs about 12 GB of free disk, and gives all but the image's 1.4 GB back.
  Each agent's own copy takes about 2.3 GB of that agent's disk limit, and 5.1 GB while it is loaded.
  So an agent with a smaller `--disk-bytes` can't run tasks.
- Most VM test suites skip the build. On their boxes `agentbox status` says `off`, and no task's container and no attach session starts.

### Adding packages to an agent's image

- When the task image lacks a tool, an agent can ask for Ubuntu packages with `workbench.add_package`, up to 64 in one request.
  You can make the same request. On the box, as its admin, run `/var/lib/agentbox/current/bin/agentbox workbench plan --agent <name> --install <package>`.
- rootd first works out every package that the request adds or upgrades.
  It uses the Ubuntu package lists that the task image was built from, so the versions are those of the same fixed date.
  Nothing is downloaded or built yet.
  The first request can answer `busy`, while the box fetches those lists and reads the agent's image. Ask again a minute later.
- You approve the request on your laptop. A phone can't.
  The CLI there shows each package with its version, and each file with its hash ([Approvals](Approvals.md#approve-on-your-laptop)).
- No request can remove a package, or change a [protected one](#os-operations-for-agents) such as `sudo` or `openssh-server`.
  rootd refuses it before you see it.
- Once you sign, rootd downloads the files and checks each hash.
  Then `osbuild-image@` adds the packages to the agent's current image, offline, in the same closed unit that builds the task image.
  rootd checks the result, and refuses it if one of agentbox's own files in the image changed.
- Only that agent gets the new image, from its next task or session on. What runs already keeps the image it started with.
- A build needs about 11 GB free in the agent's disk limit, and gives most of it back.
  With less, the request that you signed ends as `busy`, and nothing is built.
  Afterwards the agent's own image takes about 3.7 GB of the limit, and the older one that a rollback needs 1.3 GB more.
  The default limit is a quarter of the disk. For an agent that needs packages, set at least 20 GB with `--disk-bytes` when you [add it](#accounts).
- A request is tied to the image it was made for.
  If the agent has another image by the time rootd runs it, the request fails as stale and nothing is built. Ask again.
- A release can bring a new task image. Every agent then starts from that one again, without the packages you added.
  An image built on the old one would keep its old packages, and their security bugs.
- To go one image back, run `/var/lib/agentbox/current/bin/agentbox workbench rollback --agent <name>`.
  With `--task-image`, the agent goes back to the task image. Neither needs a signature: they only bring back an image that the agent had.

### A database for a task's tests

- agentbox starts no database beside a task, and a compose file in the repo starts nothing.
  A task can start its own, from Ubuntu's packages in [the agent's image](#adding-packages-to-an-agents-image).
  The agent asks for the packages, or you add them for all of its tasks:
  - PostgreSQL: `postgresql`
  - MariaDB: `mariadb-client-core` and `mariadb-server-core`. The box refuses `mariadb-server`, because it brings systemd, a protected package.
  - Redis: `redis-server`
- The task then starts the server as its own user. Each of these is ready within seconds:

  ```sh
  # PostgreSQL, for the user postgres
  pg=$(echo /usr/lib/postgresql/*/bin)
  $pg/initdb -D /tmp/pg -U postgres -A trust
  $pg/pg_ctl -D /tmp/pg -l /tmp/pg.log -o "-c listen_addresses=127.0.0.1 -c unix_socket_directories=/tmp" -w start

  # MariaDB, for the user root
  mariadb-install-db --no-defaults --datadir=/tmp/my --auth-root-authentication-method=normal
  mariadbd --no-defaults --datadir=/tmp/my --socket=/tmp/my.sock --bind-address=127.0.0.1 > /tmp/my.log 2>&1 &

  # Redis
  redis-server --bind 127.0.0.1 --save "" --dir /tmp --daemonize yes
  ```

- The tests reach it on `127.0.0.1`, at its usual port. Nothing else can: a task's network is its own loopback and no more.
  So these servers ask for no password.
- Its data is in memory, at most 2 GB in `/tmp`. The server and its data are gone once the task ends.
- To save each task the search, put the commands for a repo into its `AGENTS.md` or `CLAUDE.md`.

### Starting from a devcontainer.json

- Many repos have a `devcontainer.json`, which tells an editor how to build a container for the project.
  From it, agentbox can take Ubuntu packages for an agent's image, and the commands that set the project up.
- The file is a repo's text, and it can also name commands for the host and folders to mount.
  So agentbox takes only the parts below, and nothing in the file runs when you import it.
- To import one, run this on the box, as its admin. The path is relative to the agent's workspace:

  ```sh
  /var/lib/agentbox/current/bin/agentbox workbench import <name> .devcontainer/devcontainer.json
  ```

  The file can also be `.devcontainer.json` or `.devcontainer/<folder>/devcontainer.json`, and each of these can be in a project's folder.

| Key | What agentbox takes |
|---|---|
| `image` | An Ubuntu 26.04 image: `ubuntu:26.04`, `ubuntu:resolute`, or `mcr.microsoft.com/devcontainers/base` with a tag for 26.04. It changes nothing, since the agent's image is Ubuntu 26.04 already. |
| `features` | The package list of an `apt-packages` or `apt-get-packages` feature. The `git`, `go`, `node`, `python` and `claude-code` features are taken without their options, and add nothing: the agent's image has these tools. |
| `onCreateCommand`, `updateContentCommand`, `postCreateCommand` | The commands, in this order. |

- The import prints what it takes, and lists each part that it doesn't.
  Every other key is refused, such as `initializeCommand`, `mounts`, `runArgs` and `build`. So is a value with a variable, such as `${localEnv:HOME}`.
- The whole file is refused if it is over 64 KiB, gives a key twice, or lies behind a link.
- The packages wait for your signature, like any [packages for an agent's image](#adding-packages-to-an-agents-image).
  Until you approve or deny them, another import for that agent is refused with `import_pending`.
- Once the packages are in the agent's image, run the commands:

  ```sh
  /var/lib/agentbox/current/bin/agentbox workbench setup <name>
  ```

  They run as one task, in the project's folder, one after another until one fails.
  What runs is what the import printed. A later change to the file has no effect until you import it again.
- The setup prints the task's ID. `agentbox task watch --task <id>` shows what the commands print while they run, and how the task ended.
- The task has the agent's own network allowlist and no root.
  So a command such as `sudo apt-get install` fails. Name the package in an `apt-packages` feature instead.
- The commands come from a repo, so the task is [tainted](#taint) from its start and can't ask you for anything.
  It taints the workspace too, so the agent's later tasks start tainted.
- After a rollback or a new task image, the packages are gone from the agent's image. Import the file again.

### Nothing carries over to the next task

- Hooks, settings and MCP configs that a task writes outside the workspace vanish with its container.
- The agent CLI runs with project hooks and project MCP config turned off.
  Git hooks are off too, and a clone brings none of git's example hooks.
- Instruction files in the repo, such as `CLAUDE.md` and `AGENTS.md`, can still steer a later task.
  Taint covers that case: any task that mounts a tainted workspace is tainted too.
- Each agent's git repos on the box outlive its tasks: a later task fetches what an earlier one pushed. Taint follows their branches ([The git broker](#the-git-broker)).
- Tasks share no package caches but one: each agent's read-only [Go module cache](#the-go-module-cache), which only the proxy writes.
  Tools are baked into [the task image](#the-task-image), or [added to the agent's own](#adding-packages-to-an-agents-image).

### Standing instructions

**Status:** Built (milestone 8).

One text of yours can go to every agent on the box, such as "Answer in German." or "Never edit `legacy/`."
Every task and every interactive session starts with it.
Only an admin of the box can change it. No agent can, and agentbox copies nothing from shared memory into it.

Write the whole text into a file, such as `rules.md`. Then, on the box, as its admin:

```sh
sudo /var/lib/agentbox/current/bin/agentbox procedural set --file rules.md
sudo /var/lib/agentbox/current/bin/agentbox procedural show
```

- `procedural set` replaces the text, and prints its length and SHA-256. The audit log gets those two, not the text.
  `--file /dev/null` sets no text.
- `procedural show` prints the text exactly as it is stored. So you can save the output, edit it and set it again.
- An agent gets a new text when its next task or session starts.
- In a task, Claude Code, Codex and opencode read it. In a session, Claude Code and Codex do, also when you type `claude` or `codex` in a `bash` session.
  An opencode that you start there by hand reads the text of the agent's last task.
  What runs in a session can change Codex's copy of the text. The agent's next session gets a new copy.
- Each model request carries the whole text, so keep it short.
  It is no place for a secret: every agent, every user of the box and your model vendors can read it.
- A set is refused, with the line and the reason, and changes nothing, if the text has:
  - more than 32,768 bytes;
  - a byte that isn't UTF-8, or the character U+FFFD, which stands for such a byte;
  - a control or hidden character. Newline and tab are fine, and so are the two joiners that Persian and many emoji need;
  - an `@` path into or through the workspace, such as `@/workspace/notes.md`. Claude Code would load that file as a part of the text, and an agent can write it. Write the path without the `@`.
    An `@` path below `/proc` or `/dev/fd` is refused too, because it can lead there.
- If rootd can't read the stored text, no task and no session starts, and the error names the file.

### Stopping a task

- `agentbox task stop` kills the task's whole cgroup, removes the container and revokes the task's sockets.
  The task's processes are gone within 20 s, and its container and sockets within 5 s.
- It also stops every task below it. If one of them may still run, the command says so and fails. Run it again.
- It never waits for the audit service, because it only removes capability.
- However a task ends, your phone can get an alert that says how ([Phone](Phone.md#an-alert-when-a-task-ends)).
- If processes survive the stop, or rootd can't read whether any did, rootd blocks new tasks for that agent and sends an alert.
  The block survives a rootd restart. `agentbox attach rescan --agent <name>` lifts it once the processes are gone.
- Every denial a task sees also goes to its witness, a pipe that only rootd reads.
  At the stop, rootd checks each line against the denials it gave the task and the task's own asks.
  A floor denial that rootd never gave is `forged`.
  A denial of a Safe, live or OS operation that never reached rootd is `unseen` ([Operation classes](#operation-classes)).
  A request over 512 KiB, the most the gate reads, never reaches rootd either.
  The gate refuses it before it reads the operation, and nothing runs it.
  So its witness line names no operation, and rootd does not check it (issue #676).
  A task that writes more than 64 KiB of lines is `flooded`.
- Any of these writes a `GATE_MISMATCH` audit record.
  If the task was not tainted, rootd also sends one ntfy alert: `agentbox: gate mismatch, task <id>`.
  A witness that was open across a rootd restart gets the record and no alert, since the lines written while rootd was down are lost.
- `agentbox task show --task <id>`, run as an admin on the box, shows a task from rootd's own records, never agentboxd's.
  It lists the task's asks with their final states, fine reasons and results, its ask and quote counters, its denial counts, and each witness line with its verdict.
  It prints `result_altered` when the result agentboxd passed on is not the one the task posted.
  The last lines name the tasks that it [sent to other agents](#the-agent-bus), each with its state.
  `--json` prints the same answer as JSON.
- `agentbox task watch --task <id>`, run as an admin on the box, shows what a task does while it runs.
  You see what the agent says, each command that it runs, and what the command printed. Of a long output from Claude Code you see the start and the end.
  New lines come about once a second, each once it is whole. So a progress bar shows only its last state.
  If no line comes for 30 seconds, it says so, with what the task has cost so far.
  Once the task has ended, it prints what `agentbox task result` prints. So the agent's last words show twice.
  Ctrl-C ends the view, not the task. You can watch a task again, from its newest 64 KiB on, and from two places at once.
  The task writes these lines too, so read them as untrusted. Control characters print escaped.
  The box keeps them in memory only. They are gone a minute after the task's end, and after a restart of agentboxd.
- `agentbox task result --task <id>`, run as an admin on the box, prints what a task answered: what its agent said at the end.
  If the agent's CLI failed or said nothing, the end of its error messages comes after that.
  If a task failed and the box had refused a request to its model, a line above the text has the box's reason for the newest such refusal, such as a budget that is used up.
  The first line says how the task ended, and how many bytes of how many you see.
  It also says [what the task cost](#what-the-agents-spend), and for the first task of a chain, what it cost with all the tasks that it started.
  The task wrote the text, so read it as untrusted. Control characters print escaped.
  Of a task that another one sent, it also prints the message and the artifacts with which the task answered.
  The last lines name the tasks that it sent itself. The first line says how many those are, because the text above them can look the same.
  The box keeps no text of an answer that held the task's [canary](Git-and-GitHub.md#the-canary). The command then prints `output withheld: it held a planted credential`.
  A task with no answer prints its state instead, such as `no result (working)`, and the command exits 1.
- The box keeps a task's prompt and answer for 7 days after its end (`bus.keep_days` in `budgets.toml`), until the next daily sweep, also across restarts of agentboxd and reboots.

### Undoing a task

- Before each task's container starts, rootd takes a read-only btrfs snapshot of the workspace.
  The snapshot counts against the agent's disk quota and carries the workspace's taint, including taint another task adds while the snapshot runs.
  If the workspace holds a nested subvolume, the task does not start (`NESTED_SUBVOLUME`), and rootd taints the workspace.
  A snapshot whose audit records fail is deleted, so undo never restores it.
- rootd keeps the last 5 of these per agent and deletes older ones, but not one that an open restore names.
  Tasks that another task started have 5 of their own, so the work that agents send each other never uses up your undo points.
- `agentbox task undo --task <id>` asks to put the workspace back as it was when that task started.
  It changes nothing yet. It prints a pending id, and an approver signs it on the laptop with `agentbox approve <id>`.
  The phone never shows an undo, whether its snapshot is clean or tainted.
- The approval shows the snapshot's kind and taint, the task that made it, and the taint the workspace will have.
  It also lists each path the restore deletes, adds or changes.
  Control paths come first: the files an agent CLI, an IDE or git reads as instructions or config, such as `CLAUDE.md` or `.git/`.
  The list compares file metadata, not content, so it may name a file whose content is the same, but never misses a changed one.
  A directory on one side only is one line with its count of entries.
  The list stops at 1 MiB, and its counts are always exact.
- The undo refuses while a task or a session of that agent runs, and so does the signed restore.
  While the restore runs, no task or session of that agent starts, even after `agentbox attach rescan`.
- The restore runs only if the workspace and its taint are still as the approval shows them.
  A file written since the undo makes it `STALE` (`cas_changed`), and a new `agentbox task undo` shows the new list.
- The restore first snapshots the current tree, under the id the approval shows, so the undo can be undone by hand.
  rootd keeps the last 5 of these per agent.
- An undo also runs when its agent's disk is full, or when the agents together have filled theirs.
  The files that it takes out of the workspace still use the agent's disk, in that snapshot, until you [remove it](#removing-a-snapshot).
- The restored workspace is tainted if the snapshot was, even if the workspace was clean before the undo.
- If rootd stops mid-restore, its next start settles the restore from the workspace's state before it takes any request.

### A task's own snapshots and restores

- A task can snapshot its workspace with the `workspace.snapshot` operation.
  It needs no approval, even in a tainted task, and replies with the new snapshot's id.
- Each task can take 3 snapshots. The budget key `workspace.snapshots_task` changes that, up to 10. One more gets `CAP_REACHED`.
- rootd keeps the newest 10 of these per agent and deletes older ones, but not one that an open restore names.
- A task can ask to put its workspace back to one of its workspace's snapshots with `workspace.restore`.
  A snapshot of another agent, or of an earlier agent with the same name, gets the same `NOT_FOUND_OR_NOT_OWNED` as a missing one.
- The approval shows what an undo's shows, and an approver signs it on the laptop.
  The phone can approve the restore of a clean snapshot, but never of a tainted one. The alert for a tainted one has no link to the phone page.
- An approved restore waits until no task or session of that agent runs.
  It runs when the asking task ends or a session of the agent ends, and rootd also retries it each minute.
  Meanwhile no new task or session of the agent starts: each gets `restore_pending`.
  It lapses 15 minutes after its approval, and removing its approver cancels it.
- Like an undo, it runs only if the workspace and its taint are still as the approval shows them.
  So a task that asks for a restore should stop writing files.
- The same request again, with the files unchanged, returns the open ask. Once a human denies it, that task can't ask for it again while the files stay the same.
- Snapshots, restores and undos of one workspace run one at a time. One that waits too long gets `BUSY` and changes nothing.

### Removing a snapshot

- A snapshot counts against the agent's disk limit. It holds every file that the workspace had then, also after a task deletes the file.
- So after the undo of a task that filled the disk, the disk is still full. The undo's own snapshot has the files, and the agent can't write until that snapshot is gone.
- `agentbox snapshot list --agent <name>`, run as an admin on the box, lists the agent's snapshots, the oldest first.
  Each line has the id, the kind, the time, how much the snapshot holds, and how much of that nothing else holds. The end says how much the agent can still write.
- `agentbox snapshot remove --id <id>`, run as an admin on the box, deletes one for good.
  It works while the disk is full, and it answers once the room is free. It needs no signature, because it gives the agent nothing but room. The audit log records it.

| Kind | What takes it | Kept |
|---|---|---|
| `task-start` | The start of a task | The last 5, and 5 more of tasks that another task started. A task whose snapshot is gone has no undo. |
| `agent` | A task's `workspace.snapshot` | The last 10 |
| `pre-restore` | An undo or a restore, of the files that it replaces | The last 5 |
| `clean-baseline` | A [review](Approvals.md#review-a-tainted-workspace) of the workspace | The one of your last clear, which the next review compares with. You can't remove it. |
| `attach` | An [attach](#interactive-sessions) in which you accepted changes | Until your next clear, or the next attach in which you accept changes. You can't remove it. |

A snapshot that an open restore names can't be removed either. Deny the restore first, with `agentbox pending deny --id <id>`.

### Credentials in the workspace

- The proxy does not strip credentials that a task sends itself.
  So a token left in a workspace file works against any host the egress list allows.
- rootd scans the workspace for live credentials before an agent's first task, before the first task after an `agentbox task undo`, at each `agentbox egress allow` of a proxy host, and again before a signed proxy grant runs.
  The rules are a pinned subset of gitleaks' rules: GitHub, GitLab, AWS, Anthropic, OpenAI, npm, PyPI, Slack, Stripe, Hugging Face, DigitalOcean, Google API keys and private keys.
- The scan runs in a transient unit with no network but loopback, a throwaway uid that can read but not write the workspace, and nothing else in its file system.
- A hit blocks the agent's tasks. The refusal names each file, line and credential type, never the credential.
  Remove the file, or start the task with `agentbox task new --ack-secrets <n>`, where `<n>` is the number of hits the refusal reported.
- An acknowledgement covers the credentials the scan found, not the files and lines they sit at.
  A different credential written later at an acknowledged file and line is a new hit to the next scan.
- The scan reads file and directory names too. A credential in a name is a hit at line 1.
  The refusal shows that name as `(a name holding a <type>)`, also in the paths of the hits under it.
- The scan stops at 1000 hits. Files after that are not read, so the list is not complete and `--ack-secrets` can't acknowledge it.
  Tasks stay blocked until the workspace holds fewer.
- A task's [canary](Git-and-GitHub.md#the-canary) looks like an Anthropic key, but it is no credential.
  rootd keeps the SHA-256 of every canary an agent's tasks were given, for as long as the agent's workspace exists.
  The scan counts each copy apart, as no hit. So a task that saves its environment to a file blocks nothing.
  The count is in rootd's log, and in the reply to a refused task or an egress grant.
  A task that starts while a scan runs, and copies its canary in at once, is no hit either (issue #421).
- `agentbox egress allow` is refused while a workspace the list reaches holds a credential that works against the host. The refusal names each one.
  `common.list` reaches every agent's workspace, and an agent's own list only that agent's.
  A private key can work against any host, so it refuses every such grant.
  A grant reaches running tasks at once, so a running task could use that credential.
  Remove the credentials, or ask again with `--ack-secrets <n>`, where `<n>` is the number the refusal reported.
- A task's `net.allow_domain` holds the number of such credentials that the last scan of its workspace found.
  When it is not 0, the approver types that number on the laptop too, after the host and port.
- rootd scans again before a signed grant runs. If the number changed since the ask, the grant is refused with `STALE{secrets_changed}` and the list stays as it was. Ask again.
  After a grant runs, each credential blocks the agent's next task until it is removed or acknowledged again.
- A grant for the keys broker or the git service (`--svc keys` or `--svc git`) runs no scan and keeps the acknowledgements.
  Tasks reach those hosts only through that service, which never sends a task's own credential.
- A scan that fails refuses the grant, and leaves the agent's next task to scan again, so the failure blocks that task too.
- The scan is a detection aid. See the residuals in the [threat model](../../docs/THREAT-MODEL.md).

### Interactive sessions

- `agentbox attach --agent <name>` opens an interactive Claude Code, Codex or bash session.
  It runs in the agent's rootless podman with a task's hardening and no network of its own.
  Like a task, it reaches its model only through the keys broker, with the box's API key, under the agent's daily share and a trace budget of its own.
  Claude Code can use [your own Claude login](#your-own-claude-login) there instead. A line at the start of each session says which of the two it uses.
  Its egress proxy socket refuses every host, so the session reaches nothing else.
- The session uses a persistent `session-home`. A login that a CLI saved there by itself, as Claude Code's `/login` does, is not used.
  `session-home` is never mounted into automated tasks.
- Claude Code and Codex start with your [standing instructions](#standing-instructions), if you set any.
- Hooks, MCP servers and git hooks don't run in a session, and a bash session reads no shell startup file.
  Claude's Bash tool still reads `~/.bashrc`, so the startup files are control files (below).
  The session can't change its own Claude settings.
- Claude Code and Codex ask you before a tool call runs.
  Nothing in the workspace, and no file an earlier session left, turns that off before you see it.
  - Claude Code starts in manual mode. It asks before it changes a file or runs a command. It doesn't ask for its own plan and scratch files, or for a command it knows to be read-only, such as `ls`.
    Agent files don't load, neither the workspace's nor those in `~/.claude/agents`, since one can name a mode that doesn't ask. Claude Code's built-in agents still work, and you can pass one of your own with `-- --agents <json>`.
  - Codex asks before each command and each edit. It first shows the folder: pick "Open restricted".
    It then ignores the workspace's own Codex config and `AGENTS.md`.
  - `claude -p` and `codex exec` can't ask. `claude -p` refuses what it would ask about.
    `codex exec` runs no command and edits no file. To let it do both, add `--sandbox danger-full-access` after `exec`. The session's own limits stay.
- You can change the mode in the session, with Shift+Tab in Claude Code or `/permissions` in Codex.
  Claude Code's question offers auto mode as its second answer.
  To start Claude Code in another mode, add `-- --permission-mode <mode>` to `agentbox attach`.
  In Claude Code's auto mode, the vendor's servers review tool calls. That review is off in a session.
- In a bash session, a `claude` that you type starts in manual mode too. Type it in the workspace.
  In another folder it reads that folder's settings, and those can name a command that runs as it starts.
  With `--continue` or `--resume <id>` it starts in the mode the conversation last had, which an earlier session can set.
  To go on with a conversation, use `agentbox attach --agent <name> --cli claude -- --continue`.
- An attach is refused while control files changed since the last accepted state.
  The refusal lists them and prints a digest of that list. Review them, then attach again with `--ack-control-changes=<digest>`.
  If a control file changed after the refusal, the old digest no longer matches, and the attach is refused again with the new list.
  A refusal names at most 50 files. Past that it prints no digest, and `agentbox attach status --agent <name> --changes` lists them all, with the digest.
- An attach is also refused while installed packages changed since then, for example after a task ran `npm install`. A session runs their code without asking you.
  If only packages changed, `agentbox attach` lists the changes that need a look in your terminal, and asks for their number. Type it, and the session starts.
  If control files changed too, or in a script, use the digest that the refusal prints: `--ack-dependency-changes=<digest>`. Each of the two digests needs its own flag.
  The refusal and the list name a command that shows the changed files. For a [tainted](Clearing-Taint.md) workspace it is `agentbox taint review <name>`, which shows what changed since your last clear.
  For a clean one it is a `diff` with your last accepted snapshot. It names the files whose content changed.
  If a refusal names no command because more than 50 packages changed, `agentbox attach status --agent <name> --changes` prints it.
  [Approvals](Approvals.md#installed-packages) says what to look for. The `routine` changes never ask.
- The first attach to an agent asks for all its installed packages, because the box has nothing to compare them with.
  After an [import](Encryption-and-Recovery.md#import-it-on-the-new-box) that is so for each agent, until you accept its packages at an attach or clear its workspace.
  It is also so if the box can't read your last accepted snapshot, or can't compare with it within 10 minutes. The attach then always asks, and the list starts with `"accepted snapshot"` and the reason.
- The box keeps a snapshot of the workspace as you last accepted it, and compares the next attach with that.
  A file in it takes disk space until your next clear, or until you next accept changes at an attach, also after somebody deletes it. With less than 1 GiB of the agent's disk left, the session's first lines say so.
- The control files are the workspace's, and these files in `session-home`:
  - the CLIs' instruction files: `~/.claude/CLAUDE.md`, rules, skills, agents and commands, Codex's skills and plugins in `~/.agents`, `~/.npmrc` and `~/.local/bin`;
  - what else Claude Code runs or obeys without a question: `~/.claude/keybindings.json`, `~/.claude/settings.local.json`, `~/.claude/session-env`, `~/.claude/dev-mods`, background jobs, workflows, and the `env` map in `~/.claude.json`;
  - what the shells and tools in a session read at startup: bash's startup files, `~/.inputrc`, vim's, nano's, less's, tmux's and screen's config, the Python user site, `~/bin`, `~/.ssh`, `~/.config/git/attributes` and `~/.config/go/env`.
- The workspace's control files include `CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md` and `AGENTS.override.md` at any depth, every git dir, bare repos and the dir a `commondir` file names among them, and every Python venv, the workspace root included.
- What a control file leads to is a control file too: the target of a symlink at or under one, each symlink on the way, and each file that a `CLAUDE.md`, a rule, a command or a skill imports with `@path`.
  rootd takes every name after an `@` that leads to a file. So it can list a file that Claude Code would not import.
  So is each file that a repo's git config pulls in with `include.path` or `includeIf`, whatever its condition, and each file that one pulls in.
  The path is read as git reads it, from the including file's dir, with `~/` as `session-home`.
  A git dir in `session-home` refuses the attach, whether a `.git` file, a `.git` symlink or a relative path leads there, since a session could change it unseen.
  So does a `.git` or `commondir` file over 1 MiB, or one whose path git and other tools could read differently, such as one with a space at either end.
  So does a control file's symlink, import or git include that leads through `/proc` or `/dev`.
  So does a repo's git config that git can't parse, or one over 1 MiB.
  So does a `CLAUDE.md` with more than 1,000 different imports.
  So does a `~/.claude.json` that isn't a regular JSON file of at most 1 MiB, since rootd can't tell what its `env` map sets.
  So does a workspace or `session-home` with more files or links than rootd holds ([Accounts](#accounts)).
  So does one that takes more than 8 GiB of reading, hashing and following links to check. That is enough for 3 million files.
  The refusal names the folder or file that took the most, and prints the command that deletes it.
  Tasks and sessions run git with `safe.bareRepository=explicit`, so git finds no bare repo by itself.
- An attach and a task of the same agent never run at once.
- rootd relays the session output through a filter.
  The filter drops terminal escape sequences that could write to your clipboard or inject input.
- `agentbox attach` first asks your terminal whether it decodes UTF-8.
  If it doesn't, or doesn't answer in 2 seconds, each character past ASCII in the session's output shows as `?`.
  The same holds when the input or output of `agentbox attach` is not a terminal.
  A terminal outside UTF-8 mode would read some bytes of that text as control codes.
- If `agentbox attach` exits or is killed, rootd stops the session.
  When only its input ends, such as a pipe into it, the session keeps running.
  A dropped SSH connection ends `agentbox attach` if ssh gave it a terminal, as `ssh -t` does.
  Without a terminal, the drop ends only its input: the session runs on until its next output ends `agentbox attach`.
- When the session ends, rootd stops its unit and checks that none of its processes is left.
  If one is, or rootd can't tell, tasks stay blocked, with an alert, until `agentbox attach rescan` finds none.
  If you remove the agent during its session, that ends the session, and the end line says so. Nothing then blocks a new agent of that name.
- Then rootd scans the workspace for the login tokens the session held.
  rootd re-reads the login files on every change and every 2 seconds, so most token versions the CLI rotates away count too; one it replaces before rootd reads it is missed.
  The scan reads all of a file's data, and finds git objects in it whatever its name.
  It skips the holes of a sparse file, so a file of 1 TiB that stores nothing costs it nothing.
  Git packfiles take it longest. After a session that runs `git gc` in a repo of several GiB, `agentbox attach` takes minutes to end.
  So does every `agentbox attach rescan` of such a workspace, since a rescan reads all of it.
  Tasks stay blocked until the scan is clean, and a hit sends an alert.
  A file built to keep the scan busy is a hit too: the scan stops partway, and a token may follow.
  `agentbox attach status` lists it as `not read to its end`. Delete the file, then run `agentbox attach rescan`.
  A scan stops at 100 hits. The next rescan lists the rest.
  If the workspace's git objects inflate past 256 GiB in all, the scan fails, and tasks stay blocked too.
  So they do if the session left more files than rootd holds. Delete the folder that the end line names, then run `agentbox attach rescan`.
  A login file the scan can't read, such as a symlink, refuses the attach.
  A session that leaves one so keeps tasks blocked until it is a regular file again and `agentbox attach rescan` runs.
- `agentbox attach` ends with one line from rootd that gives the scan's result and the session's exit status.
  It exits 0 only when the session exited 0 and the scan was clean.
  The line ends with a nonce, a random value that rootd sent `agentbox attach` at the start.
  The session never sees it, so it can't fake the line.
- `agentbox attach rescan --agent <name>` scans again and lifts a clean block.
  It exits 1 while the block stands.
  After a rootd restart, the token versions rootd saw are gone, so it lifts the block only with `--ack-restart`, once you have checked the workspace by hand.
- If rootd stops in the middle of a session, its next start stops that session.
  The block stays until `agentbox attach rescan --ack-restart`.
  Each rescan that changes a block is audited: it records the ack and the number of hits, never a file name.
  If the audit service is down, the block stays.

#### Your own Claude login

**Status:** Built. It has run only against a stand-in for Anthropic, with a made-up token.

Claude Code in a session can use your own Claude subscription instead of the box's API key.
You sign in with Anthropic's own tool, on your own computer. agentbox takes no part in that.

1. Let the keys broker reach `api.anthropic.com`, if it can't yet ([Setting the keys](#setting-the-keys) has the command). The box needs no API key for this.
2. On your computer, run `claude setup-token` and approve it in your browser. It needs a paid Claude plan. It prints a token that lasts one year.
3. On the box, save the token for one agent. The command asks for it without showing it, or reads it from standard input:

   ```sh
   sudo /var/lib/agentbox/current/bin/agentbox attach login --agent <name>
   ```

4. Open a session of that agent with `agentbox attach`. The line at its start says that Claude Code uses your login. In Claude Code, `/status` shows `CLAUDE_CODE_OAUTH_TOKEN`.
   The first time, Claude Code asks whether you trust the folder. Pick "Yes, I trust this folder": the answer it offers first ends the session.

To go back to the box's API key, remove the login:

```sh
sudo /var/lib/agentbox/current/bin/agentbox attach logout --agent <name>
```

What you give up:

- agentbox can't limit what such a session spends. No budget of the box counts it. Your plan's own limits apply, and so do Anthropic's terms.
- Any admin of the box who opens a session of that agent uses your login. So save it only for an agent that only you attach to.
- Every program in that agent's sessions can read the token, `codex` sessions included. A session has no network of its own, and the keys broker takes the token for Anthropic only.
  But a program can write it into the text of a model request to Anthropic or OpenAI. The broker doesn't see that.
  A copy in the workspace blocks the agent's tasks after the session, until it is gone.

How it works:

- The token is in one file of the agent's `session-home`, `.agentbox-claude-login.json`. Only the agent's account and root can read it.
  The keys broker and rootd's database hold only its SHA-256. rootd also keeps the token in memory, to find copies of it after a session.
- `claude` and `bash` sessions use it. A `codex` session keeps the box's OpenAI key.
  If you start opencode by hand in a bash session, it can't use Anthropic's models while the agent has a login.
- The keys broker takes your login only on that session's socket, and takes nothing else for Anthropic there. It never adds the box's key.
  On a task's socket it refuses your login. The audit log marks each request that used it.
- If the file is gone, or holds another login, the next attach is refused. Save the login again, or remove it.
  You can't do either while a session of that agent runs.
- `agentbox attach status` lists the agents that have a login, and since when.
- `attach logout` and `agent remove` delete the file. They don't find a copy that a session made elsewhere in `session-home`.
  To end the login itself, revoke it with Anthropic: `claude setup-token` prints where.

Tasks can't use your login. A task holds no credential, so the keys broker would have to keep your login and use it while you are away.
[Anthropic's rules](https://code.claude.com/docs/en/legal-and-compliance) let you sign in to Claude Code with your own subscription, also on a platform that hosts it. They don't let a developer collect or store your login.
Anthropic has not said in writing that this use would be allowed. So tasks use an API key or the box's local model.

Codex can't use a ChatGPT login in a session. Codex renews that login itself, about every 8 days, at `auth.openai.com`, and a session can't reach that host.
The keys broker can't send the renewal on: its closed list of requests has none for it, and OpenAI documents no way to point Codex at a broker for it.
OpenAI offers no long-lasting token for a personal plan. So a `codex` session uses the box's OpenAI API key.

### Apps

*Built (milestone 7). An app's exposure on the tailnet has run against a stand-in for Tailscale only.*

- Agents can deploy small apps.
  Each app runs as a rootless pod with no network. A check at each start refuses to run the app's code if the pod has a way out.
- Requests reach an app through a socket bridge on loopback, which only root and the box's admins can open. `tailscaled`, which runs as root, opens it for an exposed app.
- An agent starts, stops and restarts its own apps without a signature.
  An app that ends on its own is stopped, and the admin gets an alert.
- An agent reads its own app's logs with `app.logs`: the end of the last build's log, then the end of the app's own.
  That taints the task, since anyone who can reach the app can write into its log.
  Known credentials, visitors' names and email addresses, the tailnet's names, IP addresses, and the app's number, uid and ports show as fixed tokens, such as `[credential]`. An app that writes one of these in another form still gets it past.
- An agent can ask to roll its app back with `app.rollback`, to the image before the last deploy. You sign it on the laptop.
  The app's data in `/srv` stays as it is. The port, the exposure and the hosts must be the same in both deploys. Otherwise the agent deploys the older version again.
- An agent can ask to remove its app with `app.remove`. You type the app's name to sign it on the laptop.
  The app's address, port and account go, and it can't be put back. Only root can read what is left: its data in `/srv/.archive/app-<M>`, and its images in `/var/lib/agentbox/data/archive/app-<M>`. agentbox never deletes either one. A new app of the name starts empty, with a new number.
- On the box, `agentbox app list` shows the admin every app, with its owner, number, state, images and address.
  After a restart of rootd or of the box, an app shows as `failed` for a few seconds, until it runs again.
  `agentbox app stop --agent A --app NAME` stops one at once, also while the audit daemon is down. Its agent can start it again. `agentbox app remove --agent A --app NAME` makes a removal, which is for good and which an approver signs on the laptop.
- An app reaches the internet only through the egress proxy, and only the hosts its manifest lists.
  The approver signs that list with the deploy, so another host needs a new deploy and a new signature. The agent's own list and `common.list` don't count for an app.
  Inside the app, `HTTPS_PROXY` is `http://127.0.0.1:8080`. An app that lists no host has no proxy and no way out.
- An app can be exposed on the tailnet only ([below](#apps-on-your-tailnet)).
  Exposure to the LAN is out of scope for v1.
- App images build offline, from a content-addressed snapshot of the build context.
- The apps share 15% of the box's memory in equal parts, and an app's builds run in its own part.
  If a build needs more than the running app leaves it, the deploy fails with `EFFECT_FAILED` and `memory`. The app runs on.
- A new app makes every part smaller at once, so an app already past its new part is ended.
- On a slow disk, such as an SD card, a deploy waits for the disk so that it doesn't run out of memory. The running app can answer more slowly meanwhile.
- Each part is at least 72 MiB, enough to deploy a small app. So a box with 4 GB of RAM holds eight apps, or seven if its firmware keeps more of the RAM.
  The deploy of one more is refused with `CAP_REACHED`, before anything changes. `agentbox app remove` makes room.
- A build starts from a base on an allowlist that only a human edits, `agentbox app base add|remove|list`.
  Each base is pinned by digest. rootd fetches it, checks every blob, the manifest, the config and its labels, and only then keeps it.
  The box starts with one base, the task image's `ubuntu:26.04`, and `system.info` tells an agent which bases are ready.
- An agent writes a text file of up to 64 KiB in its own app's data with `file.write`, at `/srv/<app>/<path>`.
  A clean task's write runs at once. A tainted task's write asks, and the approval shows a line diff from the file it replaces.
- rootd opens the path from the app's own directory, never through a link, and refuses a FIFO, a directory or a file with a second name.
  It writes a temp file beside the target and renames it over, so the file changes whole or not at all.
- rootd turns file leases off for the whole box (`fs.leases-enable = 0`). With a lease on its own files, an app could hold up a write for as long as it likes.
- A write that replaces a file keeps the old bytes, up to 1,024 copies per app, oldest first out.
  On the box, `agentbox file revert pnd_<id>`, with the id in the write's audit records, makes a write that puts the old bytes back. An approver signs it on the laptop.
- A write that makes a new file keeps nothing to revert to, so only the laptop can approve it.

#### Apps on your tailnet

An app is private by default. Its manifest, `agentbox-app.json`, asks for more with `exposure`:

| `exposure` | Where the app is served |
|---|---|
| `none` | Only on the box itself, to root and its admins. |
| `tailnet` | On port 10000 plus the app's number, on the box's tailnet name: `https://<box>.<tailnet>.ts.net:10001` for app 1. |
| `service` | As the Tailscale Service `svc:<agent>-<app>`, with a name of its own: `https://<agent>-<app>.<tailnet>.ts.net`. |

- Every change of the exposure needs your signature on the laptop.
  The approval says EXPOSED, and you type the exposure to sign.
- Every device your tailnet's policy file allows can open an exposed app. agentbox checks no visitor, so the app must authenticate its users itself.
- You need Tailscale on the box, with MagicDNS and HTTPS certificates on, as for the phone ([Phone](Phone.md#before-you-start)). You don't need the phone path.
- A Service needs a tagged box, and an admin of the tailnet approves the box as its host in the Tailscale admin console. On a box with no tag the deploy fails, the app stays as it was, and rootd's journal says why.
- rootd's journal names the address: `journalctl -u agentbox-rootd | grep 'is served at'`. No reply to the agent holds it, but each visitor's request tells the app, and the agent can read what the app shows.
- The entry follows the exposure you signed, not the app: it stays while the app is stopped, and leads nowhere then.
- A redeploy that drops an address removes it before the new version starts. If it can't, because `tailscaled` is stopped, say, the app stays down and you get an alert. Start Tailscale, then have the agent start the app.
- Tailnet grants follow a Service's name. When another agent of the same name had it before, the approval says SERVICE REUSED, and you type the name too.
- Two boxes on one tailnet whose agents and apps have the same names would host the same Service. Approve only one of them in the admin console.
- No app is ever served on port 443 of the box's name. That is the approval page's, and a passkey's answer from any other address approves nothing.
- For an app whose pages you don't trust, sign `service` rather than `tailnet`. An app on the box's name can ask for the passkey you approve with. Once you give it an answer, its page can make the browser drop the passkey, and you have to register a new one. A Service has a name of its own, so its page can't ask.

## Control plane and approvals

**Status:** The operation registry, the argument and caller checks and the denial codes are built (milestone 3). Cedar policy, the floor, pending operations bound to their inputs, and signed approvals from the laptop and the phone are built (milestone 6). Milestone 7's operations are in the registry, with their approval templates. Of these, agents can run `system.info`, `os.generations`, `pkg.search`, `file.write`, the workspace snapshot and restore, and an app's deploy, start, stop, restart, status, logs, rollback and removal so far. They can also add packages to their own image, change the OS's packages and units, or roll the OS back, once a human has signed the change. No agent can ask for an update of the whole OS: a person does, or the box at night under a policy that a person signed. Milestone 8's operations are in the registry too, and all but four of them run. Agents [send work to another agent](#the-agent-bus) or a message about it, and store, find and hide [facts](#shared-memory). You [release or delete a fact](Approvals.md#review-the-facts-in-shared-memory) with `memory.review` and `memory.purge`, set your [standing instructions](#standing-instructions) with `procedural.set`, and [clear a taint](Clearing-Taint.md) with `taint.clear`. The other four are planned: the leases (`bus.lease.acquire`, `bus.lease.heartbeat` and `bus.lease.release`, issue #972) and `bus.task.claim` (issue #971). No agent's tool list has them, and a call is refused. [Approvals](Approvals.md) is the user's guide.

### The operation registry

- Every action an agent can ask for is a typed operation in one registry.
  Examples: `file.write`, `repo.push`, `gh.pr.create`, `memory.write`, `os.pkg.install`.
- The registry declares each operation's schema, policy action, floor rule, bound inputs, rollback coverage and audit rules.
- The policy schema, the JSON schemas, the MCP tools and the docs are generated from it.
  agentboxd and rootd refuse to start if the Cedar schema, JSON schemas or MCP tools don't match the registry.
  A rootd that refuses stays stopped, and its sockets stop too, so no call can start it again. Fix the cause, then run `sudo systemctl start agentbox-rootd` on the box.
- Built today: the registry in `internal/ops`, the generated files in `gen/`, and rootd's startup check.
  A refusal is a typed denial with a stable code from one table. It never echoes the refused value.
- There is no generic shell, no host file read, no `/etc` write and no LAN exposure.

### Operation classes

| Class | Examples | Rule (the floor) |
|---|---|---|
| Read | `system.info`, `disk.usage`, `app.logs`, `memory.read` | Runs. Reads of untrusted content taint the reader first. |
| Safe | `app.restart` on the agent's own app, `workspace.snapshot`, `repo.create` | Runs, even for a tainted task. |
| Coordination | `bus.task.send`, `bus.message.send` | Checked for the caller only. Taint carries forward. |
| Live | `file.write`, `repo.push`, `repo.merge`, `gh.pr.create`, `net.allow_domain` | Needs a signature if the task is tainted. Many need one anyway: `repo.merge`, `net.allow_domain` and `gh.*` writes always need a laptop signature. |
| OS | `os.pkg.install`, `os.unit.disable`, `os.rollback`, `workbench.add_package`, `os.update` | Needs a laptop signature. No agent can request `os.update`, and it runs unsigned only inside the signed update policy. Root's own OS change runs at once, with an alert. |
| Admin | `agent.add`, `policy.set`, `secret.set`, `taint.clear` | Humans only, through rootd's admin socket. `taint.clear`, `repo.import`, `memory.purge` and a release with `memory.review` also need a laptop signature. |

### The request flow

1. A task calls an operation on its gate socket.
   agentboxd checks the arguments against the operation's schema.
   It takes the task and agent from the socket, never from the request.
   Every step is built: steps 1 and 6 in milestone 3, the rest in milestone 6.
   rootd binds only the operations that are built today (see the status above). An agent that asks for one that is not gets `FLOOR_NEVER{never_available}`.
2. agentboxd evaluates policy for every agent in the task's delegation chain.
   The answer is Run, Ask or Deny.
3. rootd binds the operation to its exact inputs: commit IDs, content hashes, or package lists with `.deb` hashes.
   It applies the floor and checks the task's taint.
4. On Run, rootd executes.
   On Ask, rootd stores the operation as a pending op P, with a hash H over P and its bound inputs.
   A human reviews P and signs H.
   On Deny, nothing runs.
5. Before it executes, rootd checks again: the bound inputs still match, the task is still live, and its taint has not changed.
   It runs the stored P, never a resubmitted copy.
6. auditd records an INTENT before the effect and a RESULT after it.
   The effect waits until auditd confirms that the INTENT is on disk.

### Policy and the floor

- The floor is rootd's fixed set of rules.
  Policy can make an outcome stricter, never looser.
- Policy is written in Cedar.
  The strictest answer across the delegation chain wins: Deny, then Ask, then Run.
- A Cedar evaluation error counts as Deny.
- The default policies are built into the `agentbox` binary. The box's own policies go in `/var/lib/agentbox/control/policy/custom.cedar`, and they may only forbid.
  rootd and agentboxd load and strictly check both sets at start, against the schema the registry generates.
  A bad file stops both daemons, and `agentbox policy check --file` lists its problems with no daemon running.
  `agentbox policy set --file F` replaces the file, and both daemons switch to the new set. Every pending operation binds the set's digest.
  agentboxd evaluates every request with Cedar, for each agent in the task's chain, and sends its outcome to rootd with the request.
  rootd applies the floor on top. When the taint an approval was decided on moves, rootd decides the operation again with its own Cedar pass.
- If the task is tainted, every operation except reads, Safe ops and coordination ops needs a human signature.

### Approvals

**On your laptop (any operation).**

- The approval key stays on your laptop.
  It is never on the box, and SSH agent forwarding stays off.
- The laptop CLI fetches P from rootd over SSH.
  It recomputes H and refuses if H differs.
- It prints P from a fixed template, with the bound fields first.
  Text that an agent wrote is quoted and escaped, so control characters and bidi tricks can't hide anything.
- It signs H with an SSH signature (SSHSIG) in the namespace `agentbox-approve-v1`.
  A hardware-backed `sk-ssh-ed25519@openssh.com` key is recommended, so each approval needs a touch.
- For `net.allow_domain`, `repo.merge`, `repo.import` and OS operations, you type the critical value before the key signs.
  That is the host and port, or the first 8 hex digits of the commit ID or the package-set hash.
- The first approver is the admin SSH key from the seed.
  You can add a hardware key, then remove the first one.

**On your phone (two reversible operations only).**

- Phone approvals cover only two operations whose data changes can be reverted.
  A revert does not undo what happened before it, such as an app serving a file that a phone approval wrote.
  They are `file.write` of a file it replaces, and `workspace.restore` of an untainted snapshot.
- ntfy sends a link with fixed text: the operation name, the agent and the op ID.
- The link opens approvald's page on your tailnet, through `tailscale serve`.
  It is never exposed with `tailscale funnel`.
- Your passkey signs H.
  rootd checks the exact web origin, and it rejects a phone approval for any other operation.
- approvald holds no keys, and it can make exactly three calls to rootd.
- A new passkey can approve nothing until you confirm it with a laptop signature.

**Limits.**

- An ask expires 15 minutes after it is created.
- An approval is single use, and it must start running within 15 minutes.
- rootd allows at most 3 open asks per task, and 20 per agent in any 24 hours. Each task has an ask budget, 3 by default.
- `ask.quote` prices a plan first, and `ask.batch` lets one signature cover a push and its pull request ([Approvals](Approvals.md#asks-budgets-quotes-and-batches)).
- The benchmark target is at most 1 ask per delivered change (a push and its pull request batched into one signature), plus 1 per new egress host.
  The [benchmark's normal tasks](Testing-and-Gates.md#the-normal-tasks-of-the-benchmark) meet it, with a script as the agent. No real model has been measured yet.

### decide

*Built in part (milestone 7): the risk check and its labels for approvers. Event triage, injection screening and memory labels are designed.*

- decide is a typed helper on a local model.
  It returns a choice, a score or a yes or no.
- It helps with risk escalation, event triage, injection screening and labels.
- It can only add friction: an ask, a warning or a quarantine.
  It never removes one.
- Its labels never enter P or H.
  Reviewers see them last, under a heading that marks them as untrusted.
- For a clean task's side-effect operation other than a batch, `agentboxd` asks decide how risky it looks.
  A high risk turns a run into an ask.
  No answer in time counts as high risk. So does a request longer than decide takes: 512 bytes, with each free text cut to 256.
  A tainted task's operations never reach decide.
- decide needs a processor that answers a typical question within 450 ms. `agentboxd` measures that each time it starts.
  Four fast cores are enough. On amd64 they need AVX2. With two cores, or on an old PC, decide can be off.
- On a slower box decide turns off after 2 to 3 quiet minutes. Then each operation ends as the policies say, and no ask has a label.
  You get one alert, and `agentbox status` says why decide is off and how long a question takes.
- No agent can turn decide off by keeping the processor busy.
  An answer that is slow only because the box is busy doesn't count, so decide stays on. There, an answer that comes too late is an ask.
- Between two questions the model keeps the fixed start of its prompt, and nothing of an operation.

### Root's own OS changes

An admin asks for an OS change with `agentbox os plan`, `os unit`, `os rollback` or `os update`, and an approver signs it on the laptop.
Root can change the box anyway, so `sudo agentbox os apply` needs no signature: rootd runs the change at once.
It takes the same path as a signed one, with the same protected packages and units, build, trial and health check.
Each one leaves an alert in the audit log and sends one ntfy alert.

## Network and secrets

**Status:** The firewall and rootd's resolver are built (milestone 2), and so are the proxy, the keys broker and the git service (milestone 5). The seed still masks the stock `nftables.service`: `agentbox-firewall.service` loads agentbox's own table instead.

### Firewall

- `agentbox-firewall.service` loads agentbox's nftables table in two transactions.
  The first holds the inbound rules and names no user, so a missing service user can't keep them out.
- It drops all traffic from agent and app uids, including their sub-uid ranges.
  Containers have no network anyway, so this is a second wall.
- Each broker may connect only to the addresses in its own set.
  Only rootd adds addresses to those sets.
- Loopback service ports 43000-45999 accept only listed pairs of uid and port.
- A check runs every 50 s.
  If the table changed, the check reloads it and restarts rootd, the brokers and each agent's systemd user manager.
  Running tasks are killed, and an alert goes out.
- If the check fails, no agent or app can start.
- Drops are silent: the table has no log statement.

Built today (milestone 2): `agentbox fw load` adds the table in two add-only transactions, so a reload keeps every element rootd added.
`fwcheck` runs from the health timer every 50 s, and from each agent-side unit's `ExecStartPre=`.
On a mismatch it prints `agentbox: ALERT: firewall altered`, sends an ntfy alert, and restarts the firewall unit, which restarts every unit that `Requires=` it.
A failed start of the firewall unit counts as a mismatch too, also when something else has started the unit again since.
After the restart, `fwcheck` starts rootd, auditd, agentboxd and ntfy, so the ones a failed load stopped come back.
rootd starts the user managers of the agents and apps itself.
An input chain drops inbound traffic by default.
It accepts loopback, replies to the box's own connections, the `tailscale0` interface, Tailscale's direct UDP port 41641, IPv6 neighbor discovery and DHCP replies.
It accepts SSH only from the prefixes in `/etc/agentbox/ssh-from`, which the seed's `--ssh-from` writes.
Without that file, the defaults are the private IPv4 ranges and IPv6 local and link-local addresses.
They leave out `100.64.0.0/10`, which ISPs also use for carrier-grade NAT.
Tailscale's addresses come from that range, but its traffic arrives on `tailscale0`, which the chain accepts.
`fwcheck` covers the input chain and the SSH prefixes like the rest of the table.
An enabled `ufw` can only drop more: a packet must pass every input hook.
Rootful Docker is unsupported: it publishes ports through the forward hook, which this table does not filter.

### DNS and pinned dialing

- Brokers never use DNS.
  They ask rootd to resolve a name.
- rootd resolves allowlisted names through systemd-resolved, over a Unix socket.
- It rejects a name if any answer is in a private or special-purpose range, is one of the box's own addresses, or is not routed through the default gateway.
- It also rejects an answer in the box's own network, which some routers announce as off-link, so the default gateway routes it.
  An IPv6 network counts as at least its /64.
- For an IPv6 answer that wraps an IPv4 address (NAT64 or 6to4), the same checks also run on that IPv4 address.
- It also rejects a name that a resolve hook answered instead of DNS.
  Since systemd 259, any privileged local service can answer lookups that way.
  The health timer's `fwcheck` sends one ntfy alert when a hook other than systemd-networkd's or systemd-machined's appears, and the next only after it is gone.
  The `agentbox: ALERT:` line in the journal names the hook sockets.
- rootd adds the answers to the broker's address set, with a timeout, and returns them.
- The broker dials only those addresses.
  TLS still checks the original hostname.
- Removing an allowlist entry takes its answers out of the broker's set and cuts that broker's open connections to them at once.
  The firewall marks each connection with the broker whose set allowed it.
  So another broker's connections to the same address keep working, and so do the box's own.
- A list with a line rootd can't read allows nothing.
  rootd then takes every broker's answers out of their sets and cuts their connections, and `agentbox egress refill` names the bad line.

Built today (milestone 2): the resolver, through systemd-resolved's Varlink socket, with every refusal rule above, NAT64 prefixes included.
rootd keeps its answers in `rootd.db`, refills the sets at start (before `READY=1`) and on a timer, and `agentbox egress list|refill|allow|remove` edits the allowlists.
Built in milestone 5: the refusals of the box's own addresses and of hook answers, the connection marks, and the dialer the brokers share (`internal/dial`).
It asks rootd, dials only rootd's addresses, in order, within one 10 s budget, and follows no redirect.
The proxy, the keys broker and the git service use it. For a push, the git service hands rootd's addresses to git with `http.curloptResolve`, so git looks nothing up either.

### The proxy

- Allowlists hold exact `host:port` entries, with no unapproved wildcards.
- A host gets on a list only through a grant that an approver signs on the laptop, typing the host and port first (see [Git and GitHub](Git-and-GitHub.md#approve-or-deny)).
  A task asks for its own agent's list with `net.allow_domain{host, port, reason}`.
  On the box, `agentbox egress allow [--agent <name>] <host>:<port>` asks for one agent's list, or for `common.list` with no `--agent`. It prints the pending id that `agentbox approve` takes on the laptop.
  A host already on the agent's lists answers `alreadyAllowed`, with no ask.
- `agentbox egress remove [--agent <name>] <host>:<port>` takes an entry off at once, with no signature.
- A task that another agent's task started reaches a host only if every agent above it may reach the host too, by its own list or by `common.list`.
  Otherwise an agent with a short list could have another agent send its data on.
  When only an agent above lacks the host, the refusal is `EGRESS_NOT_ALLOWLISTED` with the word `chain`, and nothing that the task asks for changes it.
  A person opens the host to such a task by adding it to the list of each agent that lacks it.
- For each connection, the proxy checks the allowlist, gets addresses from rootd and connects.
  It records the connection with auditd before any byte flows.
  The log gets at most one record a minute for each host, with the number of connections.
- It follows no redirects, and it does not intercept TLS.
- An open connection lasts only while the lists of the task's agent, and of every agent above it, allow its host.
  Every 5 s the proxy reads the lists again.
  It then closes an agent's connections to a host its own list dropped, even if another agent's list still names it.
- All traffic through the proxy taints the task.
  That includes npm, PyPI, crates.io and GitHub's web pages.
- LLM API traffic never goes through the proxy.
  It goes through the keys broker, and it does not taint.
- The proxy holds no secrets.

Built today (milestone 5): the proxy and its Go module cache.
Milestone 7 adds the apps' sockets.
Each task's socket takes one request per connection.
A CONNECT to an IP address, an unlisted name or an LLM vendor host is refused before rootd is asked.
rootd re-checks the lists and resolves the name.
A private, special-purpose or LAN answer refuses the whole name.
The proxy dials only rootd's addresses, within one 10 s budget, and auditd acknowledges the task's taint before the tunnel opens.
A plain HTTP request is refused.
Each task's proxy socket serves 64 connections at once, because npm opens many.
The task image's npm 11 keeps up to 15 open to one registry. Ubuntu's npm 9 opens one for each request.
The gate socket serves 8 connections, and the keys and git sockets 16.
One more connection gets a `CAP_REACHED` refusal at once, so no client waits on a full socket.
taskrun's forwarder and Go module filter ask again for 5 s first, so a burst from go or an npm install passes.
The filter sends at most 16 module requests at once.
A request head over 16 KiB, or one that takes more than 10 s, gets a `CAP_REACHED` refusal too.

An app's socket works the same way, with three differences:

- Only the app's own signed list counts, and an LLM vendor host or a deputy host never passes. Any other host gets `EGRESS_NOT_ALLOWLISTED`, which tells the app's author to deploy it again with the host listed.
- A connection taints nothing. Its audit record is a `CONNECT`, with the app, its owner, the host and the port. No byte flows before auditd has answered.
- The Go module cache answers it `404`.

rootd turns an app's egress on before the app starts, and off before it stops. That closes the app's open connections. The app keeps its egress when the proxy restarts, and after a reboot.

### The Go module cache

- The proxy keeps one store of Go module files for each agent whose allowlist has `proxy.golang.org:443` and `sum.golang.org:443`.
  It is `/var/lib/agentbox/data/cache/<agent>`, a btrfs subvolume with its own size limit, and tasks can't write it.
  A task that another agent's task started is served only if both hosts are open to it.
- Inside each task, a filter on `127.0.0.1:8083` is the first `GOPROXY` entry.
  It passes only exact `.info`, `.mod` and `.zip` requests.
  Lists, `@latest`, checksum lookups and private paths get its own `404`, so `go` asks `proxy.golang.org` through the tunnel.
- The filter taints the task through its gate socket before its first request, and checks each version live at `proxy.golang.org`.
  The proxy taints the task too, before the first cache byte.
- The proxy stores a file only if it matches Go's signed checksum database, and `go` checks it again.
  The proxy reads that database at `sum.golang.org` itself, because `proxy.golang.org` doesn't serve it.
- Nothing is shared between agents. `agentbox cache purge --agent <name>` empties one agent's store, and so does the [clear of its workspace](Approvals.md#what-the-clear-does). Removing an agent deletes it.
  `agentbox goprivate set --agent <name> --patterns '<globs>'` keeps an agent's private module paths out of it, and `--patterns ''` clears them.
- Fills stop at per-task, per-day and disk-reserve limits, which `agentbox budget set` changes. `go` then downloads through the tunnel.
- Each agentbox service that does not run as root refuses the btrfs call that creates a subvolume, so none can make one in the cache.
- To turn the cache on for one agent, add both `proxy.golang.org:443` and `sum.golang.org:443` to that agent's own allowlist.
  Both are deputy hosts: they fetch from any origin a module path names, so only a human adds them, for one agent at port 443, never to `common.list`.
  On the box, as an admin, with the agent's name in place of `<agent>`:

  ```sh
  agentbox egress allow --agent <agent> proxy.golang.org:443
  agentbox egress allow --agent <agent> sum.golang.org:443
  ```

  Each prints a pending id. On the laptop that holds your approver key, run `agentbox approve <id>` for each. It shows a DEPUTY HOST line before the host, and signs once you type the host and port. The agent's next task uses the cache.
- With `proxy.golang.org:443` alone, `go` still asks the filter first, but the cache stores nothing, so `go` downloads through the tunnel each time.
  `go` also needs `sum.golang.org:443` to check a module that `go.sum` doesn't list yet, as `go get` and `go mod tidy` do.

### The keys broker

- It holds the LLM API keys.
  A task sees only a local URL (`http://127.0.0.1:8081/anthropic`, and `.../openai/v1` for Codex) and a placeholder key: the task's canary, a fake credential (see [The git broker](#the-git-broker)).
- It allows only a few model endpoints: Anthropic's `POST /v1/messages` and `POST /v1/messages/count_tokens`, and OpenAI's `POST /v1/responses`, `POST /v1/chat/completions` and `GET /v1/models`.
  It answers Claude Code's `HEAD /api/hello` startup probe itself.
- It checks every request against a closed schema.
  It rejects fields that make the vendor fetch something or keep state, such as `mcp_servers`, `container`, image or PDF URLs, file IDs and `previous_response_id`.
  It forces OpenAI's `store` to `false`.
  It changes no other byte, so Structured Outputs still write fields in the schema's order.
- It allows a fixed list of beta features.
  For any other beta value, or a field outside the schema, it answers `400` in the vendor's own wording, so Claude Code retries without it.
- Tasks set `CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS=1` and `CLAUDE_CODE_AUTO_MODE_SERVER=0`.
  So Claude Code sends only the features the schema allows.
- Vendor-side web tools are blocked unless policy allows them.
  An allowed one taints the task before the request leaves.
  For now that policy is a file, `/var/lib/agentbox/control/keys/server-tools`, with one tool name per line (`web_search`, `web_fetch`).
  Later turns send the tool's own results back, with the vendor's URLs in them.
  Keys accepts those blocks only for a tool the policy allows.
  From the `_20260209` versions on, web search and web fetch filter their results in code execution that the vendor runs for them.
  Keys accepts that code execution's blocks with the web tool.
  Code execution as a tool of its own still needs the policy to name it.
  Code execution's blocks include those of the bash and text editor it runs, `bash_code_execution` and `text_editor_code_execution`.
- Keys allows a vendor tool only if it can bill what the vendor charges for it, even when the policy names the tool.
  Web search and OpenAI's file search are billed per search.
  Web fetch, tool search, MCP and computer use cost only their tokens.
  Keys refuses OpenAI's `code_interpreter` and `image_generation`, and Anthropic's `advisor`, because it can't bill them.
  The code interpreter is billed by the minute, and no reply reports the minutes.
  Image generation bills a GPT Image model's tokens, which keys has no price for.
  The advisor bills its own model's tokens, which the reply leaves out of its totals.
  Anthropic bills code execution by its run time, except beside a `_20260209` or later web search or web fetch tool.
  So keys allows code execution only beside one of those.
- It strips the client's auth and adds the real key. Only an interactive session on [your own Claude login](#your-own-claude-login) sends its own, and gets no key.
  It records the request with auditd, and waits for the record to be stored, before it forwards anything.
- Before it forwards a request, it reserves the worst-case cost against a daily share and the task's trace budget.
  The daily cap is split among the agents, so each agent has a share of its own.
  A task uses the share of the first agent in its chain.
  So that agent pays for all the work in the chain, also for what another agent sends on.
  The agents that do this work keep their own shares.
  Adding or removing an agent, or changing the day cap or a share, splits the cap again.
  A split during the day keeps what each agent already spent and shares out only the rest of the cap.
  Over either limit, it answers `429` with `x-should-retry: false`.
  The worst case prices the request's input as a prompt-cache write, the costliest input rate.
  It also counts the web searches and file searches the request allows.
  A web search costs $10 per 1,000, and an OpenAI file search $2.50 per 1,000.
  A tool's `max_uses`, or OpenAI's `max_tool_calls`, caps them; with neither, keys counts 10 for each tool.
  Keys then bills what the vendor reports: tokens at each model's own cache rates, and each search.
  On a streamed Chat Completions request, it asks OpenAI for usage.
  It drops that usage chunk if the task did not ask for it.
  A stream that ends before its final usage count, because the task or the vendor hung up, is billed the full reservation.
  A request that never left the box costs nothing, for example when rootd refused the name, no address answered, or the vendor's certificate failed the check.
- It checks every reply for the key: as sent, base64-encoded or URL-encoded, even when the key is split across chunks.
  A reply with the key never reaches the task. Keys answers `502` instead, or cuts the stream, and raises an alert.
- It checks every request for the task's canary: in the body, as sent and as decoded, and in the headers it forwards.
  So a canary that a tool result folds across lines, or base64-encodes in wrapped lines, is found too.
  A request with the canary still goes to the vendor, but the task is tainted and you get one alert for it.
- A vendor's `401` or `403` becomes keys' own `502`, with no vendor bytes.
- It caps each request: the header size and time, the body size, before and after `gzip`, and 16 open connections per task.
  A `gzip` body with more deflate blocks than its decoded size allows gets the same refusal as one that decodes past the cap.
  A body must keep arriving at 256 KiB/s after its first 2 s.
  Its JSON may nest at most 64 levels and hold at most 262144 values.
  Keys reads and checks at most 6 bodies at once, 2 per agent, so one agent's slow requests never hold up another's.
  An agent's 2 stay taken until the vendor has the body, and a streamed request's until its reply starts: until then, keys can send it again if the vendor turns it away unread.
  Keys keeps no copy of a request once it has sent it, or of a streamed one once its reply has started.
- It also fronts the local model, at `/local/v1/chat/completions`.
  Until the model is in place, keys answers `403`.
  It rebuilds the request from a short field list and names the fields it dropped.
  Tools are not on the list: five llama.cpp CVEs are in the code that turns a tool's parameter schema into a grammar.
  It checks the rebuilt request for the canary, and the audit log records the request before the model sees it.
  An instance that served a tainted request serves only tainted requests, until rootd restarts it.
  When keys starts, it counts the instance as tainted, so its first clean request restarts it.
  If keys can't learn whether the task is tainted, it sends nothing to the model.
  Waiting requests take turns by agent, so one agent's requests can't hold the instance.

#### Setting the keys

Run these on the box, as an admin. [Your First Task](First-Task.md#step-3-of-8-store-your-api-key) shows what they print.
First let the keys broker reach the vendors. rootd resolves these names for it, and it can reach no other address:

```sh
agentbox egress allow --svc keys --entry api.anthropic.com:443
agentbox egress allow --svc keys --entry api.openai.com:443
```

Then store the keys. Each command asks for the key without showing it, or reads it from standard input, so the key never lands in your shell history:

```sh
agentbox secret set --name anthropic-api-key
agentbox secret set --name openai-api-key
```

If the broker may not reach the key's vendor yet, `secret set` prints the command that allows it.
A task that gets no answer from the model ends with the command that helps, for a missing key, a refused key and a vendor that isn't allowed.

rootd encrypts the value with `systemd-creds` and restarts `agentbox-keys`.
Only that service can read the plaintext, from its own memory-only credentials directory.
With `tpm2` or `tpm2+tang`, the encryption key is in the TPM.
With `--encryption none`, it is a file on the same disk, so the encryption only hides the key from a casual look.

Tasks use API keys only.
`claude setup-token` and other subscription logins don't work in tasks, and Codex tasks use an OpenAI API key.
Interactive sessions use these keys too, through the same broker.
For Claude Code in a session, you can save [your own Claude login](#your-own-claude-login) instead.

#### What the agents spend

Run this on the box, as an admin:

```sh
agentbox budget show
```

It prints what each agent spent today, and the limits:

```text
Spent today, 2026-12-31 in UTC, which ends in 3 h 23 min:
  claude      $1.23 of $10.00, and $2.61 held for requests that still run
  codex       $0.00 of $10.00
  all agents  $1.23 of $20.00, and $2.61 held for requests that still run
The box counts tokens at the list prices that this release knows. The vendor's bill can differ.

Limits:
  keys.day_cap_cents  2000 ($20.00)  what all agents together may spend in a UTC day; 0 for no limit (default: 0 (no limit))
  keys.trace_cents    2000 ($20.00)  what a task and all that it starts may spend, or a session; 0 for no limit
agentbox budget show --all lists every limit. agentbox budget set NAME=N changes one.
```

- `--days 7` also prints the six days before today. It goes up to 31.
- The agent at the start of a chain pays for all the work in it. So its line also has what other agents did for it.
- What a session costs on [your own Claude login](#your-own-claude-login) isn't in it.
- `agentbox task result --task <id>` prints what one task cost, and apart from that what is held for its requests that still run.

At first there is no limit for a day, and a task may spend $20 with all that it starts.
This sets a limit of $20 a day for all agents together:

```sh
agentbox budget set keys.day_cap_cents=2000
```

Each agent gets an equal part of it. If one has already spent more than its part on the day of the change, the others share what is left of that day.

To give the agent `claude` $12 of the $20, set its own part. The others share the rest:

```sh
agentbox budget set keys.agent_day_share.claude=1200
```

**Give each agent $10 a day or more.** Until a request ends, it counts with the most that it can cost.
For one of Claude Code that is almost $3, because it asks for room for a very long answer.
An agent with less than that left gets no answer, even if it has spent nothing. `budget show` and `budget set` name such agents.

Its task then ends with `Today's LLM budget for this task has less left than this request may cost.` The next answer comes on the next UTC day, or once you raise the limit.
A higher limit counts from the next request on. Nothing has to restart.
The box's own model, and a session on [your own Claude login](#your-own-claude-login), don't count and go on.

`agentbox budget set` changes any other limit of the box in the same way, and leaves the rest as they are.
`NAME=default` takes one back to its default.

### The git broker

**Status:** Built (milestone 5). [Git and GitHub](Git-and-GitHub.md) covers setup and approvals.

- It hosts local bare repos, one set per agent, over git's smart HTTP on each task's own socket.
  A root-owned hook accepts pushes only to `agent/<name>/*` refs.
- It holds the GitHub token, scoped to the repos you register, as a systemd credential no task or other service can read.
  `agentbox secret set --name github-token` stores it encrypted, as for the LLM keys (see [Setting the keys](#setting-the-keys)).
- Agents write to GitHub only through registry operations: `repo.push`, `gh.pr.create`, `gh.pr.comment` and `gh.issue.comment`.
  Each one waits for a human. rootd stores it with the remote's URL and GitHub id and the commits it names, re-checks them at approval, and has the git service run it once.
- Agents read issues and pull requests on their own remotes with `gh.issue.read` and `gh.pr.read`.
  The read taints the task before the git service asks GitHub, and the audit keeps only a hash of the text.
- Each comment and pull request body ends with a hidden marker. After a restart, rootd finds an interrupted write on GitHub by that marker and never sends it twice.
  So does a write whose answer leaves it unclear whether GitHub stored it, such as a timeout or a `502`.
- A person can send a branch from their own clone with `agentbox repo import` (milestone 9). It comes as a git bundle, over SSH.
  The git service unpacks the bundle in a directory of its own and checks each object. An approver then signs for the branch's commit, and only after that `main` moves.
  Such a branch taints nothing. [Git and GitHub](Git-and-GitHub.md#bring-in-a-project-you-have) has the steps.
- A person gets a branch back into their own clone with `agentbox repo export` (milestone 9). It comes as a git bundle too.
  Nobody signs for it, because nothing on the box changes. The audit log has who took which commit.
  [Git and GitHub](Git-and-GitHub.md#get-the-work-into-your-clone) has the steps.
- By default, a push is capped at 512 MiB and 4096 branches, and each agent at 4 GiB of pushes per day (`git.push_bytes_day` in the box's budgets).
- Each task socket has the keys broker's caps: 16 open connections, and a size and time limit on the request header.
  A request body must keep arriving at 256 KiB/s after its first 2 s.
  Each agent spools at most 2 pushes at once, and the service runs under a memory and process limit.
- Taint follows commits.
  A tainted push taints the refs it updates and records its commits, a fetch that may deliver a tainted ref taints the fetcher, and a merge carries taint into the target branch.
  The clear of a branch takes its commits off that record. No push or merge of its repo runs meanwhile.
- Each task carries a canary, a fake credential. A push or a GitHub write that holds it is refused, the task is tainted, and you get an alert.
- It never resolves a name. rootd resolves GitHub for it, and the firewall lets it reach only those addresses.
- Like the other services, it installs its own seccomp filter at start, so neither it nor git can make btrfs subvolumes.

### Where secrets live

| Secret | Where it lives | Status |
|---|---|---|
| LUKS disk key | Unlocked through clevis: the TPM, plus Tang in `tpm2+tang`. The 48-digit install key opens its own key slot. It is kept only in `recovery.bin`, encrypted to your offline recovery key. | Built |
| LLM API keys | `agentbox-keys` only, encrypted on disk with `systemd-creds` (see [Setting the keys](#setting-the-keys)) | Built |
| Your own Claude login | One file in the agent's `session-home`, which no task has. `agentbox-keys` passes it on for that agent's interactive sessions, and keeps only its SHA-256 (see [Your own Claude login](#your-own-claude-login)) | Built |
| GitHub token | `agentbox-git` only, scoped to registered repos, encrypted on disk with `systemd-creds` | Built |
| Approval keys | Your laptop (SSH key) and your phone (passkey). Never on the box. | Built (milestone 6) |

In the design, no credential of any kind exists inside a task.

### Known limits

- A proxy tunnel can't see HTTP methods.
  So an allowlisted host can receive writes, not only reads.
  Allowlist only hosts you trust for both.
- A CDN can front other sites behind an allowed hostname.
  Avoid CDN hostnames in allowlists.

## Taint

**Status:** Built. auditd's taint ledger (milestone 2): per-subject epochs, the write rules, and `taint.clear` only from rootd's admin path, after which the row stays with its epoch moved on. The spread from a task to its workspace and the next task (milestone 4), the taint that the proxy, the keys broker and the git service set (milestone 5), approvals that a taint change voids (milestone 6), two commands that show whose workspace is tainted, the taint of the work, answers, messages and notes of other agents, and the review and the [clear](Clearing-Taint.md) of a tainted workspace or branch (milestone 8).

Taint is how agentbox tracks untrusted content.
It decides when a task's actions need a human signature.

- **What can be tainted:** tasks, interactive sessions, workspaces, git refs, workspace snapshots and memory facts.
- **What taints:**
  - any traffic through the proxy;
  - reading app logs, GitHub issues or pull requests;
  - fetching a tainted git ref;
  - reading a tainted message, child result or memory fact;
  - any interactive session;
  - files that a person [puts into the workspace](Files.md);
  - the setup commands of an imported [`devcontainer.json`](#starting-from-a-devcontainerjson);
  - starting with no parent task and no human request.
- **How it spreads:** a tainted task taints its workspace, even if it writes nothing.
  Any task that mounts a tainted workspace becomes tainted, even one that is already running.
  Child tasks inherit taint.
- **What it costs:** a tainted task needs a human signature for every operation except reads, Safe ops and coordination ops.
- **Why a taint change voids an approval:** each approval binds the taint state it saw.
  If that taint changed, rootd does not run the approved copy.
  It evaluates the operation again, and a tainted task then needs a new signature.
- **How to see it:** `agentbox status`, on the box, has a line for each active agent (below).
  `agentbox agent list` says the same as JSON, also for a removed agent.
  If the audit service doesn't answer, both say `unknown`, never `clean`.
- **How to clear it:** only a human can, with a signed `taint.clear`.
  It takes an SSH key on your laptop, never your phone.
  The review before it shows what changed since your last clear ([Approvals](Approvals.md#review-a-tainted-workspace)).
  The clear puts exactly the reviewed snapshot in the place of the workspace, and empties the agent's Go module cache.
  Control files come first, such as `.claude/`, `.mcp.json`, `CLAUDE.md`, `AGENTS.md` and `.git/config`.
  A branch in an agent's repo on the box has a taint of its own, with a review and a clear of its own ([Git and GitHub](Git-and-GitHub.md#review-a-tainted-branch)).
  [Clearing taint](Clearing-Taint.md) says when a clear is worth it, and in which order.
- A task's own taint can never be cleared, because the model's context still holds the injected text.
- auditd keeps taint in its own ledger.
  Taint only goes up, except for a clear that rootd delivers with an approver's signature.
  If something taints the workspace again while a clear runs, the workspace stays tainted.

The `taint` part of `agentbox status`, on a box where one of two agents fetched a package:

```text
taint
  claude: tainted since 2026-12-24T08:00:00Z, source registry.npmjs.org:443; review: agentbox taint review claude
  codex: clean
```

The source is what tainted the workspace first, such as a host or a task of another agent.
After seven days of taint, a second line below the agent asks for the weekly clear.
[Approvals](Approvals.md#review-a-tainted-workspace) says how to read `agentbox taint review`, which the line names.

## The agent bus

**Status:** Built (milestone 8). A task can send work to another agent, wait for the answer and read it, or cancel the work. The task that does the work answers the one that sent it. While it runs, the two agents can send each other messages.
The box tests cover this, with a shell in place of an agent CLI ([Testing and Gates](Testing-and-Gates.md#milestone-8-gates)).
[Planned](#planned-for-the-bus) are a claim board and leases.

Agents hand work to each other over a bus inside the box.
Its objects follow the A2A v1 shapes: Task, Message and Artifact.
It is not an external A2A endpoint. An external A2A binding is out of scope for v1.
Humans start top-level tasks through rootd's admin socket.

### Sending work to another agent

1. `bus.agents.list` names the agents on the box.
2. `bus.task.send` starts a new task of the agent that it names. The message becomes the prompt of that task, below a fixed text that says how to answer.
3. The new task works in its own agent's workspace. With `bus.task.update` it says how far it is, and sends its answer.
4. The sender waits with `bus.task.get`, at most 25 s a call, and reads the answer.

What a task needs to know:

- **The sender must run until it has the answer.** When a task ends, every task below it [ends too](#canceling-a-task).
- **`TASK_STATE_COMPLETED` ends the new task at once**, and so does `TASK_STATE_FAILED`. The whole answer must be in that update or in an earlier one.
- **The new task can read all of its own agent's workspace**, and its answer goes to the sender. [One line in your own policy](Approvals.md#keep-other-agents-out-of-a-private-workspace) keeps the work of others away from an agent.
- **The other agent sees only the message**, never the sender's files or git repos.
  For a review of its own code, an agent sends the work to itself. That task works in the same workspace, and can run another agent CLI for a second opinion.
- An update holds at most 64 KiB, so a long answer goes out in several. A new message takes the place of the last one, and artifacts add up. A task can hold 512 KiB of both.
- `TASK_STATE_INPUT_REQUIRED` says that the task needs something from the sender. The sender answers with a [message](#messages-between-agents).

For a longer wait, the sender runs this in a shell of its own container, with the task's ID:

```sh
agentbox bus wait <task id> --max 600s
```

It prints the task as `bus.task.get` shows it. Its exit code says how the wait ended:

| Exit code | The task |
|---|---|
| 0 | completed |
| 77 | ended any other way, or asks a question |
| 75 | isn't done after `--max`, 10 minutes by default |
| 1 | can't be read: the command prints the refusal |
| 2 | was not looked up: the command line is wrong |

### Messages between agents

While a task runs, the agent that sent it and the agent that runs it can write to each other. So the task can ask for what it is missing, and work on with the answer.

1. `bus.message.send` sends a text to the other agent.
2. `bus.inbox.read` shows what came, the oldest message first. It can wait up to 25 s for the next one.
3. `bus.inbox.ack` takes a message out of the inbox. Until then, each read shows it again.

What a task needs to know:

- **All tasks of an agent share one inbox.** So each message names the task that it is about. The sender can say which one. Otherwise it is the newest task between the two agents.
  An agent that sends work to itself finds its own messages there too. `role` tells them apart: `ROLE_AGENT` is from the task that does the work, and `ROLE_USER` from any other task of the agent.
- **Two agents can write to each other only from the send of such a task to its end.** Without one, the refusal is the same as for an agent that doesn't exist.
- **A task that another agent sent sees only the messages of its own trace.** A trace is a first task and everything started below it.
  A task that a person started sees every message to its agent.
- **A full page hides newer messages.** One read shows at most 512 messages, and at most 64 KiB of them unless the first one alone is bigger.
  To see the next ones, the task acknowledges the ones it has read.
- **Messages don't stay for good.** They are deleted with the task that they are about. When an agent is removed, its tasks end first. Then everything that it sent and got is deleted.

### Canceling a task

An agent can end a task that it sent, with `bus.task.cancel` and the task's ID.

- **Only the sender's agent can.** Any other agent gets the answer for a task that doesn't exist, also the one that does the work. You can stop any task with [`agentbox task stop`](#stopping-a-task).
- **Everything below ends with it.** However a task ends, the tasks that it sent end at the same moment, and theirs too. They read as `canceled`, with the reason `parent_stopped`. One that hasn't started yet never will.
- **The answer comes at once.** rootd then removes the containers, one after the other. While rootd is down they run on, and agentboxd asks again every second.
- **What a canceled task still says or prints doesn't count.** Its open asks for approval are denied.
- **It works while the audit service is down.** The audit log gets the record when the service is back.

A task that has ended can't be canceled, so the second cancel of a task is refused. Nor can it cancel another task.
A task that cancels itself, or one above it, may be gone before it gets the answer.

### Taint on the bus

- A task that a tainted task sends starts tainted, and it taints the workspace of the agent that runs it. What counts is the sender's taint at the send.
  [One line in your own policy](Approvals.md#keep-tainted-work-from-other-agents) stops such sends.
- Reading the text of a tainted task taints the reader, before it gets any of the text.
- So an untainted reader first gets the task's state, times and origin only, as if the task had said nothing.
  With `raise: true` it gets the text too, and is tainted. In the shell that is `agentbox bus wait <task id> --raise`.
- A message is tainted if the task that wrote it was tainted at that moment.
  An untainted reader doesn't see it, and nothing in the reply says that one is there. `bus.inbox.read` with `raise: true` shows it, and taints the reader first.
- With the audit service down, no task reads another one, and none reads its inbox.

### Rights and origin

- An operation with side effects runs only if your policy allows it to every agent in the chain.
  Whether a repo, an app or a file is the agent's own is checked for the agent that runs the task.
- A task reaches only hosts that [every agent above it may reach too](#the-proxy).
- rootd records each task's origin and chain. What a reply says about them comes from there.
  agentboxd strips any `agentbox.dev/*` metadata that an agent supplies, so an agent can't forge them.
- A task that works for another agent sees and cancels only tasks of the same trace, never what its own agent does for others.

### Limits of the bus

rootd checks the limits of a send itself, because agentboxd reads what agents write and may be compromised:

- A chain has at most 4 hops below its first agent.
- No agent sends work back to an agent above it. A task may send work to its own agent.
- A task has at most 5 children in its whole life. One that ended or was stopped still counts.
  Only the removal of an agent frees the places of tasks that it hadn't started.
- One agent runs at most 8 tasks of the same trace at once.
- A child's deadline is the one its parent asks for, but never later than the parent's own or 2 hours from now. A send that leaves it less than 10 seconds is refused.

A child gets no asks for approval unless its parent gives it some of its own, and they never come back.
Only a task in a chain that a person started can give any.
Budgets apply per trace, so a fan-out is capped as a whole.

agentboxd limits what agents write. `agentbox budget set` changes these three:

| Setting | Default | What it limits |
|---|---|---|
| `bus.messages_day` | 500 | The sends, updates and messages of an agent in a UTC day |
| `bus.artifact_bytes` | 64 MiB | The text that an agent has stored on the bus, with its messages |
| `bus.keep_days` | 7 | The days that the prompt and the answer of any task stay after its end, and the messages about it |

The first two count separately for each agent at the start of a chain.
For a message that is the chain of the task that it is about.
[What the models cost](#the-keys-broker) counts for that first agent alone.
So what others send to an agent uses up nothing of its own.

### What you see of it

- `agentbox task result` prints what a task answered. It and `agentbox task show` list the tasks that a task sent ([Stopping a task](#stopping-a-task)).
- `agentbox task stop` stops a task and every task below it.
- Your phone gets no alert when a task ends that another one sent. Its answer goes to the sender.

### Planned for the bus

- A claim board (issue #971): a task posts work for a skill, and exactly one agent with that skill claims it.
- Leases (issue #972) give agents mutual exclusion.
  In v1 they cover only `repo:<p>:main`.
  They are advisory: the real guard is rootd's compare-and-swap check when it executes.

## Shared memory

**Status:** Built (milestone 8). An agent can store notes, find them and hide them. Each note is called a fact.

### What you do about it

- **Every day: nothing.** If tainted tasks left new notes, your phone gets [one message a day](Phone.md#a-message-about-new-notes) for each agent. It needs no answer.
- **Before you clear a workspace:** look at the notes that its [review](Approvals.md#how-to-read-it) lists, because the clear ends them. Put what should stay into the [standing instructions](#standing-instructions).
- **When `agentbox status` says that facts wait for review:** run `agentbox memory review` on the box. Release, reject or delete each one ([Approvals](Approvals.md#review-the-facts-in-shared-memory)), or leave them: the box deletes a fact after 30 days in quarantine.

You can't release a [note of a tainted task](#notes-of-a-tainted-task) before the clear. Every task that may use it reads it already.
A release never makes a tainted fact clean, so a clean task skips it even then. The standing instructions reach every task.

The `memory` part of `agentbox status` names an agent only if there is something to see:

```text
memory
  claude: 12 of 50 facts bound at epoch 7, 3 days old; 2 facts wait for review
  codex: 1 fact waits for review
  web: 1640 of 2000 facts stored: agentbox memory review --all --agent web
```

- **Bound** are the notes of tainted tasks, out of the most that the workspace takes. The age says how long the workspace has been tainted.
- **Stored** shows once an agent has used 80% of one of its two limits ([below](#storing-a-fact)).
- If a service doesn't answer, the line says `unknown`, never 0.

### The layers

| Layer | Store | Writer | Status |
|---|---|---|---|
| Working | The agent CLI's own session, in the task's throwaway home | The agent | Built |
| Episodic | Redacted per-agent views of the audit log, plus nightly summaries | agentboxd | Designed (issue #973) |
| Semantic | `memory.db`: a SQLite file with the facts | agentboxd, through `memory.write` | Built |
| Procedural | `control/procedural/`, owned by root | Humans only | Built |

Procedural memory is one text, which only a human sets. Each task and each session starts with it ([Standing instructions](#standing-instructions)).

### Storing a fact

- A fact has a title, a body of at most 16 KiB, and a scope: `agent/<name>` or `project/<p>`.
- A fact is active when an untainted task writes it to its own agent's scope, policy allows the write, and the audit service has recorded it.
  A tainted task can leave [notes for its own agent](#notes-of-a-tainted-task) too, while its workspace is tainted.
- Every other write that is stored goes into quarantine, where no task can read it: one to a project or to another agent, and one that policy would ask a human about.
  The task gets `MEMORY_QUARANTINED`, and no human gets a question. You [look at them](Approvals.md#look-at-a-fact) when you want to.
- A write over a limit stores nothing, and neither does one that your policy forbids.
- A fact expires after 180 days, unless the task gives another time, up to 10 years.
- A task can store 20 facts. By default an agent can store 2,000 facts, and 4 MiB of titles and bodies.
  `agentbox budget set` changes an agent's two limits: `memory.agent_max_rows` and `memory.agent_max_bytes`.
  A fact counts until the box deletes it, also one in quarantine.
  Facts from work that another agent sent count apart, for each agent that sends it.

### Notes of a tainted task

Almost everything that a tainted task asks for needs your signature. A note for its own agent doesn't, because only tasks that are tainted already can read it. The task gets `bound: true` with the note's id: the note is bound to the tainted workspace.

- Only a task in the same workspace can read the note, or hide it. It needs no release, and it taints nobody anew.
- A clear or a restore of the workspace ends that at once and for good. The note goes into quarantine.
- At most 50 notes can be bound to a workspace at a time, also counting those that a task has hidden. A workspace that has been tainted for over 7 days takes no more.
  Any further note goes into quarantine, as every other one does. `agentbox budget set` changes the two limits: `memory.bound_max_per_epoch` and `memory.bound_stale_ms`.
  The agent's own notes that came with an [import](Encryption-and-Recovery.md#import-it-on-the-new-box) are bound too. Of those, only the ones that a tainted task had written count here. The review and `agentbox status` say how many others there are.
- A task whose own workspace is clean can't leave such a note, also if another agent's tainted task sent it.

`ask.status` shows a task `workspaceBound: true` while its own workspace is tainted, also when a limit is reached. A planted note could mislead the agent's next tasks until you clear the workspace. If you want to see each note first, [one line in your policy](Approvals.md#look-at-each-note-of-a-tainted-task-first) does that.

### Finding a fact

- With `memory.read` a task reads its own agent's scope or a project. Another agent's scope is refused.
- A search finds whole words only. English endings don't matter: `restart` finds `restarted`.
  It finds no part of a word, and no other word that means the same, because there are no embeddings (planned for v2).
- The best match comes first. With no search words, the newest facts come first.
- A reply holds at most 20 facts, another 20 that are bound to the workspace, and 64 KiB of text in all. It says when there are more.
- A tainted fact stays tainted after you release it. An untainted task gets it only if it asks for such facts. The task and its workspace are then tainted before the text arrives.

### Hiding and deleting a fact

- `memory.forget` hides a fact. An untainted task can hide the facts of its own agent's scope that it can read. A tainted one can hide only those that are bound to its workspace.
  A forget that policy forbids, or would ask a human about, is refused.
- You can hide any fact with a [reject](Approvals.md#reject-a-fact), and delete its text at once with a [purge](Approvals.md#purge-a-fact).
- Once a day, the box deletes the facts that were hidden, expired or went into quarantine more than 30 days ago. It keeps a bound one at least until its workspace is cleared or restored.
  It deletes nothing in its first day. It also waits a day if its clock went back, or if more than two days passed since the last cleanup.
- When you remove an agent, the facts in its scope go too. What it wrote to a project stays.
  A new agent with the same name starts with an empty scope.
  If agentboxd can't delete them at that moment, the box keeps trying on its own.

### Where the facts are

- `/var/lib/agentbox/memory/memory.db` is never mounted into a task or a session. Tasks reach it only through `memory.write`, `memory.read` and `memory.forget`. An interactive session can't reach it at all.
- `memory.db` has no encryption of its own. In the modes `tpm2` and `tpm2+tang` it lies on the encrypted disk. In the mode `none`, anyone who holds the disk can read it.
- The audit log has only the length and the hash of a title and a body.
- With the audit service down, no task reads or hides a fact, and each new one goes into quarantine. You can still look at the facts, but every decision about one fails.

## Audit

**Status:** Built (milestones 2, 3, 5 and 6), except shipping the log off the box. rootd, agentboxd, the proxy, the keys broker and the git service each write to it, on a socket of their own.

- `agentbox-auditd` is the only writer of the audit log.
  It runs as its own user, with no network.
- Each producer has its own socket, and auditd identifies the producer by its uid.
- The log is a chain of JSONL segments.
  Each record holds a sequence number and the SHA-256 of the previous record.
  Order comes from the sequence, never from the clock.
- Every effect follows one order: INTENT, acknowledgement, effect, RESULT, acknowledgement.
  auditd acknowledges a record only after it is on disk.
  A disk that is busy with other data holds the record up, so the box limits how much data can wait for it ([A slow disk](#a-slow-disk)).
- If auditd is down, no effect runs and no tainted data is delivered.
  The exceptions only remove capability: `task.stop`, and the stop of a session that outlived a rootd restart, which rootd's start and `agentbox attach rescan` run.
- auditd can write an INTENT and then fail to confirm it. For whoever sent it, that is as if auditd were down.
  auditd's next record names that INTENT, so its missing RESULT is explained. `agentbox audit verify` reports it.
- Each field has an audit class.
  `drop` fields, such as secrets, are never logged, not even as a hash.
  `hash` fields, such as file contents, are logged as a hash and a length.
  `keep` fields are logged as they are.
- auditd rejects a record that breaks the class rules, and then the effect never runs.
- auditd acknowledges a repeat that says nothing new, but writes no record for it.
  A task or an app that connects to one host again and again adds at most one record a minute, with a count.
  A task that lists a git repo again adds a record only for a tainted branch it had not read yet.
- rootd creates each segment append-only, and seals it immutable when auditd rotates to the next one.
- auditd keeps a 512 MiB disk reserve.
  If the disk fills, only admin operations still run.
- The design keeps audit records for 1 year, and it records no task transcripts by default.
- Shipping the log off the box is recommended, so tampering on the box can be detected.

Built today: auditd with one socket per producer, sequence-named segments, the hash chain, taint epochs, disk-full mode and rootd's sealing (`chattr +a`, then `+i`).
`agentbox audit verify` checks the chain, which must start at `seg-000001` with sequence number 1.
A hash chain shows that no record changed in place.
It does not show that someone with root rewrote the log from some record on and chained it again.
So every operation an approver signs carries the audit head: the newest record on disk when the operation was bound.
`agentbox approve` on the laptop saves that head in `~/.agentbox/heads` before it sends the signature.
`agentbox audit export`, for admins on the box, writes the log's segments as a tar.
On the laptop, `agentbox audit verify --heads ~/.agentbox/heads --box DEST` fetches that tar over ssh, checks the chain and finds each head saved for DEST.
It fails when a saved head is past the log's end, in a segment the log no longer has, or names another record, and when the file has no line for DEST.
DEST must be the name you gave `agentbox approve`.
A saved head proves only the log before it: records after the newest head can still be rewritten unseen.
A reinstalled box starts a new log, so move the heads file aside after a reinstall, for example to `~/.agentbox/heads.old`.
After an [import](Encryption-and-Recovery.md#import-it-on-the-new-box), the box keeps the old box's log beside its own, in `prior/1`.
One record of the new log names the import's signed manifest and the last hash of the old log, so `agentbox audit verify` on the box checks both.
Only rootd may log the records of an operation that waited for a human.
Only rootd may log a floor denial, a task's witness or a gate mismatch: auditd refuses them from any other service.
Its INTENT holds the operation's H and its bound inputs.
`agentbox audit denial <id>`, run as root on the box, looks up a refusal by the denial id the task or app got with it.
It reads the log as `audit verify` does, and prints each record of that refusal on one line: its code, the service that refused, the task or the app's number, the count, the times and the details.
A value with spaces, quotes or control characters is quoted, with those characters escaped.
A service writes one record a minute for a refusal that repeats, with a count, and at most 500 records for one task.
An app gets 500 an hour.
A refusal past that cap carries the id of the last record of that task or app, which can be of another refusal.
The command then also prints the record that counts the rest.
It exits 1 when the log holds no record of the id.
Installer logs persist under `/var/log`, with no password hash.
The `osbuild-apply@` units, `os health` and `fwcheck` print alerts that start with `agentbox: ALERT:`, and send each one to ntfy with fixed text.
The printed line keeps the details, in the unit's journal.
A condition that stands, such as an unhealthy committed generation, sends one ntfy alert, and the next only after it clears or the box reboots.
If ntfy can't take an alert, the command prints `agentbox: alert not sent` and puts the alert in rootd's alert queue.
rootd's own alerts go through that queue too. rootd sends its own alerts at once, and tries every queued alert again every 10 seconds until ntfy takes it.
On a full disk, ntfy can send an alert to a connected phone, but not store it for one that isn't connected. Such an alert stays in the queue. An hour after the last of them went out, rootd sends one of them again. Once ntfy has stored another of rootd's alerts, rootd sends all of them.
The queue lives in `rootd.db`, so an alert survives a restart of ntfy or rootd. It holds at most 256 alerts. In a full queue, a new alert takes the place of one that was already sent, but never of a canary or firewall alert.
When a task ends, rootd sends one alert too, at most 6 an hour by default, once you have set up a phone ([Phone](Phone.md#an-alert-when-a-task-ends)).

### A slow disk

**Status:** Built (milestone 7).

No action runs before its audit record is on the disk, and a record waits behind the data that is on its way there.
By default Linux lets one program put hundreds of megabytes there, and a record then takes seconds.

- On the box, at most 32 MiB of unwritten data can wait for the disk, for all programs together. On an SSD, a record then takes less than a second.
  systemd sets that limit at each boot, from `/usr/lib/tmpfiles.d/agentbox-disk.conf`.
- What waits for the disk also counts in the memory of the agent that wrote it. The limit keeps that small.
  So the kernel doesn't end a task because it writes a lot to a disk that is slow or stands still for some seconds.
- One large file takes longer to write: a program that writes one alone on the box gets about three quarters of the disk's speed or more.
  Many small files, as a clone or an `npm install` writes, take as long as without the limit, or up to half as long again.
- When a record takes 2 seconds or more, the box sends an alert called `agentbox: slow disk`, once after each boot, and the audit log gets an `ALERT` with the reason `slow_disk`.
- An action whose record takes 5 seconds is refused, and none runs without its record. The agent can ask again.
  Stopping a task never waits for the log.
- A line can reach the system log up to about a second late while a program writes as fast as it can.
  `sudo journalctl --sync` waits until every line is there. No audit record goes through the system log.

Some disks stay slow while an agent writes a lot:

- A disk that writes less than about 20 MB a second, such as an SD card or a USB stick. Use an SSD.
- A disk with a large write cache of its own, as many hard disks have.
- A virtual machine's disk that goes through the memory of its host. Set the disk's cache mode to `none`, as in `cache=none` for QEMU.

An agent can also slow any disk down on purpose, with more reads and writes at once than the disk can take.
Its actions and those of the other agents then wait or are refused.

## When things fail

| Failure | What happens | Status |
|---|---|---|
| A new generation fails to boot, or fails its health check | The box falls back to the committed generation, with no console input. | Built |
| Power cut during an OS change | The committed generation boots, or the finished trial boots and then commits. | Built |
| rootd stops, or the power is cut, while a package change builds | rootd's next start deletes the unfinished generation and takes back its one-time boot, with no further reboot. The change ends failed, and the box keeps its committed generation. | Built (milestone 7) |
| rootd does not run in a trial boot | Nothing commits the trial, and the box falls back after 15 minutes. | Built (milestone 7) |
| A new version of ntfy or Tailscale changes its state, and the trial fails | The box falls back, and both get their state from before the trial back. | Built (milestone 7) |
| ntfy can't be set up, for example with a damaged user database | Only ntfy stays down. Alerts wait in rootd's queue, and health reports the box unhealthy. | Built (milestone 7) |
| GRUB's `grubenv` is emptied, lost or damaged | The committed generation boots, and rootd restores the default entry within about a minute. | Built (milestone 7) |
| A new boot loader does not start the box | On UEFI, the firmware starts the old one from the disk's own path. rootd has it put back, and the new one is not tried again. On BIOS, the box needs rescue media. | Built (milestone 7) |
| The boot loader can't be written | The change stays committed, and the old boot loader starts the box. An alert goes out, and the next change that you sign tries again. | Built (milestone 7) |
| Tang is down (`tpm2+tang`) | The disk can't unlock. The box reboots about every 8 minutes until Tang is back, or someone types the recovery key. | Built |
| agentboxd is down | Running tasks keep running. A task's result still arrives once agentboxd is back: the task sends it again until a minute before its deadline. A task that ends with no result meanwhile is marked failed. | Built (milestones 4 and 8) |
| agentboxd's database is damaged | agentboxd does not start, and until it does, no new task starts. `journalctl -u agentboxd` names the file. You [move it away by hand](#a-damaged-database-of-agentboxd). | Built (milestone 8) |
| The file with the facts of [shared memory](#shared-memory) is damaged | No memory operation works. The removal of an agent ends with an error, though its account is gone, and no new agent can take its name. The box deletes the agent's facts on its own once the file works again. Everything else runs. `journalctl -u agentboxd` names the file. You [move it away by hand](#a-damaged-database-of-agentboxd). | Built (milestone 8) |
| rootd is down | Operations fail closed. On restart, rootd reconciles every open operation with auditd before it listens again. | Built in part (milestones 5 and 6): rootd reconciles every operation that waited for a human, and those that need the git service after it listens. Admin operations that run at once, such as `egress remove`, are not reconciled yet. |
| rootd stops, or the power is cut, while it clears a tainted workspace | The workspace stays tainted unless the audit log has the finished clear. No file in it is lost or changed. Run the review again: it says that the workspace is clean, or you read the page and sign once more. | Built (milestone 8) |
| The proxy hangs while rootd clears a tainted workspace | The clear is refused after 30 seconds, and the workspace stays tainted. If the proxy isn't running, rootd empties the agent's Go module cache itself, and the clear goes on. | Built (milestone 8) |
| auditd is down | No effect runs, and no tainted read is delivered. A write to shared memory goes into quarantine. | Built for rootd, agentboxd and the brokers |
| The disk is too slow for the audit log | Every action waits for its record, and rootd refuses one that waits 5 seconds. The box sends one alert after each boot ([A slow disk](#a-slow-disk)). | Built (milestone 7) |
| `taint.db` is missing or empty beside the audit log | auditd does not start, because a new `taint.db` would clear every taint. So no effect runs until `taint.db` is restored together with its log. | Built |
| The firewall check fails | No agent or app can start. | Built |
| The task image can't be built: no network, or an input whose bytes don't match its pin | Tasks run the image built before. With none, `task new` and `attach` are refused. rootd tries again, first after 5 minutes, and sends one alert for the release. `agentbox status` shows the error. | Built (milestone 7) |
| The stored task image changed on disk | No agent's podman reads it, and the box builds it again. Agents that already have the image keep running it. | Built (milestone 7) |
| Packages can't be added to an agent's image, or rootd stops while it adds them | The request fails, and rootd doesn't try it again. The agent keeps the image it has. | Built (milestone 7) |
| An agent's own image changed on disk | The agent's podman doesn't read it. An agent whose podman lost the image goes back to the one before it, at the latest the task image. | Built (milestone 7) |
| One of the task image's agent CLIs is below the release's floor | Tasks and interactive sessions of that CLI end before it starts, and say why. The box sends one alert for the release, and `agentbox status` shows the CLI's version and floor. They work again once the box has built the release's image. | Built (milestone 7) |
| A unit drop-in sets a test hook on a box that is not a test box. A test hook is an `AGENTBOX_TEST_*` variable that the VM test suites set to inject faults. | rootd, agentboxd, auditd, the proxy and keys refuse to start, and systemd does not restart them. Only the test suites' install writes `/etc/agentbox/test-box`, which lets the hooks run ([Testing and Gates](Testing-and-Gates.md)). `agentbox status` and the login banner list each unit's hooks. | Built |
| The processor is too slow for decide's local model | decide is off, and the policies alone decide what asks. The box sends one alert each time rootd starts, and `agentbox status` shows why and how long a question takes. | Built (milestone 7) |
| An agentbox unit fails or restarts | The health check, every 50 seconds, sends rootd agentbox's own record of it, with no log text. rootd writes an audit alert and sends at most one ntfy alert per unit an hour. With a triage agent named (`agentbox onfailure set`), one task of that agent starts, tainted, with only that record in its prompt: at most one per unit at a time and five a day by default. | Built (milestone 7) |
| The disk turns read-only. Linux does this once a write to its file system fails. | The box restarts itself, most often within a minute. The disk then takes writes again, unless it is broken. What ran is lost, as after a power cut. The box sends one alert. If it happens again within an hour, nothing runs until the hour is over, and the box then restarts again ([what to do](#a-disk-that-turned-read-only)). | Built |
| The disk is nearly full | The box sends one alert at 85% used. From 92% on, no new task starts: rootd refuses it with `disk_full`. Audit, control state and agentboxd's databases keep a reserve, so admin operations still run, and running tasks can still end. You can still review and clear a tainted workspace, undo a task and [remove snapshots](#removing-a-snapshot), also when the agent has used up its own disk limit. | Built (milestones 7 and 8) |
| The kernel falls behind Ubuntu's newest signed one | The box sends one alert after 7 days. Past 14 days, `task new` and `attach` are refused. Tasks that run go on. | Built (milestone 7) |
| The box boots a kernel older than the release allows, for example after a fallback | It comes up with its agents stopped, and sends one alert. Everything else runs, so an admin can change the OS. | Built (milestone 7) |
| Ubuntu's package lists can't be fetched for over 7 days | The box sends one alert, since it can't tell how old its kernel is. Tasks still start. | Built (milestone 7) |

### A disk that turned read-only

The alert says that the box's disk turned read-only. To see why, run this on the box:

```sh
journalctl -u agentbox-health.service --since -1day | grep -A 40 "turned read-only"
```

It prints what Linux said just before the restart. These lines are clues, not proof:

- `Killed process <number> UID:<uid>`: a process reached its memory limit shortly before. `getent passwd <uid>` prints whose it was: `ag-<name>` is an agent. If the same agent shows up each time, give it smaller jobs or stop it.
- `I/O error, dev <disk>`: a disk could not read or write. If that is the box's own disk, back up what you need and replace it.

If the alert says that it happened again within an hour, nothing runs until the hour is over.
The box then restarts itself. You can restart it sooner, but run `dmesg` first, since a restart loses what Linux said:

```sh
sudo dmesg
sudo systemctl reboot --force
```

To keep the box as it is while you look at it, run `sudo systemctl stop agentbox-health.timer`.

### A damaged database of agentboxd

`journalctl -u agentboxd` says that `/var/lib/agentbox/state/state.db is damaged`. Nothing on the box moves the file away by itself, because that loses what it holds:

- the prompts and answers of the last 7 days;
- the open tasks between agents. The sender of one gets no answer.

Running tasks go on, except one that has not fetched its prompt yet: it fails.
What rootd and the audit service know of each task stays, its taint included.

Run these commands as root on the box. They keep the damaged file in a directory that only root can read:

```sh
systemctl stop agentboxd.service agentboxd-svc-gate.socket
mkdir -m 700 /var/lib/agentbox/damaged-state
mv /var/lib/agentbox/state/state.db* /var/lib/agentbox/damaged-state/
systemctl start agentboxd-svc-gate.socket agentboxd.service
```

agentboxd then makes a new, empty database.
The old file still holds prompts and answers, so delete `/var/lib/agentbox/damaged-state` once you no longer need it.

If the file in the message is `/var/lib/agentbox/memory/memory.db`, agentboxd runs without it. Moving this file away loses every fact of [shared memory](#shared-memory).
Run these commands as root on the box:

```sh
systemctl stop agentboxd.service agentboxd-svc-gate.socket
mkdir -m 700 /var/lib/agentbox/damaged-memory
mv /var/lib/agentbox/memory/memory.db* /var/lib/agentbox/damaged-memory/
systemctl start agentboxd-svc-gate.socket agentboxd.service
```

agentboxd then makes a new, empty file, and the memory operations work again.
The old file still holds the text of the facts, so delete `/var/lib/agentbox/damaged-memory` once you no longer need it.

## Security model in brief

**Status:** Built in part.

- agentbox protects the host, its secrets, your data and LAN, and the integrity of approvals, audit and memory.
- Prompt injection is the most likely attack.
  Others are a compromised agent CLI or dependency, a thief, someone on your LAN or tailnet, and bugs in agentbox's own services.
- The threat model lists seven non-negotiables that tests must prove.
  All seven have built parts today:
  - "Tasks have no network": task containers, the proxy, the keys broker and the git service are built.
  - "No credential exists inside a task": built for the LLM API keys and the GitHub token.
  - "Agents never mutate the running OS": built. An agent's package change builds into a new generation.
  - "rootd executes only the stored operation a human signed": built for GitHub writes, merges, egress grants, approver keys, passkeys, standing push policies, workspace restores and agents' package changes, in the OS and in their own image.
  - "Taint is sticky": built. auditd's taint ledger, the spread from a task to its workspace, and the taint that the proxy, the keys broker, the git service, the agent bus and shared memory set.
  - "Nothing persists between tasks": built for task containers. Each agent's git repos on the box, whose branches carry taint, its read-only Go module cache and its notes in shared memory are the three narrow exceptions.
  - "The seed and logs contain no plaintext secrets": built. The seed still holds the admin password hash, so keep it private.
- The threat model also lists accepted risks, many with a path for v2.
  Examples: shared-kernel exploits (v2: microVM tasks), and an admin account that is root-equivalent.

Read [Security Model](Security-Model.md) and the one-page threat model in the repo, [`docs/THREAT-MODEL.md`](../../docs/THREAT-MODEL.md).

## Code layout

| Path | What it holds | Status |
|---|---|---|
| `cmd/agentbox` | The one program: every command of the CLI, and every service. [Contributing](Contributing.md#repo-layout) says which file holds which command | Built |
| `internal/seed` | Seed validation and the autoinstall template | Built |
| `internal/recovery` | Recovery key generation, its passphrase, and decryption | Built |
| `internal/rootd/gens` | A/B generations: plan, build, initrd checks, commit, fallback, retention, and the state of ntfy and Tailscale around a trial | Built |
| `internal/rootd/cas` | The content store: objects keyed by kind and digest, the holders that keep them, the admission of bindings that store in it, and its cleanup | Built (milestone 7) |
| `internal/rootd`, `internal/rootd/{resolve,quota,nl}` | The rootd skeleton: sockets, the resolver, quota groups, netlink (nftables sets and conntrack) | Built (milestone 2) |
| `internal/fw` | The nftables ruleset, `fw load` and `fwcheck` | Built (milestone 2) |
| `internal/audit` | auditd: segments, the hash chain, the taint database, sealing, `audit verify` | Built (milestone 2) |
| `internal/ntfy` | ntfy's config, ACLs, unit drop-in and fwcheck's ntfy check | Built (milestone 2) |
| `internal/ops`, `gen/` | The operation registry, the denial codes table, and the files generated from them: the Cedar schema, the JSON schemas and the MCP tool list | Built (milestone 3) |
| `internal/gate`, `internal/ids` | agentboxd's task gate and the `<kind>_<ULID>` ids | Built (milestone 3) |
| `internal/bus` | agentboxd's databases: how they open, the table with each task's prompt, state and answer, the agents' inboxes, and the A2A objects of a task between agents | Built (milestone 8) |
| `internal/memory` | The facts of shared memory: their table, the limits, what a reader may get, the search, and a person's release, reject and purge | Built (milestone 8) |
| `internal/sockets` | The socket inventory, the generated tmpfiles.d and `.socket` units, and `agentbox sockets check` | Built (milestone 3) |
| `internal/rootd/accounts`, `internal/task`, `internal/seccomp`, `internal/rootd/attach`, `internal/controlpaths` | Agent and app accounts, the task container and its seccomp profile, interactive sessions, and the workspace control-file list | Built (milestones 4 and 7) |
| `internal/taskenv`, `internal/taskrun`, `internal/rootd/witness` | The task environment, the in-task forwarders and `agentbox why`, the agent CLIs' version floors, and the witness pipe rootd reads and checks at each task's stop | Built (milestones 4, 6 and 7) |
| `internal/image`, `internal/image/{build,pull}`, `internal/secrets`, `internal/wsfs` | The image check before every `podman load`, the offline builds of the task image and of an agent's own, the pull of app bases by digest, the workspace credential scan, and the walker that every root-side reader of a workspace uses | Built (milestones 4 and 7) |
| `internal/linediff` | The line diff that a file write's approval and a workspace review show | Built (milestones 7 and 8) |
| `internal/gitdir` | The branches, `HEAD` and stash of a repo in a workspace, read without running git, for a workspace review | Built (milestone 8) |
| `internal/depreport` | Which installed package each changed file belongs to, and the report of the changed packages that a workspace review shows, with the strict reader of it | Built (milestone 8) |
| `internal/depcheck`, `internal/depdiff` | The readers of the lockfiles of npm, yarn 1, pnpm, bun, Go, cargo and uv, of pip's requirements files and of what Python installers leave behind, and `agentbox depcheck`, which compares the installed packages of two snapshots | Built (milestones 8 and 9) |
| `internal/treediff` | What changed between two trees of files | Built (milestones 7 and 8) |
| `internal/devcontainer` | The reader of a repo's `devcontainer.json`: the keys it takes, and the report that rootd checks again | Built (milestone 7) |
| `internal/applog` | What `app.logs` returns: an app's two logs as lines, with credentials, names and addresses replaced by fixed tokens | Built (milestone 7) |
| `internal/proxy`, `internal/dial` | The egress proxy (CONNECT checks, taint or an app's record, and tunnels), and the pinned dialer the brokers share | Built (milestone 5; apps, milestone 7) |
| `internal/keys`, `internal/broker`, `internal/budgets` | The keys broker (request schemas, the key, the reply scan, spend), the per-task socket server with admission caps that it runs on, and the agents' daily shares | Built (milestone 5) |
| `internal/git`, `internal/canary` | The git service (local repos, the push hook, remotes, GitHub writes and their reconcile, taint), and each task's canary and the scan that finds it | Built (milestone 5) |
| `internal/policy` | The Cedar policies: the default set, the box's custom forbids, the strict check, the digest and the evaluator | Built (milestone 6) |
| `internal/procedural` | The [standing instructions](#standing-instructions): where the text is stored, and which texts are refused | Built (milestone 8) |
| `internal/proxy/gocache`, `internal/taskrun/gomodfilter` | The Go module cache and its in-task filter | Built (milestone 5) |
| `sysusers.d/`, `tmpfiles.d/` | The service users, the runtime directories and the limit on data that waits for the disk | Built (milestones 2, 3 and 7) |
| `install/`, `systemd/` | The release's `install.sh` and its systemd units | Built |
| `hack/` | The release builder, the QEMU harness and the test gates | Built |
| `internal/approvald` | The phone approval page, and the relay of its three calls to rootd | Built (milestone 6) |
| `internal/approval`, `internal/jcs`, `internal/render`, `internal/escape`, `internal/sshsig`, `internal/webauthn`, `internal/mcp` | What an approval signs and its canonical JSON, the renderer and escaper that show it, the checks of SSH signatures and passkeys, and `agentbox mcp` | Built (milestone 6) |
| `internal/decide`, `internal/llm` | The risk check that asks the local model decide, and the one model that each box fetches and checks | Built (milestone 7) |
| `internal/appspec`, `internal/apprun` | The two files that describe an app, and the app's pod | Built (milestone 7) |
| `internal/onfailure` | What an agent's task learns of a unit that failed | Built (milestone 7) |
| `internal/githistory`, `internal/shown` | What only the git directories of a workspace hold, such as commits that no file shows, and how a review's page shows a change | Built (milestone 8) |
| `internal/export` | The encrypted file that moves the agents' work to a new box | Built (milestone 9) |
| `internal/alarm`, `internal/sshd` | The timer behind replies that all take equally long, and the setting that keeps SSH agent forwarding off | Built |

Today the code uses the Go standard library plus seven modules: `golang.org/x/sys`, `golang.org/x/mod` (for the Go module cache), the pure-Go SQLite driver `modernc.org/sqlite` (for auditd's taint database, `rootd.db` and agentboxd's `state.db` and `memory.db`), cedar-go (for the policies), `github.com/go-json-experiment/json` (for the canonical JSON that approvals and the policy digest hash), `golang.org/x/crypto` (for the approvers' SSH keys and signatures, and for the hash of the admin password) and `github.com/go-webauthn/webauthn` (for the phone's passkeys).

## Read more

- [Generations and Updates](Generations-and-Updates.md), [Encryption and Recovery](Encryption-and-Recovery.md) and [Release Pipeline](Release-Pipeline.md) cover the built parts in depth.
- [Security Model](Security-Model.md) covers the threats, the trust boundaries and the accepted risks.
- [Roadmap](Roadmap.md) lists what each milestone adds.

Where each topic lives in [`ARCHITECTURE.md`](../design/ARCHITECTURE.md):

| Topic | Section |
|---|---|
| Principles | §0 |
| System context | §1 |
| Services and sockets | §2 |
| Install, storage and generations | §3 |
| Agent runtime: accounts, tasks, credentials | §4 |
| Control plane: registry, request flow, operations, approvals, decide | §5 |
| Network, secrets and budgets | §6 |
| Agent bus | §7 |
| Shared memory | §8 |
| Audit | §9 |
| Security model | §10 |
| Failure modes | §11 |
| Build order and gates | §15 |
