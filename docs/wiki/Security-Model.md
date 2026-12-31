> **Early alpha. Not for production use.** Today agentbox is an installer, an OS layer, the first host services (a firewall, an audit daemon and a root daemon), agent accounts, sealed task containers, the egress proxy, the LLM keys broker, the git service, Cedar policies and signed approvals, apps in pods, the agent bus and shared memory. No external security review has happened yet.

This page summarizes the agentbox threat model. It covers what agentbox protects, who it defends against, the trust boundaries, and the risks that remain.

To report a vulnerability, go to [Reporting a vulnerability](#reporting-a-vulnerability).

The repository has a one-page threat model for the full design: [`docs/THREAT-MODEL.md`](../../docs/THREAT-MODEL.md).

This page uses the two status words from [Home](README.md):

- **Built:** the code exists and has passed its tests in QEMU VMs.
- **Designed:** the design in [`docs/design/`](../design/ARCHITECTURE.md) describes it, but there is no code yet.

Milestone numbers refer to the ordered list on the [Roadmap](Roadmap.md). Milestones 1 to 4 are built. Milestone 5 is built and tested against stand-ins. Its 24-hour fuzz run passed. It waits for runs with a real API key, a real GitHub token and the real Go module proxy (issues #336 and #309). Milestone 6, policy and signed approvals, is built and tested against stand-ins for Tailscale and the phone. Its parsers passed their 24-hour fuzz run. It waits for runs with a real tailnet, phones and a hardware security key (issue #661). Milestone 7, apps and OS updates by agents, is built and tested against stand-ins. It waits for an app on a real tailnet and a new boot loader on a real PC (issue #1039). Milestone 8, the agent bus and shared memory, is built and tested in VMs. The parsers of both passed their 24-hour fuzz runs. v1 is the first release, and v2 is the version after it. Facts on this page describe the `main` branch at the time of writing.

Contents:

- [What agentbox protects](#what-agentbox-protects)
- [Who attacks, and how](#who-attacks-and-how)
- [Trust boundaries](#trust-boundaries)
- [What is enforced today](#what-is-enforced-today)
- [Design invariants](#design-invariants)
- [Residual risks](#residual-risks)
- [Advice for testers](#advice-for-testers)
- [Reporting a vulnerability](#reporting-a-vulnerability)

## What agentbox protects

The design protects four things:

1. **The host:** the OS generations, the boot chain, and other users.
2. **Secrets:** LLM API keys, the GitHub token, Tailscale and ntfy credentials, and the disk encryption (LUKS) key.
3. **The owner's data and LAN:** files in `/srv` and in workspaces, plus the devices on the home network.
4. **Integrity:** of approvals, the audit log and shared memory.

Built controls cover part of this today:

- the LUKS key, and the data on the encrypted disk;
- the LLM API keys, which only the keys broker can read, and which a task never holds;
- the GitHub token, which only the git service can read, and which a task never holds;
- GitHub itself, from a task: each write there waits for your SSH signature over its exact inputs, made on your laptop, except a clean task's push to a private repo under a standing push policy;
- the approvals themselves: the approval key never reaches the box, the box runs only the stored copy of what you signed, once, and it checks that copy again first ([Approvals](Approvals.md));
- the agentbox release that firstboot installs;
- the integrity of OS package changes;
- outbound traffic from agentbox's own service users, which the host firewall holds to the addresses rootd resolved;
- inbound traffic, which the host firewall drops, except replies to the box's own connections, SSH from the seed's address ranges, Tailscale traffic, DHCP replies, and IPv6 neighbor discovery and multicast listener queries;
- an audit log that records each rootd effect before it runs, and a taint ledger that only rootd's admin path can clear;
- shared memory: a note for a project or for another agent waits in quarantine until you release it, and a tainted note taints each task that reads it;
- the host and other agents, from code in a task: each task runs under its agent's own account, in a disposable container with no network, no capabilities and a seccomp profile;
- the LAN and the metadata address, from a task's egress: the proxy reaches only the agent's allowlisted hosts, at addresses rootd checked;
- the admin's terminal and later tasks, from an interactive session: its output is filtered, and tasks wait until a scan finds no copy of its login token.

What is planned and not built stands in the last column of the next table.

## Who attacks, and how

| Attacker | Way in | Defense today | Planned |
|---|---|---|---|
| Prompt injection, the most likely attacker | Web pages, package READMEs, issues and pull requests, logs, other agents' messages, shared memory | Tasks are sealed: no network, and nothing but the workspace carries over to the next task, apart from the agent's git repos on the box, its read-only Go module cache and its notes in shared memory. A task reaches the internet only through the egress proxy, to its agent's allowlist, and a model only through the keys broker. The proxy taints each task it connects. A task pushes only to its agent's repos on the box. Cedar policies decide each request, and every operation of a tainted task, except reads and safe ones such as `repo.create`, waits for your signature. What a tainted task sends to another agent starts a tainted task there, and a task that reads a tainted answer or message is tainted first. A note that a tainted task leaves for its own agent reaches only tasks in the same tainted workspace, until you clear or restore that. Every other tainted note waits in quarantine, where no task can read it until you [release it](Approvals.md#review-the-facts-in-shared-memory) with a signature. A released one still taints each task that reads it. Only you can clear a tainted workspace or branch, with a signature after your review ([Clearing taint](Clearing-Taint.md)). An agent you run outside a task is not confined. | A benchmark of these defenses, with instructions hidden in what a task reads and false notes in shared memory (milestone 9) |
| A compromised agent CLI or dependency | Code that runs inside a task | One disposable rootless container per task, with no network, no capabilities and a seccomp profile. **Built.** All tasks share the host kernel. | microVM tasks (v2) |
| A thief | The disk alone, or the whole powered-off machine | Disk encryption. **Built.** | A signed PCR 11 policy for `tpm2` mode (v2) |
| Someone on your LAN or Tailscale network | Open ports, the approval page | SSH accepts keys only. The host firewall drops inbound traffic by default. From the LAN it accepts SSH only from the seed's `--ssh-from` ranges. Besides SSH and replies to the box's own connections, it lets in only DHCP replies, IPv6 neighbor discovery and multicast listener queries, and Tailscale's UDP port 41641. It accepts everything that arrives over Tailscale. agentbox never installs Tailscale. Once you set up the phone path, `tailscale serve` publishes the approval page on port 443 and ntfy on port 8443 to your tailnet. The page holds no key, and a phone approval needs a confirmed passkey and covers reversible requests only. An app is served there only once you signed for it, never at the approval page's address, and it must check its visitors itself. | Limit the tailnet's access to those two ports, and to each app, in its policy file ([Phone](Phone.md)) |
| A bug in agentbox's own code | The seed generator, the installer, firstboot, `agentbox os`, the parsers in rootd, auditd, agentboxd, approvald, the proxy, the keys broker and the git service, the reader of a workspace's installed packages, the laptop CLI's reader of what it signs, and the local model server, llama-server. | Strict input checks in `agentbox seed`. OS changes build offline. The reader of installed packages runs in a unit with no network and no place to write. It sees two snapshots of the workspace and the agent's Go module cache, and rootd checks its report against its own list of changed files. agentbox's own listeners bind only Unix sockets and `127.0.0.1`. Fuzz tests for the built services' parsers. Those of milestones 1 to 8 passed their 24-hour fuzz runs. The local model server runs with no network, no devices, no secrets and no view of agentbox's state. The keys broker passes it only five request fields, with no tools or grammar. | An external review (milestone 9) |

## Trust boundaries

A trust boundary is a place where data or control passes between parts that trust each other differently. Taint, in the table, marks work that has touched untrusted content.

### Built today

| Boundary | What crosses it | Control today |
|---|---|---|
| Operator machine to box, through the seed | SSH keys, the password hash, release pins, the recovery public key, the Tang URL and thumbprint | `agentbox seed` checks every input. It writes the seed files with mode 0600. The seed is not signed: whoever writes it controls the box. |
| Release host to box | The agentbox release tarball | Firstboot checks the seed's SHA-256 pin, then the minisign signature. It downloads over HTTPS only. |
| Ubuntu archive and Tailscale's repository to box | `.deb` packages | rootd checks each signed package list against the one key the release names for it. A change's plan records the SHA-256 those lists give for each `.deb`, and rootd checks each download against it. apt runs in a sandbox that sees no agentbox state and no API key or GitHub token. |
| Task image inputs to the image every task runs | Ubuntu packages, the agent CLIs, a browser and other tools | The signed release pins every input by SHA-256, the packages through Ubuntu's signed lists of one fixed date. rootd checks each download. The downloads run in units that see no agentbox state. The build has no network. rootd checks the finished image, records its SHA-256, and checks that again before an agent's podman reads it. A nightly check fails when a pinned agent CLI lacks the fix of a high or critical advisory. The box starts no CLI below [its release's floor](Architecture.md#inside-the-container), in a task or a session. |
| Packages an agent asks for to that agent's image | Ubuntu `.deb` packages | You sign the exact files, each by its hash. They come from the same dated Ubuntu lists as the task image's packages. No request removes a package or changes a protected one. The build has no network. rootd checks the finished image, and that agentbox's own files in it did not change. No other agent runs it. |
| A repo's `devcontainer.json` to an agent's image and workspace | Ubuntu package names, and commands that set the project up | You start each step. A unit with no network and no workspace reads the file, against a short list of keys, and nothing in it runs. The packages need your signature. The commands run in a task that is tainted from its start and can't ask for anything. |
| Running generation to a new generation | Package changes | An offline build in `systemd-nspawn`, with a private user-ID range and no network. One trial boot, then a commit only if the health check passes. |
| OS generation to persistent data | `/home`, `/var/log`, `/srv`, `/var/lib/agentbox` | This data lives outside the generations. A fallback does not roll it back. The state of ntfy and Tailscale is outside too. It is rolled back only when a change that has either package fails its trial. |
| Disk to thief | The disk, or the whole machine | LUKS2, unlocked by clevis with the TPM 2.0 chip, or with the TPM plus Tang |
| LAN to box | SSH, and Tang requests during boot | SSH accepts keys only. The host firewall drops inbound traffic by default. From the LAN it accepts SSH only from the seed's `--ssh-from` ranges. The default is the private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`) and IPv6 link-local (`fe80::/10`). It leaves out `100.64.0.0/10`, which ISPs also use for carrier-grade NAT. Tailscale's addresses come from that range, but its traffic arrives on `tailscale0`. From any address, the firewall accepts replies to the box's own connections and Tailscale's UDP port 41641. The same goes for DHCP replies (DHCPv6 only from link-local), IPv6 neighbor discovery and multicast listener queries. A port that a service opens stays closed to the LAN. `fwcheck` checks the input chain and the SSH ranges like the rest of the table. |
| Tailnet to box | Everything that arrives on the `tailscale0` interface | The host firewall accepts all of it, on every port. agentbox never installs Tailscale. rootd owns the `tailscale serve` config. After `agentbox phone setup`, port 443 goes to the approval page and port 8443 to ntfy. Each app you signed for has a port or a Tailscale Service of its own. rootd refuses phone approvals while the config holds anything else. |
| Laptop to box, for approvals | The pending operation P, out; your SSH signature over its hash H, in | `agentbox approve` fetches P over SSH, checks its hash and form, and shows it with every agent string escaped. Your key signs on the laptop, under the namespace `agentbox-approve-v1`. The box's sshd refuses agent forwarding. rootd checks the signature against its registered approver keys. |
| agentboxd to rootd | Each task request, with agentboxd's Cedar outcome | rootd takes the task, agent and taint from its own records, applies its floor, binds the operation to its exact inputs and runs only the stored copy of a signed one. A forged denial shows up in the task's witness check. A compromised agentboxd can still skip your own Cedar forbids. |
| Phone to approvald | A passkey's answer for one ask | approvald holds no keys and can make three calls to rootd. rootd checks the answer itself: the exact origin `https://<box>`, that you were present and verified, and a signature by a confirmed passkey over the ask's hash. The approval counts once. |
| agentbox service users to the network | Outbound connections from the broker uids and `_ntfy` | The `inet agentbox` nftables table: each uid reaches only the address and port pairs in its own set. Private and special-purpose ranges are dropped unless that exact uid, address and port is on an allow list. Only rootd fills the sets, from names it resolved. `fwcheck` restores an altered table within 60 s, and agent units can't start while it fails. |
| Producers to the audit log | Audit records | One socket per producer, checked with `SO_PEERCRED`. auditd takes each record type, and each operation's records, only from the service that sends them. It acknowledges a record only after it is on disk, and the effect waits for that. rootd seals each finished segment immutable. |
| Console to box | The keyboard and boot media | Console login needs the admin password. GRUB has no password. |
| Container to host kernel | Task code | One rootless podman container per task, under the agent's own uid and sub-id range: no network, no capabilities, `no-new-privileges`, a read-only root and a seccomp profile. The profile blocks btrfs ioctls, namespace creation and 32-bit compat syscalls, and allows only Unix sockets, routing netlink sockets, and TCP, MPTCP, UDP and ICMP over IPv4 and IPv6. So a task can't make the kernel start `modprobe` for it again and again, in the ways that are known. All tasks share the host kernel. |
| Task to the internet, through the proxy | HTTPS `CONNECT` requests | The proxy checks each target against the agent's allowlist and holds no secrets. It dials only the addresses rootd checked, and auditd records the task's taint before any byte flows. |
| Task to the Go module cache, through its in-task filter and the proxy | `.mod` and `.zip` requests | The filter passes only exact module file requests, and checks each version live at `proxy.golang.org` before it asks the cache. The proxy records the task's taint before any byte, and stores only files that match Go's signed checksum database. Tasks can't write the cache, and no two agents share one. |
| Task to the LLM vendors, through the keys broker | Model requests and replies | A closed schema for each endpoint. The key is added outside the task. auditd records each request before it leaves. A reply that carries the key never reaches the task. A request that carries the task's canary raises an alert. |
| Task to GitHub, through the git service | Pushes to the agent's repos on the box, and asks for `repo.push`, `gh.*` writes and merges | A root-owned hook keeps a push inside the agent's `agent/<name>/` branches and its daily cap, and refuses one that holds the task's canary. Each write to GitHub waits for an approver's SSH signature, made on the laptop. rootd then re-checks the remote and the commit, and runs the write once. The exception is a clean task's push to a private remote under a standing push policy, which GitHub re-checks at the push. The token stays in the git service. |
| A task's notes to later tasks | The facts in [shared memory](Architecture.md#shared-memory) | An untainted task's note for its own agent works at once. A tainted task's note for its own agent [works only in the same tainted workspace](Architecture.md#notes-of-a-tainted-task), until you clear or restore that. The review before a clear lists these notes. Every other note waits in quarantine, where no task can read it. You release it with a signature made on the laptop. If the note is tainted, it still taints each task that reads it, before the text arrives. |
| Agent to agent, over [the bus](Architecture.md#the-agent-bus) | The work, the answers and the messages that agents write | Two agents can write to each other only about a task that one of them sent and the other one runs. agentboxd itself says who wrote a text and where the work comes from, so an agent can't forge that. A text of a tainted task taints the task that reads it, before the text arrives. An untainted task has to ask for such a text. A task that another agent sent sees only what belongs to its own trace. |
| Local model to policy | decide's answer: how risky one request looks | Models propose, and code decides. decide's answer can only turn a request that would run into one that needs your signature. No model output grants a permission. |
| Task to its own sockets | Requests from task code | rootd creates a socket directory for each task, and revokes it when the task ends. agentboxd checks the caller of each request from the socket. |
| Interactive session to the admin's terminal | Session output | rootd relays it through a filter that drops clipboard writes, DCS strings, charset switches and the terminal report requests, whose replies would arrive as input. It passes text past ASCII only to a terminal that `agentbox attach` saw decode UTF-8. Any other gets `?` for each such character. |

agentbox trusts these anchors today:

- Ubuntu's archive signing keys, for every package.
- The SHA-256 pins in `hack/SHA256SUMS`, for the stock Ubuntu ISO.
- Your minisign key and the seed's SHA-256 pin, for the agentbox release.
- Your recovery key pair, for the LUKS key.
- Your Tang server, for unattended unlock in `tpm2+tang`.
- The seed itself, which carries your SSH keys, password hash, release pins and recovery public key.

## What is enforced today

### Disk encryption

The seed's `--encryption` flag picks the mode. The default is `tpm2+tang`. [Encryption and Recovery](Encryption-and-Recovery.md) has the details.

| Mode | Unlocks with | Protects against | Does not protect against |
|---|---|---|---|
| `tpm2+tang` (default, recommended) | The TPM 2.0 chip and a Tang server on your LAN. Both are needed. | A removed disk. Theft of the whole machine, when it starts away from your LAN. | Someone who stays on your LAN with physical access |
| `tpm2` | The TPM 2.0 chip alone | A disk removed or thrown away without its TPM and board | Theft of the whole machine |
| `none` | Nothing: no encryption | Nothing | Everything |

- The root file system is btrfs inside LUKS2. clevis unlocks it in the initramfs, with no input.
- In `tpm2+tang`, clevis splits the key between the TPM and Tang, with a threshold of 2. The seed pins the Tang key thumbprint.
- The TPM binding has no PCR policy. Booting any Microsoft- or Canonical-signed medium, such as a stock Ubuntu USB stick, reproduces PCR 7, so PCR 7 adds nothing against these threats. It would also break unattended unlock after Secure Boot database updates.
- The Tang URL must be plain `http://` to a private IPv4 address: 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16. The initramfs has no DNS resolver and no CA bundle. `agentbox seed` refuses host names, `https` and public addresses.
- Tang never receives the disk key, so plain HTTP is part of its design.
- `agentbox seed` prints a warning for `tpm2` and for `none`.
- In the encrypted modes, the install stops before any disk write if it finds no TPM 2.0 (not yet tested in a VM).

The VM gates check these, with a software TPM (swtpm): unattended unlock in `tpm2` and `tpm2+tang`; no unlock while Tang is down; unlock with a typed recovery key; and unlock with no input once Tang is back. No hardware TPM has been tested.

### Recovery key

- `agentbox recovery keygen --out DIR` makes an RSA-4096 key pair on the operator machine. It writes `recovery.key` with mode 0600. Keep that file offline.
- keygen asks for a passphrase and encrypts `recovery.key` with it. So a copy of the file opens nothing without the passphrase. Nobody can reset it.
- keygen refuses to overwrite key files. It also refuses a directory that other users can write.
- The installer makes the LUKS key: 48 random digits, in tmpfs only.
- It encrypts that key to your public key (RSA-OAEP with SHA-256), as `/bootpart/agentbox/recovery.bin`. Then it shreds the tmpfs copy.
- `recovery.bin` is useless without `recovery.key` and its passphrase.

### Release integrity

- `make release` signs the release tarball with minisign.
- The seed pins the release URL, the tarball's SHA-256 and the minisign public key.
- Firstboot downloads over HTTPS. It follows redirects only to HTTPS, and it accepts at most 64 MiB per file.
- It checks the SHA-256 pin first, then the signature. A valid signature alone would accept any older signed release. The pin stops a rollback to an old release.
- If either check fails, firstboot installs nothing. It retries every 60 s.
- The laptop CLI of a published release holds that release's URL and SHA-256 and the release key, and puts them into the seed. The signature on the CLI's archive covers them. Check it before you run the CLI.
- Every install gate serves firstboot a tampered tarball, an older signed release, and a release signed by another key. Firstboot refuses all three.
- `agentbox seed --usb` refuses an Ubuntu installer whose SHA-256 is not the one built into `agentbox`. `hack/vm.sh install` refuses one that does not match its pin in `hack/SHA256SUMS`.
- Release builds are reproducible: a CI build on Linux and a rebuild on a Mac with the same Go version gave byte-identical tarballs. `hack/sign-release.sh` signs only when they match.

[Release Pipeline](Release-Pipeline.md) has the details.

### OS changes

A package change never changes the running generation. An agent asks for one with an operation, and an admin with `agentbox os plan`. Both wait for an approver's signature. [Generations and Updates](Generations-and-Updates.md) has the details.

1. rootd resolves the change against a copy of the running generation's package state, from package lists signed by the keys the release names. It stores every package action and every `.deb`'s SHA-256. It downloads and installs nothing.
2. The approval is a signature over the plan rootd stored, made on the laptop. rootd refuses the change if the installed packages changed since the plan.
3. rootd downloads the `.deb` files and checks each one's SHA-256. The build clones the running generation. It runs apt inside `systemd-nspawn`, with a private user-ID range and no network. apt sees only those files, checked again. Service starts and GRUB writes are blocked.
4. Every new initrd must hold the modules that unlock and mount the root file system. If one does not, the build is discarded.
5. The new generation boots once. It becomes the committed generation only after a health check passes. Otherwise the box falls back to the committed generation, with no console input.

A change of a systemd unit takes the same steps, with `systemctl` in place of apt and nothing to download. A rollback builds nothing: an older generation boots once, and stays if it is healthy.

Root can start the same steps at once, with no signature: `sudo agentbox os apply`. The same protected packages and units are refused, and rootd sends an alert for each such change.

This protects the box from a broken update. It does not protect the box from a hostile package. Once the trial generation boots, its code runs as real root. See [Residual risks](#residual-risks).

### Secrets in the seed and logs

- The seed holds public keys and the admin password hash. It holds no plaintext secrets.
- `agentbox seed` writes `user-data`, `meta-data` and the stick's image with mode 0600.
- The password hash must be bcrypt with a cost of 12 to 19, yescrypt, or sha512-crypt with at least 100000 rounds. `agentbox password-hash` makes the first. The seed must resist offline guessing, so `agentbox seed` refuses `openssl passwd -6` hashes (5000 rounds).
- The installer deletes its copy of the seed, and the install configs it generated, before it saves its logs.
- The install gate checks that no password hash appears under `/var/log`, and that the installer's LUKS keyfile is shredded.
- It also checks that the LUKS key is in no file under `/var/log`, `/etc`, `/bootpart` or `/boot`.

### Login

- SSH accepts key login only. Password login over SSH is off.
- From the LAN, the host firewall accepts SSH only from the seed's `--ssh-from` ranges.
- The seed accepts these SSH key types: `ssh-ed25519`, `sk-ssh-ed25519@openssh.com` (FIDO security keys), `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521`, and `ssh-rsa` of 3072 bits or more.
- At least one key must be `ssh-ed25519` or `sk-ssh-ed25519@openssh.com`. The first one becomes approver #1, the key that signs approvals. The box keeps it in `/etc/agentbox/approver-1.pub`.
- SSH agent forwarding to the box is off. At every boot, `agentbox-reconcile` writes `/etc/ssh/sshd_config.d/50-agentbox.conf` with `AllowAgentForwarding no`. It checks what sshd will run with before it reloads sshd. If an earlier file or a `Match` block turns forwarding back on, or `/etc/default/ssh` sets `SSHD_OPTS`, reconcile fails with no reload, and the agentbox services do not start. Put sshd options in `/etc/ssh/sshd_config.d` instead: an option in `SSHD_OPTS` overrides every config file. Once `SSHD_OPTS` is empty again, restart ssh.service, since a reload keeps sshd's command line.
- The admin password works only on the console and for `sudo`.
- Ubuntu's root account stays locked.

### Boot

- The initramfs never opens a shell (`rd.shell=0`). It reboots instead (`rd.emergency=reboot`). These settings keep a failed boot from waiting for input. They do not stop someone at the console. GRUB has no password, so anyone at the keyboard can edit the kernel command line.
- Emergency and rescue mode reboot after 120 s. A failed boot does not wait for console input.
- agentbox installs and boots with Secure Boot on. This has run only in an arm64 UEFI VM. On UEFI, the install gate checks that shim accepts every installed kernel.
- Disk unlock does not depend on Secure Boot. Secure Boot checks the boot loader and the kernel, not the initrd.

## Design invariants

The design sets seven rules, and tests must prove each one. Most of them depend on the agent runtime.

| # | Rule | Status |
|---|---|---|
| 1 | Tasks have no network. | **Built** and gate-proven for task containers (milestone 4) and for the proxy, the keys broker and the git service (milestone 5). The firewall that confines the brokers is built (milestone 2). |
| 2 | No credential exists inside a task. | **Built** and gate-proven for the LLM API keys and the GitHub token (milestone 5): a task holds only a fake key, its canary, and the brokers add the real credentials. A task that sends its canary in a model request, a push or a GitHub write raises an alert. Nothing scans a proxy tunnel. |
| 3 | Agents never change the running OS. OS changes are built offline into a new generation, and committed only after a health check. | **Built** and gate-proven for package changes, unit changes, rollbacks and nightly updates. |
| 4 | rootd runs only the stored operation a human signed. | **Built** and gate-proven for GitHub writes, merges, egress grants, approver keys, passkeys, standing push policies and workspace restores (milestone 6), for package changes, unit changes and rollbacks of the OS, and packages added to an agent's image (milestone 7), and for the clear of a tainted workspace or branch (milestone 8). Root on the box can still change a package, add an approver key or run an admin command with no signature. |
| 5 | Taint is sticky. Only a human clears it. | The ledger is **built** (milestone 2): a clear from any socket but rootd's admin path is rejected, and the row stays with its epoch moved on. A record of a clear without an approver's SSH signature is rejected too, and a taint that comes in during a clear wins (milestone 8). auditd checks only the form of that signature, because it holds no approver key. rootd checks an approver's signature before each clear (milestone 8). It puts exactly the content that the review showed in the place of the workspace. It clears a branch only at the commit that the review showed. A tainted task taints its workspace, and the next task there starts tainted (milestone 4). The proxy taints each task it connects or serves from the Go module cache, and the keys broker taints a task that uses a vendor web tool (milestone 5). The git service taints the branches a tainted task pushes, and a merge carries their taint into `main` (milestone 5). A task that a tainted task sends starts tainted, and a task that reads a tainted answer, message or note is tainted before it gets the text (milestone 8). |
| 6 | Nothing persists between tasks except the tainted workspace. | **Built** and gate-proven for task containers (milestone 4). Two more stores outlive a task (milestone 5). Each agent's git repos on the box keep what its tasks push, and taint follows their branches. Each agent's Go module cache is read-only to tasks, holds only public module files that match Go's signed checksum database, and a task can read it only once it is tainted. An agent's notes in shared memory outlive a task too (milestone 8). Only tasks in the same tainted workspace find a tainted task's note, until you clear or restore that workspace. A note that you release taints each task that reads it, if a tainted task wrote it. |
| 7 | The seed and logs contain no plaintext secrets. | **Built** and gate-proven. The seed holds the password hash, so keep it private. |

## Residual risks

These are the known risks. They are listed so you can decide where agentbox fits. A report that finds a way past one of the stated limits is still welcome.

### In the built parts

**Outside tasks: no sandbox, and a firewall that trusts the tailnet**

- agentbox confines only tasks and interactive sessions. Any other program you run on the box is a normal Linux process.
- Outbound, the host firewall (milestone 2) filters only agentbox's own service users. It does not filter your admin account or root.
- Inbound, it accepts everything that arrives on `tailscale0`. Once Tailscale runs, every port that a service opens is reachable from every device on your tailnet.
- The default `--ssh-from` ranges hold every private LAN range, so any device on your LAN can reach SSH. Narrow the ranges with `--ssh-from` when you make the seed.
- UDP port 41641 is open from any address, for Tailscale's direct connections.
- Rootful Docker is unsupported. The ports it publishes go through the forward hook, which the host firewall does not filter.
- While the disk is full, auditd refuses best-effort records such as denials, so those leave no audit record.
- The milestone 2 gates ran in `none` mode only, on arm64 UEFI and amd64 BIOS, not in the encrypted modes.

**Tasks and interactive sessions**

- All tasks share the host kernel. A kernel exploit escapes the container. The box alerts you once its kernel is 7 days behind Ubuntu's newest, and past 14 days it starts no new task ([An old kernel](Generations-and-Updates.md#an-old-kernel)). Nothing helps against a bug that has no fix yet. The v2 plan is microVM tasks.
- The token scan after a session looks for each token as written, in every file and in what the git objects there inflate to.
  It misses an encoded token, one compressed in another format, such as in a `.tar.gz`, one kept beside a file's content in an extended attribute, and one spliced together inside a git delta.
  It misses a token version that the CLI replaced before rootd read it.
  It also misses a file the session changed while the box's clock was set back, if the clock was set forward again before the session ended.
- An interactive session on [your own Claude login](Architecture.md#your-own-claude-login) has no spend limit on the box. Only your plan's own limits stop it.
  Every program in that agent's sessions can read the login, `codex` sessions included. The login works only for Anthropic, through the keys broker.
  But a program can write it into the text of a model request to Anthropic or OpenAI. The broker doesn't see that, because it has only the login's SHA-256.
  A program can also leave an encoded copy in the workspace, which the token scan misses and a later task can read.
- `agentbox attach` asks your terminal whether it decodes UTF-8 once, at the start. A terminal switched out of UTF-8 mode by hand during the session reads bytes of the text the filter passes as control codes, such as a terminal report request (issue #497).
- Only listed files in `session-home` are control paths: the files the CLIs obey and what the shells, editors, pagers, Python, ssh, git and go read at startup.
  Another tool's per-user config, or a cache that a tool trusts, is not. A session can plant one, and a later attach runs it when you use that tool.
- A command or a skill can import a file by a name that depends on what you type after it, on the arguments it declares, on what a shell command in it prints, on the session's ID or on the folder the session is in.
  The command or skill is a control path, but that file is not. A later change to the file asks you nothing at the next attach.
- The milestone 4 gates ran in `none` mode, with stand-in brokers. Only the accounts, tasks and agent CLI gates also ran on amd64.
- Each agent's Go module cache outlives its tasks. A tainted task can learn which public module versions its agent's cache holds. A task that turns Go's checksum checks off, with `GOSUMDB=off`, trusts whatever files a compromised proxy serves it.
- `proxy.golang.org` and `sum.golang.org` fetch from any origin a module path names. An agent whose allowlist has either can send data out in module paths. The Go module cache needs both.
- Each task's canary, a fake credential, is a detection aid. A task can encode it in a way the scans miss, or send it out through a proxy tunnel, which no one scans. [Git and GitHub](Git-and-GitHub.md#the-canary) says where the box looks.

**Brokers**

- The milestone 5 gates ran against stand-ins for the LLM vendors, GitHub and the package registries. They ran in `none` mode on arm64 UEFI; the keys gate also ran in `tpm2` mode, and the pinned dialing gate on amd64 BIOS. Their last checks reach the real vendors and GitHub only with credentials that those refuse. Two runs on a test box fetched from the real npm and PyPI through the proxy.
- Since systemd 259, a local service can answer name lookups for systemd-resolved through a socket, a resolve hook. rootd refuses hook answers for the brokers. Other programs on the box still get them. `fwcheck` alerts you when a hook other than systemd's own appears. It goes by the socket's name only, so a hook that takes the name of one of systemd's raises no alert.
- The audit log has at most one record a minute for a task's or an app's connections to one host. It gives their count, not the time of each. If auditd stops or crashes, the count for about the last minute is lost. The log still says that the task or app connected there.
- Every process of the git service can read the GitHub token, including git's own code that reads an agent's push. A git bug that a push reaches could use the token to write to your remotes without an approval.
- A crash dump of rootd, the keys broker, the git service or a program in an interactive session keeps none of its memory pages. It still keeps the crashed threads' registers, which can hold part of a key or login in use.
- No refusal waits for its audit record. A broker that stops or crashes can lose the records it has not sent yet, and the count of the last minute's repeats. Its journal still has a line for each refusal, up to journald's rate limit.

**Updates**

- Nightly updates are off until an approver signs a policy for them. The seed masks apt's daily timers, so until then a security fix waits for you: run `agentbox os update` and sign it.
- With that policy, nobody reads each nightly update. The box installs what the keys of Ubuntu's archive signed, and only upgrades, the new packages these need and the removal of old kernels. Anyone who can sign with those keys can run code as root on the box. The same holds for an update that you sign without reading it.
- A direct `apt` run changes the running generation in place, outside A/B, and makes a change planned before it fail with `STALE`.
- agentbox itself has no update path on an installed box. A fix to agentbox needs a reinstall. [An export](Encryption-and-Recovery.md#export-the-agents-work) carries the agents' work over. Do not run `install.sh` by hand: that skips the SHA-256 pin and the signature check. A release-update path is out of scope for v1.
- The boot loader, shim and GRUB, is outside A/B: all generations share it, so no trial tests a new one. A commit writes a new one only for a change that you signed. On UEFI the old one stays on the disk until the new one has started the box. On BIOS there is no such second path, and a new GRUB that does not start needs rescue media. A nightly update has no signature of its own, so it never writes one. [Generations and Updates](Generations-and-Updates.md#the-boot-loader) has the details.
- Firmware and Secure Boot revocation (dbx) updates do not run on their own. `secureboot-db.service` is masked, and `fwupd` only refreshes its metadata.

**Packages and approvals**

- A signed but malicious package in an approved plan runs as root at the trial boot. It can read the LUKS key and rewrite `/bootpart` and the EFI system partition. A/B fallback covers crashes, not hostile code. The v2 plan is a measured trial boot.
- rootd refuses a package change that touches a package the box needs, such as `nftables` or `openssh-server`, that downgrades any package, or that removes one Ubuntu marks as essential. This floor holds whoever asks, root too. It does not judge any other package, so read every line of a change before you sign it.
- rootd also refuses to enable or disable a unit that guards the box, such as `nftables.service` or `ssh.service`, and to enable one that the install masks, such as `debug-shell.service`. It does not judge what any other unit runs. Most units run as root, so read the unit's file before you sign.
- A rollback brings back the older generation's package versions, with any security holes that later ones fixed. Its `/etc` comes back too, with the passwords and SSH settings from then.
- Every build of a generation is discarded if a package's install script changes what enables, disables or masks a unit that guards the box. The check doesn't read a unit file or a drop-in, so a script that edits one passes.
- Root changes a package with no signature (`sudo agentbox os apply`). rootd sends an alert when it does. The admin can become root, so a signature does not protect against the admin account.
- The box builds its task image with podman as root. The packages' install scripts run as root of a user namespace that maps no user of the box, with no network and the tasks' seccomp profile. A script that broke out of it through a bug in the kernel or in crun would be root in the build's unit. That unit sees no file of the box but `/usr`, and has no credential, socket or network, but it could attack the kernel. The scripts come only from Ubuntu's packages, which the release pins. Packages that you add to an agent's image install in the same way: their scripts are Ubuntu's too, and you signed each package by its hash.
- An approved OS change reboots the box as soon as it is ready, which stops every task, session and app. `agentbox approve` says so before you sign.
- A write to GitHub, and a merge into a local repo's `main`, is approved by an approver key's SSH signature over the operation's hash, made off the box. Being logged in as the admin is not enough. Root on the box can still add an approver key without a signature, and rootd alerts when it does.

**Policy and approvals**

- Your own Cedar policies can only forbid, and they hold only while `agentboxd` is honest. agentboxd evaluates them, and rootd re-checks only its fixed floor.
- The phone channel rests on your tailnet's WireGuard encryption and on the passkey's answer, which signs one ask's hash and counts once. agentbox pins no certificate: the box's HTTPS certificate is a public one that Tailscale gets for its name.
- The approval page runs on the box. If it is compromised, it can mislead you about a reversible operation. During the 2-minute window of a passkey registration, it could also swap in its own passkey, which works only if you then confirm it on your laptop.
- `agentbox approve` pins the SSH options that would forward your agent, ports or X11 to the box. Your ssh config's `ProxyCommand`, `Match exec` and `KnownHostsCommand` lines still run on your laptop.
- The milestone 6 gates ran with a stand-in for Tailscale, software SSH keys, and a software passkey in headless Chrome on the test Mac. No real tailnet, phone or hardware security key has run them (issue #661).

**Accounts and the seed**

- The admin account is root-equivalent: the installer adds it to the `sudo` group. Whoever controls the admin account can become root.
- The seed is not signed. Whoever can change `user-data`, the stick's image or the stick before the install chooses the box's SSH keys, password hash and release.
- Whoever can read the seed has the password hash, and can try to guess the password offline.

**Physical access**

- In `tpm2` mode, the TPM unlocks the disk for any boot. A thief with the whole machine can get the data. One way is to change the initrd on the unencrypted `/bootpart` so that it captures the key. Use `tpm2+tang` instead. The v2 plan is a unified kernel image (UKI) with a signed PCR 11 policy.
- `tpm2+tang` does not protect against someone who stays on your LAN with physical access.
- If a thief also takes your Tang server, or can reach it from elsewhere, `tpm2+tang` protects no more than `tpm2`.
- GRUB has no password. Anyone at the console can change the kernel command line at boot. In `tpm2` mode, or in `tpm2+tang` while Tang is reachable, an edited command line can give a root shell with the disk unlocked. No test has tried this.
- `/bootpart` is not encrypted. It holds the kernels, initrds, GRUB files and `recovery.bin`. After the box's disk [turned read-only](Architecture.md#a-disk-that-turned-read-only), it also holds what the kernel said of that, with no name of a file or a program. On UEFI, the EFI system partition is not encrypted either.
- With `--encryption none`, the LLM API keys and the GitHub token are encrypted on disk with a host key that sits on the same unencrypted disk. Anyone who reads the disk can decrypt them. In the TPM modes the TPM holds that key, with no PCR policy, so whoever can boot the machine can decrypt them too.
- The box keeps each task's prompt and answer for 7 days after the task's end, until the next daily sweep. The sweep doesn't overwrite them, so the disk can hold them for longer. Only the disk's encryption keeps them from someone who takes the disk, so with `--encryption none` nothing does.

**Availability and recovery**

- With `tpm2+tang`, a Tang outage stops unattended boot. The box reboots in a loop of about 8 minutes, until Tang is back or someone types the recovery key.
- If the TPM or Tang can no longer unlock the disk, and you lose `recovery.key`, its passphrase or every copy of `recovery.bin`, the data is gone.
- After a cleared TPM or a board swap, the design says to unlock with the recovery key and then run `clevis luks regen`. No test covers this yet.
  The old TPM also sealed the LLM API keys and the GitHub token. rootd alerts for each one, and the brokers stay down until you set each one again with `agentbox secret set` ([Encryption and Recovery](Encryption-and-Recovery.md#when-the-tpm-is-cleared-or-the-mainboard-is-replaced)).

**Test coverage**

- agentbox has run only in QEMU VMs. The encrypted modes used a software TPM (swtpm). No real hardware has run agentbox.
- Secure Boot has run only in VMs.
- No external review has happened. An external review of the threat model is planned for milestone 9.
- The QEMU test VM reaches the host's `127.0.0.1` only on the Tang and release-serve ports. It can still reach the host's LAN.
- `--dev` seeds are for the QEMU VM only. They also accept a plain `http://10.0.2.2:PORT` release URL. Firstboot still checks the pin and the signature.
- The gates use a throwaway admin password (`x`) and throwaway keys in `.vm/keys` and `.vm/id_vm`. Never use them for a real box.

### In the agent runtime

The design accepts these risks for v1:

- A connection to an allowlisted host on a CDN can reach other sites on the same CDN (domain fronting). An allowlisted host that accepts uploads can also receive data.
- Root can tamper with the audit log on the box. The fix is to ship audit records off the box.
- Root can always remove confinement. After a root-level firewall flush, brokers are unconfined for up to 60 s, until the next check.
- A compromised agentbox service can weaken specific checks, such as a broker that omits taint. Each case has a planned v2 change.
- Model labels can bias a human reviewer.

The full list, with upgrade paths, is in [`docs/THREAT-MODEL.md`](../../docs/THREAT-MODEL.md).

## Advice for testers

Before the install:

1. Use `--encryption tpm2+tang`, the default. Keep the Tang server reachable from your LAN only. agentbox has not tested a real Tang server. [Encryption and Recovery](Encryption-and-Recovery.md) has untested setup steps.
2. Make the recovery key pair on the operator machine with `./bin/agentbox recovery keygen --out ~/agentbox-keys`. Run it from the repo root. Type a passphrase that nobody can guess, and write it down. Keep `recovery.key` offline, and apart from the passphrase.
3. Use a strong admin password. `./bin/agentbox password-hash` asks for it on the operator machine and prints its hash.
4. Guard the admin SSH key like a root key. The seed also accepts a FIDO security key (`sk-ssh-ed25519@openssh.com`). No test has used one yet.

After the install:

5. Copy `recovery.bin` off the box, and keep it with `recovery.key`. Use your admin name if you changed `--admin`:

   ```sh
   scp boxadmin@<box-ip>:/bootpart/agentbox/recovery.bin ~/agentbox-keys/
   ```

6. Remove the stick, and erase it. Keep any copies of `user-data` and the stick's image private.
7. Keep the box on a network you trust. The host firewall accepts SSH from every private LAN range unless you narrow `--ssh-from`, and everything from your tailnet once Tailscale runs.
8. Keep the packages up to date, and read every change before you sign it. Run the first command on the box, and the second on your laptop. The box builds the update and reboots into the trial generation. Or let it [update itself at night](Generations-and-Updates.md#at-night).

   ```sh
   /var/lib/agentbox/current/bin/agentbox os update
   agentbox approve --box <box> --key ~/.ssh/id_ed25519 pnd_<id>
   ```

9. Do not run untrusted code on the box, or in the test VM.

## Reporting a vulnerability

Report security problems privately. Do not put any details in a public issue.

How to report:

1. Open the repository's **Security and quality** tab, or find it under the **...** menu.
2. Choose **Report a vulnerability**. The direct link is `https://github.com/dbabi/agentbox/security/advisories/new`.

GitHub can rename the tab; the direct link stays the same.

If you see no **Report a vulnerability** button, open an issue that asks for a security contact. Put no details in it.

The repository's `SECURITY.md` has the same text. GitHub shows it on the report form.

Include:

- the commit you tested (`git rev-parse --short HEAD`), or the release version the box runs (`sudo /var/lib/agentbox/current/bin/agentbox version`);
- the seed's `--encryption` and `--boot` values;
- where it ran: a QEMU VM or real hardware, and the CPU architecture;
- the steps to reproduce;
- what an attacker gains.

Never send:

- `recovery.key`, its passphrase or `luks.key`;
- a real `user-data` or the image of an install stick, because they hold your password hash;
- private SSH or minisign keys.

Remove any disk serials, host names and addresses that you do not want to share.

In scope: the code in the repository. That covers `agentbox seed`, the installer it renders, firstboot and `install.sh`. It also covers the host services (the firewall, auditd, rootd, agentboxd, the three brokers and approvald), task containers, interactive sessions, `agentbox os`, `agentbox recovery`, the laptop's `agentbox approve`, `make release`, and the test harness, which runs on your machine.

Out of scope:

- parts that are designed but not built (open a normal issue for design feedback);
- bugs in Ubuntu packages (report those to Ubuntu);
- the residual risks on this page, unless you find a way past a stated limit.

What to expect: agentbox is an early alpha, and no published release is ready to install yet. A fix to agentbox needs a reinstall.

There is no bug bounty. Replies are best effort, with no fixed response time. Please give the maintainers time to fix a problem before you publish it.

## See also

- [Encryption and Recovery](Encryption-and-Recovery.md): the modes, the recovery key, and Tang outages.
- [Generations and Updates](Generations-and-Updates.md): package changes, trial boots and fallback.
- [Release Pipeline](Release-Pipeline.md): how the box checks a release before it installs it.
- [Architecture](Architecture.md): the full design, with each part marked built or designed.
- [Testing and Gates](Testing-and-Gates.md): what each gate proves, and what it does not.
