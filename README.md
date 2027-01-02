<p align="center"><img src="mascot/banner.png" alt="agentbox banner with the pixel-art mascot" width="640"></p>

<p align="center">
  <a href="https://github.com/dbabi/agentbox/actions/workflows/ci.yml"><img src="https://github.com/dbabi/agentbox/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/dbabi/agentbox/security/code-scanning"><img src="https://github.com/dbabi/agentbox/actions/workflows/github-code-scanning/codeql/badge.svg" alt="CodeQL"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/dbabi/agentbox" alt="License: Apache-2.0"></a>
  <a href="go.mod"><img src="https://img.shields.io/github/go-mod/go-version/dbabi/agentbox" alt="Go version"></a>
</p>

# agentbox

A headless OS for AI coding agents, built on stock Ubuntu Server 26.04.

> [!WARNING]
> **Early alpha. Not for production use.** It has run only in QEMU virtual machines, and nobody has used it with a real API key yet.

[Website](https://dbabi.github.io/agentbox-web/) · [Getting started][gs] · [First task][first] · [Architecture][arch] · [Approvals][appr] · [Security model][sec] · [Roadmap][road] · [Wiki][wiki]

## What is agentbox

agentbox gives AI coding agents a box of their own. Each job an agent runs there is a task. A task holds no credentials, and it reaches the network only through brokers: services on the box that check each request.

![A terminal recording of agentbox on a QEMU VM. An agent's task runs in a container with only loopback and a fake model key. The egress proxy refuses its connection to example.com. Adding that host waits for a signature, made on the laptop. A new task then reaches the host, and the box's audit log marks that task tainted. The laptop then checks the audit log.](docs/demo/demo.gif)

Recorded live on a QEMU VM. A recording script types the commands. A shell script stands in for the agent. In [another recording](docs/demo/undo.gif), a task deletes its workspace's files, and an undo signed on the laptop puts them back. In [a third](docs/demo/fallback.gif), an OS change broken on purpose fails its health check, and the box goes back to its last good generation by itself. [How they were made](docs/demo/README.md).

- **No credentials in tasks (built).** The LLM API keys stay in the keys broker, and the GitHub token in the git service. A task holds only a fake key, its canary. A task that sends its canary in a model request or a push raises an alert.
- **No network for tasks (built).** Each task runs in a disposable container with no network. Its traffic leaves only through the brokers: the egress proxy, the keys broker and the git service.
- **You sign risky actions (built).** A write to GitHub, a new egress host or an agent's change to the OS waits for your signature, made with an SSH key on your laptop. The one exception is a clean task's push to a private repo under a push policy you signed. The box then runs exactly what you signed.
- **OS changes fall back on failure (built).** An OS change builds offline into a new generation. The box keeps it only if it boots healthy.

## Status

Where it has run, all in QEMU:

- arm64 UEFI with Secure Boot on: most parts, some of them only in an earlier version. Nightly updates, the benchmark, and the projects and files that you bring in have run on amd64 only. So have most tests of shared memory and of clearing a marked workspace.
- amd64 UEFI with Secure Boot on: every part. Many of these machines were too slow for decide's local model, so decide was off there.
- amd64 legacy BIOS: the install, OS changes, the host services, the request checks and the brokers' connection code.
- Encrypted installs: the install and OS changes in `tpm2` and `tpm2+tang` modes. The keys broker, rollbacks, and the export and import of the agents' work ran in `tpm2` mode.
- Real hardware: not run.

[Testing and gates](docs/wiki/Testing-and-Gates.md#where-each-part-has-run) says what ran where, at which commit.

**Works today:**

- An unattended install of Ubuntu Server 26.04.1 from one seed (the autoinstall config), with disk encryption and a recovery key.
- OS changes as A/B generations. A package change builds offline, boots once, and stays only if healthy. You can roll back to an older generation. With a policy you sign once, the box also updates itself at night.
- Agent accounts, sealed tasks and apps. The box builds the image tasks run in, with Claude Code, Codex and opencode. An agent can deploy a web app once you sign. It can also send work to another agent, and keep notes for its later tasks. The HTTPS of tasks and apps goes only through the egress proxy, to the hosts each one may reach.
- Brokers that keep secrets out of tasks. The keys broker adds the API key to model requests. The git service holds the GitHub token.
- Signed approvals. `agentbox approve` signs on your laptop. [Cedar](https://www.cedarpolicy.com) policies decide which requests need your signature. Untrusted content marks a workspace or a branch. You review what changed there, and your signature clears the mark.

**Not yet:**

- Runs with real services: a real LLM API key, a push to GitHub itself, a real Tailscale network with a phone or an app, and a hardware security key (issues #336, #661 and #1039). The tests use stand-ins for them. In most tests a shell script plays the agent.
- A release to install. Do not install v0.1.0, the only published one: its firewall leaves every listening port, SSH included, open to the network. Build and sign your own, as below.
- A board where an agent posts work for any agent with a certain skill (#971), and a way for tasks to agree on who works on a repo's `main` branch (#972). Both are planned.

## Why

- **Agents read untrusted text all day.** Web pages, issues and package READMEs can carry prompt injection. A hijacked task should find nothing to steal and no way to send it out.
- **Secrets belong outside the task.** Brokers hold the keys and act for the task. A task cannot leak a key it never had.
- **Some actions need a person.** A push or an OS change should run only after a human approves that exact operation.
- **Updates must not break the box.** A new OS generation boots once and stays only if healthy. Otherwise the box falls back on its own.
- **Stock parts.** agentbox uses the stock Ubuntu Server installer, archive and packages. There is no custom distro. You trust Ubuntu's packages, plus agentbox's own scripts and Go services, all in this repo.

[Comparison][comp] puts agentbox next to eight other projects, such as OpenShell, nono and t3os. It also says what they do better.

## Quickstart

### On an Apple Silicon Mac (VM)

These steps follow part 1 of [Getting started][gs]. You need:

- An Apple Silicon Mac with [Homebrew](https://brew.sh) and an internet connection.
- About 12 GB free for `.vm/`, and 4 CPU cores and 4 GiB of RAM for the VM.

1. Install the tools and get the code.
   ```sh
   brew install go qemu xorriso minisign uv pkg-config
   git clone https://github.com/dbabi/agentbox.git
   cd agentbox
   ```
   For the encrypted gates, also run `brew install swtpm podman`. `make` and `ar` come with the Xcode Command Line Tools (`xcode-select --install`). If `command -v sha256sum` prints nothing, put a `sha256sum` on your `PATH`, for example from GNU coreutils.
2. Get the pinned Ubuntu ISO and check it.
   ```sh
   mkdir -p .vm
   curl -fL -o .vm/ubuntu-26.04.1-live-server-arm64.iso \
     https://cdimage.ubuntu.com/releases/26.04.1/release/ubuntu-26.04.1-live-server-arm64.iso
   (cd .vm && grep live-server-arm64.iso ../hack/SHA256SUMS | shasum -a 256 -c)
   ```
   The last command prints `ubuntu-26.04.1-live-server-arm64.iso: OK`. If the download returns 404, use https://old-releases.ubuntu.com/releases/26.04.1/ubuntu-26.04.1-live-server-arm64.iso.
3. Build the CLI and run the unit tests.
   ```sh
   go build -o bin/agentbox ./cmd/agentbox
   ./bin/agentbox version
   go vet ./... && go test ./...
   ```
   `version` prints `dev` for a plain build.
4. Optional: [render a test seed][gs-dry] with no VM, in about a minute.
5. Run the install gate.
   ```sh
   caffeinate -i hack/gate.sh none
   ```
   The gate makes its own keys and seed. It installs the VM, boots it and checks it, in about 9-17 minutes. On success, it prints `gate none: all checks passed`, and `.vm/gate-none.txt` lists each check.
   - The gate's keys and its admin password, `x`, are throwaway. Never reuse them for a real box.
   - The VM can reach your LAN.
   - `caffeinate -i` stops idle sleep only, not the sleep that closing the lid starts. Keep the Mac on power with the lid open until the gate ends.

Next, `caffeinate -i hack/gate.sh tpm2` tests an encrypted install, and `caffeinate -i hack/apply-gate.sh tpm2 install setup cycles` builds and boots new OS generations, in about 30 minutes. Both need `brew install swtpm` from step 1. [Testing and gates][tests] lists each gate.

### On real hardware (one USB stick)

> [!CAUTION]
> No real machine has run agentbox yet. The install erases one whole disk: the one whose serial number you type on the machine's screen.

**With your own coding agent:** from the first release after v0.2.0 on, your coding agent can take you through the whole install. It shows you one plan, waits for your "go", and never sees a password. [This text][hw-agent] is what you give it.

**By hand:** you need an operator machine (macOS or Linux), a USB stick of 4 GB or more, an HTTPS host with a CA-trusted certificate, and a target machine: amd64 (UEFI or legacy BIOS) or arm64 (UEFI). The target needs one disk to install on, and wired Ethernet with DHCP and internet access. The encrypted modes also need a TPM 2.0. [Installing on real hardware][hw] has every command:

1. [Build agentbox][hw-1] and [make your keys][hw-2]. Keep `recovery.key` offline, and its passphrase apart from it: together they can unlock the box's disk.
2. [Build, sign and host a release][hw-3] on an HTTPS server.
3. [Make a password hash][hw-5], [choose an encryption mode][hw-6], then [make the image for the stick][hw-7]. The image is Ubuntu's installer with your settings in it. It holds the password hash, so keep it private.
4. [Write the image to the stick][hw-8]. The `dd` command erases the device you name.
5. [Install][hw-9]: the installer lists the machine's disks, and you type the serial number of the one to erase. After the first boot its screen says [how to log in][hw-10]. Then [check the box][hw-11]. In an encrypted mode, step 11 also copies `recovery.bin` off the box and tests it.

The default mode, `tpm2+tang`, unlocks the disk with the TPM 2.0 and a Tang server, a small key server on your LAN. Only a test Tang container has run so far. `tpm2` needs no Tang server, but a thief with the whole machine can unlock the disk. [Encryption and recovery][enc] explains both. If something goes wrong, see [install problems][hw-problems]. Then [report your result][hw-report].

### Your first task

On a new box, [Your first task][first] sets a limit for the day, stores an API key and adds an agent. Then the agent does a task, and you read its answer and undo it. After that, it works on a project of yours. A test runs every command of that page, with a stand-in for the model vendor.

## Features

### Built

| Feature | What it does |
|---|---|
| Install and encryption | Installs stock Ubuntu Server 26.04.1 onto the one disk that you choose by its serial number, on the machine's screen or in the seed. With the serial in the seed, the install needs no console input. LUKS2 encryption and a recovery key. See [Encryption and recovery][enc]. |
| OS generations and releases | Each OS version is a btrfs subvolume. A package change you sign builds offline and boots once, and the box keeps it only if healthy. The box can also update itself at night, within a policy you sign. First boot installs a release you built and signed. See [Generations and updates][gens] and [Release pipeline][rel]. |
| Firewall, audit log and disk limits | Each agentbox service may reach only its allowed destinations. The audit log stores each record before it acknowledges it, in a hash chain you can verify. Agent data has a disk cap. |
| Request checks | `agentboxd` checks each task request's caller and arguments before anything privileged runs. A refusal gets a stable denial code. |
| Agent accounts and sealed tasks | One Linux account per agent. Each task runs in a disposable rootless container with no network, no capabilities and a fresh home. The box builds the container's image itself, offline, from pinned downloads. With your signature, it adds the Ubuntu packages that an agent asks for, or that a repo's `devcontainer.json` lists, to that agent's image. `agentbox task undo` restores the workspace once you sign it. |
| Files in and out | You can put files of your laptop into an agent's workspace, look at what is there, and get files back, over SSH. What you put there marks the workspace (below). See [Files in and out][files]. |
| Export of the agents' work | `agentbox export` writes the agents' work into one encrypted file. On a new box, `agentbox import` takes it in. See [Encryption and recovery][enc]. |
| Interactive sessions | `agentbox attach` runs an agent CLI or a shell in a sealed container, with filtered output and a home that persists. Claude Code there can use your own Claude subscription. |
| Brokers | The egress proxy carries a task's HTTPS to its allowed hosts. The keys broker adds the API key to model requests, and fronts a small local model that has no network. The git service hosts each agent's git repos on the box and holds the GitHub token. You can bring in a project from your own clone, and get the work back into it. See [Git and GitHub][git]. |
| Policy and signed approvals | Cedar policies decide run, ask or deny. An ask waits for your SSH signature, and the box runs exactly what you signed. See [Approvals][appr]. |
| Phone approvals | A passkey on your phone can approve two reversible requests, on a page served only on your Tailscale network: an agent's restore of a clean workspace snapshot, and an agent's write that replaces one of its app's files. See [Phone][phone]. |
| Review of what is marked | Once a task has read untrusted content, its workspace and the branches it pushes are marked, and almost everything later tasks ask for needs your signature. `agentbox taint review` shows what changed there. Your signature then clears the mark. See [Clearing taint][clear]. |
| Workspace snapshots | An agent can snapshot its workspace and ask to put it back to an earlier snapshot. The restore waits for your approval. |
| Apps | An agent can deploy an app. The box builds it offline and runs it in a pod with no network. It reaches the internet only through the egress proxy, and only the hosts its approved deploy lists. With your signature it is served on your Tailscale network, never at the approval page's address. That has run only against a stand-in for Tailscale. The agent reads its app's logs, and can ask you to roll it back or remove it. |
| Work between agents | A task can send work to another agent, wait for the answer and read it. The other agent does it in a task of its own, in its own workspace. There, an operation with side effects runs only if your policy allows it to both agents. The task starts tainted if the sender is tainted. While it runs, the two agents can send each other messages. The box tests cover this, with a shell in place of an agent CLI. See [Architecture][arch]. |
| Shared memory | A task can store notes, and a later task of the same agent finds them by their words. Only tasks in the same tainted workspace find a tainted task's note, until you clear that workspace. The page that you read before the clear lists these notes, and one message a day tells you of new ones. A note for a project or another agent goes into quarantine, where no task can read it. `agentbox memory review` shows you such a note, and you release or reject it. `agentbox memory purge` deletes one. A release and a purge need your signature. The box tests cover this, with a shell in place of an agent CLI. See [Architecture][arch] and [Approvals][appr]. |
| Alerts on your phone | The box's own [ntfy](https://ntfy.sh) server sends its alerts to your phone over Tailscale: a request that waits for you, a failure, or a task that ended. See [Phone][phone]. |

[Architecture][arch] covers the rest, such as the operation registry, the task environment and `agentbox why`.

### Designed, not built

| Feature | Plan |
|---|---|
| Board for open work | An agent posts work, and one agent with the right skill takes it (#971). |
| Leases | Tasks agree on who works on a repo's `main` branch. A lease is only advice: the box still checks each merge (#972). |
| An agent's own history | A task can read what its agent did last on the box (#973). |

## Architecture

```text
  laptop: agentbox CLI              phone: passkey page
  signs approvals, over SSH         reversible asks, over Tailscale
            |                                  |
+-----------v----------------------------------v------------------+
| agentbox box: stock Ubuntu Server 26.04                         |
|                                                                 |
|  +----------------+  unix sockets  +----------------------+     |
|  | task container |--------------->| brokers              |-----+--> internet
|  | no network     |                | proxy: no secrets    |     |
|  | fresh home     |                | keys: LLM API keys   |     |
|  | no credentials |                | git: GitHub token    |     |
|  +----------------+                +----------------------+     |
|                                                                 |
|  agentboxd   checks each request; Cedar policy                  |
|  rootd       runs it, bound to the inputs you signed            |
|  auditd      hash-chained audit log and taint                   |
|  firewall, disk limits, A/B OS generations, disk encryption     |
+-----------------------------------------------------------------+
```

All agentbox services are subcommands of one Go binary, `agentbox`. The [Architecture][arch] page walks through each part.

## Security model

The design treats prompt injection as the most likely attack. It also plans for a compromised agent tool, a thief, someone on your LAN, and bugs in agentbox itself.

| Rule | Status |
|---|---|
| 1. Tasks have no network. | Built and tested. The brokers carry a task's traffic. |
| 2. No credential exists inside a task. | Built and tested for the LLM API keys and the GitHub token. |
| 3. Agents never change the running OS. Changes build offline into a new generation, which commits only after a health check. | Built and tested for package changes. |
| 4. Privileged operations run only with the exact inputs a human signed. | Built and tested for GitHub writes, merges, new egress hosts, approver keys, passkeys, push policies, workspace restores, the clear of a tainted workspace or branch, OS package changes and packages added to an agent's image. Root on the box can change the OS's packages at once, with no signature. Each such change sends an alert. |
| 5. Taint is sticky. Work that touched untrusted content stays marked until a human clears it. | Built and tested. Untrusted reads mark the task. The mark follows its workspace, its pushes and their merges, its notes, and what it sends to other agents. Only your signature clears a workspace or a branch. |
| 6. Nothing persists between tasks except the tainted workspace. | Built and tested. Each agent's git repos, its read-only Go module cache and its notes in shared memory also outlive a task. Taint follows the repos' branches, and a read of the cache taints the task. Only tasks in the same tainted workspace can read a tainted task's note, until you clear or restore that workspace. After that, no task can read it unless you release it, and it then taints each task that reads it. |
| 7. The seed and logs hold no plaintext secrets. | Built and tested. The seed holds the password hash, so keep it private. |

Known limits of what is built today:

- In `tpm2` mode, a thief with the whole machine can unlock the disk. Use `tpm2+tang`.
- In `tpm2+tang` mode, an attacker who stays on your LAN with physical access can unlock it too.
- A signed but malicious package in a plan you approve, or in a nightly update, runs as root at the trial boot. Fallback covers crashes, not hostile code.
- The admin account is root-equivalent.
- The host firewall takes SSH only from the address ranges in the seed. By default, those are the private IPv4 ranges and IPv6 local and link-local addresses. Do not give the box a public IP address.
- Rootful Docker is unsupported. The ports it publishes bypass the host firewall.
- Security updates are not automatic until you sign a policy for nightly updates. A new agentbox release means a reinstall. [An export](docs/wiki/Encryption-and-Recovery.md#export-the-agents-work) carries the agents' work over.
- All tasks share the host kernel. A kernel exploit escapes the container. Once the kernel is more than 14 days behind Ubuntu's newest, the box starts no new task ([what to do][oldkernel]).
- Nothing scans what a task sends through the egress proxy.
- Your own Cedar policies can only forbid. They hold only while `agentboxd` is honest: the root daemon re-checks only its own fixed rules.
- Once Tailscale runs, every device on your Tailscale network can reach every listener on the box, such as SSH, the approval page and ntfy. Limit that in the network's policy file ([Phone][phone]).
- Agents can't use remote MCP servers, which give an agent extra tools. The only MCP server in a task is agentbox's own.

Read the one-page [threat model](docs/THREAT-MODEL.md) and the [Security model][sec] page.

## Roadmap

agentbox is built in milestones. Each ends with a gate, a set of tests that must pass. Later milestones start while earlier gates finish. The [Roadmap][road] page has the details.

1. **Installer and safe OS updates: done in VMs.** Left: the install and OS-change checks on a real x86 PC (#41).
2. **Firewall and audit log: done in VMs.**
3. **Checks for agent requests: done in VMs.**
4. **Isolated tasks: done in VMs.**
5. **Brokers: in progress.** Built and tested in VMs, against stand-ins. Left: runs with a real LLM API key, a real GitHub token and the real Go module proxy (#336).
6. **Signed approvals: in progress.** Built and tested in VMs, against stand-ins. Its 24-hour fuzz run passed. Left: runs with a real Tailscale network, phones and a hardware security key (#661).
7. **Apps and OS updates by agents: in progress.** Built and tested in VMs, against stand-ins. Its 24-hour fuzz run passed. Left: an app on a real Tailscale network, and a new boot loader on a real PC (#1039).
8. **Agent bus and shared memory: done in VMs.** Agents send each other work and messages, and keep notes for later tasks. You decide about the notes in quarantine. You also review a tainted workspace or branch, and clear it with a signature. Its 24-hour fuzz run passed.
9. **Benchmark and first supported release: in progress.** Built: a benchmark with attacks and normal tasks, in which a script plays the agent. An export also moves the agents' work to a new box. Left: a run with real models (#36), an external security review (#37) and the release.

## Contributing

agentbox is early, and the design still changes. Issues and pull requests are welcome.

- Read [Contributing][contrib] for the dev setup and code style. The code is Go. The installer and the VM scripts are POSIX `sh`. The seed checker is Python, run with `uv`.
- Run `go vet ./... && go test ./...` before you send a change.
- For a change to the installer or to `os apply`, also run the matching VM gate.
- Report security problems privately, as [SECURITY.md](SECURITY.md) and [Reporting a vulnerability][report] describe. Do not put any details in a public issue.

## License

Apache-2.0. See [LICENSE](LICENSE).

## Acknowledgements

agentbox stands on the work of many open-source projects. It builds on Ubuntu Server and its installer, subiquity and curtin. Disk unlock at boot uses clevis and Tang. Policies use Cedar, and phone approvals use Tailscale and go-webauthn. Every test VM runs on QEMU, and the encrypted ones use swtpm as their TPM. It also relies on systemd, btrfs, nftables, GRUB, dracut, cryptsetup, SQLite, ntfy, minisign, xorriso and podman.

<p align="center"><img src="mascot/agentbox-mascot.png" alt="The agentbox mascot in pixel art" width="128"></p>

[wiki]: docs/wiki/README.md
[gs]: docs/wiki/Getting-Started.md
[gs-dry]: docs/wiki/Getting-Started.md#step-5-render-a-test-seed-dry-run-no-vm
[hw]: docs/wiki/Installing-on-Real-Hardware.md
[hw-agent]: docs/wiki/Installing-on-Real-Hardware.md#with-a-coding-agent
[hw-1]: docs/wiki/Installing-on-Real-Hardware.md#step-1-build-agentbox
[hw-2]: docs/wiki/Installing-on-Real-Hardware.md#step-2-make-your-keys
[hw-3]: docs/wiki/Installing-on-Real-Hardware.md#step-3-build-and-host-a-release
[hw-5]: docs/wiki/Installing-on-Real-Hardware.md#step-5-make-a-password-hash
[hw-6]: docs/wiki/Installing-on-Real-Hardware.md#step-6-choose-an-encryption-mode
[hw-7]: docs/wiki/Installing-on-Real-Hardware.md#step-7-make-the-seed-and-the-image
[hw-8]: docs/wiki/Installing-on-Real-Hardware.md#step-8-write-the-stick
[hw-9]: docs/wiki/Installing-on-Real-Hardware.md#step-9-install
[hw-10]: docs/wiki/Installing-on-Real-Hardware.md#step-10-first-boot
[hw-11]: docs/wiki/Installing-on-Real-Hardware.md#step-11-check-the-box
[hw-problems]: docs/wiki/Install-Problems.md
[hw-report]: docs/wiki/Installing-on-Real-Hardware.md#report-your-result
[first]: docs/wiki/First-Task.md
[files]: docs/wiki/Files.md
[enc]: docs/wiki/Encryption-and-Recovery.md
[gens]: docs/wiki/Generations-and-Updates.md
[oldkernel]: docs/wiki/Generations-and-Updates.md#get-a-newer-kernel
[tests]: docs/wiki/Testing-and-Gates.md
[rel]: docs/wiki/Release-Pipeline.md
[arch]: docs/wiki/Architecture.md
[sec]: docs/wiki/Security-Model.md
[road]: docs/wiki/Roadmap.md
[git]: docs/wiki/Git-and-GitHub.md
[appr]: docs/wiki/Approvals.md
[clear]: docs/wiki/Clearing-Taint.md
[phone]: docs/wiki/Phone.md
[contrib]: docs/wiki/Contributing.md
[comp]: docs/wiki/Comparison.md
[report]: docs/wiki/Security-Model.md#reporting-a-vulnerability
