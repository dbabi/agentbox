# agentbox wiki

<img src="https://github.com/dbabi/agentbox/raw/main/mascot/agentbox-mascot.png" alt="The agentbox mascot, a pixel-art character" width="128">

> **Early alpha. Not for production use.** No AI agent has done real work on agentbox yet. It has run only in QEMU virtual machines, never on real hardware.

agentbox aims to be a headless operating system that is a home for AI coding agents.
It is built on stock Ubuntu Server 26.04.

In the design, each task runs in a disposable container with no network and no credentials.
Anything that touches the host, secrets, the network, other agents or shared memory goes through typed operations.
Policy checks each operation, and an audit log records it.
Risky operations wait for a human to sign them.
Most of the agent layer is built: the firewall, the audit log, the root daemon's resolver, the checks for agent requests, agent accounts, the task containers, the brokers, policy and signed approvals, the agent bus and shared memory. Over the bus, a task sends work to another agent, and the two send each other messages about it. In shared memory, an agent keeps notes for its later tasks, and you decide about the ones in quarantine.

Today agentbox is an installer, an OS layer, those host services, sealed task containers, three brokers, policy with signed approvals, the agent bus and shared memory.
A task reaches the internet only through the egress proxy, a model only through the LLM keys broker, and GitHub only through the git service.
None of them has used a real API key or GitHub token yet: their tests use stand-ins for the model vendors and GitHub.
It installs Ubuntu unattended. Disk encryption is on by default, and `--encryption none` turns it off.
It keeps the OS in btrfs A/B generations.
A package change that fails to boot, or fails its health check, falls back on its own.

## What this wiki covers

- How to try agentbox in a VM, then install it on a PC.
- How the built parts work: disk encryption, recovery, OS generations, the release pipeline and the tests.
- The design for the parts that are not built yet, and the plan to build them.
- How to contribute.

Two words mark the state of each part:

- **Built:** the code exists and has passed its tests in QEMU VMs.
- **Designed:** the design notes in [`docs/design/`](../design/ARCHITECTURE.md) describe it, but there is no code yet.

[Testing and Gates](Testing-and-Gates.md) names the commit that each test result comes from.

## Status

At the time of writing (2026-12-31), milestones 1 to 4 and 8 of 9 are built, and their tests passed in VMs.
Milestone 5, the brokers, is in progress: the egress proxy with its Go module cache, the LLM keys broker and the git service are built, and their VM tests passed against stand-ins. Its 24-hour fuzz run passed. The runs with a real API key, a real GitHub token and the real Go module proxy need the owner (issues #336 and #309). The proxy has fetched from the real npm and PyPI registries on a test box.
Milestone 6, policy and signed approvals, is in progress: it is built, and its VM tests passed against stand-ins for Tailscale and the phone. Its parsers passed their 24-hour fuzz run. The runs with a real tailnet, phones and a hardware security key need the owner (issue #661).
Milestone 7, apps and OS updates by agents, is in progress: it is built, and its VM tests passed against stand-ins for Tailscale, GitHub and the LLM vendors. Its parsers passed their 24-hour fuzz run. The runs with an app on a real tailnet and with a new boot loader on a real PC need the owner (issue #1039). An agent can deploy an app, which runs in a pod with no network. It reaches the internet only through the egress proxy, and only the hosts its approved deploy lists. With your signature it is served on your tailnet, which has run against a stand-in for Tailscale only. An agent reads its app's logs, and can ask you to roll the app back or remove it. You or an agent can ask to change packages, to enable or disable a unit, or to roll back to an older generation. Once you sign that, the box tries it in one boot. With a policy that you signed, the box also updates its own packages at night. Each box also builds the image its tasks run in, with Claude Code, Codex and opencode.
Milestone 8, the agent bus and shared memory, is built, and its tests passed in VMs. Its parsers passed their 24-hour fuzz run. A shell script plays the agent in most of these tests, so no real model has worked with the bus or the notes yet.
The real-hardware test has not run yet.

Built:

- An unattended install of Ubuntu Server 26.04. Disk encryption is `tpm2+tang` (the default), `tpm2`, or `none` for no encryption.
- An offline recovery key for the encrypted modes.
- btrfs A/B OS generations. A package change is built offline into a new generation. That generation boots once as a trial, and the box commits it only once it is healthy. Anything else falls back to the committed generation, with no console input.
- Power-cut tests. In `tpm2` mode, QMP power cuts at five points during `os apply`, plus one right after it returns, each left a generation that boots. A write-by-write replay of one logged apply also passed. After every write to the boot partition, GRUB still found the entry it boots, with its kernel and initrd. [Testing and Gates](Testing-and-Gates.md) lists what these tests do not model.
- Releases you build and sign yourself with `make release`. At first boot, the box checks a pinned SHA-256 and then your minisign signature. It installs nothing unless both checks pass. Do not install v0.1.0, the only release that the project has published: [The release key](Release-Pipeline.md#the-release-key) says why.
- An install from one USB stick: Ubuntu's own installer with your settings in it.
- A host firewall (milestone 2). An nftables table holds each agentbox service user to its own destinations. `fwcheck` checks it about every 50 seconds, restores an altered table, and keeps agent units from starting while it fails.
- An audit daemon (milestone 2). It records each operation durably before the operation runs, in a hash-chained log, and keeps a taint ledger. `agentbox audit verify` checks the chain.
- A root daemon (milestone 2). It resolves names for the brokers, fills their firewall sets, and seals finished audit segments.
- Disk quotas with a reserve for the system, and packaged ntfy on a Unix socket only (milestone 2).
- An operation registry (milestone 3). One list declares every operation an agent may request. The policy schema, the JSON schemas and the MCP tool list are generated from it, and the root daemon refuses to start if they differ.
- Request checks in `agentboxd` (milestone 3). Each task gets its own socket. A request with bad arguments, a forged caller or an operation no agent may call is refused with a stable denial code. The audit log refuses a record that holds a secret or an unhashed body, and then nothing runs.
- The socket layout as code (milestone 3). `agentbox sockets check` compares every socket and directory on the box with it.
- Agent accounts (milestone 4). `agentbox agent add` makes one Linux account per agent, with its own uid, sub-id range, disk quota and limits.
- Task containers (milestone 4). `agentbox task new` runs each task in a disposable rootless podman container with no network, no capabilities, a seccomp profile and a fresh home. Nothing but the workspace, the agent's git repos on the box and its read-only Go module cache reaches the next task. `agentbox task watch` shows what a task does while it runs.
- The task image (milestone 7). Each box builds it offline, from inputs the signed release pins: Claude Code, Codex, opencode, a headless browser and common developer tools. [Architecture](Architecture.md#the-task-image) explains it. An agent can ask for more Ubuntu packages, which you sign, and the box [adds them to that agent's image](Architecture.md#adding-packages-to-an-agents-image). You can also take the packages and setup commands from [a repo's `devcontainer.json`](Architecture.md#starting-from-a-devcontainerjson).
- Interactive sessions (milestone 4). `agentbox attach` opens a session with a separate, persistent home. Planted hooks don't run in it, and its output is filtered. Claude Code there can use [your own Claude login](Architecture.md#your-own-claude-login).
- The egress proxy (milestone 5). It carries a task's HTTPS to the hosts on its agent's allowlist, holds no secrets, and dials only the addresses rootd checked.
- The LLM keys broker (milestone 5). It holds the API keys, encrypted on disk, and checks every model request against a closed list of fields and the agent's budget.
- The git service (milestone 5). It hosts each agent's git repos on the box and holds the GitHub token. Each write to GitHub waits for your signature. You can also [bring in a project](Git-and-GitHub.md#bring-in-a-project-you-have) from your own clone, and [get the work back into it](Git-and-GitHub.md#get-the-work-into-your-clone). [Git and GitHub](Git-and-GitHub.md) explains it.
- Apps (milestone 7). An agent deploys an app from its workspace once you sign. The box builds it offline and runs it in a pod of its own with no network. It reaches only the hosts that its approved deploy lists. [Architecture](Architecture.md#apps) explains it.
- OS changes by agents, and nightly updates (milestone 7). An agent asks for packages, for a unit to be enabled or disabled, or for a rollback, and you sign. With a policy that you sign once, the box updates itself at night. [Generations and Updates](Generations-and-Updates.md) explains both.
- Local models (milestone 7). A small model on the box answers tasks through the keys broker. A second instance of it, decide, can turn a risky request into one that needs your signature.
- The agent bus (milestone 8). A task sends work to another agent, waits for the answer and reads it. The other agent does the work in a task of its own, in its own workspace. While it runs, the two can send each other messages. [Architecture](Architecture.md#the-agent-bus) explains it.
- Shared memory (milestone 8). An agent keeps notes for its later tasks. A note for a project or for another agent waits in quarantine until you release it. [Architecture](Architecture.md#shared-memory) explains it, and [Approvals](Approvals.md#review-the-facts-in-shared-memory) shows how you decide.
- Files in and out (milestone 9). You can give an agent files from your laptop, look at its workspace and get files back. [Files in and out](Files.md) has the commands.
- An export of the agents' work (milestone 9). It is one encrypted file, and a new box takes it in. [Encryption and Recovery](Encryption-and-Recovery.md#export-the-agents-work) explains it.
- Policy and signed approvals (milestone 6). Cedar policies decide each request. A request that needs you, an ask, waits for your SSH signature, which `agentbox approve` makes on your laptop, and the box runs exactly what you signed. A phone passkey can approve reversible requests. You also review what untrusted content has tainted, and [clear it with a signature](Clearing-Taint.md) (milestone 8). [Approvals](Approvals.md) explains it.

Not built yet:

- A board for work that any agent with a certain skill may take (issue #971), and leases, with which tasks agree on who works on a repo's `main` branch (issue #972).
- A list of an agent's own last operations that its tasks can read (issue #973).
- A run with a real API key, a real GitHub token, the real Go module proxy, a real tailnet with a phone, or a hardware security key. The tests use stand-ins for them.
- Updating agentbox itself on an installed box. This is out of scope for the first release. A new release means a reinstall. [An export](Encryption-and-Recovery.md#export-the-agents-work) carries the agents' work over.

Where it has run: QEMU VMs on an Apple Silicon Mac, and under KVM on GitHub's amd64 Linux runners.
Every gate ran on an amd64 UEFI VM with Secure Boot on.
Most gates also ran on an arm64 UEFI VM with Secure Boot on, and some on an amd64 legacy BIOS VM.
The gates of milestones 2 to 9 ran in `none` mode, with three exceptions. Those of the keys broker and of rollbacks also ran in `tpm2` mode, and that of the import ran in `tpm2` mode.
No real machine has run agentbox yet.

## Pages

| Page | What it covers | State |
|---|---|---|
| [Getting Started](Getting-Started.md) | From zero to a passing install test in a QEMU VM on an Apple Silicon Mac. Then a first install on a real PC. | Built; the real-PC part has not run |
| [FAQ](FAQ.md) | Short answers: why Ubuntu and btrfs, which agents it will run, whether it is ready for production. | n/a |
| [Comparison](Comparison.md) | agentbox next to OpenShell, nono, bot-bottle, stereOS, t3os and three credential gateways: network, keys, approvals, and what they do better. | n/a |
| [Installing on Real Hardware](Installing-on-Real-Hardware.md) | The install on a PC from a USB stick, with your own coding agent or by hand: a real seed, the question which disk to erase, BIOS or UEFI, Secure Boot. | Built, not yet run on real hardware |
| [Your First Task](First-Task.md) | From a new box to an agent's first answer: a limit for the day, the API key, an agent, a task, its answer and its undo. Then a project of your own. | Built, not yet run with a real API key |
| [Files in and out](Files.md) | How to give an agent a file, look at what is in its workspace, and get a file back. | Built |
| [Install Problems](Install-Problems.md) | What can go wrong during an install, what to check, and what to do. | n/a |
| [Encryption and Recovery](Encryption-and-Recovery.md) | The three encryption modes, what each protects against, the recovery key, and what happens when Tang is down. | Built |
| [Generations and Updates](Generations-and-Updates.md) | btrfs A/B generations, package and unit changes that you sign, rollbacks, trial boots, health checks, fallback and retention. | Built |
| [Release Pipeline](Release-Pipeline.md) | `make release`, the signed tarball, the SHA-256 pin in the seed, and firstboot. | Built |
| [Architecture](Architecture.md) | The target design: the services, task containers, approvals, network and secrets, the agent bus, memory and audit. | Mostly built |
| [Approvals](Approvals.md) | How a request becomes an ask, and how you approve it on the laptop or the phone: policies, approver keys, ask budgets, quotes and batches. | Built, not yet run on a real tailnet or phone |
| [Git and GitHub](Git-and-GitHub.md) | How agents use git: their repos on the box, GitHub access, approvals, taint and the canary. | Built, not yet run against GitHub itself |
| [Clearing Taint](Clearing-Taint.md) | When to clear an agent's taint, in which order, and how long a clear lasts. | Built |
| [Phone](Phone.md) | Alerts and approvals on your phone over Tailscale: `agentbox phone setup`, the check of the Tailscale serve config, the alert when a task ends, passkeys and the approval page. | Built, not yet run on a real tailnet or phone |
| [Security Model](Security-Model.md) | The threat model: what agentbox defends against, trust boundaries, accepted risks, and how to report a vulnerability. | Mostly built |
| [Roadmap](Roadmap.md) | The milestones in order, with the state of each. | Milestones 1 to 4 and 8 built; milestones 5 to 7 in progress |
| [Testing and Gates](Testing-and-Gates.md) | Unit tests, fuzz tests, the VM gates (milestones 1-7), power-cut tests, what each gate proves, and the results. | Built |
| [Contributing](Contributing.md) | Dev setup, repo layout, code style, tests and commit style. | n/a |

## Where to start

### If you are curious

1. Read the [README](https://github.com/dbabi/agentbox) for a summary and the quick start.
2. [Architecture](Architecture.md): the target design, with each part marked built or designed.
3. [Roadmap](Roadmap.md): what each milestone adds.
4. [FAQ](FAQ.md): short answers to common questions.
5. The [website](https://dbabi.github.io/agentbox-web/): the same summary as a terminal-style page. Its source is in [dbabi/agentbox-web](https://github.com/dbabi/agentbox-web).

To look at the CLI without a VM, you need Go 1.26 or later:

```sh
git clone https://github.com/dbabi/agentbox.git
cd agentbox
go build -o bin/agentbox ./cmd/agentbox
bin/agentbox --help
```

The usage also lists `os` commands.
They run only on an installed box, as root.

### If you want to install it

Try it in a VM first.

1. Read [Status](#status) above. No task has run with a real LLM API key yet, and nightly updates are off until you sign a policy for them.
2. [Getting Started](Getting-Started.md): install agentbox in a QEMU VM on an Apple Silicon Mac.
3. [Encryption and Recovery](Encryption-and-Recovery.md): choose `tpm2+tang`, `tpm2` or `none`. For an encrypted mode, make the recovery key pair before you install.
4. [Installing on Real Hardware](Installing-on-Real-Hardware.md): the install from a USB stick. It has not run on real hardware yet. If something goes wrong, see [Install Problems](Install-Problems.md).
5. [Your First Task](First-Task.md): give an agent something to do.
6. [Generations and Updates](Generations-and-Updates.md): change packages with `os plan`, not `apt`.

Before you install on a real machine:

- The install wipes one whole disk. You choose it on the machine's screen, by the end of its serial number. Or you pass its exact udev `ID_SERIAL` as `--disk-serial`: then the install does not ask. If that serial matches no disk, or more than one, it stops before it writes anything.
- The seed holds your admin password hash. Keep the seed files private.
- Keep `recovery.key` offline. If the box cannot unlock its disk on its own and `recovery.key` is lost, the data is gone.

### If you want to contribute

1. [Contributing](Contributing.md): setup, repo layout, code style and commit style.
2. [Testing and Gates](Testing-and-Gates.md): how to run the unit tests and the VM gates.
3. [Architecture](Architecture.md): where your change fits in the design.
4. [Roadmap](Roadmap.md): what each milestone adds.

The code is Go: the standard library plus seven modules, such as the pure-Go SQLite driver `modernc.org/sqlite` and cedar-go ([Architecture](Architecture.md#code-layout) lists them).
The installer and the VM gate scripts are POSIX `sh`. A few helper scripts are Python 3, such as the seed checker `hack/verify-seed.py`.
Run the unit tests from the repo root:

```sh
go vet ./... && go test ./...
```

The VM gates need an Apple Silicon Mac, or an amd64 Linux machine with KVM.

### If you review security

1. [Security Model](Security-Model.md): what agentbox defends against, and the risks it accepts.
2. The repo's one-page threat model: [`docs/THREAT-MODEL.md`](../../docs/THREAT-MODEL.md).
3. [Encryption and Recovery](Encryption-and-Recovery.md): what each mode protects against, and what it does not.
4. [Release Pipeline](Release-Pipeline.md): how the box checks a release before it installs it.
5. [Generations and Updates](Generations-and-Updates.md) and [Testing and Gates](Testing-and-Gates.md): how OS changes are built, and what the gates cover and do not cover.

Part of the threat model covers parts that are not built yet, such as a virtual machine for each task. The full design is in [`docs/design/`](../design/ARCHITECTURE.md).
Report vulnerabilities privately. [Security Model](Security-Model.md) says how.

## Words used in this wiki

| Word | Meaning |
|---|---|
| operator machine | Your own computer, macOS or Linux. You build agentbox, make keys and render seeds there. |
| box | The machine agentbox is installed on. |
| seed | The autoinstall files that `agentbox seed` writes: `user-data` and `meta-data`. With `--usb` it also writes the image for an install stick, with the two files in it. They hold the admin password hash. |
| generation | One bootable copy of the OS: a btrfs subvolume `@gen-N` with its own kernels and initrds. |
| committed generation | The generation the box boots by default. Fallback returns to it. |
| trial boot | The one-time boot of a new generation. The box commits it once it is healthy. Anything else falls back. |
| firstboot | The service that downloads, checks and installs the signed agentbox release after the install. It retries until it succeeds. |
| gate | A scripted end-to-end test in a QEMU VM. It prints one PASS or FAIL line per check. |

Questions and bug reports: open an issue in the [repository](https://github.com/dbabi/agentbox/issues).
