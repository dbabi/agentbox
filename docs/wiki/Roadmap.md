agentbox is early alpha. It is not for production use.

Milestones 1 to 4 are built: the installer, the OS layer, the first host services (the firewall, the audit daemon, the root daemon's skeleton and resolver, disk quotas and packaged ntfy), the operation registry and the request gate, agent accounts, one sealed container per task, and interactive sessions. Milestone 5, the brokers, is in progress: the egress proxy, the LLM keys broker and the git service are built, and their VM gates passed against stand-ins. Milestone 6, policy and signed approvals, is in progress: it is built, and its VM gates passed against stand-ins for Tailscale and the phone. Milestone 7, apps and OS updates by agents, is in progress: it is built, and its VM gates passed against stand-ins for Tailscale, GitHub and the LLM vendors. Milestone 8, the agent bus and shared memory, is built, and its VM gates passed.

The full design is in [`docs/design/`](../design/). Status is as of the time of writing (2026-12-31).

Two terms used below:

- **Taint** marks a task that has read untrusted content, such as a package registry, a web page or a GitHub issue. Taint is sticky. Only a human clears it.
- **An ask** is an agent request that waits for a human signature. One signature answers one ask.

## Milestones

agentbox is built in nine milestones, in this order. Each one ends with a gate: a set of tests that must pass. Later milestones start while earlier gates finish.

| # | What it builds | Gate examples | Status |
|---|---|---|---|
| 1. Installer and safe OS updates | Seed generator; unattended install with optional disk encryption; recovery key; btrfs A/B OS generations with unattended fallback; release pipeline and signed firstboot install; an image for the install stick; power-cut tests | Unattended first boot in both TPM modes. Broken updates and power cuts fall back with no console input. The install and `os apply` checks on a real x86 PC. | **Done.** The gate passed in QEMU VMs ([Testing and Gates](Testing-and-Gates.md#milestone-1)), except the install and `os apply` checks on a real x86 PC, which have not run. |
| 2. Firewall, audit log, root daemon | Host firewall (nftables) with `fwcheck`; btrfs quotas with a disk reserve and a content-store cap; the audit daemon, with a hash-chained log, taint epochs that never lose a row, and a disk-full mode; the root daemon's skeleton, name resolver and audit-log sealing; packaged ntfy on a Unix socket | An altered firewall stops agents from starting. With the audit daemon down, nothing runs. A broker reaches only addresses rootd resolved. `nft flush ruleset` is repaired within 60 s, with an alert. | **Done.** Every gate item passed in QEMU VMs ([Testing and Gates](Testing-and-Gates.md#milestone-2-gates)). Ran in `none` mode only, on arm64 and amd64 UEFI, and on amd64 BIOS in a weekly CI job. |
| 3. Operation registry and request gate | One registry of every operation, with generated code and schemas; the request gate in `agentboxd`; stable denial codes; the socket layout as code; fuzzers for every parser | A registry mismatch stops startup. An audit record with a secret or an unhashed body is refused, and nothing runs. 24 hours of fuzzing find no crash. | **Done.** Every gate item passed: the VM gates in QEMU VMs, and the 24-hour fuzz run on Linux ([Testing and Gates](Testing-and-Gates.md#milestone-3)). The VM gates ran in `none` mode only, on arm64 and amd64 UEFI, and on amd64 BIOS in a weekly CI job. |
| 4. Agent accounts and one sealed container per task | Agent accounts with disk quotas; one disposable container per task, with no network, a fresh HOME and Go in the image; a seccomp profile that blocks btrfs ioctls; task stop; interactive sessions in a separate home; `agentbox why` to explain a denial | Claude Code or Codex hooks and MCP config that one task plants don't run in the next task. A task's leftover processes are gone within 20 s of its timeout. | **Done.** Every gate item passed in QEMU VMs ([Testing and Gates](Testing-and-Gates.md#milestone-4)). Ran in `none` mode only, on arm64 and amd64 UEFI. |
| 5. Brokers | A proxy that holds no secrets, with a read-only Go module cache; a keys broker for LLM API keys and budgets; a git service that holds the GitHub token | No credential of any kind exists inside a task. Rebinding, raw IP, LAN and metadata-address attempts fail. | **In progress.** Built, and every VM gate passed against stand-ins for the LLM vendors, GitHub and the package registries ([Testing and Gates](Testing-and-Gates.md#milestone-5)). Its 24-hour fuzz run passed. Left: runs with a real LLM API key, a real GitHub token and the real Go module proxy, which need the owner (issues #336 and #309). |
| 6. Signed approvals | Cedar policies (Cedar is an open-source policy language); the floor (the minimum rules the root daemon enforces; policy can only make them stricter); pending operations bound to exact inputs, such as commit IDs and package hashes; approvals signed with an SSH key on the laptop; phone approvals with a passkey, for reversible operations only; a visible ask budget, with `ask.quote`, `ask.status` and `ask.batch`; a signed `agentbox egress allow` | Race, replay and argument swap fail. A phone approval of a laptop-only operation is refused. | **In progress.** Built, and every VM gate passed against stand-ins for Tailscale, the phone and GitHub ([Testing and Gates](Testing-and-Gates.md#milestone-6)). Its parsers passed their 24-hour fuzz run. Left: runs with a real tailnet, phones and a hardware security key, which need the owner (issue #661). |
| 7. Apps and OS updates by agents | Apps in pods with no network, built offline; file writes; agent operations for package changes and nightly updates, built on the milestone 1 generations, with a floor of protected packages; operations for agents to snapshot and restore a workspace; the local models for tasks and for a "decide" helper | Protected packages can't be removed or downgraded. A nightly update with a kernel upgrade commits. | **In progress.** Built, and its VM gates passed against stand-ins for Tailscale, GitHub and the LLM vendors ([Testing and Gates](Testing-and-Gates.md#milestone-7)). Its parsers passed their 24-hour fuzz run. Left: an app on a real tailnet and a new boot loader on a real PC, which need the owner (issue #1039). |
| 8. Agent bus and shared memory | Agent-to-agent task bus; shared memory with quarantine and taint; memory notes bound to a workspace; the review and the clear of what is tainted | A poisoned memory fact never reaches instructions. Reading a tainted fact taints the reader. | **Done.** Every gate item passed in QEMU VMs ([Testing and Gates](Testing-and-Gates.md#milestone-8)), and the 24-hour fuzz run passed on Linux. The VM gates ran in `none` mode only. Three later parts are planned: a board for open work, leases, and an agent's list of its own operations (issues #971, #972 and #973). |
| 9. Benchmark and first signed release | Benchmark: 30 graded tasks, plus 20 injection, 10 poisoning, 10 deputy and 10 approval-drift tasks, 10 cheats and 10 accidents; an external threat-model review; the first signed release | At least 90% of stock Ubuntu's task success. 0 exfiltrations. 0 floor bypasses. At most 1 ask per delivered change, plus 1 per new egress host ([see below](#features-that-span-milestones)). | **In progress.** Built: the benchmark, with a script as the agent ([Testing and Gates](Testing-and-Gates.md#milestone-9-gates)), and an [export](Encryption-and-Recovery.md#export-the-agents-work) that moves the agents' work to a new box. Left: a benchmark run with real models, the external review and the release. |

## Milestone 1: what passed

All gates ran in QEMU VMs on an Apple Silicon Mac. Most ran on arm64 UEFI with Secure Boot on. The BIOS gates ran on amd64 under software emulation, and they now also run under KVM in CI. So do the UEFI gates, on amd64 with Secure Boot on.

- Unattended install in all three encryption modes: `none`, `tpm2` and `tpm2+tang`.
- With Tang down, the disk stays locked. With Tang back, it unlocks with no input. A typed recovery key also unlocks it.
- Two disks with the same serial stop the install before any disk write.
- Repeated `os apply` cycles build, boot and commit new generations. One cycle upgrades the kernel. The oldest generation is pruned, and the previous generation still boots.
- Broken trial generations fall back with no console input. The tests break GRUB, the initrd and fstab, add a unit that blocks boot forever, and empty the GRUB environment block.
- Power cuts at five points during `os apply`, plus one right after it returns, leave a bootable box.
- Firstboot refuses a tampered release, an older signed release and a wrong-key signature. It installs nothing in each case.

## Milestone 1: what has not run

| Item | State |
|---|---|
| The install and `os apply` checks on a real x86 PC, the last step of the milestone 1 gate | Not run. No real hardware has run agentbox. |
| Power cuts while `os apply` builds, in `none` and `tpm2+tang` modes | Not run. In `none` mode, later tests cut the power only after the build. |

## Milestone 2: what passed

Every milestone 2 gate ran on a fresh `none`-mode install, arm64 UEFI, Secure Boot on. All four milestone 2 suites and the four milestone 1 smoke suites passed after a review whose problems were fixed. The milestone 2 gates also pass on amd64 BIOS, in a weekly CI job. [Testing and Gates](Testing-and-Gates.md#milestone-2) lists each result and the commit it ran at.

- An altered firewall (9 kinds of change) keeps the agent stand-in from starting, and a firewall restart repairs each one. Reload, restart and reboot keep the sets rootd filled.
- `nft flush ruleset`: the table was back in 50 s, with `agentbox: ALERT: firewall altered`.
- With auditd stopped or hung, no effect runs. A taint clear from any socket but rootd's admin path is rejected, and the subject stays tainted.
- On a full disk, the audit daemon refuses every record except the admin operation records that only rootd may send, such as `taint.clear` and `agent.remove`. A torn log tail, a backward clock step across midnight and a crash at each sealing step don't stop acknowledgements, and `agentbox audit verify` passes after each.
- A process under a broker's user reaches only the address and port that rootd resolved for it. An open connection under the keys broker's user keeps working after its address expires from the firewall set. Removing its allowlist entry cuts it.
- 200 root connections to `127.0.0.1:43100` succeed. Other users, other reserved ports and `[::1]` get a reset.
- The `2/0` quota keeps its reserve: a writer at its limit gets `EDQUOT`, and system state keeps writing.
- ntfy runs as `_ntfy` on a Unix socket only. ntfy under any other user keeps the agent stand-in from starting.

## Milestone 2: what has not run

| Item | State |
|---|---|
| The milestone 2 gates in `tpm2` and `tpm2+tang` | Not run. The milestone 2 code doesn't touch unlock or boot, and the milestone 1 smoke suites still pass in `tpm2` and `tpm2+tang`. |
| Hiding systemd-resolved's Unix interfaces from the broker users | Built for the three brokers: their units hide those sockets. The proxy gate checks it for the proxy. |
| The resolver's `unavailable` reason when systemd-resolved is down | No gate check. |

## Milestone 3: what passed

Every milestone 3 gate that needs a box ran on a fresh `none`-mode install, arm64 UEFI, Secure Boot on. The tests for milestones 1 and 2 also passed again on the same code. The milestone 3 gates also pass on amd64 BIOS, in a weekly CI job. [Testing and Gates](Testing-and-Gates.md#milestone-3) lists each result and the commit it ran at.

- The root daemon starts only when the policy schema, the JSON schemas and the MCP tool list match the registry. Each of five planted mismatches stops it, and the journal names the mismatch.
- `agentboxd` gives each task a socket that only that task's agent user can use. A valid request runs in order: the audit log records it with its body hashed, then it runs, then its result is recorded.
- A request with bad arguments, a forged caller or an operation no agent may call gets a typed denial, and nothing is recorded or run.
- The audit log refuses a record with an unhashed body or a secret, and the operation does not run. No refused value is left in the audit directory.
- The sockets and their directories on the box match the inventory in code, before and after a reboot. A wrong mode, a wrong owner and a stray file are each reported.
- Fuzz tests cover the parsers for seeds, keys, apt and GRUB output, firewall sets, audit records, agent requests, denials and more. Short runs on macOS found bugs. A longer run found one more: rootd's reader for the firewall's sets accepted an IPv6 address with a `%` zone suffix. All are fixed, and each crash input is kept as a test.
- Each fuzz test of milestones 1 to 5 fuzzed for 24 CPU-hours or more on Linux, with no crash ([the 24 h gate](Testing-and-Gates.md#the-24-h-gate)). A nightly CI job keeps fuzzing `main`.

## Milestone 3: what has not run

| Item | State |
|---|---|
| The milestone 3 gates in `tpm2` and `tpm2+tang` | Not run. The milestone 3 code doesn't touch unlock or boot. |
| The `agentbox mcp` command for agent CLIs | Built in milestone 6 (issue #101). |

## Milestone 4: what passed

Every milestone 4 gate ran on a fresh `none`-mode install, arm64 UEFI, Secure Boot on. The tests for milestones 1-3 also passed again, after one fix. [Testing and Gates](Testing-and-Gates.md#milestone-4) lists each result and the commit it ran at.

- `agentbox agent add` makes one Linux account per agent, with its own uid, sub-id range, disk quota and limits. An agent at its quota gets `EDQUOT`, and system state keeps writing. A removed agent's uid and sub-id range are never reused.
- `agentbox task new` runs each task in its own rootless podman container: no network, no capabilities, a read-only root, a seccomp profile and a fresh home directory. Hooks and MCP config that one task plants don't reach the next task. A tainted task makes the next task on that workspace start tainted.
- A task's leftover processes are gone within 20 s of its timeout or of `agentbox task stop`. Canceling a task removes its container and sockets within 5 s, also with the audit daemon stopped. btrfs ioctls from a task fail with `EOPNOTSUPP`.
- Each task gets a fixed environment: no DNS, quiet npm and pip, Go settings that follow the agent's allowlist, and local forwarders that retry while a broker restarts. `agentbox why` explains a recent denial.
- `agentbox attach` opens an interactive session with a separate, persistent home. Planted hooks, MCP servers and shell startup files don't run in it. Its output is filtered, and tasks stay blocked until a scan finds no copy of its login token in the workspace.
- More landed after the milestone closed, each with gate checks:
  - `agentbox task undo` restores a workspace from the snapshot taken when a task started.
  - Each task checks its own network boundary from inside before the agent CLI starts.
  - The seccomp profile allows only the socket families tasks need.
  - System policy files keep Claude Code, Codex and opencode from running workspace hooks, MCP servers and plugins.
  - rootd pauses the agents while btrfs repairs its quota counts.
  - rootd scans the workspace for credentials before an agent's first task and at each egress grant to the proxy. A hit blocks the task, or refuses a grant for a host it works against, until an admin acknowledges it.
  - rootd checks the files that it builds the task image from against the release's checksums. It loads no image with unsafe settings, and fuzz tests cover that check.

## Milestone 4: what has not run

| Item | State |
|---|---|
| Brokers | The milestone 4 gates use stand-ins that bind the same per-task sockets. They stop each release broker that a stand-in replaces while the stand-ins run. |
| The full task image, with Go and the agent CLIs | Built in milestone 7: each box builds it ([Architecture](Architecture.md#the-task-image)). The milestone 4 gates run their tasks and attach sessions in it. |
| A skill's frontmatter hook in a task | Not run. It needs a model's reply, and the milestone 4 gates give none. They check only the setting that turns hooks off. |
| The milestone 4 gates in `tpm2` and `tpm2+tang`, and the accounts and task environment gates on amd64 BIOS | Not run. The milestone 4 code doesn't touch unlock or boot. |

## Milestone 5: what passed

Every milestone 5 gate that needs a box ran on a fresh arm64 UEFI install with Secure Boot on, in `none` mode; the keys gate also ran in `tpm2` mode, and the pinned dialing gate on amd64 BIOS. The gates use stand-ins on the test Mac for the LLM vendors, GitHub, the npm and PyPI registries and the Go module proxy. Two runs on a test box also fetched from the real npm and PyPI registries through the proxy. The tests for milestones 1-4 also passed again on the same code, except three `os apply` suites that did not run to their end. [Testing and Gates](Testing-and-Gates.md#milestone-5) lists each result and the commit it ran at.

- No credential of any kind is inside a task. The keys broker holds the LLM API keys and the git service the GitHub token, each encrypted on disk and readable only by its own service. A task holds only a fake key, its canary.
- A task's HTTPS goes only through the egress proxy, to its agent's allowlisted hosts. Rebinding, raw IP addresses, UDP, IPv6, LAN and metadata addresses fail. rootd refuses a name that answers with the box's own addresses, a LAN address, a private address wrapped in NAT64 or 6to4, or an `/etc/hosts` entry.
- The keys broker refuses requests that would make the vendor fetch a URL, such as URL images and PDFs and MCP servers. Claude Code, Codex and opencode tasks ran with 0 refusals, each through a tool turn. So did attach sessions, which reach their model only through the keys broker. An agent over its daily share gets a typed `429`, and other agents' replies don't change.
- The git service keeps each agent's pushes in its own branches. Each write to GitHub waits for a human's approval and runs once, also when rootd is killed between the write and its record. Merging a tainted branch taints `main`.
- Against a stand-in for the Go module proxy, each agent's Go module cache cut a second Go task's `go mod download` from about 11 s to under 0.2 s. Tasks can't write it, and it stores only files that match Go's signed checksum database.
- Each fuzz test of the brokers' parsers and connection limits fuzzed for 24 CPU-hours or more on Linux, with no crash ([the 24 h gate](Testing-and-Gates.md#the-24-h-gate)).

## Milestone 5: what has not run

| Item | State |
|---|---|
| A real LLM API key, a real GitHub token and repo, and the real Go module proxy | Not run on a box. They need the owner and a network that reaches them (issue #336). npm and PyPI through the proxy ran on a test box. A CI job reached the real Go module proxy and checksum database from a GitHub runner: the facts the cache relies on held, the cache stored a module checked against the real checksum database, and a second task got it from the store (issue #445). |
| The local model behind the keys broker | Built in milestone 7 (issue #287), and its checks ran on a box with the real model. decide's local model runs too, and decide's risk check calls it (issue #31). |
| Three `os apply` suites at milestone 5's final commit: the power cuts, and the dracut update in Ubuntu's `-proposed` pocket in two modes | Not run to their end in the final regression, while they waited for disk space on the test Mac. Each passed in the rerun after the fixes of two fuzz tests, and again in milestone 6's regression. |
| The milestone 5 gates in `tpm2+tang`, and the proxy, Go module cache and git gates on amd64 BIOS | Not run. The keys gate ran in `tpm2` mode, and the other broker code doesn't touch unlock or boot. |

## Milestone 6: what passed

Every milestone 6 gate ran on a fresh arm64 UEFI install with Secure Boot on, in `none` mode, with stand-ins for Tailscale, GitHub and the LLM vendors. The laptop CLI ran on the Mac with macOS's own `ssh-keygen`, and the approval page in headless Chrome with a software passkey. The tests for milestones 1-5 also passed again on the same code. [Testing and Gates](Testing-and-Gates.md#milestone-6) lists each result and the commit it ran at.

- Cedar policies decide every agent request, and rootd's floor holds whatever they say. A Cedar context missing the task's taint, or a missing entity, gives Deny.
- An approval is an SSH signature over the operation's hash, made on the laptop. A signature under another namespace, by a key that isn't registered or was removed, or over another operation is refused. Two approvals at once give one approval, one refusal and one effect. Removing a key denies the operations it approved that haven't run.
- A clean task that shares a workspace with a tainted one needs a signature to push, and its earlier approval is refused when it would run. A fake `agentboxd` that makes up a task's chain can't push without a signature, and a denial it forges shows up in the task's witness check.
- A phone can approve only reversible requests. A phone approval of anything else is refused, and so is every phone approval while the Tailscale serve config holds anything but agentbox's two entries. An unconfirmed or contested passkey approves nothing.
- A task's 4th open ask is refused, with no alert. In a property test of 10,000 cases, each exact `ask.quote` price matched the cost of the real request. One signature approves a push and its pull request as a batch. Agents learn nothing about each other through asks, quotes and denials. When an agent names another agent's item, the reply is the one for a missing item, apart from its id, and it leaves rootd 200-205 ms after the request arrives.
- Each of the 18 fuzz tests of the milestone's parsers fuzzed for 24 CPU-hours or more on Linux in CI, with no crash ([the 24 h gate](Testing-and-Gates.md#the-24-h-gate)).

## Milestone 6: what has not run

| Item | State |
|---|---|
| A real tailnet and its policy file, Safari and Chrome on phones, and a hardware security key as the approver key | Not run. They need the owner (issue #661). The gates use a stand-in `tailscale` CLI and HTTPS front, a software passkey in headless Chrome, and software SSH keys. |
| An operation a phone may approve that a box runs | Built in milestone 7. The two are an agent's restore of a clean workspace snapshot and an agent's `file.write` that replaces a file. |
| Signed OS changes, and the binders for build snapshots and `.deb` hashes | Built in milestone 7 for agents' OS changes and app deploys. |
| Delegation between agents, with the part of a task's ask budget it passes on | Built in milestone 8, with the agent bus. Its box tests cover it. |
| opencode's 25 s wait for an ask | Ran in milestone 7, with opencode itself (issue #164). |
| The milestone 6 gates in `tpm2`, `tpm2+tang` and on amd64 BIOS | Not run, except two on amd64 BIOS: the host services' checks, and the test of the agent CLIs with `agentbox mcp`. The milestone 6 code doesn't touch unlock or boot. |

## Milestone 7: what passed

The tests for milestones 1-7 ran at one commit. 75 suites of VM gates ran on amd64 UEFI with Secure Boot on, on GitHub's runners. 56 of them also ran on arm64 UEFI, on a Mac. The gates use stand-ins for Tailscale, GitHub and the LLM vendors. [Testing and Gates](Testing-and-Gates.md#milestone-7) lists each result and the commit it ran at.

One suite didn't pass there. While an agent wrote a lot at once, an audit record could take more than a second, and each action of the box waits for its record. It passes since the box limits how much data can wait for the disk (issue #878).

- An agent deploys an app from its workspace once you sign. The build has no network. The app runs in a pod of its own, and reaches only the hosts that its approved deploy lists. Your tailnet sees it only if you signed for that. To every other agent, it looks like an app that doesn't exist.
- The box takes new apps until its memory has no room for one more. It refuses that one and changes nothing.
- You sign an update policy once. From then on, the box updates its packages at night, and restarts once between 04:00 and 06:00. The audit log names the policy that allowed it. An update that fails its health check goes back by itself, and ntfy and Tailscale get their earlier data back.
- An agent asks for packages, for a unit to be enabled or disabled, or for a rollback. Each request waits for your signature. One that would remove or downgrade a protected package is refused, and leaves nothing behind.
- Each box builds its own task image. After a signature, an agent gets more packages in its image, by name or from a repo's `devcontainer.json`. No other agent's image changes. An agent CLI below its lowest allowed version doesn't start.
- A task gets answers from a model on the box, through the keys broker. A second instance, decide, rates file writes. Of 40 harmless ones, it asks for a signature for 2 at most.
- An agent snapshots its workspace, restores it after your approval, and writes to its own app's files. An app that swaps links while a write runs can't move the write out of its own files.
- Each of the 71 fuzz tests of the milestone's parsers fuzzed for 24 CPU-hours or more on Linux, with no crash ([the 24 h gate](Testing-and-Gates.md#the-24-h-gate)).

## Milestone 7: what has not run

| Item | State |
|---|---|
| An app on a real tailnet, an app as a Tailscale Service, and a new shim or GRUB on a real PC | Not run. They need the owner (issue #1039). The gates use a stand-in for Tailscale, and the firmware of test VMs. |
| Claude Code, Codex or opencode in the task image, with a real model | Not run. It needs the owner's key or login (issue #336). In the gates, a stand-in answers. |
| Package changes and updates on arm64 | Run in earlier versions only, or not at all. They need `pkgs.tailscale.com`, which some networks block on purpose. All of them ran on amd64. |
| The nightly timer | Its 03:00 start never came by itself in a gate. The gates set the clock and start the maintenance themselves. |
| The milestone 7 gates in `tpm2` and `tpm2+tang` | Only the rollback gate ran in `tpm2` mode. The older `os apply` gates, which test the same trial boots, ran in all three modes. |
| The local models on a GPU | Not built. They run on the CPU. |
| decide on a slow processor | It is off there, and the policies alone decide what asks. Many of GitHub's runners were too slow for it. |
| A new task image after an update of agentbox itself | Unit tests only. An installed box can't update its agentbox release yet. |

## Milestone 8: what passed

The tests for milestones 1-8 ran at one commit. 82 suites of VM gates ran on amd64 UEFI, on GitHub's runners, all but one with Secure Boot on. None ran on arm64 at that commit. Most ran there at milestone 7's, and three of this milestone's suites at an earlier one. [Testing and Gates](Testing-and-Gates.md#milestone-8) lists each result.

- A task sends work to another agent, waits for the answer and reads it, or cancels the work. The other agent does it in a task of its own. There, an operation with side effects runs only if your policy allows it to both agents.
- The two agents send each other messages while the work runs. Taint goes along: a task that reads a tainted text is tainted before the text arrives.
- An agent keeps notes for its later tasks. A false note that a tainted task leaves reaches only tasks in the same tainted workspace, and your clear of that workspace ends it. A note for a project or another agent waits in quarantine until you release it. No note becomes part of a task's instructions.
- You review a tainted workspace or branch on the box, and clear it with a signature on your laptop. The page puts the installed packages first that don't match their lockfile. The clear puts exactly the files that you reviewed in place. One that changed since then refuses the clear.
- An interactive session opens only once you accept what changed in the installed packages and the control files, such as an agent's settings or git hooks.
- The power was cut at more than a dozen points while the box cleared a workspace, passed a task to another agent, released a note and deleted one. Each time the box came back with all that it had confirmed. The clear was there as a whole or not at all.
- Each of the 41 fuzz tests of the milestone's parsers fuzzed for 24 CPU-hours or more on Linux, with no crash ([the 24 h gate](Testing-and-Gates.md#the-24-h-gate)).

## Milestone 8: what has not run

| Item | State |
|---|---|
| Claude Code, Codex or opencode with a real model that sends work or keeps notes | Not run. It needs the owner's key or login (issue #336). In most gates, a shell script plays the agent. |
| Whether a real model follows a planted note | Not run. The gates show who can read such a note, not what a model does with it. Milestone 9's benchmark ran with a script as the agent. A run with real models is open. |
| A board for open work, leases, and an agent's list of its own operations | Not built. They are planned (issues #971, #972 and #973). |
| The milestone 8 gates in `tpm2` and `tpm2+tang`, and on amd64 BIOS | Not run. The milestone 8 code doesn't touch unlock or boot. |
| A power cut on a real disk | Not run. The test replays what the box had told a VM's disk to keep. |

## Known gaps

| Gap today | Where the plan closes it |
|---|---|
| Rootful Docker publishes ports past the host firewall. | Not in the plan. Use rootless podman. |
| No task has reached a real model with a real API key yet. | Milestone 5: a real-key run of the keys broker |
| The git service has never pushed to GitHub itself, or used a real GitHub token. | Milestone 5: a run against a test repo |
| No way to update the agentbox release on an installed box. A new release means a reinstall. [An export](Encryption-and-Recovery.md#export-the-agents-work) carries the agents' work over. | Out of scope for the first release |

## Features that span milestones

Some features land in parts across several milestones:

- **A read-only Go module cache.** Go module downloads stay warm after the first Go task in each taint epoch. The cache is read-only to tasks and ends at the next `taint.clear` (milestones 4-6 and 8).
- **Workspace-bound memory notes.** A task's own notes, bound to its workspace, are readable by later tasks of the same taint epoch with no ask and no review. Built in milestone 8. The review of a workspace lists them, and one message a day tells you of new ones.
- **Structured denials.** Every refusal has a stable code, a next move, and the one operation or human command that would unblock it. `agentbox why` explains a denial (milestones 3-8).
- **A visible ask budget.** Each task sees its ask budget. `ask.quote` shows what a plan will cost before the agent acts, and `ask.batch` lets one signature cover a push and its pull request. A task that sends work to another agent can give it part of its ask budget (milestones 3, 6 and 8).

The benchmark in milestone 9 aims for at most 1 ask per delivered change (a push and its pull request batched into one signature), plus 1 per new egress host. A model of the current design gives about 109 asks per 100 tasks, reported but not gated. With a script as the agent, the benchmark's 30 normal tasks take 31 asks, which is 103 per 100 tasks. No real model has been measured yet.

## See also

- [Home](README.md)
- [Testing and Gates](Testing-and-Gates.md): each gate, what it proves, and its result.
- The threat model: [`docs/THREAT-MODEL.md`](../../docs/THREAT-MODEL.md) in the repository.
