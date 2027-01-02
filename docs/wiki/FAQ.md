Short answers to common questions. For an overview, start at [Home](README.md).

agentbox is early alpha. The egress proxy, the LLM keys broker, the git service, policy and signed approvals, the agent bus and shared memory are built. Their tests ran in VMs, against stand-ins for real services.

## The basics

### Is agentbox production ready?

No. It is early alpha. Do not use it for production, or for data you cannot afford to lose.

At the time of writing:

- Milestones 1 to 4 of 9 are built: the installer, the OS layer, the first host services (a firewall, an audit daemon and a root daemon), the request checks, agent accounts and task containers.
- Milestone 5, the brokers, is built and its VM tests passed against stand-ins. Its 24-hour fuzz run passed. It waits for runs with a real API key, a real GitHub token and the real Go module proxy (issues #336 and #309).
- Milestone 6, policy and signed approvals, is built and its VM tests passed against stand-ins for Tailscale and the phone. Its parsers passed their 24-hour fuzz run. It waits for runs with a real tailnet, phones and a hardware security key.
- Milestone 7, apps and OS updates by agents, is built and its VM tests passed against stand-ins. Its parsers passed their 24-hour fuzz run. It waits for an app on a real tailnet and a new boot loader on a real PC (issue #1039).
- Milestone 8, the agent bus and shared memory, is built and its VM tests passed. Its parsers passed their 24-hour fuzz run.
- No AI agent has done real work on it yet: a task reaches a model only through the keys broker, which has never run with a real API key.
- It has run only in QEMU virtual machines. No real hardware has run it.
- Inbound, the host firewall drops new connections, except SSH from the address ranges in the seed and Tailscale traffic (everything on `tailscale0`, and UDP port 41641 from any address). By default the SSH ranges are the private IPv4 ranges and IPv6 local and link-local addresses. [Security Model](Security-Model.md) lists the other exceptions.
- Security updates are not automatic by default: apt's daily timers are masked. You can sign a policy that lets the box [update itself at night](Generations-and-Updates.md#at-night). To change a package, an admin runs `agentbox os plan` on the box, then signs the change on the laptop with `agentbox approve`. This wiki gives the binary's full path on the box, for example `/var/lib/agentbox/current/bin/agentbox os plan --install <pkg>`. The name `agentbox` alone works too. The box alerts you once its kernel is 7 days behind Ubuntu's newest. Past 14 days it starts no new task ([what to do](Generations-and-Updates.md#get-a-newer-kernel)).
- An installed box cannot update its agentbox release. A new release means a reinstall. [An export](Encryption-and-Recovery.md#export-the-agents-work) carries the agents' work over.

### Which agents run in it?

None yet for real work. A task reaches a model only through the keys broker. That path has run only against a stand-in for the vendors, never with a real API key. [Your First Task](First-Task.md) shows how to start one.

Tasks run three agent CLIs: Claude Code, Codex and opencode. Interactive sessions run Claude Code or Codex. How they run:

- Each task runs in its own disposable podman container. The container has no network and a temporary home directory. This part is built.
- No credential exists inside a task. Broker services outside the container hold the LLM API keys and the GitHub token. This part is built.
- Each write to GitHub is a typed operation, and the audit log records it. It waits for your SSH signature, made on your laptop, unless a [push policy](Git-and-GitHub.md#standing-push-policy) you signed covers it. Policy checks each operation. This part is built. In the design, every action that touches the host, secrets, the network, other agents or shared memory is such an operation.

Policy and signed approvals were built in milestone 6, and the agent bus and shared memory in milestone 8 (see [Roadmap](Roadmap.md)). Milestones 2 to 5 built what they rely on: the firewall, the audit daemon, the root daemon's resolver, the request checks, the task containers and the brokers. [Approvals](Approvals.md) explains how you approve a request.

### Can tasks use my Claude or ChatGPT subscription?

No. Tasks use API keys only, which the keys broker holds and adds to each request. Claude Code and opencode tasks use an Anthropic API key, and Codex tasks an OpenAI one.

A task holds no credential, so the keys broker would have to keep your login and use it while you are away. Anthropic has not said in writing that this would be allowed. [Its rules](https://code.claude.com/docs/en/legal-and-compliance) say that a developer may not collect or store your login.

### Can my own sessions use my Claude subscription?

Yes. You make a token with `claude setup-token` on your own computer, and save it with `agentbox attach login` for one agent. Claude Code then uses it in that agent's interactive sessions. agentbox can't limit what such a session spends: your plan's limits and Anthropic's terms apply. [Your own Claude login](Architecture.md#your-own-claude-login) has the steps, and what else you give up. It has run only against a stand-in for Anthropic.

Without a login, sessions use the box's API keys.

A ChatGPT login for Codex isn't supported. Codex has to renew it about every 8 days at OpenAI's sign-in site, which a session can't reach. `codex` sessions use the box's OpenAI API key.

### Does the whole agent run in the container, or only its shell?

The whole agent. agentbox starts Claude Code, Codex or opencode inside the task's container. Its file tools and its shell have the same limits.

Some setups put only the shell in a sandbox. [Prime Radiant's write-up of one](https://blog.primeradiant.com/external-sandboxes-for-coding-agents/) says that Claude Code "sends only its Bash tool commands to the sandbox". Its Read and Edit tools still run on the host.

agentbox does not run single commands for an agent that lives somewhere else, and that is not planned.

### Can agents use remote MCP servers?

No. An MCP server gives an agent extra tools, such as access to a ticket system. The only one in a task is agentbox's own, `agentbox mcp`. Policy files in the task's image turn off all others, even on a host that you allowed. Each agent reads that at the start of its task, so it doesn't ask you for such a host.

Many remote MCP servers also need a sign-in in a browser. A run without a person can't do that: Claude Code's docs say to [sign in from an interactive session first](https://code.claude.com/docs/en/mcp). Each task starts with a fresh home directory, so it has no saved sign-in to use.

A service on the box could sign in for the agent, as the git service does for GitHub. That is an idea for later. It is not planned for the first release.

## Compared with other tools

### How is it different from a dev container?

A dev container gives one project a repeatable set of tools. It runs on your workstation or on a hosted dev service. It usually has full network access. It sees whatever credentials you mount or forward into it.

agentbox is the operating system of a dedicated machine. Its goal is to let agents run unattended, with real credentials on the box but out of the agents' reach.

| | Dev container | agentbox |
|---|---|---|
| Runs on | Your workstation or a hosted dev service | A dedicated machine that agentbox installs from scratch |
| Covers | One project's tools | The whole OS: install, disk encryption, OS changes, automatic fallback |
| Network in the container | Usually full access | None (built) |
| Credentials in the container | Whatever you mount or forward | None. Brokers outside the container hold them (built) |
| Effects outside the container | Whatever its network and mounts allow | Only typed operations: for GitHub, apps, OS changes, messages between agents and shared memory. Each one is checked against policy and goes into the audit log. You sign each write to GitHub on your laptop, unless a push policy covers it. |
| OS package changes | Rebuild the image | Built offline into a new OS generation, kept only if it boots healthy (built) |

Inside its task container, an agent runs without permission prompts. It can write to its workspace and to a temporary home directory. The container is thrown away when the task ends. This part is built. A task reaches a model only through the keys broker, which has not run with a real API key yet.

### How is it different from OpenShell or nono?

OpenShell and nono are sandboxes. You install them on a computer you already have, and its operating system stays your job.

agentbox is the whole machine. It installs Ubuntu, encrypts the disk, changes packages with a way back, and runs the agents. That fits a spare machine that only agents use. It does not fit your daily computer, because the install wipes the disk.

OpenShell and nono work today. agentbox has done no real work yet. [Comparison](Comparison.md) puts agentbox next to eight other projects and says what they do better.

### How is it different from t3os?

Both install stock Ubuntu Server on a spare machine that only agents use.

t3os puts the wall around the machine. Its agents have `sudo` without a password, and every agent can read every login on the machine. Its docs tell you to keep everything private off it.

agentbox puts a wall around each task. A task has no root and no keys. It reaches only the hosts you allow, and risky steps wait for your signature.

t3os runs on real PCs today, and agentbox has run only in virtual machines. If there is nothing private on the machine, t3os is the better choice.

### Why not OneCLI or Agent Vault plus Docker?

OneCLI and Agent Vault are gateways: proxies that hold the real keys and add them to the agent's requests. The agent never sees the keys. OneCLI plus Docker works today, and it may be all you need. Three jobs stay with you:

1. **Close the other ways out.** A gateway sees only the traffic that goes through it. An agent can ignore the proxy settings unless you also lock its network. OneCLI has [a guide to locking an agent's network](https://onecli.sh/docs/guides/agent-lockdown). Agent Vault has [container isolation](https://docs.agent-vault.dev/guides/container-isolation), which you turn on. Even then, both still pass requests to other websites. You have to block those yourself.
2. **Choose what waits for you.** OneCLI can hold a request for up to 3 minutes while you decide. If nobody answers, it isn't sent. A new service starts as "Always allow", so nothing waits until you set that up.
3. **Look after the machine.** Disk encryption, OS updates and a way back after a bad update are up to you.

agentbox is built to do all three on a machine that only agents use, but it is not ready yet.

Don't start with Agent Vault. Its docs say that it is no longer maintained, and send everyone to a newer product of its maker, Infisical.

### Why not Claude Code's auto mode?

In auto mode, a second model checks Claude's actions, so you see fewer prompts. From version 2.1.283, an interactive Claude Code session starts in this mode on every plan, unless your settings say otherwise. Its docs say that it "[reduces permission prompts but does not guarantee safety](https://code.claude.com/docs/en/permission-modes)".

agentbox does not count on a model to spot a bad action. Its limits hold even when a web page tricks the agent. Once a task has read a web page, almost everything it asks for needs your signature.

| | Auto mode's defaults, read on 2026-12-23 | agentbox |
|---|---|---|
| Who checks an action | Your own permission rules, if you set any. Then a model | Fixed rules and your own policies. A small local model can add a question for you, but never remove one |
| Pushing code | Allowed to most branches of the repo it works in, the default branch included | A push to GitHub waits for your signature. You can sign a [push policy](Git-and-GitHub.md#standing-push-policy) for a private repo. The agent can then push its own branches there without asking, until it has read an issue or downloaded anything, even a package. Once you have [reviewed and cleared](Clearing-Taint.md) what it has, it can again |
| Keys | It may read `.env` and send a key to the API that the key belongs to | The box's API keys and GitHub token stay outside the task. Before an agent's first task, a scan looks for known kinds of keys in the workspace. A hit blocks the agent until you remove or accept it |
| Web requests | Read-only requests are allowed | A task has no network. A proxy reaches only the hosts you allow |

Your own session on the box, `agentbox attach`, starts Claude Code in the mode that asks you before it runs a command or changes a file. You can switch it to auto mode there. agentbox turns off that mode's server-side review, so a command can then run with no question to you. In a bash session, a `claude --continue` or `claude --resume <id>` that you type yourself starts in the mode the conversation last had ([threat model](../../docs/THREAT-MODEL.md)). The session runs in the same kind of container, and it can reach nothing but its model.

## Design choices

### Why Ubuntu Server?

agentbox is not a new Linux distribution. It is stock Ubuntu Server 26.04 LTS. agentbox adds an unattended install and an OS layer that builds package changes offline and falls back if they fail to boot or fail the health check.

- **Agents know it.** The bet is that agents work best on a common, well-documented Linux, with the tools and paths they have seen most.
- **The base is not the product.** A new distribution means drivers, patching and hardware support. None of that is what agentbox adds.
- **Packages come from Ubuntu.** Every package the installer adds comes from the signed Ubuntu archive, for amd64 and arm64.
- **The boot chain stays stock.** The install stick changes only GRUB's config file and its checksum entry on Ubuntu's own ISO, and adds your seed. The signed shim and GRUB stay as shipped. The stick boots the same path as the stock ISO, Secure Boot included. So far, Secure Boot has been tested only in VMs.
- **It is headless, with long-term support.** Ubuntu Server has no desktop. 26.04 is a long-term support (LTS) release.

### Why not NixOS or an immutable distro?

Both were considered. NixOS and image-based systems such as bootc have atomic updates and rollback built in. agentbox chose stock Ubuntu for the agents: the bet is that they do best on the most common, best-documented Linux.

agentbox keeps the main idea of those systems:

- A package change is built offline into a new OS generation. It does not change the running system's packages.
- The new generation boots once. It becomes the default only if a health check passes.
- If it fails to boot or fails the check, the box falls back to the last good generation with no console input.

This part is built and tested in QEMU VMs.

Unlike an immutable distro, the root filesystem stays writable. Make package changes with `agentbox os plan`, not plain `apt`. If the box's packages change after the plan, rootd refuses the change with `STALE`.

### Why btrfs?

btrfs makes OS generations cheap. It also keeps the OS and your data apart, in one pool.

- Each OS generation is a btrfs subvolume. A package change starts a new one with a copy-on-write snapshot of the running generation, so the copy is fast and small.
- Data that must survive a fallback lives in its own subvolumes. They include `/home`, `/var/log`, `/srv` and `/var/lib/agentbox`. A fallback does not touch them.
- ntfy and Tailscale keep their state in two more subvolumes. If a change of either package fails its trial, both get their state from before the trial back ([Generations and Updates](Generations-and-Updates.md#ntfy-and-tailscale-after-a-fallback)).
- All subvolumes share one pool with zstd compression. In the encrypted modes, that pool sits inside one LUKS2 volume.
- btrfs quotas keep a disk reserve: one parent quota group, `2/0`, caps every store agents and apps can fill, so the OS and agentbox's control state always have room (built in milestone 2). Each agent also gets its own quota group under `2/0`, with its own limit (built in milestone 4).
- Before each task starts, agentbox takes a read-only snapshot of the agent's workspace. `agentbox task undo` makes a restore of the workspace from it, which runs once an approver signs it on the laptop (built). The last 5 snapshots of each agent stay. Tasks that another task started have 5 of their own, so they never use up your undo points. An undo keeps the files that it replaces, which still use the agent's disk. `agentbox snapshot remove` [frees that room](Architecture.md#removing-a-snapshot).

The power-cut test harness replays the VM disk at each flush. It runs `btrfs check --readonly` on every replayed state. At the time of writing, every checked state passed. Those checks ran only on an unencrypted (`none`) disk. The harness does not model writes that land out of order between flushes, torn (partly written) sectors, or disks that ignore flushes. [Testing and Gates](Testing-and-Gates.md) has the full list.

### Why no PCR 7?

agentbox binds the disk key to the TPM with no PCR policy. This is on purpose.

PCR 7 records the Secure Boot state. Binding to it would not help against the threats agentbox targets, and it can break unattended unlock:

- **It does not stop a thief.** Any boot medium signed with the same keys, such as a stock Ubuntu live USB, gives the same PCR 7 value.
- **It does not cover the initrd.** The initrd sits on the unencrypted boot partition, and PCR 7 does not measure it.
- **It breaks unattended unlock.** PCR 7 changes when the Secure Boot databases, the revocation list (dbx) or SBAT update. That state lives in the firmware and on the one EFI system partition that all generations share. So one update would stop unattended unlock for every generation at once, and falling back would not help.

What protects the disk instead, in the encrypted modes:

| Threat | Covered by |
|---|---|
| Someone takes the disk | The TPM binding. The disk does not unlock without its own TPM, or your recovery key. |
| Someone takes the whole machine | Only `tpm2+tang`. Away from your LAN, the Tang server is out of reach, so the disk stays locked. |
| Someone stays on your LAN with physical access | Not covered. |

With `none`, nothing does.

The planned path after the first version is a unified kernel image (UKI) with a signed PCR 11 policy. The [threat model](../../docs/THREAT-MODEL.md) lists the other accepted risks.

### Why do tasks run in containers and not microVMs?

Containers came first. MicroVM tasks are planned for the second version.

Until then, all tasks share the machine's Linux kernel. A microVM is a small virtual machine, and it would give each task a kernel of its own. A bug in the shared kernel could let a task out of its container. From there it could reach the services that hold your keys. The [threat model](../../docs/THREAT-MODEL.md) lists this risk.

agentbox makes such a bug harder to use. A task has no root rights on the host and no network. A filter blocks many system calls.

If you need a separate kernel for each agent today, look at OpenShell, bot-bottle or stereOS ([Comparison](Comparison.md)).

### Why not just a separate user account?

agentbox does give each agent its own Linux account. An account alone leaves a lot open:

- The agent can use the network and send your code anywhere.
- It can read every file that all users may read.
- What it leaves in its home directory is still there for the next task.
- It can make almost any system call. A kernel bug behind one of them could give it the whole machine.

So each task also runs in a container under that account. The container has no network, a fresh home directory and a filter on system calls. agentbox deletes the container when the task ends. The agent's workspace stays, so a later task still sees the files there.

## Where it runs

### Can I run it in the cloud?

Not today. No cloud provider's VM has booted agentbox. It is designed for a dedicated machine on your own network.

- The installer boots the Ubuntu Server ISO and wipes one disk, matched by its exact serial. Most cloud VMs boot from a provider image, not from an installer ISO.
- The encrypted modes need a TPM 2.0. The default mode, `tpm2+tang`, also needs a Tang server on the same LAN, at a private IPv4 address.
- The disk encryption targets disk removal and whole-machine theft. Those are threats to a box you own.
- The host firewall takes SSH from private LAN ranges by default. Do not give the box a public IP address.

So far, agentbox has run only in QEMU VMs: on an Apple Silicon Mac, and under KVM on CI's amd64 Linux runners.

### Does it need the internet?

Yes, for the install, the first boot and package changes. After the first boot, the box downloads the parts of its task image, about 1.2 GB, and a small local model, 676 MB. No task starts before that image is built. Later, agentbox needs the internet for package changes, ntfy's link to `ntfy.sh`, and the hosts its brokers reach for tasks. One test takes a box offline: it still boots, and it keeps a new OS generation.

| When | What it must reach |
|---|---|
| Install | Wired Ethernet with DHCP, and HTTP access to the Ubuntu archive. At the time of writing (Ubuntu 26.04.1), the installer downloads from `archive.ubuntu.com` (or a country mirror it picks, such as `<country>.archive.ubuntu.com`) and `security.ubuntu.com`, on both amd64 and arm64. On arm64, agentbox's pre-install check also contacts `ports.ubuntu.com`. Several required packages are not on the ISO. If the archive does not answer when the install starts, the install stops before it writes to any disk (not yet tested in a VM). If the connection drops later, the install fails on a disk it has already wiped. |
| First boot | The release URL from the seed, over HTTPS, and the Ubuntu archive: the release's `install.sh` installs the `ntfy` package. Firstboot retries 60 seconds after each failure, with no limit. |
| The task image and the local model, after the first boot | Ubuntu's package snapshots, Docker Hub for the base image, and public hosts such as GitHub, npm, PyPI and Hugging Face. |
| After first boot | ntfy reaches `ntfy.sh` on port 443, for phone push. The firewall lets `_ntfy` reach only the addresses rootd resolved for that name. |
| A task's work | The hosts you allow for the brokers: the LLM vendors for the keys broker, GitHub for the git service, and each agent's allowlisted hosts for the egress proxy. The firewall lets each broker reach only the addresses rootd resolved for its names. |
| A package change, and rootd's nightly maintenance at 03:00 | The Ubuntu archive and Tailscale's package repository, from short-lived `osbuild-fetch@` units that can't reach private addresses: their signed package lists, and the packages of an approved change or a nightly update. The build then installs them with no network. |
| Disk unlock at each boot | `tpm2+tang`: the Tang server on your LAN. `tpm2` and `none`: nothing. |

Two more points:

- A box that is offline can still commit a new generation. The health check asks only for the network that the generation before it had.
- Agent tasks get no network at all (built). The brokers reach allowlisted hosts for them (built), so agents that use hosted LLM APIs still need the internet.
