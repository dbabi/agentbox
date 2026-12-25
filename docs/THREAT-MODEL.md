# agentbox threat model (one page)

Source of truth: [`docs/design/ARCHITECTURE.md`](design/ARCHITECTURE.md), §10. Update both together.

## What we protect
1. **The host:** the OS generations, the boot chain, and other users.
2. **Secrets:** LLM API keys, the GitHub token, Tailscale and ntfy credentials, the LUKS key.
3. **The owner's data and LAN:** files in `/srv` and workspaces, plus devices on the home network.
4. **Integrity of approvals, audit, and memory.**

## Who attacks, and through what
| Attacker | Entry point |
|---|---|
| Prompt injection (most likely) | Web pages, package READMEs, issues and PRs, logs, other agents' messages, memory |
| A compromised agent CLI or dependency | Code running inside a task container |
| Thief | The disk alone, or the whole powered-off machine |
| Someone on the LAN or tailnet | Exposed ports: SSH, and on the tailnet the `tailscale serve` listeners: the approval page on port 443, ntfy on port 8443, and each app you approved for the tailnet, on port 10000 plus its number or as a Tailscale Service of its own |
| A bug in our own services | Parsers in agentboxd, proxy, keys, git, approvald and auditd; llama-server's request parser, tokenizer and chat template in agentbox-llm, through the five fields keys passes it |

## Trust boundaries
- internet ↔ proxy
- container ↔ host kernel
- task ↔ its own sockets
- agentboxd ↔ rootd
- agent ↔ agent
- model ↔ policy
- memory ↔ prompts
- phone ↔ approvald
- disk ↔ thief
- OS generation ↔ persistent state

## Non-negotiables (tests must prove each)
1. Tasks and apps have **no network** (`Network=none`). Egress goes only through the task's own Unix sockets, or the app's.
2. **No credential exists inside a task.** Keys live in `agentbox-keys`, and the GitHub token lives in `agentbox-git`.
3. **Agents never mutate the running OS.** Changes are built offline into a new generation and committed only after a health check.
4. **rootd executes only the stored operation a human signed**, bound to its immutable inputs and re-checked at execution.
5. **Taint is sticky.** Only a human clears it, after reviewing the diff, with control files called out first.
6. **Nothing persists between tasks** except the sticky-tainted workspace, each agent's git repos on the box, whose tainted branches taint every later task that reads them, and each agent's read-only Go module cache. Only the proxy writes the cache, with public module files that the Go checksum database binds to their version, and a task can read it only once it is tainted.
7. **The seed and logs contain no plaintext secrets.** The seed holds the admin password hash (yescrypt, e.g. from `mkpasswd -m yescrypt`, or sha512-crypt with 100000+ rounds): keep it private. The LUKS key exists only in installer tmpfs and in `recovery.bin`, encrypted to the owner's offline RSA key.

## Accepted residuals (v1)
| Residual | Upgrade path |
|---|---|
| Shared-kernel exploits | v2: microVM tasks |
| Whole-machine theft in `tpm2` mode | Use `tpm2+tang`; v2: UKI with a signed PCR 11 policy |
| An attacker who stays on your LAN with physical access (`tpm2+tang`) | |
| Updates of shim and GRUB aren't A/B: all generations share them, so no trial boot tests a new one. A commit writes them only for a change that you signed, and on UEFI the old boot loader stays until the new one has started the box | |
| A signed but malicious package in an approved closure runs as root at the trial boot: it can read the LUKS key and rewrite `/bootpart` and the ESP (A/B fallback covers crashes, not hostile code) | v2: UKI + PCR 11 measured trial boot |
| CDN fronting, write-capable hosts you allowlist, and deputy hosts you allowlist: an agent with `proxy.golang.org` or `sum.golang.org` can send data out in module paths, tainted or not | v2: a GET-only package broker that still taints and takes registry and GitHub hosts off CONNECT lists; a private module proxy as the Go cache upstream |
| Each agent's Go module cache outlives its tasks: a tainted task can see which public module versions it holds, until the next clear. A task that turns Go's checksum checks off (`GOSUMDB=off`, `GONOSUMDB`) trusts a compromised proxy's `.mod` and `.zip` bytes | v2: a clean path for lockfile-pinned files once workspace taint is narrower |
| An app with egress can send whatever it holds, its data in `/srv` and what its visitors send it, to the hosts its signed manifest lists, and nothing scans it. The audit log names each host an app connects to, and how often, with no content | Deploy an app with only the hosts it needs |
| Root tampering with on-box audit | Ship audit off-box |
| Misleading phone page for *reversible* ops | |
| Model labels can bias a reviewer (bounded: P's deterministic rendering always comes first, §5.5) | |
| An approvald compromised in memory during the 120 s passkey registration window can swap in its own credential; once the human confirms it, it can approve reversible ops until `passkey.revoke` | v2: attested-only mode for hardware keys |
| The phone channel rests on the tailnet's WireGuard and on the passkey assertion, which signs a challenge made from H and approves that one P once. agentbox pins no certificate: the box's HTTPS certificate is a public one that Tailscale gets for its name | |
| The `admin` uid is root-equivalent (subiquity adds it to `sudo`), and admin ops need only `SO_PEERCRED` membership: CLI signatures don't protect against a compromised admin account | v2: no `sudo` for admin; admin ops become signed pending P |
| A compromised agentboxd acts as any untainted agent for unsigned floor ops, and can skip READ-INTENT on bus and memory reads. Custom Cedar forbids don't hold against it: agentboxd evaluates Cedar, and rootd re-checks only its floor, so a forbid stops nothing the floor allows once agentboxd lies | v2: an `agentbox-gate` service (own uid) serves the per-task gate sockets; rootd issues per-task gate MAC keys and applies bus and memory READ-INTENT itself |
| Work that one agent sends to another (milestone 8) carries the first agent's text to the second one, and to the model vendor that this one uses. Through the proxy, the task it starts reaches only hosts that every agent above it may reach. An operation that your policy forbids one of them is forbidden to it too, unless it only coordinates agents, as a send, a message or a cancel does. But it works in its own agent's workspace, with that agent's remotes, branches and apps, so the text can leave the box through those, with the signatures that any task of that agent needs | Forbid `bus.task.send` in your own policy |
| A compromised proxy, keys or git can omit taint for content it delivers | v2: a second taint check at the task gate on response classes |
| A compromised auditd can forge ACKs and mask taint until off-box verification catches it | v2: rootd keeps its own append-only taint record and refuses on regression |
| A rootd crash in the middle of an admin op, such as `egress remove`, a stop while one runs for more than 60 s, or auditd going down while one runs, can end it after its INTENT is ACKed: no RESULT says whether the effect ran, and the next start doesn't reconcile it | rootd records each admin op in `rootd.db` and reconciles it at the next start |
| While the disk is full (below the audit reserve), auditd refuses DENY and other best-effort records with `DISK_FULL`: denials in that window leave no audit record, only the critical disk-full alert | Ship audit off-box |
| The audit log has at most one record a minute for a task's or an app's connections to one host. It gives their count, not the time of each. A stop or crash of auditd loses the count for about the last minute, but not that the task or app connected there | The proxy's journal has a line for each tunnel, up to journald's rate limit |
| The workspace credential scan runs before an agent's first task and at each egress grant to the proxy. A credential written after it, encoded, only in git history or past a file's first 16 MiB is missed, and so is one that no vendored rule describes | |
| A credential in the workspace that works against a host allowed before the credential was written stays usable until the next grant or first-task scan finds it | |
| An agent can fill its workspace with more files, links or nested folders than rootd reads. rootd then refuses that agent's tasks, attaches and restores, and every egress grant that is for all agents, until someone deletes the folder the refusal names. A snapshot of such a workspace can't be restored | |
| An agent can make the check before each attach take a few minutes. If its workspace needs more than that, rootd refuses the attach until someone deletes the folder or file the refusal names | |
| A command or a skill can import a file by a name that depends on what you type after the command, on the arguments it declares, on what a shell command in it prints, on the session's ID or on the folder the session is in. A later change to that file asks you nothing at the next attach | Read a command or skill that does this before you accept it |
| A process that reaches its memory limit while it saves a file can leave the whole disk read-only until the next restart. No task or approval works until then. The agents, the apps and most of agentbox's services have such a limit, and an agent may be able to cause it on purpose (#936) | Restart the box |
| An egress grant to the proxy that a human acknowledges with `--ack-secrets <n>`, or whose count the approver types, though its scan found a credential for the new host, reaches running tasks as soon as it runs: a running task can use that credential. The scan before it runs checks only that the count is the same, not which credentials. So a credential swapped in after the ask is granted too | |
| The post-attach token scan finds a token as written, not encoded. It reads every file and what the git objects there inflate to, but no other compressed format and no extended attributes. Of a packed git delta it reads the inserted bytes, without rebuilding it from its base. An agent that encodes or compresses the token, splices it from copies or puts it in an extended attribute evades it. The scan looks for the token versions rootd read during the session, at each change to the login files and every 2 s: one the CLI replaces before rootd reads it is missed. A file changed while the box's clock was set back is missed too, if the clock was set forward again before the session ended | The review diff (§7) |
| In session-home, only the files the CLIs obey and what the shells, editors, pagers, Python, ssh, git and go read at startup are control paths: another tool's per-user config, the Claude Code settings of another folder there, or a cache a tool trusts, can carry code from one attach to a later one | Give each session a fresh HOME that holds only the CLIs' own state from session-home |
| Root can always remove confinement: after a root-level flush, brokers are unconfined for up to 60 s, until the next `fwcheck` | |
| The host firewall accepts everything on `tailscale0`: once Tailscale runs, every listener on the box is open to every device on the tailnet, the approval page on port 443, ntfy on port 8443 and exposed apps among them. The box can't read the tailnet's policy file, so it can't check that the file limits the phone to the first two ports, or who reaches an app | Limit them in the tailnet's policy file ([Phone](wiki/Phone.md#before-you-start)) |
| Each app you approve for the tailnet adds one listener there: app number M on port `10000+M` of the box's name, or on port 443 of the Tailscale Service `svc:<agent>-<app>`, never on port 443 of the box's name. Every device your policy file allows can open it, and agentbox checks no visitor. Behind it is `127.0.0.1:<45000+M>`, which only systemd binds and only root and the box's admins can open | The app must authenticate its users itself. Limit the port or the Service in the policy file |
| An exposed app sees who visits: Tailscale adds the visitor's login name, display name and picture link (`Tailscale-User-*` headers) and tailnet address to each request, which also names the app's own address. The app can store them, and its agent can read what the app shows | |
| An app's logs can tell its agent what the box hides from it: who visits, the app's address, a secret the app holds. `app.logs` replaces the forms it knows with fixed tokens, but an app can write any of these in another form | The task is tainted before it reads a line, so what it does next needs a signature |
| Tailscale drops any `Tailscale-User-*` header a visitor sends. But root and the box's admins can open an app's loopback port and send their own, so an app that trusts those headers trusts every process of theirs | |
| An exposed app's page can set cookies for the box's name and for your whole tailnet, and the browser sends them to the approval page too. That page reads no cookie. But enough of them make the browser's requests too large, and the approval page stops loading in it | Approve on the laptop, and clear the tailnet's website data in that browser |
| An app on a port of the box's name shares that name with the approval page, and a passkey goes by the name alone. So the app's page can ask for your passkey. The answer approves nothing. But once you give one, the page can make the browser replace or drop the passkey, and then the phone can't approve | Approve on the laptop, and register a new passkey. An app served as a Tailscale Service can't do this: its name is its own |
| A tailnet's grants follow a Tailscale Service's name, and a new agent with a removed agent's name gets its Service names back. The approval then says that the name last served another owner's app, and you type the name to approve | |
| With no `--ssh-from`, SSH is open on every interface to the private ranges and IPv6 link-local: any device on the LAN can reach it | `--ssh-from` with your LAN only |
| One duplicate `gh.*` comment or PR, if a human re-approves an indeterminate op whose first POST landed late | |
| Under a standing push policy, no one signs each push: a task that stays clean, or a compromised agentboxd, can push to that remote's `agent/**` branches any commit of the agent's repo that no tainted push brought in, and GitHub runs that branch's own workflows. agentbox can't read the repo's Actions settings | Set a policy only on a repo whose Actions secrets leave out `agent/**`, or with Actions off; v2: per-branch and expiring policies |
| One GitHub token serves every agent, and GitHub's rate limit is per account: reads by many agents, or the account's own use, can reach it, and writes then wait too | Per-agent `git.gh_reads_hour`, and reads stop while fewer than 500 requests are left; v2: one token or GitHub App installation per agent |
| Root on the box can add an approver key with no signature (`sudo agentbox approver add`), and then approve anything with it. It can also change a package at once (`sudo agentbox os apply`), though not one agentbox protects. rootd raises an alert each time | The admin can become root anyway. Keep the approver keys off the box |
| `agentbox approve` pins the ssh options that would forward your agent, ports or X11 to the box, but your ssh config's `ProxyCommand`, `Match exec` and `KnownHostsCommand` lines still run on your laptop | Keep your ssh config yours, or pass one with `--ssh-config` |
| The per-task canary is a detection aid: a task can send it out encoded in a way the scan doesn't cover, or through a proxy tunnel. In a model request it only alerts, and the request still reaches the vendor. Bus messages and memory writes aren't scanned for it yet. A credential pattern in a push only alerts | Issue #292: bus and memory refuse it (milestone 8) |
| In `none` mode, the host key that encrypts the brokers' credentials (the LLM API keys and the GitHub token) sits on the same unencrypted disk | Use a `tpm2` mode |
| Every process of `agentbox-git` can read the GitHub token, including git's own code that parses an agent's push: a git bug an agent reaches could use the token to write to registered remotes without an approval | v2: smart HTTP under its own uid, without the token |
| A crash dump of rootd, keys, git or a program of an attach session keeps no memory pages, but it keeps the crashed threads' registers, which can hold part of a credential in use | |
| After a cleared TPM or a new mainboard, the brokers' stored credentials no longer decrypt: each broker stays down until its credentials are set again. rootd alerts for each one | |
| `ntfy.sh`, which wakes an iPhone for each of the box's alerts, sees the box's address and the time of each alert, never its text. Once a phone is set up, those times include the times tasks end | `alerts.task_ends_hour = 0` turns that alert off ([Phone](wiki/Phone.md#an-alert-when-a-task-ends)) |
| Since systemd 259, any privileged local service can answer lookups for systemd-resolved through a resolve hook socket. rootd refuses hook answers for the brokers, but other programs on the box still take them. `fwcheck` alerts on a new hook socket by its name only, so one that takes the name of systemd's own hooks raises no alert | Check the hook socket's owner, not only its name |
| No refusal waits for its audit record. A broker that stops or crashes can lose the records it has not sent yet, and the count of the last minute's repeats | The broker's journal has a line for each refusal, up to journald's rate limit |
| Jev egress when enabled | |
| An attach session starts in the mode that asks you before a tool call runs. If you switch Claude Code to auto mode there, it runs without its server-side review of tool calls, since the keys broker's request schema has no field for it | Stay in the mode that asks |
| In a bash session, a `claude --continue` or `claude --resume <id>` you type yourself starts in the mode the conversation last had, which an earlier session can write itself | To go on with a conversation, use `agentbox attach --agent <name> --cli claude -- --continue` |
| An attach session on your own Claude login isn't metered: the keys broker can't price it, and no budget of the box stops it. Your plan's own limits and Anthropic's terms apply. Any admin of the box who attaches to that agent uses your login, and every program in that agent's sessions can read it | Save a login only for an agent that only you attach to ([Architecture](wiki/Architecture.md#your-own-claude-login)). `agentbox attach logout` goes back to the box's API key |
| `osbuild-image@` builds the task image with podman and crun as root. The packages' maintainer scripts run as root of a user namespace that maps no user of the box, with no network and the task seccomp profile. A bug in crun or the kernel that such a script reaches gives it root in the unit, with `CAP_SYS_ADMIN`. That root sees no file of the box but `/usr`, and has no credential, socket or network, but it can attack the kernel. The scripts come only from Ubuntu's packages, which the signed release pins. The unit also adds packages to one agent's image: those are Ubuntu's too, and a human signed each by its hash | v2: the build in a microVM |
| The stock `10_linux` entries stay in `grub.cfg`: nothing selects them unattended, but one booted by hand runs the btrfs top level without `rootflags` and leaves `recordfail` set | |
| `ua-timer`, `motd-news`, `apport-autoreport` and `update-notifier-download` stay enabled and contact the network (they change no packages) | |
| Ubuntu's podman 5.7 lacks the fix for GHSA-pggw-qqjf-6cxw (podman 5.8.10), where a crafted image matches another image's digest with other layers and config. rootd checks every blob of the task image and of each app base itself before `podman load` and pins it by its config digest. Each image an app build makes passes the same check before rootd records it | Ubuntu's podman with the fix |
| Ubuntu's podman links GPGME 2.0.1, where a crafted OpenPGP key can cause a double free (CVE-2026-129975). Ubuntu fixed it in the security pocket (`gpgme1.0` 2.0.1-2ubuntu0.1), but a box runs the old library until an OS update installs the fix. agentbox sets no OpenPGP signature check (`signedBy`) and no signature store (lookaside) for podman, rootd loads only archives it checked itself, and the builds of the task image and of an agent's own pull nothing, so podman never parses an OpenPGP key | An OS update with the fix |
| podman, crun, conmon, catatonit, containers-common, llama.cpp, ggml, ntfy and minisign come from Ubuntu's universe repository. Canonical's standard security support doesn't cover it, so a fix can come late or not at all. podman and ntfy are Go programs, so a fixed Go library reaches them only when Ubuntu rebuilds them. A weekly job reads Ubuntu's CVE tracker for these packages and opens an issue when an advisory opens, changes or closes. Each open one is covered by a named check, doesn't apply for a stated reason, or stays open (#110) | Each fix from Ubuntu's security or updates pocket. agentbox takes none from Ubuntu Pro's `esm-apps`, and builds its own crun only if a crun fix it needs is missing |
| Known bugs that are still open, most of them of low severity | The fixes, each an issue in [milestone 5](https://github.com/dbabi/agentbox/milestone/5) or [milestone 6](https://github.com/dbabi/agentbox/milestone/6) |

## Test-model limits (what the gates can't show)
| Limit | Effect |
|---|---|
| QEMU 11.1's NVMe controller ignores FUA | In an NVMe power-cut log, FUA writes are never flush marks: the replay at the last flush can be the disk just before the final journal commit. Use `DISKBUS=virtio` for exact durability points. |
| blklogwrites once left a 15.7 MiB hole in a virtio install log (cause unknown) | `replay-log`, `powercut.sh check` and `boot` fail loudly at a hole |
| Power-cut replay needs a plain btrfs partition | Encrypted disks are not replayed: `powercut-fidelity` runs in `none`. QMP cuts (`os-apply-powercuts-tpm2`) run in `tpm2` only. `vm.sh cut` models only a disk with no volatile write cache. |
| The test VM's network (`hack/vmnet`) still reaches the Mac's LAN | It reaches the Mac's `127.0.0.1` only on the Tang and release-serve ports, and for one boot on the port of a broker gate's test upstream. `gate.sh` checks that a loopback listener with no forward sees nothing, even from frames that root in the VM writes by hand. |
| The arm64 VM has no hardware watchdog | arm64 tests softdog only; the i6300esb path runs on amd64. Watchdog detection on real x86 hardware is unit-tested only (the old-PC gate checks it). |
| The milestone 4 gates use stand-in brokers | Broker restart, outage and retry checks run against stubs that bind the same per-task sockets. |
| The milestone 5 gates use stand-in upstreams | The LLM vendors, GitHub, the npm and PyPI registries, the Go module proxy and its checksum database are test servers: on the Mac, reached through a NAT rule of the gate's own, or in the VM behind a test router for the dialing gate. No VM gate used a real API key or GitHub token. The keys and git gates' last checks reach the real vendors and GitHub only with credentials that those refuse. Two runs on a test box fetched from the real npm and PyPI through the proxy. Only the `gofacts` CI job reaches the real `proxy.golang.org` and `sum.golang.org`, from a GitHub runner, not from a box. |
| The milestone 6 gates use stand-ins for Tailscale and the phone | A stand-in `tailscale` CLI and HTTPS front run on the box. The approval page ran in headless Chrome on the Mac, with a software passkey. Approver keys were throwaway software keys. No gate used a real tailnet, a phone's browser or a hardware security key (issue #661). |
| A skill's frontmatter hook needs a model reply to fire | The tasks gate checks only the setting that turns hooks off. |
| HVF guests stop while the Mac sleeps | Long gates need AC power and an open lid. `vm.sh` does not count sleep against the install timeout, but the gates' boot and fallback waits do, so a sleep can fail a run. |
