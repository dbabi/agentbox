# Comparison

This page puts agentbox next to eight other projects.
Seven of them limit what AI coding agents can do. The eighth, t3os, gives agents a whole machine without limits.
For agentbox itself, start at [Home](README.md).

**agentbox is early alpha.** It has no supported release, and it has run only in virtual machines.
Most of the other projects work today. If you need something now, pick one of them.

What this page says about the other projects comes from their own docs, read on 2026-12-23. For t3os it was 2026-12-25.
They change often, so check the linked docs before you choose.

## Which one to pick

| You want | Look at |
|---|---|
| A sandbox for agents on the computer you already use | OpenShell, nono or bot-bottle |
| A gateway that keeps your keys away from agents | OneCLI or Claw Patrol |
| A ready-made virtual machine for agents | stereOS |
| A spare PC where agents may do everything | t3os. Keep everything private off that PC |
| A spare machine where agents can't read your keys, and risky steps wait for you | agentbox, once it has a supported release |

## What each one is

| Project | What it is | Runs on | Includes the operating system |
|---|---|---|---|
| [OpenShell](https://docs.nvidia.com/openshell/latest/) | A sandbox with a policy for files, network and keys | Linux, Apple silicon Macs, Windows with WSL 2 (experimental), Kubernetes | No |
| [nono](https://nono.sh/docs) | A sandbox in one program that needs no root | Linux, macOS, Windows with WSL 2. On WSL 2 it can't limit hosts or hide keys, unless you accept weaker protection | No |
| [bot-bottle](https://bot-bottle.com/docs) | A container for each agent, or a microVM: a small virtual machine with its own kernel. All traffic goes through a gateway. The project is in alpha | Linux, Apple silicon Macs, or anywhere with Docker | No |
| [OneCLI](https://onecli.sh/docs) | A vault and a gateway that adds keys to an agent's requests | OneCLI's cloud, or Docker on your own computer or server | No |
| [Agent Vault](https://docs.agent-vault.dev) | A vault and a proxy that adds keys to an agent's requests. Its docs say that it is no longer maintained, and send everyone to a newer product of its maker, Infisical | Linux, macOS or Docker | No |
| [Claw Patrol](https://clawpatrol.dev/docs) | A gateway that adds keys and checks requests against your rules | A server you run. Agents connect to it from Linux or macOS | No |
| [stereOS](https://stereos.ai) | Virtual machine images made for agents | A virtual machine on Linux or an Apple silicon Mac. Its site also says real hardware, but gives no steps | Yes, built on NixOS |
| [t3os](https://github.com/pingdotgg/t3os) | A whole machine set up for agents, with full control for them. The project is in alpha | A spare PC with an Intel or AMD processor | Yes, stock Ubuntu Server |
| agentbox | A whole machine set up for agents, with a wall around each task | A dedicated machine. So far it has run only in VMs | Yes, stock Ubuntu Server |

After an OS change, agentbox tries the new version once. If that does not boot, or fails its health check, the box goes back by itself ([Generations and Updates](Generations-and-Updates.md)).
A fault that the check misses stays until you go back to an older version, with `agentbox os rollback`.
You start or approve each OS change yourself, or sign a policy once that lets the box install Ubuntu's updates at night, the kernel's and OpenSSH's included.

stereOS ships each version as a new virtual machine image, and you choose which one to start.
Its docs give no steps for going back after a bad update.

t3os installs Ubuntu's security fixes each day. When a new version of t3os itself is out, an agent on the PC tells you, and changes the system if you say yes.
An update keeps copies of the files it changes, but packages do not go back.
Its docs say that there is no rollback: if an agent breaks the system, you repair it or install again.

With the other six, the operating system is yours to update and repair.

## Network and keys

| Project | An agent's network at the start | Decrypts HTTPS traffic | Where the real keys are |
|---|---|---|---|
| OpenShell | Blocked. The container image you pick can open hosts. So can a key you attach, which OpenShell calls a provider | Yes, unless you turn it off for a host | Outside the sandbox, in a separate container, process or pod |
| nono | Open. `--block-net` or `--allow-domain` limits it | Only for hosts where it adds a key, hides a login from the agent, or checks the method or path | With `--credential`, in nono's own process, which runs under your account. With the standard Claude or Codex profile, the agent can read its own login |
| bot-bottle | Only the hosts on a list you can edit. The default list has your model provider, plus package registries, GitHub and GitLab for reading only | Yes, except for hosts you mark `passthrough` | In a plain-text file on your computer, or in your own Claude or Codex login. While an agent runs, also in a gateway with its own microVM or container |
| OneCLI | Open. `onecli run --enforce` on a Mac, or its recipes for Docker and Linux, block every way out except the gateway. The gateway still passes requests to hosts you have not blocked | Yes | In the gateway's database, encrypted |
| Agent Vault | Open. Container isolation blocks every way out except the proxy. The proxy still passes public hosts you have not added, unless you set the vault to deny them | Yes | On the vault's server, encrypted. The docs say to use a separate machine |
| Claw Patrol | Open. Hosts you have not declared pass through. Setting `unknown_host` to `deny` blocks only their HTTPS | Yes, for the services you declare | On the gateway, in plain text. The gateway can be a separate machine |
| stereOS | Open. The image turns its own firewall off. Its `mb` tool connects the VM to the internet, unless you set the network mode to `none` | Its docs don't say | In the VM. The agent gets them as environment variables |
| t3os | Open. Its firewall limits only who can connect to the PC | No | On the PC, as plain files. Every agent can read them |
| agentbox | None. A task reaches the hosts you allow through a proxy | No | In separate services on the same machine, each with its own Linux account |

A tool that decrypts HTTPS can check what is inside a request.
It also sees everything the agent sends to the hosts it decrypts.
The agent has to trust the tool's certificate.

agentbox's proxy checks only the host, so it can't see what a task sends to a host you allowed.

## Approvals

| Project | What can wait for you | What one approval covers |
|---|---|---|
| OpenShell | A new network rule | That rule, until the sandbox is deleted |
| nono | A host, a request or a command, if you turn that on. On Linux, a file too | One use, or the rest of the session |
| bot-bottle | A new host or repo, or a request that seems to hold a secret | That host or repo, or that value to that one host, for this agent's run. You can keep a host or a repo for later runs |
| OneCLI | A request to a service, for up to 3 minutes, if you turn that on | That request. "Always allow" also covers later uses of the same tool |
| Agent Vault | A service or key that an agent asks to add, change or remove | That change, from then on |
| Claw Patrol | A request that matches a rule, if you write one | That request |
| stereOS | Its docs don't say | Its docs don't say |
| t3os | An update of t3os, or a problem report to its makers. Claude Code and Codex can also ask you, if you leave their questions on. Agents have full `sudo`, so nothing holds them to it | That update or report. The rest is up to Claude Code or Codex |
| agentbox | A write to GitHub, a new host, an OS package change and other risky operations | The exact operation you signed, once. A host you allow stays allowed until you remove it |

One kind of signature also covers later pushes. You can sign a push policy for one agent's private repo.
That agent can then push its own branches there without asking again.
This ends once the agent has read an issue or downloaded anything, even a package.
Opening your own session with the agent (`agentbox attach`) ends it too.
Once you have reviewed the agent's workspace and cleared it, the policy works again.

## What agentbox does differently

- **You sign the exact operation.** When a request needs your approval, you sign it on your laptop with an SSH key. The box then runs exactly what you signed. The key stays on the laptop, so no agent can sign for you. Root on the box can still add a key of its own, and you get an alert when it does. [Approvals](Approvals.md) explains it, and what a phone can approve.
- **It marks work that has read untrusted content.** A web page, an issue or a package can try to trick an agent. Once a task has read an issue or downloaded anything, almost everything it asks for needs your signature. The mark stays on the agent's workspace, the folder it works in, so its later tasks start marked too. It goes once you have [reviewed what changed there](Approvals.md#review-a-tainted-workspace) and signed that you accept it. We found nothing like it in the other projects' docs.
- **It covers the whole machine, and it has a way back.** The install, the disk encryption and OS changes that you can undo are part of it. t3os covers the whole machine too, but it does not encrypt the disk, and it has no rollback.

## What the others do better

- **Most of them work today.** agentbox has only passed its own tests.
- **t3os is easier to set up, and it already runs on real PCs.** You paste one prompt into the agent on your own computer, and that agent leads you through the install. Its docs say 30 to 60 minutes. agentbox has [a guide for such an install](Installing-on-Real-Hardware.md#with-a-coding-agent) too. But no published release has it yet, and nobody has used it on a real PC. An agent on t3os also gets a screen of its own when it needs one, and you can watch it. An agent on agentbox has no screen.
- **Most of them fit the computer you have.** Agent Vault and Claw Patrol are safer on a second machine. t3os and agentbox need a machine of their own, and the install wipes its disk.
- **OpenShell, bot-bottle and stereOS can give each agent its own kernel.** They can run it in its own virtual machine. All agentbox tasks share one kernel, so a kernel bug could let a task out of its container.
- **Most of them work with a Claude login.** nono, bot-bottle, OneCLI, Agent Vault, Claw Patrol and t3os do. nono, bot-bottle, Claw Patrol, t3os and OneCLI's cloud also take a ChatGPT login. OpenShell takes one for Codex. agentbox takes [your Claude login](Architecture.md#your-own-claude-login) only in the sessions you open yourself, and no ChatGPT login. Its tasks need an API key.
- **Most of those that decrypt HTTPS can tell a read from a write.** They can let an agent read from a site and stop it from posting there. Agent Vault can't: it matches only the host, the port and the path. agentbox's proxy can only allow or refuse the whole host.
