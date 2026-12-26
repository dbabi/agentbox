# Approvals

**Status:** Built (milestone 6). Policy, asks and signed approvals have passed their tests in QEMU VMs, on the laptop CLI with macOS's own `ssh-keygen`, and on the phone page in headless Chrome with a software passkey.
No real tailnet, phone or hardware security key has run them yet.
[Testing and Gates](Testing-and-Gates.md#milestone-6-gates) lists what each gate checks.

This page explains how an agent's request becomes an ask, and how you approve or deny it.
Commands on the box run as its admin, who is in the `agentbox-admin` group. The `agentbox` binary there is at `/var/lib/agentbox/current/bin/agentbox`, and it is on `PATH`.

Contents:

- [How a request is decided](#how-a-request-is-decided)
- [Approve on your laptop](#approve-on-your-laptop)
- [Approver keys](#approver-keys)
- [What the box checks again before it runs](#what-the-box-checks-again-before-it-runs)
- [Asks: budgets, quotes and batches](#asks-budgets-quotes-and-batches)
- [Policies](#policies)
- [Changes that you start](#changes-that-you-start)
- [Approve on your phone](#approve-on-your-phone)
- [Not built yet](#not-built-yet)

## How a request is decided

A task asks for an operation, such as a push, on its own gate socket. Each operation is one entry in the [operation registry](Architecture.md#the-operation-registry).

1. `agentboxd`, the task gate, checks the arguments and evaluates the box's policies, written in [Cedar](https://www.cedarpolicy.com/), an open-source policy language, for the task's agent. The answer is Run, Ask or Deny. The strictest answer wins, and an evaluation error counts as Deny. For a clean task's side-effect operation other than a batch, it also asks decide, a small local model, how risky the operation looks. A high risk turns Run into Ask, never the other way. An answer that comes too late counts as a high risk. On a box whose processor is [too slow for the model](Architecture.md#decide), decide is off, and your policies alone decide.
2. rootd, the root daemon, takes the task, its agent and its taint from its own records, never from the request. It binds the operation to its exact inputs, such as a commit ID, and applies the floor: its own fixed rules, which policy can make stricter but never looser.
3. On Run, rootd runs the operation. On Deny, nothing runs, and the task gets a denial with a stable code.
4. On Ask, rootd stores the operation as a pending operation P, with H, the SHA-256 of P. The task gets `NEEDS_SIGNATURE` with the ask's id, `pnd_` and 26 characters, and you get an alert through ntfy, the box's notification server.

A tainted task, one that has read untrusted content, needs a signature for every operation except reads and safe operations, such as `repo.create`. Some operations always need one: `repo.merge`, `net.allow_domain` and the GitHub writes, except a push that a [standing push policy](Git-and-GitHub.md#standing-push-policy) covers.

## Approve on your laptop

An approval is an SSH signature over H by an approver key. The key stays on your laptop. The box never holds it, and its sshd keeps SSH agent forwarding off.

On the laptop, with OpenSSH 8.7 or later and SSH to the box as its admin, run:

```sh
agentbox approve --box <box> --key ~/.ssh/id_ed25519 pnd_<id>
```

Replace `<box>` with the box's SSH name, `~/.ssh/id_ed25519` with your approver key's file and `pnd_<id>` with the ask's id. Use the `agentbox` CLI from the release the box runs: `make release` builds one for macOS and Linux beside the box's tarball ([Release Pipeline](Release-Pipeline.md#the-laptop-cli)).

- The CLI fetches P over SSH and checks it before it shows anything. P must hash to H, be in its one canonical form, and come from a box that runs the same list of operations.
- It shows P from a fixed template: the facts the box bound first, then the agent's own text, marked untrusted, with every control and invisible character escaped.
- After P, it may show decide's label, such as `suspicious (85%)`, under the heading "Untrusted model summary (may be attacker-influenced)". The label is a model's guess, not part of what you sign. There is none if decide is off or gave no answer in time. A tainted task's ask shows "tainted task: no model summary" instead. For a push by a tainted task the laptop shows one more line, because no push policy covers it: it names the tainted workspace and the command that will review it, `agentbox taint review <agent>`, which isn't built yet.
- For some operations you type a value from P before the key signs: the first 8 hex digits of the commit for `repo.merge`; the host and port for `net.allow_domain`, and the number of workspace credentials that work against it if its scan found any; the last 8 characters of the new key's fingerprint for `approver.add`; the remote id for a standing push policy; the first 8 hex digits of the package set's hash for `os.pkg.install`, `os.pkg.remove`, `os.update` and `workbench.add_package`; `delta` for the policy of nightly updates; the unit's name for `os.unit.enable` and `os.unit.disable`; the generation's number for `os.rollback`; the first 8 hex digits of the image's digest for `app.rollback`; the app's name for `app.remove`; and the number of operations in a batch, with the pull request number for a batch of replies. For the others you type `yes`.
- Then `ssh-keygen -Y sign` signs H, under the namespace `agentbox-approve-v1`, or `agentbox-approve-batch-v1` for a batch. A signature under another namespace, by another key or for another operation is refused.
- Before it sends the signature, the CLI saves the position and hash of the audit log's newest record as of the ask, which P names. `agentbox audit verify --heads ~/.agentbox/heads --box <box>` later checks that the box's log still holds it ([Architecture](Architecture.md#audit)).

To deny an ask instead, run on the box `agentbox pending deny --id pnd_<id>`. `agentbox pending list` shows what is waiting, and `agentbox pending get --id pnd_<id>` shows one ask as the laptop would.

[Git and GitHub](Git-and-GitHub.md#approve-or-deny) has the full flow, with batches, the exit codes and the refusals.

## Approver keys

Approver #1 is the first `ssh-ed25519` or `sk-ssh-ed25519@openssh.com` key in your seed. A hardware-backed `sk-` key is recommended, so each approval needs a touch.

On your laptop, replace `<box>` with the box's SSH name, `<name>` with the approver's name and `<newkey>.pub` with the new key's public key file. The inner single quotes keep the key's line one argument on the box.

```sh
ssh <box> /var/lib/agentbox/current/bin/agentbox approver list
ssh <box> /var/lib/agentbox/current/bin/agentbox approver add --name <name> --pub "'$(cat <newkey>.pub)'"
ssh <box> /var/lib/agentbox/current/bin/agentbox approver remove --name <name>
```

- `approver add` makes an ask that an existing approver signs on the laptop. As root on the box it adds the key at once, with an alert.
- `approver remove` takes effect at once. It also revokes the approver's passkeys. Approvals that the key or its passkeys made, and that haven't run yet, are denied.

[Git and GitHub](Git-and-GitHub.md#approver-keys) covers boxes from older seeds.

## What the box checks again before it runs

rootd runs an approved operation once, from its own stored copy of P, never from a copy that a caller sends. It must start within 15 minutes of the approval. Just before it runs, rootd checks again:

- the approver's key is still registered;
- the task still runs, or has completed;
- the box's policies and its list of operations are the ones P was made under;
- what P names hasn't moved, such as a branch, a remote or, for an OS change, the generation the box runs;
- the taint P was decided on hasn't moved.

If any check fails, the operation ends `refused` with its reason, and nothing runs. When the reason is a taint that moved, rootd also decides the operation again on the new taint, with its own Cedar pass. A new ask comes back if one is needed, and it doesn't count against the task's ask budget.

An ask expires 15 minutes after the task made it. An approval counts once: approving an ask that is not waiting gets `approval_stale`.

## Asks: budgets, quotes and batches

Every ask costs you attention, so the box limits them, and agents can see the limits.

| Limit | Default |
|---|---|
| Open asks per task | 3 |
| Asks per task (its ask budget) | 3, or 1 for a task no human started. A task that another one sent has none, unless its sender gives it some of its own. `agentbox budget set --task <id> --asks <n>` raises a live task's budget, up to 10. |
| Asks per agent in 24 hours | 20 |
| Asks a day from tasks no human started, box-wide | 5 |

The other limits are in the box's `budgets.toml`, which `agentbox budget set` replaces. An ask over a limit is refused: nothing waits, no alert goes out, and the audit log records the refusal with its reason.

Agents see their own asks through three operations, also as tools of `agentbox mcp`, the MCP server that a task's agent CLI runs:

- `ask.quote` prices 1 to 8 planned operations before the agent acts, with the same checks the real requests would get. It never reads files, repos or the network, and it answers 2 s after it is asked. Each task can price 32 operations and each task tree 64, and repeated probing raises an alert.
- `ask.status` shows the task's asks and taint, or one ask's state. In a task, `agentbox ask wait pnd_<id>` waits until the ask ends.
- `ask.batch` asks for a push and its pull request, or, on a private remote, a push and up to three replies to one pull request, as one ask. You sign it once, and its operations run in order. A failure stops the rest.

## Policies

The default policies are built into `agentbox`. Your own policies go in `/var/lib/agentbox/control/policy/custom.cedar`, and they may only forbid, so they can make an outcome stricter, never looser.

On the box, with your policy file in place of `my.cedar`:

```sh
sudo /var/lib/agentbox/current/bin/agentbox policy check --file my.cedar
sudo /var/lib/agentbox/current/bin/agentbox policy set --file my.cedar
```

- `policy check --file` loads a file as `custom.cedar` with no daemon involved, and prints its problems, or the digest of the set it makes. With no `--file`, rootd reports on the set in force and on `custom.cedar`.
- `policy set` checks the file, then replaces `custom.cedar`, and agentboxd and rootd switch to the new set. `--file /dev/null` removes your forbids, so only the defaults hold.
- A bad `custom.cedar` stops both daemons at their next start. Fix it with `policy check --file`.
- Every P binds the digest of the set in force. An approval of a P made under another set is refused when it would run.

A custom forbid holds only while agentboxd is honest: agentboxd evaluates Cedar, and rootd's floor does not re-check your forbids. See the [threat model](../../docs/THREAT-MODEL.md).

### Keep tainted work from other agents

A tainted task may [send work to another agent](Architecture.md#the-agent-bus). That work starts tainted, and so does everything the other agent does in its workspace from then on: each of its pushes needs your signature.
If an agent on your box must stay clean, put this in `my.cedar`:

```text
@id("no-tainted-sends")
forbid(principal is Agentbox::Agent, action == Agentbox::Action::"bus.task.send", resource) when { context.tainted && resource != principal };
```

A tainted task can then send work to its own agent only. Any other send gets `DENIED_POLICY`.
Work that a clean task sent starts clean, even if the sender becomes tainted before that work starts. What it asks for then needs your signature, but the other agent's workspace stays untainted.

### Keep other agents out of a private workspace

Work that one agent sends to another runs in the other agent's workspace. It can read every file there, and its answer goes back to the sender.
So an agent that was tricked can ask for what another agent holds. To let nobody else send work to an agent with a private workspace, here `codex`, put this in `my.cedar`:

```text
@id("no-work-for-codex")
forbid(principal is Agentbox::Agent, action == Agentbox::Action::"bus.task.send", resource == Agentbox::Agent::"codex") when { resource != principal };
```

`codex` can still send work to itself and to other agents.

## Changes that you start

Some changes come from you, not from an agent. On the box each of these prints a pending id, and an approver signs it on the laptop with `agentbox approve`:

| Command on the box | What the signature approves |
|---|---|
| `agentbox approver add` | A new approver key ([above](#approver-keys)) |
| `agentbox egress allow [--agent A] HOST:PORT` | A host for an agent's allowlist, or for every agent's ([Architecture](Architecture.md#the-proxy)) |
| `agentbox remote push-policy --id ID --policy allow` | A standing push policy on a private remote ([Git and GitHub](Git-and-GitHub.md#standing-push-policy)) |
| `agentbox task undo --task T` | A restore of the workspace to that task's start, with the list of what changed since ([Architecture](Architecture.md#undoing-a-task)) |
| `agentbox app remove --agent A --app NAME` | The removal of an agent's app, for good ([Architecture](Architecture.md#apps)) |
| `agentbox file revert ID` | A write that puts back the app file that write `ID` replaced, with the line diff ([Architecture](Architecture.md#apps)) |
| `agentbox os plan --install PKG` or `--remove PKG` | A package change. The box builds it as a new OS generation, then reboots ([Generations and Updates](Generations-and-Updates.md#change-packages)) |
| `agentbox os unit enable UNIT` or `disable UNIT` | One systemd unit enabled or disabled, in a new OS generation in the same way ([Generations and Updates](Generations-and-Updates.md#enable-or-disable-a-unit)) |
| `agentbox os rollback GEN` | A reboot into an older OS generation, which stays if it is healthy ([Generations and Updates](Generations-and-Updates.md#roll-back-to-an-older-generation)) |
| `agentbox os update` | An update of the whole OS, the kernel included, as a new generation ([Generations and Updates](Generations-and-Updates.md#update-the-os)) |
| `agentbox os update-policy --policy delta` | A policy for nightly updates, which then need no signature of their own ([Generations and Updates](Generations-and-Updates.md#at-night)) |
| `agentbox workbench plan --agent A --install PKG` | Ubuntu packages added to one agent's image, for its next tasks and sessions ([Architecture](Architecture.md#adding-packages-to-an-agents-image)) |
| `agentbox workbench import A PATH` | The Ubuntu packages that a repo's `devcontainer.json` names, added to that agent's image in the same way ([Architecture](Architecture.md#starting-from-a-devcontainerjson)) |

A new phone passkey works the same way: `agentbox passkey register` on the box, then `agentbox passkey confirm` on the laptop ([Phone](Phone.md#passkeys)).

Other admin commands, such as `agentbox policy set`, `agentbox secret set` and `agentbox agent add`, run at once, with no signature. So does `sudo agentbox os apply`, root's own OS change, with an alert. The admin account can become root anyway.

## Approve on your phone

A phone passkey can approve only an agent's ask for an operation whose data change can be reverted: a write that replaces one of its app's files ([Architecture](Architecture.md#apps)), or a restore of an untainted workspace snapshot ([Architecture](Architecture.md#a-tasks-own-snapshots-and-restores)). Everything else needs your laptop.

[Phone](Phone.md) covers the setup through Tailscale, passkeys and the approval page.

## Not built yet

- The operations that clear taint, and that release or delete a fact in shared memory (milestone 8). Each will need a signature from your laptop.
- A run with a real tailnet, phones running Safari and Chrome, and a hardware security key as the approver key. They need the owner (issue #661).
