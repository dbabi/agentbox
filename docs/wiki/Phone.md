# Phone

**Status:** Built (milestone 6). `agentbox phone setup`, `agentbox phone status` and the checks behind them are built.
So are the alert when a task ends, the daily message about new notes, passkey registration, the laptop's confirmation, passkey revocation, phone approvals and the approval page.
They have passed their tests in QEMU VMs with a stand-in for the Tailscale CLI, and the approval page in headless Chrome on a Mac with a software passkey.
No real tailnet, phone or mobile browser has run them yet (issue #661).
A phone may approve two operations: an agent's restore of a clean workspace snapshot, and an agent's write that replaces one of its app's files. Every other approval comes from the laptop ([Approvals](Approvals.md)).

The phone reaches the box over [Tailscale](https://tailscale.com), a private network of your own devices.
The phone path is off until you run `agentbox phone setup`.
agentbox never installs Tailscale, never logs it in and never runs `tailscale up`.

## How it works

- `tailscale serve` publishes two HTTPS addresses on the box's tailnet name, `<box>.<tailnet>.ts.net`:
  - port 443 goes to the approval page, on `127.0.0.1:43100`;
  - port 8443 goes to the box's ntfy server, through the ntfy front on `127.0.0.1:43200`.
- An app that you approved for the tailnet has an address of its own, never on port 443 of the box's name ([Architecture](Architecture.md#apps-on-your-tailnet)).
- rootd, agentbox's root daemon, is the only writer of that serve config, and it checks the config.
  It checks at its start, for `agentbox phone status`, in `agentbox os health` (about every 50 seconds), and later before each phone call.
- The approval page runs as `agentbox-approve`, with no network of its own and nothing it can write.
  It holds no key, and it relays exactly three calls to rootd, which checks each one again.
  The firewall lets only root, which runs `tailscaled`, connect to it.
- The ntfy front relays each connection to ntfy's Unix socket.
  It runs as a throwaway user with no network of its own.
  The firewall lets only root, which runs `tailscaled`, connect to it.
- The phone's ntfy user, `agentbox-phone`, can read the box's alert topic and no other, and it can't publish.
- ntfy serves no web app on port 8443. The ntfy app on the phone talks to its API.
- The phone's user and token are in ntfy's own database, which `agentbox phone setup` writes itself.
  It knows the database of ntfy 2.11 to 2.20, and refuses any other version's.
- An update of ntfy or Tailscale that fails its trial takes the phone path back to what it was before the trial.
  If you ran `agentbox phone setup` during the trial, run it again ([Generations and Updates](Generations-and-Updates.md#ntfy-and-tailscale-after-a-fallback)).

## Before you start

You need: the box set up, root on the box, a Tailscale account, and the ntfy app on your phone.

1. Install Tailscale on the box with Tailscale's own instructions, and log the box in.
   Install it on your phone too, on the same tailnet.
2. In the Tailscale admin console, on the DNS page, turn on MagicDNS and HTTPS certificates.
3. Never run `tailscale funnel` on the box. Funnel would publish it to the whole internet, and the check refuses it.
4. On the box, turn off Tailscale SSH and the Tailscale web client, and remove any operator user:
   ```sh
   sudo tailscale set --ssh=false --webclient=false --operator=
   ```
   Tailscale SSH logins would bypass the box's own sshd, which keeps SSH agent forwarding off.
   An operator user could change the serve config without root.
5. Limit what your phone can reach on the box to ports 443 and 8443.
   For example, in the tailnet policy file, with the box tagged `tag:agentbox` and your own login in place of `you@example.com`:
   ```json
   {
     "tagOwners": {"tag:agentbox": ["autogroup:admin"]},
     "acls": [
       {"action": "accept", "src": ["you@example.com"], "dst": ["tag:agentbox:443,8443"]}
     ]
   }
   ```
   A policy file with rules denies everything they don't accept. If you reach the box's sshd over the tailnet too, add port 22 to the rule.
   The box can't read the policy file, so agentbox can't check this step for you.

The box's tailnet name is not a secret.
Tailscale's HTTPS certificates are logged in public Certificate Transparency logs, so once the box has one, its name is public.
The alert topic and the phone's token are the secrets.

## Set up the phone path

Run as root on the box. The command gives the binary's full path, and the name `agentbox` alone works too.

```sh
sudo /var/lib/agentbox/current/bin/agentbox phone setup
```

Setup refuses, and changes nothing, unless all of these hold:

- `tailscaled` runs and is logged in.
- The box's tailnet name has the form `<name>.<tailnet>.ts.net`.
- MagicDNS and HTTPS certificates are on.
- There is no operator user, and Tailscale SSH and the web client are off.
- The serve config is empty, or holds only agentbox's own entries: its two, and those of the apps you approved for the tailnet.

Then it writes the two serve entries and any app's entry that is missing, reads the config back, points ntfy at the box's name and makes the phone's ntfy user.
If it can't write an app's entry, it says which and why, and the phone path is ready all the same.
It prints the server, the topic and a token:

```
server: https://<box>.<tailnet>.ts.net:8443
topic:  agentbox-alerts-<26 characters>
token:  tk_<29 characters>
```

In the ntfy app, add that server with the token, then subscribe to the topic.
Keep the token and the topic private: together they read every alert.
Setup never logs the token, and writes it nowhere but ntfy's own user database.
Running setup again prints the same token.
To replace it, run setup with `--rotate-token`. The old token stops working at once.

```sh
sudo /var/lib/agentbox/current/bin/agentbox phone setup --rotate-token
```

## Check it

```sh
sudo /var/lib/agentbox/current/bin/agentbox phone status
```

It prints one of three states:

| State | Meaning |
|---|---|
| `off` | No Tailscale CLI, `tailscaled` not running or logged out, or a serve config that is empty or holds only apps' entries. |
| `ready` | The serve config is exactly the two entries and those of the apps you approved for the tailnet, and every condition above holds. |
| `bad` | Anything else. Phone calls are refused, and approvals from the CLI keep working. |

While the state is `bad`, `agentbox phone status` exits with an error, and `agentbox os health` counts the box as unhealthy.
rootd logs one `ALERT phone_serve` for each new reason and sends at most one ntfy alert an hour.
The reply names the reason and the field:

| Reason | What the check found |
|---|---|
| `mount` | A path other than `/` on port 443 or 8443. |
| `handler` | A handler that is not a plain proxy, such as text, a file path or a redirect, or a port that is not HTTPS. |
| `target` | A proxy to another address. |
| `port` | A port other than 443 and 8443 that isn't exactly the entry of an app you approved for the tailnet. |
| `missing` | One of the two entries is missing. |
| `funnel` | Funnel is on. |
| `service` | The box hosts a Tailscale Service that isn't exactly the entry of an app you approved, or that has the box's own name. |
| `foreground` | A `tailscale serve` runs in the foreground. |
| `field` | A field in the serve config that the check doesn't know. |
| `operator` | Tailscale has an operator user. |
| `ssh` | Tailscale SSH is on. |
| `webclient` | The Tailscale web client is on. |
| `magicdns` | MagicDNS is off. |
| `cert` | There is no HTTPS certificate for the box's name. |
| `name` | The box's tailnet name doesn't have the form `<name>.<tailnet>.ts.net`. |
| `renamed` | The box has another tailnet name than at setup, or the serve config names another host. |
| `record` | rootd can't read setup's record, `/var/lib/agentbox/control/phone.json`. |
| `read` | A `tailscale` command failed, took over 5 seconds or printed over 1 MiB. |

To fix a bad state, undo the change the reason names, or start over.
After a rename, start over: a link to the old name may reach another device by now.

```sh
sudo tailscale serve reset
sudo /var/lib/agentbox/current/bin/agentbox phone setup
```

`tailscale serve reset` alone turns the phone path off, and takes every app off the tailnet too.
`agentbox phone setup` puts the apps' entries back. So does the next start of rootd, such as at a reboot.

## An alert when a task ends

After `agentbox phone setup`, your phone gets one alert when a task ends. You need no passkey for it. For example:

```
agentbox: task finished
task_<26 characters> (agent claude) finished. Commits pushed: 3. Asks open: 1.
```

- **Commits pushed** counts the new commits in the task's pushes to its git repos on the box.
- **Asks open** counts the task's requests that are still open, such as one that waits for your approval or one the box is running. Each one also had an alert of its own.
  Unless the task finished, its end denies the ones that wait.

| The alert says that the task | What happened | `agentbox task list` shows |
|---|---|---|
| finished | The agent CLI reported no error. | `completed` |
| failed | The agent CLI reported an error, something killed it, such as its memory limit, or the task could not start. | `failed` |
| was stopped by a person | Someone ran `agentbox task stop`. | `canceled` |
| reached its deadline | It ran as long as its `--deadline` allows, 2 hours unless you set less. | `timeout` or `deadline` |
| was lost when the box restarted | The box went down while the task ran. Start the task again. | `failed`, or `timeout` when its deadline passed before the box was back |

Every task you start with `agentbox task new` or `agentbox workbench setup` sends one, and so does a task the box starts for a failed unit.
A task that [another task sent](Architecture.md#the-agent-bus) sends none, because its answer goes to the task that sent it.

rootd fills in fixed words from its own records.
Nothing the task printed or named is in the alert, so a task can't put its own message on your phone.

### The limit

At most 6 of these alerts go out in an hour, so a loop of short tasks can't flood your phone.
The 6th says that there are no more for now.
The next one says how many tasks ended without an alert, and `agentbox task list` on the box shows every task.

You can set the limit from 0 to 10.
It keeps your other alerts on time: `ntfy.sh`, which wakes an iPhone for each alert, takes 250 messages a day from one address.

### Change the limit, or turn the alert off

The limit is `alerts.task_ends_hour` in the box's `budgets.toml`, and 0 turns the alert off.
`agentbox budget set` replaces the whole file, so these commands keep the other limits you set. Run them on the box:

```sh
F=/var/lib/agentbox/control/budgets.toml
{ grep -v '^alerts.task_ends_hour' $F; echo 'alerts.task_ends_hour = 0'; } | sudo /var/lib/agentbox/current/bin/agentbox budget set
```

If you never set a limit on this box, `grep` says that there is no such file, and the command still works.

### What ntfy.sh can see

For each alert, the box's ntfy sends `ntfy.sh` a message ID and a hash that stands for your alert topic, never the text.
Only someone who knows the topic can work out the hash.
`ntfy.sh` itself also sees the box's address and the time of each alert.
Alerts for tasks add the times your tasks end, but nothing it gets says which alerts those are.
Until you run `agentbox phone setup`, the box sends no alert when a task ends.

## A message about new notes

A tainted task can leave [notes for the later tasks of its agent](Architecture.md#notes-of-a-tainted-task) without asking you. If there are new ones, your phone gets one message a day for that agent. For example:

```
agentbox: new facts of claude
New facts from its tainted tasks: 2. By body hash and size: 4f3a9c01 312 bytes, 9c1b22d0 40 bytes. Nothing to approve. On the box: agentbox memory review --bound --agent claude --text
```

- **You don't have to do anything.** The command at its end [shows the notes](Approvals.md#look-at-the-notes-of-a-tainted-workspace), on the box only. Once you have cleared the workspace, `agentbox memory review --all --agent claude` lists them instead.
- **It counts each new note once,** also one that a task has hidden again, or that a clear has ended. It names the newest 20.
- **No word of a note is in it,** so a task can't put its own message on your phone. A name such as `4f3a9c01` is the start of the text's SHA-256.
- **`ntfy.sh` sees when it goes out,** but not what it is about ([above](#what-ntfysh-can-see)). The box sends this message also before you run `agentbox phone setup`, as it does with most alerts.

The box looks once a day for each agent. So the message can come up to a day after the note.

### Change how often it comes, or turn it off

`memory.digest_interval_ms` in the box's `budgets.toml` is the time between two messages for one agent, in milliseconds. It goes from 60000, a minute, to 604800000, 7 days. 0 turns the messages off. With a short time they can use up the 250 messages a day that `ntfy.sh` takes from one address, and then a request for your approval comes late. Run this on the box. It keeps the other limits that you set:

```sh
F=/var/lib/agentbox/control/budgets.toml
{ grep -v '^memory.digest_interval_ms' $F; echo 'memory.digest_interval_ms = 0'; } | sudo /var/lib/agentbox/current/bin/agentbox budget set
```

If you turn them on again, the next message counts every note since the last one.

## Passkeys

A passkey on your phone approves reversible operations through the approval page, as [Phone approvals](#phone-approvals) describes.
The commands below run as root on the box, except the confirmation, which runs on your laptop.

1. Open a registration window for an approver, for example the admin:
   ```sh
   sudo /var/lib/agentbox/current/bin/agentbox passkey register --name boxadmin
   ```
   rootd first stops the approval page's service and closes its connections, so the page that registers the passkey has just started from the release's binary.
   The window lasts 2 minutes, and only one is open at a time.
   The reply, and an ntfy alert, carry the window's link to the approval page and its id, `reg_` and 26 characters.
2. Open the link on the phone and tap **Register passkey**. The phone makes a passkey for the box's tailnet name, and the page sends it to rootd.
   The page then shows the window's id for the next step.
3. The new passkey approves nothing until its own approver confirms it, within 15 minutes, from the laptop that holds the approver's key:
   ```sh
   agentbox passkey confirm --box boxadmin@<box> --key ~/.ssh/id_ed25519 reg_<id>
   ```
   It shows the passkey's AAGUID, which names the authenticator model, and the time it was made. Check both before you type `yes`.
   A passkey that isn't confirmed in 15 minutes is discarded.
   A second passkey for one window marks the window contested: its passkey can't be confirmed, and you get an alert.

To see each passkey and its state, and to revoke one:

```sh
sudo /var/lib/agentbox/current/bin/agentbox passkey list
sudo /var/lib/agentbox/current/bin/agentbox passkey revoke --id reg_<id>
```

Revoking a passkey also denies the approvals it made that haven't run yet. `agentbox approver remove` revokes the approver's passkeys too.

## Phone approvals

Open the link in the request's alert on the phone. The approval page shows the request first and in full, as `agentbox approve` shows it on the laptop, and then one button.
The button asks the passkey to sign the hash of exactly the request on the screen.
The page writes the agent's text only as text, so markup in it can't run or change the page.

- A phone can approve only two kinds of operation, whose data changes can be reverted: a write that replaces one of an app's files, and a restore of a workspace snapshot that is not tainted.
  rootd decides this from its own record of the request, whatever the page sends.
  Everything else needs your laptop's SSH signature.
- When a request is one the phone may approve, its ntfy alert links to the approval page, `https://<box>/#pnd_<id>`.
  The link comes only while the phone path is `ready` and a confirmed passkey may approve.
- rootd checks the passkey's answer itself.
  The origin must be exactly `https://<box>`, so a page on another port or name, such as ntfy's 8443 or an app's, can't approve.
  The answer must carry the box's name, show that you were present and verified, and sign the request's hash with a confirmed passkey.
  Its signature counter must be higher than the last one, unless both are 0, as synced passkeys report.
- The audit log counts each refused phone approval, and ntfy sends at most one alert an hour about them.
  A counter that didn't rise is counted the same way, with its own alert: the passkey may have been copied.
- When an operation the phone approved ends, ntfy sends one alert with its name, its id and how it ended.
- While the phone path is not `ready`, phone approvals are refused, and approvals from the laptop keep working.
- The page refuses a request it can't show in full, one a human started, and one that would need you to type a value. Approve those from your laptop.
- A service worker on the box's name could change what the page shows. Another handler on port 443 of the box's name, even for a moment, could leave one in the phone's browser. Once rootd's check sees content other than approvald's there, phone approvals stay refused, and `agentbox phone status` says `origin_tainted`, until you run `agentbox phone setup` again. Clear the box's website data in the phone's browser first: setup reminds you.
- approvald answers a service worker's update check with a worker that removes itself, and the page removes every service worker it finds and offers no approval while one controls it. Reload the page.

## Not built yet

- A run on a real tailnet, with the ntfy app and a passkey on a real phone (issue #661).
- Updates for Tailscale itself. agentbox doesn't install or update its package, so keep it up to date yourself.

[Testing and Gates](Testing-and-Gates.md) lists what the phone gate checks.
