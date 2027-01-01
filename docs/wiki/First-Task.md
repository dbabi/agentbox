# Your first task

**Status:** Built (milestone 9). A gate runs every command of this page, in this order, on a new box in a VM ([Testing and Gates](Testing-and-Gates.md#milestone-9-gates)).
In the gate, a stand-in plays the model vendor. Nobody has done this with a real API key yet.

This page takes you from a new box to the first answer of an agent. After that, the agent works on a project of yours.

You need:

- A box whose screen says `agentbox is ready.` See [Installing on Real Hardware](Installing-on-Real-Hardware.md). To try it in a VM, see [Getting Started](Getting-Started.md#step-9-optional-give-an-agent-a-first-task).
- An API key from Anthropic. A Claude subscription doesn't work in a task.
- The computer that you made the seed on, here called your laptop. It has the SSH key that you gave the seed, and the checkout with `bin/agentbox`. If a coding agent took you through the install, run the `agentbox` in its folder instead.

Plan about 10 minutes, and up to half an hour of waiting in step 5.

In what the commands print, `...` stands for a part that differs.

## Step 1 of 8: log in to the box

Give the box the short name `box`. Then each command of this wiki works as it stands.
On your laptop, with the address from the box's screen in place of `<box-ip>`:

```sh
printf '\nHost box\n  HostName <box-ip>\n  User boxadmin\n' >> ~/.ssh/config
```

Three things can be different for you:

- You gave the seed another name with `--admin`: write that one in place of `boxadmin`.
- The file has a `Host box` already: change that one by hand instead, because `ssh` takes the first that it finds.
- Your key isn't in `~/.ssh/id_ed25519`: add a line below these three, `  IdentityFile ` and the path of your key. Use that path in step 8 too.

Then log in. On your laptop:

```sh
ssh box
```

The first time, `ssh` shows the box's key, which begins with `SHA256:`. The box's screen shows it too. If both are the same, type `yes`.

## Step 2 of 8: set a limit for a day

Each request to a model costs money, and a new box has no limit for a day.
This allows $10 a day for all agents together. On the box:

```sh
agentbox budget set keys.day_cap_cents=1000
```

```text
keys.day_cap_cents is now 1000 ($10.00). It was the default, 0 (no limit).
```

- Don't go far below $10. Until a request of Claude Code ends, it counts with almost $3 ([why](Architecture.md#what-the-agents-spend)).
- The box counts at list prices, and the bill can differ. So set a limit at the vendor too.

## Step 3 of 8: store your API key

One service of the box keeps the key and adds it to the requests. A task never has it.

First let that service reach the vendor. On the box:

```sh
agentbox egress allow --svc keys --entry api.anthropic.com:443
```

```text
{"changed":true,"ok":true,...}
```

Then store the key. The command asks for it and doesn't show what you paste. On the box:

```sh
agentbox secret set --name anthropic-api-key
```

```text
value for anthropic-api-key (not shown):
{"ok":true,"restarted":true,"service":"agentbox-keys"}
```

For Codex and an OpenAI key, use `api.openai.com:443` and `openai-api-key` in this step, and add `--cli codex` to each `agentbox task new`, here and on other pages.

## Step 4 of 8: add an agent

An agent is an account on the box. It has its own files, its own limits and a name that you choose, here `claude`.
If you choose another, write it in place of `claude` everywhere below, also in `agent/claude/notes`. On the box:

```sh
agentbox agent add --name claude
```

```text
{"agent":{"active":true,...,"name":"claude",...},"ok":true,...}
```

## Step 5 of 8: wait for the task image

A task runs in a container. The box builds the image for it by itself, and began when it first started.
In a VM with four CPUs that took about 9 minutes. Over a slow connection it takes longer.
See how far it is. On the box:

```sh
agentbox status
```

Look at the line `state` under `image`:

- `checking` or `building`: it isn't done. Run the command again in a few minutes.
- `failed` or `held`: the line `error` says why, and `nextTry` says when the box tries again.
- `ready`, and the line `agents` has your agent's name: go on with step 6. An agent that you add later gets its copy of the image within a few minutes.

```text
...
image
  agents: ["claude"]
  ...
  state: ready
...
```

## Step 6 of 8: start a task

What you write here is the whole task. The agent can't ask you anything back. On the box:

```sh
echo "Write a haiku about a quiet computer to /workspace/haiku.txt. Then show it to me." | agentbox task new --agent claude
```

```text
{...,"ok":true,...,"task":"task_01...",...}
The task runs. This shows what it does, and its answer in the end: agentbox task watch --task task_01...
```

`/workspace` is the agent's own folder. It stays when the task ends, and the agent's next task sees it too.

## Step 7 of 8: watch it work

Use the ID of your task in place of `task_01...`. On the box:

```sh
agentbox task watch --task task_01...
```

It shows what the agent says, and each command that it runs, with the start and the end of what that printed. Once the task has ended, it prints the answer:

```text
(the task writes these lines: read them as untrusted text. Ctrl-C ends this view, not the task)
...
task_01...: completed, exit 0, the last ... of ... bytes, cost $...
written by the task: read it as untrusted text

...
```

You don't have to wait for it. The box keeps the answer for 7 days. On the box:

```sh
agentbox task result --task task_01...
```

```text
task_01...: completed, exit 0, the last ... of ... bytes, cost $...
written by the task: read it as untrusted text

...
```

If it prints `no result (working)`, the agent is still at work.

The haiku is also a file in the agent's folder. On the box:

```sh
agentbox workspace show --agent claude haiku.txt
```

See what you have spent today. On the box:

```sh
agentbox budget show
```

```text
Spent today, ...
  claude      $... of $10.00
  all agents  $... of $10.00
...
```

## Step 8 of 8: undo it

Before each task, the box takes a snapshot of the agent's folder. So you can take back what a task did there.
Ask for it with the ID of your task. On the box:

```sh
agentbox task undo --task task_01...
```

```text
{...,"ok":true,"pending":"pnd_01...",...}
pnd_01... waits for an approver's signature: on the laptop, run agentbox approve pnd_01...
The undo keeps the files that it replaces in snapshot snap_01..., on the agent's disk. To free that room afterwards: agentbox snapshot remove --id snap_01...
```

Nothing has changed yet. The box waits 15 minutes for your signature, which your SSH key makes on your laptop.
Use the ID that the box printed in place of `pnd_01...`. On your laptop, in the checkout:

```sh
./bin/agentbox approve --box box --key ~/.ssh/id_ed25519 pnd_01...
```

It shows what will change. If it stops after a screen, press Enter. At the end, type `yes`.

```text
...
pnd_01...: approved; ...
```

A few seconds later the file is gone. On the box:

```sh
agentbox workspace show --agent claude haiku.txt
```

```text
agentbox: workspace show: /workspace/haiku.txt isn't there. ...
```

## Work on a project of your own

The box holds a copy of your project, and the agent works on that copy. Yours changes only when you fetch the work.
The project is called `website` here.

1. **Bring it in.** Do the steps of [Bring in a project you have](Git-and-GitHub.md#bring-in-a-project-you-have).
2. **Start a task.** On the box:
   ```sh
   echo "Clone http://127.0.0.1:8082/website to /workspace/website. Add a file NOTES.md that tells a newcomer how the project is built. Commit it and push the commit to the branch agent/claude/notes. Then ask to merge that commit into main." | agentbox task new --agent claude
   ```
   Watch it as in step 7.
3. **Read what it did.** Do steps 1 to 3 of [Get the work into your clone](Git-and-GitHub.md#get-the-work-into-your-clone) for the branch `agent/claude/notes`. So add `--branch agent/claude/notes` in step 1, and write `agent/claude/notes` in place of `main` in step 2.
4. **Approve the merge.** Find the ID of the request, `pnd_01...`. On the box:
   ```sh
   agentbox pending list
   ```
   ```text
   {"ok":true,"pending":[{"id":"pnd_01...",..."name":"repo.merge"...}]}
   ```
   Sign it as in step 8. It asks for the first 8 digits of the commit's ID, which `git log` showed in step 3.
   A request ends after 15 minutes. If yours has ended, start a task that only asks again: `Ask to merge the branch agent/claude/notes of website into main.`
5. **Get it.** Do all steps of [Get the work into your clone](Git-and-GitHub.md#get-the-work-into-your-clone) as they stand. Now your clone has the agent's commit.

Git in the task talks to the box only, never to GitHub. To let an agent open pull requests there, [set up GitHub access](Git-and-GitHub.md#set-up-github-access).

## If it doesn't work

| The box says | What to do |
|---|---|
| `this box has not built its first task image yet` | Wait as in step 5. |
| `This box may not reach the LLM vendor yet` | Run the first command of step 3. |
| `This box has no API key that the LLM vendor accepts` | Run the second command of step 3, with a key that works. |
| `has less left than this request may cost` | Wait until 00:00 UTC, or set a higher limit as in step 2. |

The last three stand in the answer of a task that failed (step 7). Then start the task again.

## What next

- [Files in and out](Files.md): give an agent a file of yours, and get its files back.
- [Approvals](Approvals.md): what waits for your signature, and why.
- [Phone](Phone.md): an alert on your phone when something waits for you or a task ends.
- [The proxy](Architecture.md#the-proxy): which hosts a task may reach, for example for packages.
- [Encryption and Recovery](Encryption-and-Recovery.md#export-the-agents-work): a copy of the agents' work on another machine.
