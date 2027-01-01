# Clearing taint

**Status:** Built (milestone 8). Tests have run it on an installed box in a VM, with stand-ins for npm and GitHub ([Testing and Gates](Testing-and-Gates.md#milestone-8-gates)).

Untrusted content, such as a package that a task fetched, taints an agent.
After that, almost everything that its tasks ask for needs your signature. [Architecture](Architecture.md#taint) says what taints, and how taint spreads.

A clear ends that. You read what the agent has, and sign that you trust it.
This page says when a clear is worth it, and in which order to do it.

## When a clear pays

A clean task can push to a private GitHub repo without your signature, if you signed a [push policy](Git-and-GitHub.md#standing-push-policy) for that repo. A clear gives you that back.

- **It pays** if the agent will make more such pushes before its next download than the clears take signatures. Each tainted branch takes one, and so does the workspace.
- **It doesn't pay** for a push that comes with its pull request. The two take one signature together, with or without taint.

## Clear everything of one agent

You need SSH to the box as its admin, and an approver key on your laptop.
Pick a time when no task and no session of the agent runs. Otherwise the box refuses to clear its workspace.

1. On the box, with your agent's name in place of `claude`:

   ```sh
   agentbox taint review claude
   ```

   It shows each tainted branch of the agent, and the workspace last. It takes 50 branches in one go, and says at the end if there are more.
   [Approvals](Approvals.md#how-to-read-it) says how to read a page, and how to leave one.

   The page of the workspace also shows [what only its git repos hold](Approvals.md#what-only-git-holds).
   That is a commit that no branch reaches, a staged file, or the text of a tag.

   If control paths changed in the workspace, the command asks for their number at the end.
   The `.git/config` of a new clone is one, so expect the question after a task cloned a repo.
   Any other answer makes nothing pending, also not for the branches.

2. After the last page, the command prints a pending id for each of them. Here the ids are cut short:

   ```text
   pending pnd_01KD..., expires 2026-12-24T10:15:00Z: ref:claude/website:refs/heads/agent/claude/fix
   pending pnd_01KE..., expires 2026-12-24T10:15:00Z: workspace:claude#3
   each waits for an approver's signature: on the laptop, run agentbox approve pnd_01KD... pnd_01KE...
   ```

   The 15 minutes start only now, not while you read. But read everything within 2 hours: the box keeps no page open for longer.

3. On your laptop, run that command with your box and your key:

   ```sh
   agentbox approve --box <box> --key ~/.ssh/id_ed25519 pnd_01KD... pnd_01KE...
   ```

   It shows the approvals one after the other, and you sign each one.
   It stops at the first one that you don't sign. Those before it have run by then.

At the end, the command names what is still tainted: the workspaces of all agents, and the branches of each agent whose clear ran. It names five at most, and counts the rest.

```text
done: ref:claude/website:refs/heads/agent/claude/fix is clean
done: workspace:claude#3 is clean
still tainted:
  workspace:codex#4
on the box: agentbox taint review codex
```

If nothing is left, it ends with the `done:` lines. A `done:` line can also end in other words than `is clean`:

- **`was cleared`.** The clear ran. But the box's list isn't complete, so the command can't say if this branch or workspace is tainted again by now.
- **`was cleared, and tainted again since: review again`.** The clear ran, and by now the branch or workspace is tainted again.

**You read each file once.** The files that a task pushed are mostly in its workspace too.
So the page of the workspace only counts the files that are the same as in a branch that you just reviewed, or cleared before:

```text
412 files, the same as at commit 7e14... of ref:claude/website:refs/heads/agent/claude/fix, whose changes you just reviewed: website/
```

- **What it counts.** All files of that commit, also those that the branch had before its changes. The page of the branch doesn't show these: a clean push brought them, or you cleared them earlier.
- **What still shows in full.** A file with other bytes or another mode, and each control path, such as `CLAUDE.md`. A file whose content the page of the branch left out shows until you clear the branch.

## Which package changes need a look

After a download, most of what changed is installed packages. The page of the workspace sorts them for you:

- **The suspicious ones come first.** They are marked `drift` or `anomaly`: a package that changed without a new version, code that no lockfile names, or an odd change of a lockfile. Read each one. On a normal day there is none. If there are some, the laptop asks for their number on its own.
- **New and updated packages come next.** They are marked `new` or `changed`. Check their names and versions. The box can't tell if their authors are honest.
- **Everything `routine` needs no look.** It brings no code that you haven't accepted before.

[Approvals](Approvals.md#installed-packages) shows such a list, and says what to do about each kind.

## Clear one branch or one workspace

Name it as the box does, to see and clear it alone:

```sh
agentbox taint review ref:claude/website:refs/heads/agent/claude/fix
agentbox taint review workspace:claude#3
```

You can clear a branch while tasks run. A push to its repo that is on its way ends first, and a later one waits for the clear.

- **What it covers.** The branch's commit and every commit before it then count as reviewed. A clean task that fetches them stays clean, and can push them under a push policy.
- **What ends it.** A push from a tainted task taints the branch again.
- **If it is refused,** the branch stays tainted, and `agentbox approve` says why. For example, `STALE:ref_moved` means that a task pushed to it after your review. Review it again.

## The order that saves a review

A fetch of a tainted branch taints the workspace again, so the workspace comes last:

1. The branch with the work.
2. Its merge into `main`, if you want one. If you cleared the branch first, `main` stays clean.
3. The other tainted branches.
4. The workspace.

- **If you merged before the clear,** `main` is tainted too, and needs a clear of its own. The approval of such a merge warns you: `this merge taints main; to avoid it, clear the branch first`.
- **Clear a branch before a task deletes it.** A deleted branch keeps its taint, and you can't review it until a task pushes it again. If nobody needs its name, leave it. It doesn't taint a fetch of the other branches.

## A project that you already have

Send it to the box from your own clone, also if it is private. [Git and GitHub](Git-and-GitHub.md#bring-in-a-project-you-have) shows how.
You sign for one commit, and nothing gets tainted.

A task can also clone a public project through the proxy. That taints the task, so the project's first push is a tainted branch.
Don't read a whole project that you know. Compare its commit with your own clone first.
The page of a branch starts with [the command for that](Git-and-GitHub.md#review-a-tainted-branch).
If your clone has the commit on a branch that you trust, the branch holds nothing new, and you can sign without reading the rest.

## How long a clear lasts

Until the agent gets untrusted content again. These bring some:

- a download through the proxy, such as `npm install`;
- reading an issue, a pull request, an app's log, or a message from a tainted agent;
- a session with `agentbox attach`;
- a task that no human started, such as one that looks into a failed service.

A task that read tainted content stays tainted, also after the clear, because its model still has the text. The agent's next task starts clean.

**Clear once a week, when no task is due.** Then each page stays short. `agentbox status` reminds you when an agent's workspace has been tainted for seven days.
The cost is one slow Go build: clearing a workspace also empties the agent's Go module cache.
It also hides the [notes that tainted tasks left](Architecture.md#notes-of-a-tainted-task) for the agent's later tasks. The page of the workspace [lists them](Approvals.md#look-at-the-notes-of-a-tainted-workspace) first. They need nothing from you, and the box deletes them about 30 days later.

**Attach first, clear last.** A session with `agentbox attach` taints the workspace again, and so does a file that you [put there](Files.md). So do both before you clear.
After a clear, the next attach doesn't ask again about what you just reviewed in the workspace.

**Clear agents that work together in one sitting,** and not while one still works for another. A message from a tainted agent taints the agent that reads it.

## Go projects: keep the modules in the repo

After a clear, the Go module cache is empty. Every module that the proxy serves taints the task, also one from the cache.
With the modules in the repo, a build needs no download. Have a task run this in the project once, and commit the folder `vendor`:

```sh
go mod vendor
```

Your next review lists those modules as `new` packages. After its clear, the agent's Go tasks stay clean.
When a task runs `go mod vendor` again later, more files of the same versions are `routine`, if they are the same as in the module that the box fetched. A module with a new version is on the list again.

## See also

- [Approvals](Approvals.md#review-a-tainted-workspace): the review and the clear of a workspace, step by step
- [Approvals](Approvals.md#installed-packages): how to read the list of installed packages
- [Git and GitHub](Git-and-GitHub.md#taint-and-git): what taints a branch, and what its review shows
- [Architecture](Architecture.md#taint): the taint model
