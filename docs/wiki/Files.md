# Files in and out

**Status:** Built (milestone 9). A gate has run every command of this page on an installed box in a VM ([Testing and Gates](Testing-and-Gates.md#milestone-9-gates)).

An agent works in a folder of its own on the box, its workspace.
You can put files there, look at what is in it, and get files back.
If your files are in a git repo, [bring in the repo](Git-and-GitHub.md#bring-in-a-project-you-have) instead. Then each change is a commit that you can read.

You need:

- A box that you reach with `ssh box`, as its admin. See [step 1 of Your First Task](First-Task.md#step-1-of-8-log-in-to-the-box).
- An agent on it, here `claude`. If yours has another name, write that one.
- `tar` on your laptop. macOS and Linux have it.

In what the commands print, `...` stands for a part that differs.

## Give an agent a file

The file here is called `report.pdf`. On your laptop, in the folder that has it:

```sh
tar cf - report.pdf | ssh box agentbox workspace put --agent claude
```

```text
1 file is in the workspace of claude now, ... bytes:
  /workspace/report.pdf
That came from outside, so the workspace is tainted from now on: almost everything that claude asks for needs your signature. To clear it, run this on the box:
  agentbox taint review claude
```

For the agent, the file is `/workspace/report.pdf`. Use that name in a task. On the box:

```sh
echo "Summarize /workspace/report.pdf in five sentences. Write them to /workspace/summary.txt." | agentbox task new --agent claude
```

- **Several files, or a folder.** Name them all in place of `report.pdf`. A folder comes with all that is in it. The box takes at most 10,000 files and folders at once.
- **All or nothing.** The agent sees the files once all of them have come. If the command ends with an error, the box says why, and the workspace is as it was.
- **A name that is taken.** The box names it, and puts nothing. To replace the old file, add `--replace` at the end of the command. The old file is gone then.
- **A link.** The box takes none. Write `tar chf -` in place of `tar cf -`, and tar sends the file that the link leads to.
- **Taint.** A file from outside can hold text that misleads an agent. So the box marks the workspace, and the last lines above say so. If it was marked already, they are missing. [Clearing Taint](Clearing-Taint.md) says when to clear it.

## Look at what is there

On the box:

```sh
agentbox workspace show --agent claude
```

```text
...
file ... report.pdf
file ... summary.txt
...
```

Each line has the kind, the size in bytes and the name.
Add a path to see what a folder has, or what a text file says. On the box:

```sh
agentbox workspace show --agent claude summary.txt
```

It prints the first 64 KiB of a file at most.

## Get a file back

`tar` replaces a file of the same name without a question. So use a folder that has no `summary.txt`.
On your laptop, in that folder:

```sh
ssh box agentbox workspace get --agent claude summary.txt | tar xf -
```

```text
summary.txt of claude has 1 file, ... bytes
the workspace is tainted, so what somebody outside wrote may be in there. Read a file before you run it
the box has sent 1 file, ... bytes
```

If the last line is missing, the file isn't whole. Then run the command again.

- **A folder.** Name it in place of `summary.txt`. A single `.` stands for the whole workspace.
- **While a task runs,** it can change a file that is on its way. So wait until the task has ended.
- **What stays behind.** Links, and names that a terminal can't show. The command lists them.
- **A name with a blank.** Two shells read this command, so it needs quotes of both kinds. On your laptop, in the folder that should get the file:
  ```sh
  ssh box "agentbox workspace get --agent claude 'my notes.txt'" | tar xf -
  ```
- **Who did what.** For each file that you put or got, the audit log has your name, the path and the size.
