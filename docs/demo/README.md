# Terminal demos

![A terminal recording of agentbox on a QEMU VM. An agent's task runs in a container with only loopback and a fake model key. The egress proxy refuses its connection to example.com. Adding that host waits for a signature, made on the laptop. A new task then reaches the host, and the box's audit log marks that task tainted. The laptop then checks the audit log.](demo.gif)

Three recordings, each made live on a QEMU VM on an Apple Silicon Mac, which plays the laptop:

| Recording | What it shows | Runs for |
|---|---|---|
| [demo.gif](demo.gif) | A sealed task, a new egress host that waits for a signature, and a task that reaches it | 68 s |
| [undo.gif](undo.gif) | A task deletes its workspace's files, and a signed undo puts them back | 43 s |
| [fallback.gif](fallback.gif) | A broken OS change boots once, fails its health check, and the box goes back to its last good generation by itself | 52 s |

Each GIF has an MP4 of the same recording: [demo.mp4](demo.mp4), [undo.mp4](undo.mp4) and [fallback.mp4](fallback.mp4). The `.cast` files are the raw recordings: [demo.cast](demo.cast), [undo.cast](undo.cast) and [fallback.cast](fallback.cast). [asciinema](https://asciinema.org) plays one in a terminal: `asciinema play docs/demo/undo.cast`.

The two title lines come from the demo shell's startup file, and the `#` lines are comments typed at the prompt. Every other line is a typed command or its real output, from the VM or from the Mac.

## What they show

`laptop$` is the Mac's shell. `box` is the VM, which the Mac reaches over ssh. `root@agentbox:~#` is root's shell on the box. Each `sudo` asks for the box's admin password. sudo shows a `*` for each character typed, and clears it when the password is sent.

### demo.gif: a sealed task and a signed egress grant

1. **The first frame** says what agentbox is, and that this runs on a QEMU VM.
2. **A sealed task.** `agentbox task new --agent demo --cli sh` starts a task of agent `demo`. It runs in a container with no network, no capabilities and no credentials. `--cli sh` runs the task's prompt, `probe.sh`, as a shell script, in place of an agent CLI. The script writes what it prints to a file in its workspace, since the recording is older than `agentbox task result`, which prints a task's answer. `sudo cat -v` reads that file on the box, and `-v` shows any control character in it as text.
   - `ip -br addr` shows only the loopback interface.
   - The model key slot, `ANTHROPIC_API_KEY`, holds the task's canary: a fake key, a decoy that works nowhere. A push or a GitHub write that carries it is refused. A real key would stay in the keys broker, outside the container. This box has none.
   - The canary has the shape of a real Anthropic key, so `cut -c1-50` cuts it short. A secret scanner would take the whole key for a leaked one.
   - `curl https://example.com` fails: the egress proxy answers 403. `agentbox why` names the denial, `EGRESS_NOT_ALLOWLISTED`. Its remedy line names the operation that the next step asks for, `net.allow_domain`.
3. **A change that waits for a signature.** `agentbox egress allow --agent demo example.com:443` asks to put a host on the agent's egress list. The box changes nothing yet. It prints a pending id and waits for an approver.
4. **The signature on the laptop.** `agentbox approve` on the Mac fetches the request over ssh and checks it. It shows the request and asks the approver to type the host and port. Then `ssh-keygen` signs it with the approver's SSH key, which stays on the Mac.
5. **A task that reaches the host.** A new task of agent `demo` runs `fetch.sh`. It fetches the page through the egress proxy and keeps its title. The proxy taints each task it connects. The box's audit log holds a `TAINT` record that names the task and the host, and `tail -n 1` shows only the newest one. Each operation of a tainted task waits for a signature, except reads and safe ones such as `repo.create` ([Approvals](../wiki/Approvals.md#how-a-request-is-decided)). Each later task on that workspace starts tainted too.
6. **The laptop checks the box.** `agentbox audit verify --heads` runs on the Mac. It checks that the box's audit log still holds the record whose position and hash the Mac saved when it signed.

### undo.gif: an undo, signed on the laptop

1. **The first frame**, as in demo.gif.
2. **The workspace before.** `sudo ls -l` lists the three files in agent `demo`'s workspace. The recording script wrote them before it recorded, as the agent's own user.
3. **A task deletes them.** The task's prompt is `rm -rf /workspace/*`, which `--cli sh` runs as a shell script. After it, the workspace is empty.
4. **An undo that waits for a signature.** Each task start takes a read-only snapshot of the workspace. `agentbox task undo --task <id>` asks to put back the snapshot of that task's start. The box changes nothing yet.
5. **The signature on the laptop.** `agentbox approve` shows the restore: the snapshot, its taint and what it adds, deletes and changes. The approver types `yes`, and the SSH key signs it.
6. **The files are back**, as the first listing showed them.

### fallback.gif: an OS change that falls back by itself

1. **The first frame**, as in demo.gif.
2. **Root's shell on the box.** `ssh -t box sudo -i` opens it. `agentbox os status` shows that the box runs gen-1, its committed generation: the one it boots by default. [Generations and updates](../wiki/Generations-and-Updates.md#words-used-on-this-page) explains these words.
3. **An OS change, planned and built.** `agentbox os plan --reinstall --install base-files` fetches the change's two packages onto the box and prints the plan's hash. `agentbox os apply --approve <hash> --no-reboot` builds gen-2 from that plan, offline. The next boot tries gen-2 once. The recording is from an earlier release, where root approved a change by its plan's hash. Today root runs one command, `agentbox os apply --reinstall --install base-files --no-reboot`. An admin's `agentbox os plan` waits for an approver's signature.
4. **A break, on purpose.** A test hook edits gen-2's fstab, so gen-2 mounts gen-1's boot dir as `/boot`. `hack/apply-gate.sh` breaks a generation the same way. Then root reboots the box.
5. **The wait, cut to 2 seconds.** gen-2 boots once. Its health check finds the wrong `/boot`, so it does not commit gen-2. After 15 minutes, the [boot deadline](../wiki/Generations-and-Updates.md#the-commit-deadline) reboots the box into the committed gen-1. Then the next health run marks gen-2 failed. In this recording, 17 minutes passed from root's reboot to that mark.
6. **Back on gen-1.** `agentbox os status` shows gen-1 booted and committed, and gen-2 failed. `journalctl -b -1` shows two lines from gen-2's boot: health's refusal of its `/boot`, and the boot deadline. The health line ends in `(<nil>)`, a message bug filed as #836. Today the box deletes a failed generation at once, so `os status` no longer lists it.

## What is real and what stands in

On screen, a `#` comment names each of these when it first shows: `--cli sh` and its shell-script prompts, the files the recording script wrote, the throwaway approver key, the password `x` and the test hook that breaks gen-2. The title lines say that the box is a VM and that no API key or GitHub account is used. The rest of this list does not show on screen.

- The box is a test VM that `hack/gate.sh none` installed from `main`: arm64, UEFI with Secure Boot on, and no disk encryption. It runs the gate's own signed test release.
- `--cli sh` stands in for an agent CLI such as `claude` or `codex`. agentboxd is the box's service that checks each task request. It offers `--cli sh` only on a test box, with `AGENTBOX_TEST_CLI=sh` set, as the test gates set it. The recording script sets it for demo.gif and undo.gif in a systemd drop-in under `/run`, so a reboot drops it.
- The tasks' prompts are shell scripts, `probe.sh`, `fetch.sh` and `rm -rf /workspace/*`, in place of the words an agent would get.
- The three files in undo.gif are the recording script's, not an agent's work.
- The break in fallback.gif is a test hook: a `mount` and a `sed` that the recording script types at root's prompt. No real update broke.
- The approver key is the gate's throwaway software key: approver #1 of the test seed. It is not a hardware security key.
- The box's admin password is `x`, as on every test box.
- No API key, GitHub account or phone is used. Nothing in the demos calls a model or GitHub, so nothing stands in for them.
- No AI agent runs: none can do useful work on agentbox yet. The tasks run the shell scripts shown, and the recording script types the commands, as a person would.

## How they were recorded

[record.py](record.py) recorded each demo with asciinema, on 21 December 2026 (UTC). It typed each command into a real shell, as a person would, and waited for the real answer before it typed on. Where a person would copy an id or a hash from the screen, it copied it from the output. Each step must show its own text, such as the denial, the page title or the files, or the script stops and keeps nothing.

Where a person would wait for the box, the script typed nothing. Off screen, it asked the box over separate ssh calls until the task had ended or the signed change had run. For fallback.gif, it asked until the box was back on gen-1 and health had marked gen-2 failed.

agg rendered the GIFs, and ffmpeg made the MP4s from the GIFs. Each pause over 2 seconds is 2 seconds in them. The `.cast` files keep the real timing. No output was edited.

Before it records, the script sets up these things. The recordings do not show them.

- On the box: a `PATH` line at the top of the admin's `~/.bashrc`, so `agentbox` runs by name. A stock box keeps the binary at `/var/lib/agentbox/current/bin/agentbox`, which is not on the `PATH`. For fallback.gif, the same line in root's `~/.bashrc`.
- For demo.gif and undo.gif: `AGENTBOX_TEST_CLI=sh` in a drop-in for agentboxd, and a restart of agentboxd. Then a new agent `demo`, made with `agentbox agent add --name demo`. If the box has an agent `demo` from an earlier recording, the script removes it first. For undo.gif, the agent's three files, written as the agent's own user.
- For fallback.gif: if demo.gif or undo.gif left the test CLI's drop-in, the script removes it and restarts agentboxd.
- On the Mac: the `agentbox` CLI for macOS from the box's own release, checked with minisign. An ssh config that names the VM `box`. A small `ssh` first on the `PATH` reads it, as a `Host box` entry in `~/.ssh/config` would. `AGENTBOX_BOX=box`, and `AGENTBOX_KEY` set to the approver key's file, so `agentbox approve` needs no flags. A `HOME` of its own, so the heads file that `agentbox approve` writes is new. That `HOME` holds `probe.sh` and `fetch.sh`.

## How to re-record

You need the Mac from [Getting started](../wiki/Getting-Started.md), steps 1 to 4. It takes about 50 minutes, 25 of them for fallback.gif. Run every command from the top of the checkout. To use another VM, set `AGENTBOX_VM_ID` for every command, as [Testing and gates](../wiki/Testing-and-Gates.md#several-vms-at-once) describes.

1. Install the recording tools.
   ```sh
   brew install asciinema agg ffmpeg jq
   ```
2. Install a test box in the VM, then boot it and wait for ssh.
   **`hack/gate.sh` deletes this checkout's VM disk before it installs. A box you made here is lost.**
   ```sh
   caffeinate -i hack/gate.sh none
   hack/vm.sh boot &
   until hack/vm.sh ssh true; do sleep 5; done
   ```
3. Record and render demo.gif, then undo.gif. Each run rewrites its scene's `.cast`, `.gif` and `.mp4` in `docs/demo/`, and prints the recording's length.
   **Each one restarts agentboxd with the test CLI `sh`, and removes agent `demo` from the box if there is one. The box moves that agent's workspace to an archive. Run them only on a test box.**
   ```sh
   python3 docs/demo/record.py
   python3 docs/demo/record.py --scene undo
   ```
   `--render-only` renders a scene's `.cast` again, with no box.
4. Record fallback.gif last. It needs a box that runs `gen-1` and has no other generation, as step 2 leaves it. Keep the Mac on AC power, with the lid open, until it ends.
   **It builds `gen-2`, breaks it and reboots the box twice. Run it only on a test box.**
   ```sh
   caffeinate -i python3 docs/demo/record.py --scene fallback
   ```
   To record it again, or if the VM stopped during the reboots, install the box again with step 2.
5. Log in to the box and power it off. The sudo password is `x`.
   ```sh
   hack/vm.sh ssh
   sudo poweroff
   ```
6. Optional: when you no longer need the box, delete its disk with `hack/vm.sh reset`. **This deletes the VM's disk.**
