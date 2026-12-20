# Terminal demo

![A terminal recording of agentbox on a QEMU VM. An agent's shell in a sealed container is refused a connection. Then a new egress host waits for a signature, which the approver makes on the laptop.](demo.gif)

The same recording is in [demo.mp4](demo.mp4). [demo.cast](demo.cast) is the raw recording. [asciinema](https://asciinema.org) plays it in a terminal: `asciinema play docs/demo/demo.cast`.

The demo runs for about a minute. It was recorded live on a QEMU VM on an Apple Silicon Mac, which plays the laptop. The two title lines come from the demo shell's startup file, and the `#` lines are comments typed at the prompt. Every other line is a typed command or its real output, from the VM or from the Mac.

## What it shows

`laptop$` is the Mac's shell. `box` is the VM, which the Mac reaches over ssh.

1. **The first frame** says what agentbox is, and that this runs on a QEMU VM.
2. **A sealed shell.** `agentbox attach --agent demo --cli bash` opens a shell for agent `demo`. It runs in a container with a task's limits: no network, no capabilities and no credentials.
   - `ip -br addr` shows only the loopback interface.
   - The only model credential in the shell's environment is `agentbox-placeholder`. A real key would stay in the keys broker, outside the container. This box has none.
   - `curl https://example.com` fails: the egress proxy answers 403. `agentbox why` names the denial, `EGRESS_NOT_ALLOWLISTED`.
   - When the shell exits, the box's root daemon scans the workspace for the session's login token, and reports the scan clean.
3. **A change that waits for a signature.** `agentbox egress allow --agent demo example.com:443` asks to put a host on the agent's egress list. The box changes nothing yet. It prints a pending id and waits for an approver.
4. **The signature on the laptop.** `agentbox approve` on the Mac fetches the request over ssh and checks it. It shows the request and asks the approver to type the host and port. Then `ssh-keygen` signs it with the approver's SSH key, which stays on the Mac.
5. **What the box ran.** `agentbox pending get` shows the request executed. `agentbox audit verify --heads` runs on the Mac. It checks that the box's audit log still holds the record whose position and hash the Mac saved when it signed.

An interactive session reaches only its model, even after this grant. The new host is for the agent's tasks.

## What is real and what is not

- The box is a test VM that `hack/gate.sh none` installed from `main`: arm64, UEFI with Secure Boot on, and no disk encryption. It runs the gate's own signed test release.
- The approver key is the gate's throwaway software key: approver #1 of the test seed. It is not a hardware security key. The box's admin password is `x`.
- No API key, GitHub account or phone is used. Nothing in the demo calls a model or GitHub, so nothing stands in for them.
- No AI agent runs: none can do useful work on agentbox yet. The recording script types the commands in the agent's shell, as a person would.

## How it was recorded

[record.py](record.py) recorded the demo with asciinema, on 20 December 2026. It typed each command into a real shell, as a person would, and waited for the real answer before it typed on. Where a person would copy the pending id from the screen, it copied it from the output.

agg rendered the GIF, and ffmpeg made the MP4 from the GIF. Each pause over 2 seconds is 2 seconds in them. `demo.cast` keeps the real timing. No output was edited.

Before it records, the script sets up these things. The recording does not show them.

- On the box: a `PATH` line at the top of the admin's `~/.bashrc`, so `agentbox` runs by name. A stock box keeps the binary at `/var/lib/agentbox/current/bin/agentbox`, which is not on the `PATH`. Then a new agent `demo`, made with `agentbox agent add --name demo`. If the box has an agent `demo` from an earlier recording, the script removes it first.
- On the Mac: the `agentbox` CLI for macOS from the box's own release, checked with minisign. An ssh config that names the VM `box`. A small `ssh` first on the `PATH` reads it, as a `Host box` entry in `~/.ssh/config` would. `AGENTBOX_BOX=box`, and `AGENTBOX_KEY` set to the approver key's file, so `agentbox approve` needs no flags. A `HOME` of its own, so the heads file that `agentbox approve` writes is new.

## How to re-record

You need the Mac from [Getting started](../wiki/Getting-Started.md), steps 1 to 4. It takes about 20 minutes. Run every command from the top of the checkout.

1. Install the recording tools.
   ```sh
   brew install asciinema agg ffmpeg
   ```
2. Install a test box in the VM, then boot it and wait for ssh.
   **`hack/gate.sh` deletes this checkout's VM disk before it installs. A box you made here is lost.**
   ```sh
   caffeinate -i hack/gate.sh none
   hack/vm.sh boot &
   until hack/vm.sh ssh true; do sleep 5; done
   ```
3. Record and render. This rewrites `demo.cast`, `demo.gif` and `demo.mp4` in `docs/demo/`.
   **It removes agent `demo` from the box, if there is one, and the box moves that agent's workspace to an archive. Run it only on a test box.**
   ```sh
   python3 docs/demo/record.py
   ```
   `--render-only` renders `demo.cast` again, with no box. To use another VM, set `AGENTBOX_VM_ID` for every command, as [Testing and gates](../wiki/Testing-and-Gates.md#several-vms-at-once) describes.
4. Log in to the box and power it off. The sudo password is `x`.
   ```sh
   hack/vm.sh ssh
   sudo poweroff
   ```
5. Optional: when you no longer need the box, delete its disk with `hack/vm.sh reset`. **This deletes the VM's disk.**
