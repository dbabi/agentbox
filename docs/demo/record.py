#!/usr/bin/env python3
"""Record the agentbox demos from a real box, then render each as a GIF and an MP4.

Run it from the top of the checkout, on the Mac whose QEMU VM is the box. docs/demo/README.md says how to make the
box and what this script sets up. It needs python3, minisign, asciinema, agg and ffmpeg.

  python3 docs/demo/record.py [--scene main|undo|fallback] [--keep] [--render-only]

--scene picks the demo. main, the default, writes demo.cast, demo.gif and demo.mp4; undo and fallback write undo.*
and fallback.*. fallback reboots the box twice and runs for about 20 minutes: record it last.

It sets up a laptop shell (the Mac CLI from the box's own release, checked with minisign, and an ssh that knows the
VM as "box") and the box (agentbox on the admin's PATH, and on root's for fallback; for main and undo a new agent
demo, and agentboxd's test CLI sh). Then it types the scene into that shell under asciinema as a person would, and
waits for each real answer before it types on. Where a person would copy an id from the screen, it copies it from the
output. Where a person would wait for the box (a task to end, a restore to run, a reboot), it asks the box over its own
ssh, off screen, and types nothing meanwhile. It writes the scene's .cast, the raw recording, then renders it with agg,
which caps each pause at 2 s, and converts the GIF to an MP4 with ffmpeg. It edits no output. AGENTBOX_VM_ID picks the
VM, as for hack/vm.sh. --keep keeps the scratch dir, with screen.log, the terminal's bytes; --render-only renders the
committed .cast again and needs no box.
"""
import fcntl
import json
import os
import platform
import pty
import re
import select
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "docs", "demo")
VM = os.path.join(ROOT, ".vm")
VM_ID = os.environ.get("AGENTBOX_VM_ID", "0")
COLS, ROWS = 110, 30
HOST = "example.com"
SCENES = {"main": "demo", "undo": "undo", "fallback": "fallback"}  # each scene's file names: demo.cast, ...
A = "/var/lib/agentbox/current/bin/agentbox"
WS = "/var/lib/agentbox/data/workspaces/demo"  # agent demo's workspace on the box, 0700 to its own uid
DROPIN = "/run/systemd/system/agentboxd.service.d/50-demo.conf"  # in /run, as the gates put it: a reboot drops it

TITLE = "agentbox: a headless OS for AI coding agents on Ubuntu Server 26.04, recorded live on a QEMU VM"
SUBTITLE = "laptop$ is this Mac. box is the VM, over ssh. No API key and no GitHub account are used."
assert len(TITLE) < COLS and len(SUBTITLE) < COLS, "the first frame shows each line whole"

PROMPT = r"laptop\$ $"
ROOTSH = r"root@[\w.-]+:~# $"  # root's shell on the box, from sudo -i
PASSWORD = r"[Pp]assword[^\n]*: $"
PENDING = r"(pnd_[0-9A-HJKMNP-TV-Z]{26}) waits for an approver's signature"
TASK = r'"task":"(task_[0-9A-HJKMNP-TV-Z]{26})"'
ASK = r"Type [^\n]*: $|-- Enter: the next page"  # agent approve's prompt, or its pager
# what the terminal shows: no CSI, OSC or charset sequences (a match never spans them)
ANSI = re.compile(r"\x1b\[[0-9;?<=>]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[()][0-9A-Za-z]|\x1b[=>78]")

# main's two task prompts. A task's output reaches the box only as a hash, so each one writes what it shows to a file
# in its workspace, which the admin then reads there.
PROBE = f"""exec >probe.txt 2>&1    # the output, into a file in the workspace
ip -br addr
env | grep ANTHROPIC
curl -sS https://{HOST}
agentbox why
"""
FETCH = f"curl -sS https://{HOST} | grep -o '<title>.*</title>' >page.txt\n"
# undo's: the files agent demo's workspace holds before its task deletes them
FILES = {"README.md": "# demo\nA small project of agent demo.\n", "app.py": 'print("hello from agent demo")\n',
         "notes.txt": "keep the tests green\n"}


def die(msg):
    sys.exit("record.py: " + msg)


def sh(*argv, **kw):
    return subprocess.run(argv, check=True, text=True, stdout=subprocess.PIPE, cwd=ROOT, **kw).stdout


def box(cmd, timeout=120):
    """cmd as the box's admin, through hack/vm.sh ssh."""
    return sh(os.path.join(ROOT, "hack", "vm.sh"), "ssh", cmd, env=dict(os.environ, AGENTBOX_VM_ID=VM_ID), timeout=timeout)


def boxroot(script, timeout=300):
    """script as root on the box, as the gates run it: sudo with the test box's admin password, x."""
    return sh(os.path.join(ROOT, "hack", "vm.sh"), "ssh", 'sudo -S -p "" sh -s', input="x\n" + script,
              env=dict(os.environ, AGENTBOX_VM_ID=VM_ID), timeout=timeout)


def write(path, text, mode=0o644):
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)


def laptop(d):
    """The laptop side in scratch dir d: the release's Mac CLI, the approver key, an ssh that knows "box", the shell."""
    ver = box('basename "$(readlink -f /var/lib/agentbox/current)"').strip()
    arch = {"arm64": "arm64", "x86_64": "amd64"}[platform.machine()]
    cli = os.path.join(VM, "release", f"agentbox-cli-{ver}-darwin-{arch}.tar.gz")
    sh("minisign", "-Vqm", cli, "-p", os.path.join(VM, "keys", "minisign.pub"))
    os.makedirs(os.path.join(d, "bin"))
    os.makedirs(os.path.join(d, "home", ".ssh"), mode=0o700)
    sh("tar", "-xzf", cli, "-C", os.path.join(d, "bin"), "agentbox")
    key = os.path.join(d, "home", ".ssh", "approver")  # the test seed's approver #1, a throwaway key in .vm
    shutil.copyfile(os.path.join(VM, "id_vm"), key)
    os.chmod(key, 0o600)
    shutil.copyfile(os.path.join(VM, "id_vm.pub"), key + ".pub")
    # ServerAlive, as hack/vm.sh has it: a session the box's reboot leaves open ends within 30 s
    write(os.path.join(d, "ssh_config"), "\n".join([
        "Host box", "  HostName 127.0.0.1", f"  Port {2222 + int(VM_ID)}", "  User boxadmin", f"  IdentityFile {key}",
        "  IdentitiesOnly yes", "  StrictHostKeyChecking no", "  UserKnownHostsFile /dev/null",
        "  GlobalKnownHostsFile /dev/null", "  LogLevel ERROR", "  ServerAliveInterval 5", "  ServerAliveCountMax 6", ""]))
    # as a Host entry in ~/.ssh/config would: agentbox approve runs ssh from PATH too
    write(os.path.join(d, "bin", "ssh"), f'#!/bin/sh\nexec /usr/bin/ssh -F "{d}/ssh_config" "$@"\n', 0o755)
    write(os.path.join(d, "home", "probe.sh"), PROBE)
    write(os.path.join(d, "home", "fetch.sh"), FETCH)
    write(os.path.join(d, "shell.rc"), "\n".join([
        f'export PATH="{d}/bin:/usr/bin:/bin:/usr/sbin:/sbin" HOME="{d}/home" AGENTBOX_BOX=box',
        'export AGENTBOX_KEY="$HOME/.ssh/approver" LANG=en_US.UTF-8',
        "unset PROMPT_COMMAND; HISTFILE=/dev/null; cd \"$HOME\"",
        r"PS1='\[\e[1;32m\]laptop\[\e[0m\]$ '",
        f"printf '\\e[1m%s\\e[0m\\n\\e[2m%s\\e[0m\\n\\n' '{TITLE}' '{SUBTITLE}'", ""]))


def prepare(scene):
    """The box: agentbox on the admin's PATH (it is not there on a stock box). fallback: on root's PATH too, no test
    hook, and a box that runs gen-1 with nothing pending or failed. main and undo: agentboxd with the test CLI sh, and a
    new agent demo (an earlier recording's is removed first: its workspace would still hold that recording's files and
    taint); for undo, its three files, written as the agent."""
    line = "PATH=/var/lib/agentbox/current/bin:$PATH"
    box(f"grep -qxF '{line}' ~/.bashrc || sed -i '1i {line}' ~/.bashrc")
    if scene == "fallback":
        boxroot(f"grep -qxF '{line}' /root/.bashrc || sed -i '1i {line}' /root/.bashrc\n"
                f"if [ -e {DROPIN} ]; then rm {DROPIN} && systemctl daemon-reload && systemctl restart agentboxd.service; fi\n")
        st = boxroot(f"{A} os status")
        gens = re.findall(r"^gen-\d+ ", st, re.M)
        if not re.search(r"^booted: +agentbox-gen-1-", st, re.M) or "pending:" in st or "failed:" in st or gens != ["gen-1 "]:
            die("fallback needs a box that runs gen-1 and has no other generation, as hack/gate.sh none leaves it:\n" + st)
        return
    # the test CLI sh, as the gates turn it on (hack/tasks-gate.sh): agentboxd with AGENTBOX_TEST_CLI=sh
    boxroot(f"mkdir -p {os.path.dirname(DROPIN)} && printf '[Service]\\nEnvironment=AGENTBOX_TEST_CLI=sh\\n' > {DROPIN}\n"
            "systemctl daemon-reload && systemctl restart agentboxd.service\n")
    if '"name":"demo","active":true' in box(f"{A} agent list"):  # a removed agent stays listed, inactive
        box(f"{A} agent remove --name demo")
    box(f"{A} agent add --name demo")
    if scene == "undo":
        boxroot("".join(f"printf %s '{v}' | runuser -u ag-demo -- tee {WS}/{k} >/dev/null\n" for k, v in FILES.items()))


class Term:
    """A terminal for asciinema: it keeps what the screen shows, answers cursor position requests as a UTF-8
    terminal does, and types like a person."""

    def __init__(self, argv, env, cwd, log):
        pid, fd = pty.fork()
        if pid == 0:
            os.chdir(cwd)
            os.execvpe(argv[0], argv, env)
        fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
        self.pid, self.fd, self.text, self.raw, self.log = pid, fd, "", "", log

    def pump(self, secs):
        end = time.time() + secs
        while True:
            left = end - time.time()
            if left <= 0:
                return
            r, _, _ = select.select([self.fd], [], [], left)
            if not r:
                continue
            try:
                b = os.read(self.fd, 65536)
            except OSError:
                return
            if not b:
                return
            s = b.decode("utf-8", "replace")
            self.log.write(s)
            self.raw += s
            while "\x1b[6n" in self.raw:
                # agentbox attach's UTF-8 probe writes CR, a 2-byte letter and this request: a UTF-8 terminal is then
                # at column 2. Nothing else here asks; the row is not read.
                before, _, self.raw = self.raw.partition("\x1b[6n")
                col = 2 if before.endswith("\rä") else 1
                os.write(self.fd, f"\x1b[1;{col}R".encode())
            self.raw = self.raw[-16:]
            self.text += ANSI.sub("", s)

    def wait(self, pattern, timeout=90):
        rx = re.compile(pattern, re.M)
        end = time.time() + timeout
        while time.time() < end:
            m = rx.search(self.text)
            if m:
                self.text = self.text[m.end():]
                return m
            self.pump(0.05)
        die(f"no {pattern!r} within {timeout} s; the screen ends: {self.text[-400:]!r}")

    def type(self, s, per=0.045):
        for ch in s:
            os.write(self.fd, ch.encode())
            self.pump(per)

    def line(self, s, until, per=0.045, timeout=90):
        """Type s and Enter, then wait for until; returns its match."""
        self.text = ""
        self.type(s, per)
        self.pump(0.3)
        os.write(self.fd, b"\r")
        return self.wait(until, timeout)

    def say(self, comment, until=PROMPT):
        assert len(("root@agentbox:~# " if until == ROOTSH else "laptop$ ") + "# " + comment) < COLS, "one row: " + comment
        self.line("# " + comment, until, per=0.02)

    def clear(self):
        os.write(self.fd, b"\x0c")  # Ctrl-L: a clear screen for the next part
        self.wait(PROMPT)


def sudo(t, cmd, until=PROMPT, timeout=90):
    """cmd runs sudo on the box over ssh -t; at sudo's password prompt the admin types the password, which sudo does
    not echo. Returns until's match."""
    m = t.line(cmd, f"{PASSWORD}|{until}", timeout=timeout)
    if "assword" not in m.group(0):
        return m
    t.pump(0.4)
    t.type("x", 0.1)
    os.write(t.fd, b"\r")
    return t.wait(until, timeout)


def approve(t, pnd, answer):
    """agentbox approve on the laptop: it shows the op a page at a time, then asks for its critical value."""
    m = t.line(f"agentbox approve {pnd}", ASK, timeout=60)
    while m.group(0).startswith("--"):  # a page longer than the screen: read it, then Enter
        t.pump(3)
        os.write(t.fd, b"\r")
        m = t.wait(ASK, 30)
    t.pump(3.5)
    t.line(answer, PROMPT, per=0.07, timeout=60)


def ended(t, task, timeout=120):
    """Off screen, as a person waits: until rootd has ended task."""
    end = time.time() + timeout
    while time.time() < end:
        if any(r["task"] == task and r.get("end_reason") for r in json.loads(box(f"{A} task list"))["tasks"]):
            return
        t.pump(1)
    die(f"{task} did not end within {timeout} s")


def settled(t, pnd, timeout=120):
    """Off screen: until the box has run pnd's op; its state must be executed."""
    end = time.time() + timeout
    while time.time() < end:
        st = re.search(r'state "(\w+)"', box(f"{A} pending get --id {pnd}")).group(1)
        if st == "executed":
            return
        if st not in ("pending", "approved", "executing"):
            die(f"{pnd} ended {st}")
        t.pump(1)
    die(f"{pnd} did not run within {timeout} s")


def booted():
    """The box's boot id and root subvolume, or None while it has no SSH."""
    try:
        b, r = box("cat /proc/sys/kernel/random/boot_id; findmnt -no FSROOT /", timeout=20).split()
        return b, r
    except (subprocess.SubprocessError, ValueError):
        return None


def fell_back(t, before, gen, timeout=2700):
    """Off screen, as a person waits: the reboot runs the trial gen once, its health check fails, and the boot deadline
    reboots into gen-1, where the next health run marks gen failed. Prints how long each step really took."""
    t0, trial, back = time.time(), None, None
    while time.time() < t0 + timeout:
        t.pump(5)
        try:
            b = booted()
            if b is None:
                continue
            if trial is None and b[0] != before:
                if b[1] != "/@" + gen:
                    die(f"the reboot booted {b[1]}, not the trial {gen}")
                trial = (b[0], time.time())
                print(f"record.py: {gen} came up {trial[1] - t0:.0f} s after the reboot", flush=True)
            elif trial and back is None and b[0] == trial[0]:
                if f"agentbox-{gen}-" in box("cat /bootpart/agentbox/committed", timeout=20):
                    die(f"health committed {gen}: the break did not take")
            elif trial and back is None and b[0] != trial[0]:
                if b[1] != "/@gen-1":
                    die(f"after the trial the box booted {b[1]}, not gen-1")
                back = time.time()
                print(f"record.py: back on gen-1 {back - t0:.0f} s after the reboot", flush=True)
            if back and "yes" in boxroot(f"test -e /var/lib/agentbox/os/failed/{gen}.json && echo yes || :", timeout=30):
                print(f"record.py: health marked {gen} failed {time.time() - t0:.0f} s after the reboot", flush=True)
                return
        except subprocess.SubprocessError:  # the box went down between two calls
            continue
    die(f"no fallback to gen-1 within {timeout} s")


def main_scene(t):
    """A task in its sealed container, a host that waits for a signature, the signature, and a task that reaches it."""
    t.wait(PROMPT, 30)
    t.pump(2.5)
    t.say("Agent demo's task. --cli sh, a test-box stand-in for claude or codex, runs its prompt as a script:")
    t.line("cat probe.sh", PROMPT)
    t.pump(2.5)
    task = t.line("ssh box agentbox task new --agent demo --cli sh < probe.sh", TASK, timeout=120).group(1)
    t.wait(PROMPT)
    ended(t, task)
    sudo(t, f"ssh -t box sudo cat -v {WS}/probe.txt")
    t.pump(4)
    t.clear()
    t.say(f"Adding {HOST} to the agent's egress list waits for an approver's signature:")
    pnd = t.line(f"ssh box agentbox egress allow --agent demo {HOST}:443", PENDING, timeout=120).group(1)
    t.wait(PROMPT)
    t.pump(2)
    t.say("The approver signs on the laptop, with an SSH key that never leaves it:")
    approve(t, pnd, f"{HOST}:443")
    t.pump(2.5)
    t.clear()
    t.say(f"A new task of agent demo now reaches {HOST}, through the egress proxy:")
    t.line("cat fetch.sh", PROMPT)
    t.pump(1.5)
    task = t.line("ssh box agentbox task new --agent demo --cli sh < fetch.sh", TASK, timeout=120).group(1)
    t.wait(PROMPT)
    ended(t, task)
    sudo(t, f"ssh -t box sudo cat -v {WS}/page.txt")
    t.pump(2)
    t.say("Each connection through the proxy taints its task. The box's audit log holds the record:")
    t.line("ssh box agentbox audit export | tar -xOf - | jq -c 'select(.type == \"TAINT\") | .body'", PROMPT, timeout=60)
    t.pump(3)
    t.say("The laptop checks the box's audit log against the head it saved when it signed:")
    t.line("agentbox audit verify --heads ~/.agentbox/heads", PROMPT, timeout=120)
    t.pump(4)


def undo_scene(t):
    """A task deletes its workspace's files, task undo waits for a signature, and the signed restore puts them back."""
    t.wait(PROMPT, 30)
    t.pump(2.5)
    t.say("Agent demo's workspace on the box, read as root:")
    sudo(t, f"ssh -t box sudo ls -l {WS}")
    t.pump(2)
    t.say("A task deletes it all. --cli sh, a test-box stand-in for claude or codex, runs the prompt as sh:")
    task = t.line("echo 'rm -rf /workspace/*' | ssh box agentbox task new --agent demo --cli sh", TASK, timeout=120).group(1)
    t.wait(PROMPT)
    ended(t, task)
    sudo(t, f"ssh -t box sudo ls -l {WS}")
    t.pump(2)
    t.say("Undo restores the snapshot taken at the task's start, once an approver signs it:")
    pnd = t.line(f"ssh box agentbox task undo --task {task}", PENDING, timeout=120).group(1)
    t.wait(PROMPT)
    t.pump(1.5)
    approve(t, pnd, "yes")
    settled(t, pnd)
    sudo(t, f"ssh -t box sudo ls -l {WS}")
    t.pump(4)


def fallback_scene(t):
    """An OS change built offline into a new generation, broken on purpose, boots once, fails its health check, and the
    box comes back on gen-1 by itself."""
    t.wait(PROMPT, 30)
    t.pump(2.5)
    t.say("The box runs gen-1, its committed generation. An OS change builds offline, into a new one:")
    sudo(t, "ssh -t box sudo -i", ROOTSH)
    t.line("agentbox os status", ROOTSH, timeout=60)
    t.pump(2)
    h = t.line("agentbox os plan --reinstall --install base-files", r"^plan sha256: ([0-9a-f]{64})", timeout=900).group(1)
    t.wait(ROOTSH)
    t.pump(2.5)
    t.text = ""
    t.type("agentbox os apply --approve ")
    t.type(h, 0.01)  # pasted from the plan above
    t.type(" --no-reboot 2>&1 | tail -n 6")
    t.pump(0.3)
    os.write(t.fd, b"\r")
    gen = t.wait(r"^built (gen-\d+): ", 1800).group(1)
    t.wait(ROOTSH)
    t.pump(2.5)
    t.say(f"Test hook, as in hack/apply-gate.sh breaks: {gen}'s fstab binds /boot to gen-1's boot dir", ROOTSH)
    t.line('mount -o subvolid=5 "$(findmnt -nvo SOURCE /)" /mnt', ROOTSH)
    t.line(f"sed -i 's|gens/{gen} /boot |gens/gen-1 /boot |' /mnt/@{gen}/etc/fstab", ROOTSH)
    t.pump(1.5)
    before = booted()[0]
    t.line("systemctl reboot", PROMPT, timeout=120)
    fell_back(t, before, gen)
    t.say(f"{gen} booted once and failed its health check. The box went back to gen-1 by itself:")
    sudo(t, "ssh -t box sudo -i", ROOTSH)
    t.line("agentbox os status", ROOTSH, timeout=60)
    t.pump(2.5)
    t.line("journalctl -b -1 -o cat -g 'boot dir|not committed' | tail -n 3", ROOTSH, timeout=60)
    t.pump(4)


STORY = {"main": main_scene, "undo": undo_scene, "fallback": fallback_scene}


def record(d, scene, cast):
    # asciinema reads no config of the operator's: its own config dir, and the laptop's HOME
    os.makedirs(os.path.join(d, "asciinema"))
    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin:" + os.path.dirname(shutil.which("asciinema")), "TERM": "xterm-256color",
           "LANG": "en_US.UTF-8", "SHELL": "/bin/bash", "BASH_SILENCE_DEPRECATION_WARNING": "1",
           "HOME": os.path.join(d, "home"), "ASCIINEMA_CONFIG_HOME": os.path.join(d, "asciinema")}
    argv = ["asciinema", "rec", "--overwrite", "-q", "-i", "2", "-f", "asciicast-v2", "--window-size", f"{COLS}x{ROWS}",
            "-c", "/bin/bash --noprofile --rcfile shell.rc -i", "out.cast"]
    with open(os.path.join(d, "screen.log"), "w") as log:
        t = Term(argv, env, d, log)
        try:
            STORY[scene](t)
        except BaseException:
            os.kill(t.pid, signal.SIGTERM)  # asciinema ends its recording; nothing is copied
            raise
        # a hang-up ends the shell, as closing the window would, so the last frame is that prompt, not an exit line
        for pid in sh("pgrep", "-P", str(t.pid)).split():
            os.kill(int(pid), signal.SIGHUP)
        t.pump(2)
        _, status = os.waitpid(t.pid, 0)
        if status != 0:
            die(f"asciinema exited {status}")
    shutil.copyfile(os.path.join(d, "out.cast"), cast)


def render(cast):
    base = os.path.splitext(cast)[0]
    gif, mp4 = base + ".gif", base + ".mp4"
    sh("agg", "-q", "--theme", "monokai", "--font-size", "18", "--line-height", "1.3", "--idle-time-limit", "2",
       "--fps-cap", "15", "--last-frame-duration", "6", cast, gif)
    sh("ffmpeg", "-loglevel", "error", "-y", "-i", gif, "-movflags", "+faststart", "-pix_fmt", "yuv420p",
       "-vf", "scale=trunc(iw/2)*2:trunc(ih/2)*2", "-r", "15", "-c:v", "libx264", "-crf", "20", mp4)
    secs = float(sh("ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", mp4))
    for p in (gif, mp4):
        print(f"{os.path.relpath(p, ROOT)}: {os.path.getsize(p)} bytes, {secs:.1f} s")


def main():
    args = sys.argv[1:]
    scene = "main"
    if "--scene" in args:
        i = args.index("--scene")
        scene = args[i + 1] if i + 1 < len(args) else ""
        del args[i:i + 2]
    if scene not in SCENES or set(args) - {"--keep", "--render-only"}:
        die("usage: python3 docs/demo/record.py [--scene main|undo|fallback] [--keep] [--render-only]")
    render_only = "--render-only" in args
    for tool in ("agg", "ffmpeg", "ffprobe") if render_only else ("minisign", "asciinema", "agg", "ffmpeg", "ffprobe"):
        if not shutil.which(tool):
            die(f"{tool} not installed (brew install {'ffmpeg' if tool == 'ffprobe' else tool})")
    cast = os.path.join(OUT, SCENES[scene] + ".cast")
    if render_only:
        if not os.path.exists(cast):
            die(f"no {os.path.relpath(cast, ROOT)} to render: record the scene first")
        render(cast)
        return
    try:
        box("true")
    except subprocess.CalledProcessError:
        die("no box: install one with hack/gate.sh none, then boot it with hack/vm.sh boot (docs/demo/README.md)")
    d = tempfile.mkdtemp(prefix="agentbox-demo.", dir="/tmp")
    try:
        laptop(d)
        prepare(scene)
        record(d, scene, cast)
        render(cast)
    finally:
        if "--keep" in args:
            print(f"record.py: kept {d}")
        else:
            shutil.rmtree(d)


if __name__ == "__main__":
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    main()
