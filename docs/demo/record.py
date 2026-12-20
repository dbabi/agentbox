#!/usr/bin/env python3
"""Record the agentbox demo from a real box, then render it as demo.gif and demo.mp4.

Run it from the top of the checkout, on the Mac whose QEMU VM is the box. docs/demo/README.md says how to make the
box and what this script sets up. It needs python3, minisign, asciinema, agg and ffmpeg.

  python3 docs/demo/record.py [--keep] [--render-only]

It sets up a laptop shell (the Mac CLI from the box's own release, checked with minisign, and an ssh that knows the
VM as "box") and the box (agentbox on the admin's PATH, and a new agent demo). Then it types the demo into that shell
under asciinema as a person would, and waits for each real answer before it types on. Where a person would copy the
pending id from the screen, it copies it from the output. It writes docs/demo/demo.cast, the raw recording, then
renders it with agg, which caps each pause at 2 s, and converts the GIF to an MP4 with ffmpeg. It edits no output.
AGENTBOX_VM_ID picks the VM, as for hack/vm.sh. --keep keeps the scratch dir, with screen.log, the terminal's bytes;
--render-only renders the committed demo.cast again and needs no box.
"""
import fcntl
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

TITLE = "agentbox: a headless OS for AI coding agents on Ubuntu Server 26.04, recorded live on a QEMU VM"
SUBTITLE = "laptop$ is this Mac. box is the VM, over ssh. No API key and no GitHub account are used."
assert len(TITLE) < COLS and len(SUBTITLE) < COLS, "the first frame shows each line whole"

PROMPT = r"laptop\$ $"
SESSION = r"bash-[0-9.]+\$ $"
PENDING = r"(pnd_[0-9A-HJKMNP-TV-Z]{26}) waits for an approver's signature"
# what the terminal shows: no CSI, OSC or charset sequences (a match never spans them)
ANSI = re.compile(r"\x1b\[[0-9;?<=>]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[()][0-9A-Za-z]|\x1b[=>78]")


def die(msg):
    sys.exit("record.py: " + msg)


def sh(*argv, **kw):
    return subprocess.run(argv, check=True, text=True, stdout=subprocess.PIPE, cwd=ROOT, **kw).stdout


def box(cmd):
    """cmd as the box's admin, through hack/vm.sh ssh."""
    return sh(os.path.join(ROOT, "hack", "vm.sh"), "ssh", cmd, env=dict(os.environ, AGENTBOX_VM_ID=VM_ID))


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
    write(os.path.join(d, "ssh_config"), "\n".join([
        "Host box", "  HostName 127.0.0.1", f"  Port {2222 + int(VM_ID)}", "  User boxadmin", f"  IdentityFile {key}",
        "  IdentitiesOnly yes", "  StrictHostKeyChecking no", "  UserKnownHostsFile /dev/null",
        "  GlobalKnownHostsFile /dev/null", "  LogLevel ERROR", ""]))
    # as a Host entry in ~/.ssh/config would: agentbox approve runs ssh from PATH too
    write(os.path.join(d, "bin", "ssh"), f'#!/bin/sh\nexec /usr/bin/ssh -F "{d}/ssh_config" "$@"\n', 0o755)
    write(os.path.join(d, "shell.rc"), "\n".join([
        f'export PATH="{d}/bin:/usr/bin:/bin:/usr/sbin:/sbin" HOME="{d}/home" AGENTBOX_BOX=box',
        'export AGENTBOX_KEY="$HOME/.ssh/approver" LANG=en_US.UTF-8',
        "unset PROMPT_COMMAND; HISTFILE=/dev/null; cd \"$HOME\"",
        r"PS1='\[\e[1;32m\]laptop\[\e[0m\]$ '",
        f"printf '\\e[1m%s\\e[0m\\n\\e[2m%s\\e[0m\\n\\n' '{TITLE}' '{SUBTITLE}'", ""]))


def prepare():
    """The box: agentbox on the admin's PATH (it is not there on a stock box), and a new agent demo. An earlier
    recording's agent demo is removed first: its session-home would still hold that session's denials."""
    box("grep -q '^PATH=/var/lib/agentbox/current/bin:' ~/.bashrc || "
        "sed -i '1i PATH=/var/lib/agentbox/current/bin:$PATH' ~/.bashrc")
    a = "/var/lib/agentbox/current/bin/agentbox"
    if '"name":"demo"' in box(f"{a} agent list"):
        box(f"{a} agent remove --name demo")
    box(f"{a} agent add --name demo")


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
        self.line("# " + comment, until, per=0.02)


def demo(t):
    """The storyboard: a sealed shell, a change that waits for a signature, the signature, and what the box ran."""
    t.wait(PROMPT, 30)
    t.pump(2.5)
    t.say("Agent demo's shell runs in a sealed container, like each of its tasks:")
    t.line("ssh -t box agentbox attach --agent demo --cli bash", SESSION, timeout=120)
    t.line("ip -br addr", SESSION)
    t.pump(1.2)
    t.line("env | grep ANTHROPIC", SESSION)
    t.pump(1.5)
    t.line(f"curl -sS https://{HOST}", SESSION, timeout=60)
    t.pump(1)
    t.line("agentbox why", SESSION)
    t.pump(3.5)
    t.line("exit", PROMPT, timeout=120)
    t.pump(2)
    os.write(t.fd, b"\x0c")  # Ctrl-L: a clear screen for the approval
    t.wait(PROMPT)
    t.say(f"Adding {HOST} to the agent's egress list waits for an approver's signature:")
    pnd = t.line(f"ssh box agentbox egress allow --agent demo {HOST}:443", PENDING, timeout=120).group(1)
    t.wait(PROMPT)
    t.pump(2)
    t.say("The approver signs on the laptop, with an SSH key that never leaves it:")
    page = r"Type the host:port to allow: $|-- Enter: the next page"
    m = t.line(f"agentbox approve {pnd}", page, timeout=60)
    while m.group(0).startswith("--"):  # a page longer than the screen: read it, then Enter
        t.pump(3)
        os.write(t.fd, b"\r")
        m = t.wait(page, 30)
    t.pump(3.5)
    t.line(f"{HOST}:443", PROMPT, per=0.07, timeout=60)
    t.pump(3)
    t.say("The box ran exactly what was signed, and the laptop checks the box's audit log:")
    t.line(f"ssh box agentbox pending get --id {pnd} | head -1", PROMPT, timeout=60)
    t.pump(2)
    t.line("agentbox audit verify --heads ~/.agentbox/heads", PROMPT, timeout=120)
    t.pump(4)


def record(d, cast):
    # asciinema reads no config of the operator's: its own config dir, and the laptop's HOME
    os.makedirs(os.path.join(d, "asciinema"))
    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin:" + os.path.dirname(shutil.which("asciinema")), "TERM": "xterm-256color",
           "LANG": "en_US.UTF-8", "SHELL": "/bin/bash", "BASH_SILENCE_DEPRECATION_WARNING": "1",
           "HOME": os.path.join(d, "home"), "ASCIINEMA_CONFIG_HOME": os.path.join(d, "asciinema")}
    argv = ["asciinema", "rec", "--overwrite", "-q", "-i", "2", "-f", "asciicast-v2", "--window-size", f"{COLS}x{ROWS}",
            "-c", "/bin/bash --noprofile --rcfile shell.rc -i", "demo.cast"]
    with open(os.path.join(d, "screen.log"), "w") as log:
        t = Term(argv, env, d, log)
        try:
            demo(t)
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
    shutil.copyfile(os.path.join(d, "demo.cast"), cast)


def render(cast):
    gif, mp4 = os.path.join(OUT, "demo.gif"), os.path.join(OUT, "demo.mp4")
    sh("agg", "-q", "--theme", "monokai", "--font-size", "18", "--line-height", "1.3", "--idle-time-limit", "2",
       "--fps-cap", "15", "--last-frame-duration", "6", cast, gif)
    sh("ffmpeg", "-loglevel", "error", "-y", "-i", gif, "-movflags", "+faststart", "-pix_fmt", "yuv420p",
       "-vf", "scale=trunc(iw/2)*2:trunc(ih/2)*2", "-r", "15", "-c:v", "libx264", "-crf", "20", mp4)
    for p in (gif, mp4):
        print(f"{os.path.relpath(p, ROOT)}: {os.path.getsize(p)} bytes")


def main():
    render_only = "--render-only" in sys.argv
    for tool in ("agg", "ffmpeg") if render_only else ("minisign", "asciinema", "agg", "ffmpeg"):
        if not shutil.which(tool):
            die(f"{tool} not installed (brew install {tool})")
    cast = os.path.join(OUT, "demo.cast")
    if render_only:
        render(cast)
        return
    try:
        box("true")
    except subprocess.CalledProcessError:
        die("no box: install one with hack/gate.sh none, then boot it with hack/vm.sh boot (docs/demo/README.md)")
    d = tempfile.mkdtemp(prefix="agentbox-demo.", dir="/tmp")
    try:
        laptop(d)
        prepare()
        record(d, cast)
        render(cast)
    finally:
        if "--keep" in sys.argv:
            print(f"record.py: kept {d}")
        else:
            shutil.rmtree(d)


if __name__ == "__main__":
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    main()
