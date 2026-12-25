#!/usr/bin/env python3
"""Record the agentbox demos from a real box, then render each as a GIF and an MP4.

Run it from the top of the checkout, on the Mac whose QEMU VM is the box. docs/demo/README.md says how to make the
box and what this script sets up. It needs python3, minisign, asciinema, agg, ffmpeg and jq.

  python3 docs/demo/record.py [--scene main|undo|fallback] [--keep] [--render-only]

--scene picks the demo. main, the default, writes demo.cast, demo.gif and demo.mp4; undo and fallback write undo.*
and fallback.*. fallback reboots the box twice and runs for about 25 minutes: record it last.

It sets up a laptop shell (the Mac CLI from the box's own release, checked with minisign, and an ssh that knows the VM
as "box") and the box (agentbox on the admin's PATH, and on root's for fallback; for main and undo a new agent demo, and
agentboxd's test CLI sh). Then it types the scene into that shell under asciinema as a person would, and waits for each
real answer before it types on. Where a person would copy an id from the screen, it copies it from the output. Where a
person would wait for the box (a task to end, a signed change to run, a reboot), it asks the box over its own ssh, off
screen, and types nothing meanwhile. Each beat must show its own text (a denial, a page title, a record, the files), or
the script stops and keeps nothing. It writes the scene's .cast, the raw recording, then renders it with agg, which caps
each pause at 2 s, and converts the GIF to an MP4 with ffmpeg. It edits no output. AGENTBOX_VM_ID picks the VM, as for
hack/vm.sh. --keep keeps the scratch dir, with screen.log, the terminal's bytes; --render-only renders the committed
.cast again and needs no box.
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
TYPE = 0.03  # seconds per typed character of a command; a comment types at 0.02
# a whole canary (internal/canary): it has a real Anthropic key's shape, so no recording may hold one
CANARY = re.compile("sk-ant-" "api03-[A-Za-z0-9_-]{93}AA")
assert CANARY.search("=sk-ant-" "api03-" + "x" * 93 + "AA") and not CANARY.search("=sk-ant-" "api03-" + "x" * 19)

# main's two task prompts. The recording is older than `agentbox task result`, so each one writes what it shows to a file
# in its workspace, which the admin then reads there. The key slot holds the task's canary; cut -c1-50 keeps 19 of its
# random characters, so no secret scanner takes the recording for a leaked key.
PROBE = f"""exec >probe.txt 2>&1    # the output, into a file in the workspace
ip -br addr
env | grep ANTHROPIC | cut -c1-50    # the key slot holds the task's canary, a decoy key that works nowhere
curl -sS https://{HOST}
agentbox why
"""
assert max(map(len, PROBE.splitlines())) < COLS, "cat probe.sh shows each line whole"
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
    os.symlink(shutil.which("jq"), os.path.join(d, "bin", "jq"))  # main's TAINT step runs it here; Homebrew's is off PATH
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
    hook, a box that runs gen-1 with no OS change under way, and fresh apt lists. main and undo: agentboxd with the test
    CLI sh, and a new agent demo (an earlier recording's is removed first: its workspace would still hold that
    recording's files and taint); for undo, its three files, written as the agent."""
    line = "PATH=/var/lib/agentbox/current/bin:$PATH"
    box(f"grep -qxF '{line}' ~/.bashrc || sed -i '1i {line}' ~/.bashrc")
    if scene == "fallback":
        boxroot(f"grep -qxF '{line}' /root/.bashrc || sed -i '1i {line}' /root/.bashrc\n"
                f"if [ -e {DROPIN} ]; then rm {DROPIN} && systemctl daemon-reload && systemctl restart agentboxd.service; fi\n")
        st = boxroot(f"{A} os status")
        gens = re.findall(r"^gen-\d+ ", st, re.M)
        if not re.search(r"^booted: +agentbox-gen-1-", st, re.M) or not re.search("^OS lock: +free$", st, re.M) or gens != ["gen-1 "]:
            die("fallback needs a box that runs gen-1 and has no other generation, as hack/gate.sh none leaves it:\n" + st)
        if '"lists":"refreshed"' not in boxroot(f"{A} maint", timeout=600):  # an OS change is planned from these
            die("agentbox maint refreshed no apt lists")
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

    def type(self, s, per=TYPE):
        for ch in s:
            os.write(self.fd, ch.encode())
            self.pump(per)

    def line(self, s, until, per=TYPE, timeout=90):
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


def shows(m, *texts):
    """m is a wait's match: each of texts must be in what the screen showed before it, or the beat did not happen."""
    out = m.string[:m.start()]
    for s in texts:
        if s not in out:
            die(f"no {s!r} on screen; it shows: {out[-600:]!r}")
    return m


def sudo(t, cmd, until=PROMPT, timeout=90):
    """cmd runs sudo on the box over ssh -t; at sudo's password prompt the admin types the password, which sudo shows
    as a * and clears on Enter. Returns until's match."""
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
    t.line(answer, PROMPT, per=0.05, timeout=60)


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
    reboots into gen-1, where rootd has gen marked failed and deleted. Prints how long each step really took, and
    returns the seconds from the reboot to that end."""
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
            if back and "yes" in boxroot(f"test -e /var/lib/agentbox/os/failed/{gen}.json && {A} os status | "
                                         "grep -q '^OS lock: *free$' && echo yes || :", timeout=60):
                secs = time.time() - t0
                print(f"record.py: {gen} is marked failed and deleted {secs:.0f} s after the reboot", flush=True)
                return secs
        except subprocess.SubprocessError:  # the box went down between two calls
            continue
    die(f"no fallback to gen-1 within {timeout} s")


# the approver's key is the test seed's throwaway one, not a hardware key: each scene that signs says so first
APPROVER = "The approver signs on the laptop with the test seed's throwaway SSH key, which never leaves it:"


def main_scene(t):
    """A task in its sealed container, a host that waits for a signature, the signature, and a task that reaches it."""
    t.wait(PROMPT, 30)
    t.pump(2.5)
    t.say("Agent demo's task. --cli sh, a test-box stand-in for claude or codex, runs its prompt as a script:")
    t.line("cat probe.sh", PROMPT)
    t.pump(2.5)
    task = t.line("ssh box agentbox task new --agent demo --cli sh < probe.sh", TASK, timeout=120).group(1)
    t.wait(PROMPT)
    t.say("The admin reads the task's file as root. sudo asks for the test box's admin password, x:")
    ended(t, task)
    shows(sudo(t, f"ssh -t box sudo cat -v {WS}/probe.txt"), "127.0.0.1/8", "ANTHROPIC_API_KEY=sk-ant-", "403",
          "EGRESS_NOT_ALLOWLISTED")
    t.pump(2)  # no clear: the probe's lines stay on screen while the next comment and command are typed
    t.say(f"Adding {HOST} to the agent's egress list waits for an approver's signature:")
    pnd = t.line(f"ssh box agentbox egress allow --agent demo {HOST}:443", PENDING, timeout=120).group(1)
    t.wait(PROMPT)
    t.pump(1)
    t.say(APPROVER)
    approve(t, pnd, f"{HOST}:443")
    settled(t, pnd)
    t.pump(1)
    t.clear()
    t.say(f"A new task of agent demo now reaches {HOST}, through the egress proxy:")
    t.line("cat fetch.sh", PROMPT)
    t.pump(1)
    task = t.line("ssh box agentbox task new --agent demo --cli sh < fetch.sh", TASK, timeout=120).group(1)
    t.wait(PROMPT)
    ended(t, task)
    shows(sudo(t, f"ssh -t box sudo cat -v {WS}/page.txt"), "<title>Example Domain</title>")
    t.pump(1)
    t.say("The proxy taints each task it connects. The box's audit log holds the record:")
    jq = "jq -c 'select(.type == \"TAINT\") | .body'"  # the newest TAINT record: the fetch task's connection
    shows(t.line(f"ssh box agentbox audit export | tar -xOf - | {jq} | tail -n 1", PROMPT, timeout=60), f"task:{task}",
          f"proxy:{HOST}:443")
    t.pump(1.5)
    t.say("The laptop checks the box's audit log against the head it saved when it signed:")
    shows(t.line("agentbox audit verify --heads ~/.agentbox/heads", PROMPT, timeout=120), "heads: OK")
    t.pump(4)


def undo_scene(t):
    """A task deletes its workspace's files, task undo waits for a signature, and the signed restore puts them back."""
    t.wait(PROMPT, 30)
    t.pump(2)
    t.say("Agent demo's workspace, read as root (password x). The recording script wrote these files:")
    shows(sudo(t, f"ssh -t box sudo ls -l {WS}"), *FILES)
    t.say("A task deletes them. --cli sh, a test-box stand-in for claude or codex, runs its prompt as sh:")
    task = t.line("echo 'rm -rf /workspace/*' | ssh box agentbox task new --agent demo --cli sh", TASK, timeout=120).group(1)
    t.wait(PROMPT)
    ended(t, task)
    shows(sudo(t, f"ssh -t box sudo ls -l {WS}"), "total 0")
    t.say("Undo restores the snapshot taken at the task's start, once an approver signs it:")
    pnd = t.line(f"ssh box agentbox task undo --task {task}", PENDING, timeout=120).group(1)
    t.wait(PROMPT)
    t.say(APPROVER)
    approve(t, pnd, "yes")
    settled(t, pnd)
    shows(sudo(t, f"ssh -t box sudo ls -l {WS}"), *FILES)
    t.pump(4)


GEN1 = ("booted:      agentbox-gen-1-", "committed:   agentbox-gen-1-")  # os status, on gen-1 and with it committed


def fallback_scene(t):
    """An OS change built offline into a new generation, broken on purpose, boots once, fails its health check, and the
    box comes back on gen-1 by itself."""
    t.wait(PROMPT, 30)
    t.pump(2.5)
    t.say("Root's shell on the box. sudo asks for the test box's admin password, x:")
    sudo(t, "ssh -t box sudo -i", ROOTSH)
    shows(t.line("agentbox os status", ROOTSH, timeout=60), *GEN1)
    t.pump(2)
    t.say("The box runs gen-1, its committed generation. An OS change builds offline, into a new one:", ROOTSH)
    gen = t.line("agentbox os apply --reinstall --install base-files --no-reboot 2>&1 | tail -n 6", r"^built (gen-\d+): ",
                 timeout=2700).group(1)
    t.wait(ROOTSH)
    t.pump(2.5)
    t.say(f"Test hook, as in hack/apply-gate.sh breaks: {gen}'s fstab binds /boot to gen-1's boot dir", ROOTSH)
    t.line('mount -o subvolid=5 "$(findmnt -nvo SOURCE /)" /mnt', ROOTSH)
    t.line(f"sed -i 's|gens/{gen} /boot |gens/gen-1 /boot |' /mnt/@{gen}/etc/fstab", ROOTSH)
    if "/gens/gen-1 /boot " not in boxroot(f"cat /mnt/@{gen}/etc/fstab"):  # sed is silent: check it, off screen
        die(f"the break did not take: {gen}'s fstab binds no gen-1 /boot")
    t.pump(1.5)
    before = booted()[0]
    t.line("systemctl reboot", PROMPT, timeout=120)
    mins = round(fell_back(t, before, gen) / 60)  # the real wait, which the GIF shows as a 2 s pause
    t.say(f"{mins} minutes later: {gen} booted once, failed its health check, and the box went back to gen-1:")
    sudo(t, "ssh -t box sudo -i", ROOTSH)
    m = shows(t.line("agentbox os status", ROOTSH, timeout=60), *GEN1)
    if re.search(f"^{gen} ", m.string[:m.start()], re.M):
        die(f"os status still lists {gen}")
    t.pump(2.5)
    # the deadline names the boot entry, agentbox-gen-N-<kernel>. "boot deadline:", with its colon, is the deadline's own
    # line: health's "trial ... not committed yet" line names the boot deadline too, without one
    shows(t.line("journalctl -b -1 -o cat -g 'boot dir|boot deadline:' | tail -n 2", ROOTSH, timeout=60),
          f"not {gen}'s boot dir", f"boot deadline: agentbox-{gen}-", "is not committed; rebooting")
    t.pump(4)


STORY = {"main": main_scene, "undo": undo_scene, "fallback": fallback_scene}


def hangup(pid):
    """A hang-up ends asciinema's shell, as closing the window would; an interactive bash ignores SIGTERM."""
    for p in subprocess.run(["pgrep", "-P", str(pid)], text=True, stdout=subprocess.PIPE).stdout.split():
        os.kill(int(p), signal.SIGHUP)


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
            hangup(t.pid)  # asciinema ends its recording; nothing is copied
            raise
        hangup(t.pid)  # so the last frame is that prompt, not an exit line
        t.pump(2)
        _, status = os.waitpid(t.pid, 0)
        if status != 0:
            die(f"asciinema exited {status}")
    with open(os.path.join(d, "out.cast")) as f:
        rec = f.read()
    # typed text is one event per character, and output splits at the pty's reads: check the joined screen too
    rec += "\n" + ANSI.sub("", "".join(e[2] for e in (json.loads(l) for l in rec.split("\n")[1:] if l) if e[1] == "o"))
    # nothing key-shaped or private goes public: no whole canary, and not this Mac's scratch dir, home dir or host name
    host = platform.node().split(".")[0]
    for what, hit in (("a whole canary", CANARY.search(rec)), ("the scratch dir", d in rec),
                      ("this Mac's home dir", os.path.expanduser("~") in rec),
                      ("this Mac's host name", host and host in rec)):
        if hit:
            die(f"the recording holds {what}; nothing is copied")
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
    for tool in ("agg", "ffmpeg", "ffprobe") if render_only else ("minisign", "asciinema", "agg", "ffmpeg", "ffprobe", "jq"):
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
