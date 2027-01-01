#!/usr/bin/env python3
"""walk.py runs docs/wiki/First-Task.md as it stands there (#1131), and then docs/wiki/Files.md (#1138), for hack/first-task-gate.sh.

  walk.py check   reads the pages only: each command is one that the walk knows, in its order, and says where it runs
  walk.py walk    runs them, on a box that hack/gate.sh installed, with hack/keys-gate/upstream as the model vendor

Each `sh` block of a page is one command. The words before it say where it runs, and the `text` block after it what it
prints. In those, `...` stands for anything, and a line of only `...` for any number of lines; with blanks before it, for
lines that begin with as many. The sections of other pages show only the end of what comes. There a number is an example
too, and so are the first digits of a commit's id. The walk never holds a command of a page itself: it knows only how each
one begins. So it fails when a page has another command, or none.

walk takes from the environment: CTL, the stand-in's control URL with its token; KEY1 and KEY2, two keys; VM, the .vm
directory; PORT, the box's SSH port on this host. It prints PASS and FAIL lines between the output of the commands.
Exit 1 on any FAIL. Test VMs only (password "x").
"""
import contextlib
import copy
import fcntl
import hashlib
import json
import os
import pty
import re
import select
import shutil
import signal
import ssl
import struct
import subprocess
import sys
import termios
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
fails = 0


def say(ok, what, more=""):
    global fails
    fails += not ok
    print(("PASS " if ok else "FAIL ") + what, flush=True)
    if more and not ok:
        print("  | " + more.replace("\n", "\n  | "), flush=True)
    return ok


def stop(what, more=""):
    say(False, what, more)
    sys.exit(1)


# ---- the pages ----


class Command:
    def __init__(self, text, before, section):
        self.text, self.section, self.want, self.samples = text, section, None, False
        at = re.findall(r"\b(On the box|In the VM|On your laptop|On the Mac)\b(?:, in (?:the|that) (?:same )?(checkout|clone|folder)\b)?", before)
        self.box = self.dir = None
        if at:
            self.box, self.dir = at[-1][0] in ("On the box", "In the VM"), at[-1][1] or "checkout"


class Page:
    """A page's commands by section. A section is named as in a link to it."""

    def __init__(self, name):
        self.name, self.sections, self.commands = name, {"": ""}, []
        with open(os.path.join(ROOT, "docs/wiki", name), encoding="utf-8") as f:
            lines = f.read().split("\n")
        section, before, fresh, block = "", "", False, None
        for line in lines:
            fence = re.match(r"( *)```(\w*)$", line)
            if block is not None:  # inside a block
                if not fence:
                    block.append(line[indent:])
                elif lang == "sh":
                    self.commands.append(Command("\n".join(block), before, section))
                    self.commands[-1].samples = name in ("Getting-Started.md", "Git-and-GitHub.md")
                elif lang == "text" and self.commands and self.commands[-1].section == section:
                    self.commands[-1].want = "\n".join(block)
                if fence:
                    block = None
                continue
            if fence:
                indent, lang, block = len(fence[1]), fence[2], []
                continue
            if line.startswith("#"):
                section = re.sub(r"[^a-z0-9 -]", "", line.lstrip("# ").lower()).replace(" ", "-")
                self.sections[section] = ""
            self.sections[section] += line + "\n"
            if not line.strip():
                fresh = True
            elif fresh or re.match(r" *(\d+\.|-|\|) ", line):  # a paragraph or an item of a list begins
                before, fresh = line, False
            else:
                before += " " + line

    def of(self, section):
        return [c for c in self.commands if c.section == section]


# how each command begins, in the order of its page
FIRST = ["printf ", "ssh box", "agentbox budget set keys.day_cap_cents=", "agentbox egress allow --svc keys --entry ", "agentbox secret set --name ",
         "agentbox agent add --name ", "agentbox status", 'echo "', "agentbox task watch --task ", "agentbox task result --task ", "agentbox workspace show ", "agentbox budget show",
         "agentbox task undo --task ", "./bin/agentbox approve ", "agentbox workspace show ", 'echo "', "agentbox pending list"]
FILES = ["tar cf - ", 'echo "', "agentbox workspace show ", "agentbox workspace show ", "ssh box agentbox workspace get ", 'ssh box "agentbox workspace get ']
VM = ["printf ", "sudo sh -c "]  # what the box of a gate needs first
BRING = ["git bundle create ", "git rev-parse ", "./bin/agentbox approve "]
GET = ["ssh box agentbox repo export ", "git fetch ", "git log ", "git merge "]


def check():
    """Checks both pages, and the sections of two others that the first sends its reader to. Returns the first page, the commands of each
    section, and those of Files.md."""
    first, git, start, files = Page("First-Task.md"), Page("Git-and-GitHub.md"), Page("Getting-Started.md"), Page("Files.md")
    say("(Files.md)" in "".join(first.sections.values()), "First-Task.md links to Files.md")
    parts = [("First-Task.md", first.commands, FIRST)]
    for page, section, want in ((start, "step-9-optional-give-an-agent-a-first-task", VM), (git, "bring-in-a-project-you-have", BRING),
                                (git, "get-the-work-into-your-clone", GET)):
        link = page.name + "#" + section
        say("(%s)" % link in "".join(first.sections.values()) and section in page.sections, "First-Task.md links to %s, and it is there" % link)
        parts.append((link, page.of(section), want))
    parts.append(("Files.md", files.commands, FILES))
    for name, got, want in parts:
        odd = [c.text for c, w in zip(got, want) if not c.text.startswith(w)] + [c.text for c in got[len(want):]] + ["nothing that begins with " + w for w in want[len(got):]]
        say(not odd, "%s has the %d commands that the walk knows, in their order" % (name, len(want)), "\n".join(odd))
        nowhere = [c.text for c in got if c.box is None]
        say(not nowhere, "%s says of each command where it runs" % name, "\n".join(nowhere))
    loose = [c.text for c in files.commands if not c.box and c.dir != "folder"]  # tar takes the files of the folder that it runs in, and writes there
    say(not loose, "Files.md says in which folder of the laptop each command runs", "\n".join(loose))
    # an agent does what the tasks ask for, and the stand-in does the same whatever they ask for
    for page, words in ((first, (FILE + ". ", "Clone " + URL + " to " + COPY + ". Add a file NOTES.md ", "to the branch " + BRANCH + ". ")), (files, (REPORT + " ", TEXT + "."))):
        tasks = " ".join(prompt(c) for c in page.commands if c.text.startswith('echo "'))
        other = [w for w in words if w not in tasks]
        say(not other, "%s asks the agent for what the stand-in does" % page.name, "\n".join(other))
    own = first.sections.get("work-on-a-project-of-your-own", "")
    say("`--branch %s`" % BRANCH in own and "`%s` in place of `main`" % BRANCH in own, "First-Task.md fetches the branch that it asks the agent for")
    return [first] + [got for _, got, _ in parts[1:]]


FILE = "/workspace/haiku.txt"
URL, COPY, BRANCH = "http://127.0.0.1:8082/website", "/workspace/website", "agent/claude/notes"
REPORT, TEXT = "/workspace/report.pdf", "/workspace/summary.txt"


def prompt(c):
    return re.match(r'echo "([^"]*)" \|', c.text)[1]


# ---- a command, as a person runs it ----

ID = {}  # the newest id of each kind that a command printed
SEEN = []  # all that the commands printed
NAMES = {"task": "task_01...", "pnd": "pnd_01..."}


def clean(b):
    s = b.decode("utf-8", "replace").replace("\r", "")
    s = re.sub(r"\x1b(\[[0-9;?]*[A-Za-z]|\][^\x07]*\x07)", "", s)
    return re.sub(r"(?m)^\[sudo.*\n", "", s)  # sudo's question, which each box words in its way


def run(argv, cwd, answers, limit):
    """Runs argv on a terminal of its own and types each answer at its prompt. Returns the exit status and what it printed."""
    pid, fd = pty.fork()
    if pid == 0:
        try:
            fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 160, 0, 0))
            os.chdir(cwd)
            os.execvpe(argv[0], argv, ENV)
        finally:
            os._exit(127)
    out, seen, left, end = b"", 0, list(answers), time.monotonic() + limit
    while True:
        if time.monotonic() > end or not select.select([fd], [], [], max(0, end - time.monotonic()))[0]:
            os.killpg(pid, signal.SIGKILL)
            out += b"\n(killed after %d s)\n" % limit
            break
        try:
            b = os.read(fd, 65536)
        except OSError:  # how Linux says that nobody has the terminal open any more
            b = b""
        if not b:
            break
        out += b
        for prompt, answer in left:
            if re.search(prompt + r" ?$", out[seen:].decode("utf-8", "replace")):
                os.write(fd, answer.encode() + b"\n")
                seen = len(out)
                if prompt != MORE:
                    left.remove((prompt, answer))
                break
    status = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    os.close(fd)
    return status, clean(out)


MORE = "-- Enter: the next page.*--"
SUDO = (r"[Pp]assword[^\n]*:", "x")


def matches(want, got, samples=False):
    rx = "(?:.*\n)*?" if samples else ""  # the other pages show only the end of what comes
    for line in want.split("\n"):
        words = re.sub(r"(?:\\ )+", " +", re.escape(line.rstrip())).replace(r"\.\.\.", ".*?")
        if samples:
            words = re.sub(r"\b(?:([0-9a-f]{4})(?=\.\*\?)|\d+\b)", lambda m: "[0-9a-f]{4}" if m[1] else r"\d+", words)
        rx += "(?:%s.*\n)*?" % line[:-3] if line.strip() == "..." else words + " *\n"
    return re.fullmatch(rx, got.rstrip() + "\n") is not None


def do(c, *answers, text=None, status=0, again=None, limit=900, want=True, quiet=False):
    """Runs command c of a page, or text, what the page makes of it, with the ids of this run. While the output has again, which
    the page says is the time to run it again, it does, for limit seconds. Returns what it printed."""
    text = text or c.text
    for kind, name in NAMES.items():
        text = text.replace(name, ID.get(kind, name))
    if re.search(r"<[a-z-]+>|01\.\.\.", text):
        stop("nothing has printed yet what the page puts into: " + text)
    t0 = time.monotonic()
    while True:
        argv = ["ssh", "-q", "-tt", "box", text] if c.box else ["sh", "-c", text]
        rc, got = run(argv, WHERE[c.dir], [*answers, SUDO, (MORE, "")], 300)
        if not again or not re.search(again, got) or time.monotonic() - t0 > limit:
            break
        time.sleep(5)
    print("$ %s\n%s(exit %d)" % (text, got, rc), flush=True)
    SEEN.append(got)
    for kind in NAMES:
        ids = re.findall(kind + r"_[0-9A-HJKMNP-TV-Z]{26}", got)
        ID.update({kind: ids[-1]} if ids else {})
    ok = (status is None or rc == status) and (not want or c.want is None or matches(c.want, got, c.samples))
    if not quiet or not ok:
        say(ok, "%s, after %d s: %s" % ("the page's command prints what the page says" if want and c.want else "the page's command works", time.monotonic() - t0,
            text.split("\n")[0]), "exit %d, and the page says:\n%s" % (rc, c.want))
    return got


def root(script):
    p = subprocess.run(["hack/vm.sh", "ssh", 'sudo -S -p "" sh -s'], cwd=ROOT, input="x\n" + script, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
    print("# %s\n%s(exit %d)" % (script.strip(), p.stdout, p.returncode), flush=True)
    return p.returncode, p.stdout


def vendor(path, data):
    """What the stand-in does from now on: the keys that it takes, or the parts that it plays."""
    tls = ssl.create_default_context(cafile=os.environ["VM"] + "/first-task/ca.pem")
    tls.check_hostname = False  # the certificate is for the vendors' names
    urllib.request.urlopen(urllib.request.Request(os.environ["CTL"] + path, data=data.encode(), method="POST"), context=tls, timeout=30).read()


# ---- the walk ----

HAIKU = "Quiet fans at dusk\nA cursor blinks, then it rests\nSnow on silent keys\n"
NOTES = "Run make to build it.\n"
RUN = "sleep 6; printf '%s' > %s && cat %s" % (HAIKU.replace("\n", "\\n"), FILE, FILE)  # so long that the walk gets to watch it


def walk():
    global ENV, WHERE
    first, start, bring, get, files = check()
    if fails:
        sys.exit(1)
    (name_vm, real_image), (send, tip, sign), (fetch_file, fetch, read, _), (put, about, listing, show, get_file, get_blank) = start, bring, get, files
    vm, key = os.environ["VM"], os.environ["KEY1"]
    lap = vm + "/first-task/laptop"  # the laptop: its home, and a clone of a project
    shutil.rmtree(lap, ignore_errors=True)
    for d in (lap + "/home/.ssh", lap + "/bin", lap + "/website", lap + "/files"):
        os.makedirs(d, mode=0o700)
    config = lap + "/home/.ssh/config"
    with contextlib.suppress(FileNotFoundError):
        os.remove(vm + "/known_hosts")  # an earlier walk on this VM left it: the first login must ask
    with open(lap + "/bin/ssh", "w", encoding="utf-8") as f:  # ssh asks the user list for the home, not $HOME
        f.write('#!/bin/sh\nexec /usr/bin/ssh -F "$HOME/.ssh/config" "$@"\n')
    os.chmod(lap + "/bin/ssh", 0o755)
    ENV = {"PATH": lap + "/bin:" + os.environ["PATH"], "HOME": lap + "/home", "TERM": "xterm-256color", "LANG": "C.UTF-8", "GIT_PAGER": "cat"}
    WHERE = {"checkout": ROOT, "clone": lap + "/website", "folder": lap + "/files"}

    page = iter(first.commands)
    # step 1. This box is the VM of Getting Started, so it gets its name as that page says. First, what this page's command writes
    c = next(page)
    do(c, text=c.text.replace("<box-ip>", "192.0.2.7"), quiet=True)
    got = run(["ssh", "-G", "box"], ROOT, [], 30)[1].split("\n")
    say("hostname 192.0.2.7" in got and "user boxadmin" in got, "after the page's first command, ssh knows the box by the name box")
    os.remove(config)
    do(name_vm, text=name_vm.text.replace("Port 2222", "Port " + os.environ["PORT"]))
    shown = root("cat /run/issue.d/agentbox.issue")[1]
    c = next(page)
    got = do(c, (r"\(yes/no/\[fingerprint\]\)\?", "yes"), (r"\$", "exit"))
    keys = re.findall(r"SHA256:[A-Za-z0-9+/]{43}", got)
    say(len(keys) == 1 and keys[0] in shown, "the key that ssh shows at the first login is the one on the box's screen", got)
    do(real_image)

    limit_, allow, store, agent, status, task, watch, answer, cat, spent, undo, approve, gone, project, pending = page
    typed = (r"\(not shown\):", key)
    vendor("/play", json.dumps([
        {"Prompt": prompt(task), "Run": RUN, "Say": "Here is the haiku:\n\n" + HAIKU},
        {"Prompt": prompt(project), "Run": PROJECT, "Say": "I pushed NOTES.md and asked to merge it into main."},
        {"Prompt": prompt(about), "Run": SUMMARY, "Say": "The five sentences are in summary.txt."}]))
    # steps 2 to 4, then step 6 too early
    do(limit_)
    do(allow)
    do(store, typed)
    do(agent)
    got = do(task, status=1, want=False, quiet=True)
    say("this box has not built its first task image yet" in got and status.text in got, "a task before the image is built is refused, and the refusal names " + status.text, got)
    # steps 5 to 8
    says = first.sections[status.section]
    say("`building`" in says and "`agents` has your agent's name" in says, "the page says to run %s again until the image is ready and the agent has it" % status.text)
    do(status, limit=5400, again=r'(?m)^image\n(?:  .*\n)*?  (?:state: (?:building|checking)|agents: (?!.*"claude").*\n(?:  .*\n)*?  state: ready)\n')

    def asks(c=task):
        do(c, quiet=c is task)
        return do(watch, want=False, quiet=True)
    do(task)
    wait = "no result (working)"
    got = do(answer, status=1, want=False, quiet=True)
    say(wait in got and "`%s`" % wait in first.sections[answer.section], "%s prints %s while the agent works, and the page says what that means" % (answer.text, wait), got)
    got = do(watch)
    live, _, end = got.partition("\n\ntask_")
    say("\n$ %s\n  %s" % (RUN, HAIKU.split("\n")[0]) in live and HAIKU in end, "before the answer it showed the agent's command, and what that printed", got)
    got = do(answer)
    say(got == "task_" + end and re.search(r", cost \$\d+\.\d\d$", got.split("\n")[0]), "the answer is the same once more, and it says what the task cost", got)
    got = do(cat)
    say(got == HAIKU, "the task wrote the file, by a tool call of Claude Code", got)
    do(spent)
    do(undo)
    do(approve, (r"Type [^\n]*:", "yes"), text=approve.text.replace("~/.ssh/id_ed25519", ".vm/id_vm"))
    for _ in range(30):
        if run(["ssh", "-q", "-tt", "box", gone.text], ROOT, [SUDO], 60)[0]:
            break
        time.sleep(1)
    do(gone, status=1)

    # the first mistakes: each answer names the page's command that helps, and with it the same task passes
    def passes(after):
        got = asks()
        say(HAIKU in got, "after %s the same task passes" % after, got)

    def refuses(words, command, when):
        got = asks()
        say(words in got and command in got, "%s, a task's answer says %r and names %s" % (when, words, command), got)
    few = "agentbox budget set keys.day_cap_cents=3"
    do(limit_, text=few, want=False, quiet=True)
    refuses("has less left than this request may cost", spent.text, "with a limit of 3 cents a day")
    do(limit_, want=False)
    passes("the page's limit")
    do(allow, text=allow.text.replace(" allow ", " remove "), want=False, quiet=True)
    got = do(store, typed, want=False, quiet=True)
    say(allow.text in got, "storing a key while the vendor isn't allowed names %s" % allow.text, got)
    refuses("This box may not reach the LLM vendor yet", allow.text, "with the vendor not allowed")
    do(allow)
    passes("the page's egress allow")
    root("rm /var/lib/agentbox/control/credstore.encrypted/keys/%s && systemctl restart agentbox-rootd && systemctl restart agentbox-keys" % store.text.split()[-1])
    no_key = "This box has no API key that the LLM vendor accepts"
    refuses(no_key, store.text, "with no key stored")
    vendor("/keys?vendor=anthropic", os.environ["KEY2"])
    do(store, typed)
    refuses(no_key, store.text, "with a key that the vendor refuses")
    do(store, (typed[0], os.environ["KEY2"]))
    passes("storing a key that the vendor takes")
    rows = re.findall(r"(?m)^\| `([^`]+)` \|", first.sections["if-it-doesnt-work"])
    missing = [r for r in rows if r not in "".join(SEEN)]
    say(rows and not missing, "the box said each of the %d texts of the page's table" % len(rows), "\n".join(missing))

    # a project of one's own
    with open(lap + "/home/.gitconfig", "w", encoding="utf-8") as f:
        f.write("[user]\n\tname = A Person\n\temail = person@example.invalid\n[init]\n\tdefaultBranch = main\n")
    run(["sh", "-c", "git init -q && echo 'all: ; cc -o website website.c' > Makefile && git add . && git commit -qm 'The project'"], WHERE["clone"], [], 60)
    do(send)
    commit = do(tip).strip()
    signs = sign.text.replace("~/.ssh/id_ed25519", ".vm/id_vm")
    do(sign, (r"Paste [^\n]*:", commit), text=signs)
    ended("the project's import")
    asks(project)
    for c in (copy.copy(fetch_file), copy.copy(fetch)):  # as the page and the section both say: --branch in step 1, the branch in place of main in step 2
        c.text = c.text.replace(" > ", " --branch %s > " % BRANCH).replace(" main:", " %s:" % BRANCH)
        c.want = c.want and c.want.replace("main", BRANCH)
        do(c)
    got = do(read)
    new = re.findall(r"(?m)^commit ([0-9a-f]{40})", got)
    if not say(len(new) == 1 and "+" + NOTES in got, "git log shows the agent's commit before anyone signs for it", got):
        sys.exit(1)  # there is nothing to sign
    say("\nAuthor: agentbox agent claude <claude@localhost>\n" in got, "the commit is by the agent, though nothing in its clone names an author", got)
    new = new[0]
    do(pending)
    do(approve, (r"Type [^\n]*:", new[:8]), text=signs)
    ended("the merge")
    for c in get:
        do(c)
    got = run(["sh", "-c", "git rev-parse HEAD && cat NOTES.md"], WHERE["clone"], [], 60)[1]
    say(got == new + "\n" + NOTES, "the clone has the agent's commit", got)

    # Files.md. It comes last: its first file taints the workspace, and the page shows what the box says of a clean one
    def file(name, b=None):
        """Writes a file in the laptop's folder, or reads it."""
        with open(os.path.join(WHERE["folder"], name), "rb" if b is None else "wb") as f:
            return f.read() if b is None else f.write(b)
    report = b"%PDF-1.7\n" + os.urandom(300_000)
    file("report.pdf", report)
    do(put)
    clean_ones = len(SEEN)
    asks(about)
    say('"tainted":true' in "".join(SEEN[clean_ones:]) and '"tainted":true' not in "".join(SEEN[:clean_ones]), "the task that reads the file is the first tainted one")
    do(listing)
    got = do(show)
    say(hashlib.sha256(report).hexdigest() in got, "the task read the file that came, and wrote another", got)
    do(get_file)
    say(file("summary.txt").decode() == got, "the file that came back says what the box showed")
    # what the page says of a name that is taken, of a link, and of a name with a blank
    got = do(put, status=1, want=False, quiet=True)
    say("/workspace/report.pdf is there already" in got and "--replace" in got, "the same file once more is refused, and the refusal names --replace", got)
    do(put, text=put.text + " --replace", want=False)
    os.symlink("report.pdf", WHERE["folder"] + "/link.pdf")
    link = put.text.replace("report.pdf", "link.pdf")
    got = do(put, text=link, status=1, want=False, quiet=True)
    say("is a link" in got and "tar chf -" in got, "a link is refused, and the refusal names tar chf -", got)
    do(put, text=link.replace("tar cf -", "tar chf -"), want=False)
    blank = re.search("'(.+)'", get_blank.text)[1]
    file(blank, report)
    got = do(put, text=put.text.replace("report.pdf", "'%s'" % blank), want=False)
    say("tainted" not in got, "the box says only once that the workspace is tainted", got)
    os.remove(WHERE["folder"] + "/" + blank)
    do(get_blank)
    say(file(blank) == report, "the file with a blank in its name came back the same")


SUMMARY = f"""echo "One. Two. Three. Four. Its SHA-256 is $(sha256sum < {REPORT} | cut -c1-64)." > {TEXT}"""
PROJECT = rf"""git clone -q {URL} {COPY} && cd {COPY} && echo 'Run make to build it.' > NOTES.md && git add NOTES.md &&
git commit -qm 'Notes for a newcomer' && git push -q origin HEAD:refs/heads/{BRANCH} &&
agentbox gate call --socket /run/agentbox/gate/gate.sock "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"repo.merge\",\"params\":{{\"p\":\"website\",\"srcOid\":\"$(git rev-parse HEAD)\",\"dstOid\":\"$(git rev-parse origin/main)\"}}}}"
"""


def ended(what):
    """Waits until the box has run the operation that was signed last."""
    for _ in range(60):
        got = run(["ssh", "-q", "-tt", "box", "agentbox pending get --id " + ID["pnd"]], ROOT, [], 60)[1]
        if "executed" in got:
            break
        time.sleep(1)
    say("executed" in got, "the box ran %s once it was signed" % what, got)


if __name__ == "__main__":
    if sys.argv[1:] not in (["check"], ["walk"]):
        sys.exit(__doc__)
    (check if sys.argv[1] == "check" else walk)()
    sys.exit(fails > 0)
