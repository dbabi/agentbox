"""The in-task probe of hack/v53-gate.sh: what a task sends, from where a task sends it. checks.sh runs it as the
agent's uid with the task's sockets, witness and home at their in-task paths (intask), so every byte it prints is one
the task got. Test VMs only.

  probe.py rpc LINE...           each JSON-RPC line on its own connection to the gate socket: "<ms> <reply>" a line;
                                 a LINE of @FILE is that file's one line
  probe.py rpcus LINE...         the same, with the ms to 3 decimals
  probe.py line SOCK LINE...     the same on the unix socket SOCK: root's lines to rootd (no task's)
  probe.py mcp NAME ARGS...      one tools/call each through the real agentbox mcp (MCP 2026-07-28): its reply lines. In
                                 ARGS @NAME:KEY is the last value of KEY in the reply that NAME got before
  probe.py mcp+log NAME ARGS...  the same, then each line of the task's own denials log, after "log "
  probe.py fetch PROJECT...      git's first request of a fetch of each project on the git socket:
                                 "<ms> <status>/<denial code> <reply>", the reply with its head, its newlines as \\n
  probe.py connect HOST:PORT...  a CONNECT for each on the egress socket: "<ms> <reply>", the same way
  probe.py misses OUT N REMOTE ID PROJECT AGENT FACT TASK
                                 C-G7's latency probes, N of each op, the five ops at once: repo.push{remote},
                                 ask.status{id}, a git fetch, memory.forget{factId} and bus.task.get{taskId}, each naming
                                 B's live item (b, the REMOTE, ID, PROJECT, FACT or TASK given) or a missing one (miss),
                                 chosen at random for each probe. Each op's probes start 1.1 s apart, as one task's
                                 ask.status calls start 1 s apart, from a random point of that pace; to OUT, one line a
                                 probe: "<op> <b|miss> <ms> <code> <send time, us since epoch>"
  probe.py appmisses OUT N APP SNAPSHOT
                                 the same for app.status{app}, app.restart{app} and workspace.restore{id}
"""
import json
import os
import random
import re
import socket
import subprocess
import sys
import threading
import time

GATE, GIT, EGRESS = "/run/agentbox/gate/gate.sock", "/run/agentbox/git/git.sock", "/run/agentbox/egress/proxy.sock"
AGENTBOX = "/var/lib/agentbox/current/bin/agentbox"
LOG = "/home/agent/.agentbox/denials.jsonl"  # the in-task log agentbox mcp writes, which agentbox why reads


def talk(path, data, until_close=False):
    """data on a new connection to the unix socket at path: the ms to the reply, and the reply (one line, or all of it)."""
    c = socket.socket(socket.AF_UNIX)
    c.settimeout(60)
    c.connect(path)
    t = time.monotonic()
    c.sendall(data)
    b = b""
    while until_close or not b.endswith(b"\n"):
        try:
            d = c.recv(65536)
        except OSError:
            break
        if not d:
            break
        b += d
    ms = (time.monotonic() - t) * 1000
    c.close()
    return ms, b


def rpc(method, params):
    line = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, separators=(",", ":"))
    return talk(GATE, line.encode() + b"\n")


def code(reply):
    """A gate reply's denial code, or ok."""
    try:
        r = json.loads(reply)
    except ValueError:
        return "unreadable"
    return r["error"]["message"] if "error" in r else "ok"


def http_code(reply):
    """An HTTP reply's status and its Agentbox-Denial header's code."""
    head = reply.split(b"\r\n\r\n", 1)[0].decode("ascii", "replace").split("\r\n")
    status = head[0].split(" ")[1] if head and len(head[0].split(" ")) > 1 else "?"
    den = [h.split("code=", 1)[1].split(" ")[0] for h in head if h.lower().startswith("agentbox-denial:") and "code=" in h]
    return status + "/" + (den[0] if den else "-")


def one_line(reply):
    """An HTTP reply, its head and its body, on one line, each newline as \\n."""
    return reply.decode("utf-8", "replace").strip().replace("\r\n", "\\n").replace("\n", "\\n")


def fetch(project):
    req = "GET /%s/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: 127.0.0.1:8082\r\nConnection: close\r\n\r\n" % project
    return talk(GIT, req.encode(), until_close=True)


def probes(out, n, sends):
    """n paced probes of each op in sends, the ops at once: op to the function that sends a probe of a kind."""
    lines, mu = [], threading.Lock()

    def note(op, kind, ms, c, at):
        with mu:
            lines.append("%s %s %.3f %s %d" % (op, kind, ms, c, at * 1e6))

    def paced(op, send):
        # one probe each 1.1 s, as one task's ask.status calls start 1 s apart (§5.3): the others at the same pace. Each
        # names B's item or a missing one at random, on its own, so no op's kind follows another's.
        rnd = random.Random()
        time.sleep(rnd.uniform(0, 1.1))  # from a random point of the pace, so 50 tasks' probes don't come in step
        for i in range(n):
            t = time.monotonic()
            kind = rnd.choice(("b", "miss"))
            at = time.time()
            ms, c = send(kind)
            note(op, kind, ms, c, at)
            time.sleep(max(0.0, 1.1 - (time.monotonic() - t)))

    ts = [threading.Thread(target=paced, args=a) for a in sends.items()]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    with open(out, "w") as f:
        f.write("\n".join(lines) + "\n")


def one(op, arg, b, miss):
    """The probe of op whose one argument names B's item b or the missing one."""
    def probe(kind):
        ms, rep = rpc(op, {arg: b if kind == "b" else miss})
        return ms, code(rep)
    return probe


def misses(out, n, remote, pid, project, agent, fact, task):
    def push(kind):
        ms, rep = rpc("repo.push", {"remote": remote if kind == "b" else "nosuch-remote", "ref": "refs/heads/agent/%s/x" % agent, "oid": "a" * 40})
        return ms, code(rep)

    def git(kind):
        ms, rep = fetch(project if kind == "b" else "nosuch-project")
        return ms, http_code(rep)

    probes(out, n, {"repo.push": push, "ask.status": one("ask.status", "id", pid, "pnd_01JF0000000000000000000000"), "fetch": git,
                    "memory.forget": one("memory.forget", "factId", fact, "fact_01JF0000000000000000000000"),
                    "bus.task.get": one("bus.task.get", "taskId", task, "task_01JF0000000000000000000000")})


def appmisses(out, n, app, snap):
    probes(out, n, {"app.status": one("app.status", "app", app, "nosuchapps"), "app.restart": one("app.restart", "app", app, "nosuchapps"),
                    "workspace.restore": one("workspace.restore", "id", snap, "snap_01JF0000000000000000000000")})


def main(a):
    if a[1] in ("rpc", "rpcus", "line"):
        sock, lines = (a[2], a[3:]) if a[1] == "line" else (GATE, a[2:])
        for l in lines:
            if l.startswith("@"):
                l = open(l[1:], encoding="utf-8").read().rstrip("\n")
            ms, rep = talk(sock, l.encode() + b"\n")
            print("%s %s" % ("%.3f" % ms if a[1] == "rpcus" else int(ms), rep.decode("utf-8", "replace").strip()), flush=True)
    elif a[1] in ("mcp", "mcp+log"):
        p = subprocess.Popen([AGENTBOX, "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        meta = {"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {}}
        got = {}  # each op's last reply line
        def last(m):
            return re.findall('"%s":"([^"]*)"' % m[2], json.loads(got[m[1]])["result"]["content"][0]["text"])[-1]
        for i in range(2, len(a), 2):
            args = re.sub(r"@([a-z._]+):(\w+)", last, a[i + 1])
            req = {"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"_meta": meta, "name": a[i], "arguments": json.loads(args)}}
            p.stdin.write((json.dumps(req) + "\n").encode())
            p.stdin.flush()
            got[a[i]] = p.stdout.readline().decode().strip()
            print(got[a[i]], flush=True)
        p.stdin.close()
        p.wait()
        if a[1] == "mcp+log" and os.path.exists(LOG):
            for l in open(LOG, encoding="utf-8", errors="replace"):
                print("log " + l.rstrip("\n"), flush=True)
    elif a[1] == "fetch":
        for pr in a[2:]:
            ms, rep = fetch(pr)
            print("%d %s %s" % (ms, http_code(rep), one_line(rep)), flush=True)
    elif a[1] == "connect":
        for hp in a[2:]:
            req = "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n" % (hp, hp)
            ms, rep = talk(EGRESS, req.encode(), until_close=True)
            print("%d %s" % (ms, one_line(rep)), flush=True)
    elif a[1] == "misses":
        misses(a[2], int(a[3]), *a[4:10])
    elif a[1] == "appmisses":
        appmisses(a[2], int(a[3]), a[4], a[5])
    else:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
