# The scripts that pnpm puts into a .bin/, for TestPnpmScripts: of each release that began to write them in another way.
#
#   python3 -I pnpm-scripts.py OUT NPM
#
# NPM is the command that runs npm. The script gets each release of pnpm from 9.0.0 on, and lets it install a project with a few made-up packages. They
# come from a registry that it runs itself, on 127.0.0.1, but for w, which is in the project. OUT gets the first part of the scripts (heads), the second
# part of eight of them (ends), and for each of these releases which ones it has. The project is at /workspace there. The script also prints the table
# heads for ../scripts.go. It leaves out releases with a "-" in their version, so 13.0.0-alpha.1 there was added by hand.
#
# It needs the network, and it runs 14 installs at once.
import base64, concurrent.futures, gzip, hashlib, http.server, io, json, os, re, shlex, subprocess, sys, tarfile, tempfile, threading, urllib.request

NODE = "#!/usr/bin/env node\n"
PACKAGES = {  # the command of each, its file, what that begins with, and what the package needs
    "cnode": ("cnode", "cli.js", NODE, []),
    "carg": ("carg", "a.js", "#!/usr/bin/env -S node --no-warnings\n", []),
    "csh": ("csh", "bin/run.sh", "#!/bin/sh\n", []),
    "cnat": ("cnat", "bin/native", "\x7fELF\2\1\1" + "\0" * 200, []),
    "@s/c": ("c", "./cli.js", NODE, []),
    "kid": ("kid", "lib/kid.js", NODE, []),
    "par": (None, "i.js", "", ["kid", "@s/c"]),
}
KEEP = ["node_modules/.bin/" + name for name in ("cnode", "carg", "csh", "cnat", "w")]
KEEP += ["node_modules/.pnpm/node_modules/.bin/kid", "node_modules/.pnpm/par@1.0.0/node_modules/par/node_modules/.bin/c", "packages/w/node_modules/.bin/csh"]
START = 'if [ -z "$NODE_PATH" ]; then'  # of the second part


class Registry(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        path = self.path.replace("%2f", "/").replace("%2F", "/").strip("/")
        name, _, file = path.partition("/-/")
        b = b""
        if name in PACKAGES:
            command, main, text, needs = PACKAGES[name]
            manifest = {"name": name, "version": "1.0.0", "bin": {command: main} if command else {}, "dependencies": dict.fromkeys(needs, "1.0.0")}
            tar = io.BytesIO()
            with tarfile.open(fileobj=tar, mode="w") as t:
                for at, content in {"package.json": json.dumps(manifest), main: text}.items():
                    info = tarfile.TarInfo("package/" + os.path.normpath(at))
                    info.size, info.mode = len(content), 0o755
                    t.addfile(info, io.BytesIO(content.encode()))
            b = gzip.compress(tar.getvalue(), mtime=0)
            if not file:
                address = f"http://{self.headers['Host']}/{name}/-/x-1.0.0.tgz"
                dist = {"tarball": address, "integrity": "sha512-" + base64.b64encode(hashlib.sha512(b).digest()).decode()}
                time = dict.fromkeys(("created", "modified", "1.0.0"), "2020-01-01T00:00:00.000Z")
                b = json.dumps({"name": name, "dist-tags": {"latest": "1.0.0"}, "versions": {"1.0.0": manifest | {"dist": dist}}, "time": time}).encode()
        self.send_response(200 if b else 404)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


def order(version):
    return [int(n) for n in re.findall(r"\d+", version)]


def moved(text, project):  # as it is if the project is at /workspace
    above = os.path.dirname(project)
    while above != "/":  # before pnpm 10.10.0, a command of the project's own code names these too
        text, above = text.replace(above + "/node_modules:", ""), os.path.dirname(above)
    return text.replace(project, "/workspace")


def scripts(version, npm, port):
    with tempfile.TemporaryDirectory() as root:
        tool, project = root + "/tool", root + "/project"
        os.mkdir(tool), os.makedirs(project + "/packages/w")
        env = os.environ | {"HOME": root, "CI": "1"} | {f"XDG_{x}_HOME": root + "/" + x for x in ("CACHE", "DATA", "STATE", "CONFIG")}
        run = lambda command, cwd: subprocess.run(command, cwd=cwd, env=env, check=True, stdout=subprocess.DEVNULL, timeout=300)
        with open(tool + "/package.json", "w") as f:
            f.write('{"private": true}')
        run([*npm, "install", "--no-audit", "--no-fund", "--ignore-scripts", "pnpm@" + version], tool)
        with open(project + "/package.json", "w") as f:
            json.dump({"name": "app", "private": True, "dependencies": dict.fromkeys(("cnode", "carg", "csh", "cnat", "par"), "1.0.0") | {"w": "workspace:*"}}, f)
        with open(project + "/pnpm-workspace.yaml", "w") as f:
            f.write("packages:\n  - packages/*\n")
        with open(project + "/packages/w/package.json", "w") as f:
            json.dump({"name": "w", "version": "1.0.0", "bin": "cli.js", "dependencies": {"csh": "1.0.0"}}, f)
        with open(project + "/packages/w/cli.js", "w") as f:
            f.write(NODE)
        with open(project + "/.npmrc", "w") as f:
            f.write(f"registry=http://127.0.0.1:{port}/\nstore-dir={root}/store\n")
        # from 12 on pnpm is a program for each system, and before that a script for node
        found = [tool + "/node_modules/" + p for p in ("@pnpm/exe.linux-x64/pnpm", "pnpm/bin/pnpm.cjs", "pnpm/bin/pnpm.mjs")]
        pnpm = next(p for p in found if os.path.exists(p))
        run(([] if pnpm.endswith("/pnpm") else ["node"]) + [pnpm, "install", "--ignore-scripts"], project)
        return {at: moved(open(f"{project}/{at}").read(), project) for at in KEEP}


out, npm = sys.argv[1], shlex.split(sys.argv[2])
server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Registry)
threading.Thread(target=server.serve_forever, daemon=True).start()
with urllib.request.urlopen("https://registry.npmjs.org/pnpm") as answer:
    versions = [v for v in json.load(answer)["versions"] if "-" not in v and order(v)[0] >= 9]
versions.sort(key=order)
with concurrent.futures.ThreadPoolExecutor(14) as pool:
    all = list(pool.map(lambda v: scripts(v, npm, server.server_port), versions))
heads, ends, releases, table = {}, {}, {}, {}
for version, found in zip(versions, all):
    parts = {at: text.partition(START) for at, text in found.items()}
    (head,) = {p[0] for p in parts.values()}
    end = json.dumps({at: p[1] + p[2] for at, p in parts.items()})
    has = [heads.setdefault(head, version), ends.setdefault(end, version)]
    if has not in releases.values():
        releases[version] = has
    table.setdefault(head, {}).setdefault(order(version)[0], version)
with open(out, "w") as f:
    json.dump({"heads": {v: h for h, v in heads.items()}, "ends": {v: json.loads(e) for e, v in ends.items()}, "releases": releases}, f, indent=1)
    f.write("\n")
for head, first in table.items():
    print(f'\t"{hashlib.sha256(head.encode()).hexdigest()}": true, // {", ".join(first.values())}')
