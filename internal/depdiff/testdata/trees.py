# The trees that yarn, pnpm and bun make for TestRealTrees, in each of their layouts: five installs, one after the other.
#
#   python3 -I trees.py DIR YARN PNPM BUN
#
# YARN, PNPM and BUN are the paths of the three programs. DIR gets a file for each layout. It has the first tree, and for each later one what is
# different there, with null for what is gone. A link is ["link", where it leads], and a file that can run is ["run", its text]. It needs the network.
# The files here are from yarn 1.22.22, pnpm 12.31.0 and bun 1.5.0.
#
# So that they stay small, a tree has only a part of each package: the package.json with the fields that count and a hash of the whole, the files of
# the commands, and the first other file. The text of a file is the start of its hash. The lockfiles are as the tool wrote them. A command script of
# pnpm's has the start of a hash in the place of its first part, which pnpm-scripts.json has, and /workspace as the directory of the project.
import hashlib, json, os, subprocess, sys, tempfile

STEPS = [  # what each install changes in the package.json
    {"@types/ms": "0.7.34", "is-odd": "1.0.0", "kind-of": "3.2.2", "loose-envify": "1.3.1", "react": "18.2.0", "use-sync-external-store": "1.2.0"},
    {"is-odd": "2.0.0"},
    {"isobject": "3.0.1", "loose-envify": "1.4.0"},
    {"js-tokens": "^3.0.0", "react": "18.3.1"},
    {"is-even": "1.0.0", "is-number": "3.0.0", "isobject": None},
]


def layouts(yarn, pnpm, bun):
    return {
        "yarn": [yarn, "install", "--no-progress"],
        "pnpm": [pnpm, "install", "--no-frozen-lockfile"],
        "pnpm-hoisted": [pnpm, "install", "--no-frozen-lockfile", "--config.node-linker=hoisted"],
        "bun": [bun, "install", "--linker", "hoisted"],
        "bun-isolated": [bun, "install", "--linker", "isolated"],
    }


def short(b):
    return hashlib.sha256(b).hexdigest()[:12]


def script(text, root):  # one of pnpm's in a .bin/
    head, start, rest = text.partition('if [ -z "$NODE_PATH" ]')
    return f"#!/bin/sh\n# {short(head.encode())}\n{start}{rest}".replace(root, "/workspace")


def tree(root):
    found, packages = {}, {}
    for at, dirs, names in os.walk(root):
        for name in names + [d for d in dirs if os.path.islink(os.path.join(at, d))]:
            path = os.path.join(at, name)
            rel = os.path.relpath(path, root)
            if os.path.islink(path):
                found[rel] = ["link", os.readlink(path)]
                continue
            with open(path, "rb") as f:
                b = f.read()
            node = (lambda text: ["run", text]) if os.stat(path).st_mode & 0o100 else str
            above, _, inside = rel.rpartition("node_modules/")
            parts = inside.split("/")
            n = 2 if inside.startswith("@") else 1  # how many of them are the package's name
            if above == "" and "node_modules" not in rel:  # the project's own
                found[rel] = b.decode()
            elif parts[0] == ".bin":
                found[rel] = node(script(b.decode(), root))
            elif len(parts) == n:  # a list of the tool's own
                found[rel] = short(b)
            else:
                packages.setdefault(above + "node_modules/" + "/".join(parts[:n]), {})["/".join(parts[n:])] = b, node
    for at, files in packages.items():
        whole = json.loads(files["package.json"][0]) if "package.json" in files else {}
        commands = whole.get("bin", {})
        keep = {os.path.normpath(f) for f in ([commands] if isinstance(commands, str) else commands.values())}
        keep |= set(sorted(files.keys() - keep - {"package.json"})[:1])
        for name in keep:
            b, node = files[name]
            found[f"{at}/{name}"] = node(short(b))
        if whole:
            part = {k: whole[k] for k in ("name", "version", "bin") if k in whole}
            found[f"{at}/package.json"] = json.dumps(part | {"hash": short(files["package.json"][0])})
    return found


out, *tools = sys.argv[1:]
for name, command in layouts(*tools).items():
    with tempfile.TemporaryDirectory() as root:
        steps, before, needs = [], {}, {}
        for step in STEPS:
            needs = {k: v for k, v in sorted((needs | step).items()) if v}
            with open(os.path.join(root, "package.json"), "w") as f:
                json.dump({"name": "app", "private": True, "dependencies": needs}, f, indent=2)
            subprocess.run(command, cwd=root, check=True, stdout=subprocess.DEVNULL, env=os.environ | {"CI": "1"})
            now = tree(root)
            steps.append({k: now.get(k) for k in now.keys() | before.keys() if now.get(k) != before.get(k)})
            before = now
    with open(os.path.join(out, name + ".json"), "w") as f:
        json.dump(steps, f, indent=1, sort_keys=True)
        f.write("\n")
