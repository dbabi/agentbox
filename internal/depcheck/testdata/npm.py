# The packages of the npm lockfile on standard input as Python's json reads it, one a line: name|version|hash|folder,
# without the empty fields at the end. Then the requests that are neither a version nor a range, each once.
# TestRealLockfiles compares them with NPMLock's pins.
import json, sys

lock = json.load(sys.stdin.buffer)
packages = lock.get("packages", {})
requests = set()


def show(name, version, source, integrity, folder):
    if source == f"https://registry.npmjs.org/{name}/-/{name.split('/')[-1]}-{version}.tgz":
        source = ""
    if source.startswith("git"):
        integrity = ""  # npm doesn't check it
    if source:
        version = f"{version} => {source}".strip()
    print("|".join([name, version, integrity, folder]).rstrip("|"))


def ask(entry, *lists):
    for one in lists:
        for name, request in entry.get(one, {}).items():
            if "/" in request:
                requests.add(f"{name}|=> {request}")


def walk(at, dependencies):
    for name, d in dependencies.items():
        ask(d, "requires")
        folder = at + "node_modules/" + name + "/"
        below = folder
        if folder[:-1] in packages:
            p = packages[folder[:-1]]
            if p.get("link"):
                below = p["resolved"] + "/"
        else:
            version, source = d["version"], d.get("resolved", "bundled" if d.get("bundled") else "")
            if version.startswith("npm:"):
                name, version = version[4:].rsplit("@", 1)
            elif ":" in version:
                version, source = "", version
                if source.startswith("file:") and not source.endswith(".tgz"):
                    below = source[5:] + "/"
            if "from" in d:
                source += " " + d["from"]
            show(name, version, source, d.get("integrity", ""), folder)
        walk(below, d.get("dependencies", {}))


for key, p in packages.items():
    ask(p, "dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
    if "node_modules/" in key:
        name = p.get("name", key.split("node_modules/")[-1])
        if p.get("link"):
            show(name, "", "file:" + p["resolved"], "", key + "/")
        else:
            source = p.get("resolved", "bundled" if p.get("inBundle") else "")
            show(name, p["version"], source, p.get("integrity", ""), key + "/")
walk("", lock.get("dependencies", {}))
for r in requests:
    print(r)
