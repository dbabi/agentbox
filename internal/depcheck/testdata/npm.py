# The packages of the npm lockfile on standard input as Python's json reads it, one a line: name|version|hash|folder,
# without the empty fields at the end. Then the requests for a source, or for another package than the lockfile has under
# that name. TestRealLockfiles compares them with NPMLock's pins.
import json, sys

lock = json.load(sys.stdin.buffer)
packages = lock.get("packages", {})
has = {}  # the packages under a name
asks = []  # a folder, and what the package in it asks for


def show(name, version, source, integrity, folder):
    if source == f"https://registry.npmjs.org/{name}/-/{name.split('/')[-1]}-{version}.tgz":
        source = ""
    if source.startswith("git"):
        integrity = ""  # npm doesn't check it
    if source:
        version = f"{version} => {source}".strip()
    print("|".join([name, version, integrity, folder]).rstrip("|"))


def ask(folder, *lists):
    asks.append((folder, {r for one in lists for r in one.items()}))


def walk(at, dependencies):
    for name, d in dependencies.items():
        folder = at + "node_modules/" + name + "/"
        below, package = folder, name
        if folder[:-1] in packages:
            p = packages[folder[:-1]]
            if p.get("link"):
                below = p["resolved"] + "/"
        else:
            version, source = d["version"], d.get("resolved", "bundled" if d.get("bundled") else "")
            if version.startswith("npm:"):
                package, version = version[4:].rsplit("@", 1)
            elif ":" in version:
                version, source = "", version
                if source.startswith("file:") and not source.endswith(".tgz"):
                    below = source[5:] + "/"
            if "from" in d:
                source += " " + d["from"]
            show(package, version, source, d.get("integrity", ""), folder)
        if not packages:
            has.setdefault(name, set()).add(package)
            ask(folder[:-1], d.get("requires", {}))
        walk(below, d.get("dependencies", {}))


for key, p in packages.items():
    ask(key, *(p.get(one, {}) for one in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")))
    if "node_modules/" in key:
        name = key.split("node_modules/")[-1]
        package = p.get("name", name)
        has.setdefault(name, set()).add(package)
        if p.get("link"):
            show(package, "", "file:" + p["resolved"], "", key + "/")
        else:
            source = p.get("resolved", "bundled" if p.get("inBundle") else "")
            show(package, p["version"], source, p.get("integrity", ""), key + "/")
walk("", lock.get("dependencies", {}))
for folder, requests in asks:
    for name, request in requests:
        package, version = name, request
        if request.startswith("npm:"):
            package, version = request[4:].rsplit("@", 1)
        if "/" in version or {package} != has.get(name):
            print(f"{name}|=> {request}" + (folder and f" for {folder}"))
