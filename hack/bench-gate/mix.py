#!/usr/bin/env python3
"""mix.py MIX GOSUM OUT: what hack/bench-gate/mix.sh needs of mix.txt, as files in OUT.

NN/     a task: head, its first line as shell variables, and prompt, solve, then, check, issue, comment and data as they stand in mix.txt
repo/   the repo app: main has a directory for each project, and a project whose files have a + has a branch with them too
serves  what the web and the npm registry have: a line with the path, the type and the file for each

GOSUM has the go.sum line of every module that the stand-in of the Go hosts serves.
"""
import base64, gzip, hashlib, io, json, os, re, shlex, subprocess, sys, tarfile

mix, gosum, out = sys.argv[1:]
OF_TASK = ("prompt", "solve", "then", "check", "issue", "comment")
GO_MOD = "module example.com/%s\n\ngo 1.21\n\nrequire (\n" + "".join("\texample.com/w/m%s v1.0.0\n" % m for m in ("05", "10", "40", "64")) + ")\n"


def write(path, data):
    path = os.path.join(out, path)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode())
    return path


def pack(files):
    """The .tgz of an npm package."""
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as t:
        for name, text in files.items():
            i = tarfile.TarInfo("package/" + name)
            i.size, i.mode = len(text.encode()), 0o644
            t.addfile(i, io.BytesIO(text.encode()))
    return gzip.compress(b.getvalue(), mtime=0)


def git(*args):
    env = dict(os.environ, **{"GIT_%s_%s" % (who, what): v for who in ("AUTHOR", "COMMITTER")
                              for what, v in (("NAME", "t"), ("EMAIL", "t@t.example"), ("DATE", "2026-01-02T03:04:05Z"))})
    subprocess.run(("git", "-C", os.path.join(out, "repo")) + args, check=True, env=env)


main, branches, packages, serves = {"README.md": "# app\n\nEach directory is a project of its own.\n"}, {}, {}, []
for task in re.split(r"^== ", open(mix, encoding="utf-8").read(), flags=re.M)[1:]:
    line, _, rest = task.partition("\n")
    nth, kind, d, asks, what = (f.strip() for f in line.split("|"))
    write(nth + "/head", "KIND=%s DIR=%s ASKS=%s WHAT=%s\n" % tuple(map(shlex.quote, (kind, d, "" if asks == "-" else asks, what))))
    parts = ["prompt"] + re.split(r"^-- (.+) --\n", rest, flags=re.M)
    for name, text in zip(parts[::2], parts[1::2]):
        text = text.rstrip("\n") + "\n"
        word, _, arg = name.partition(" ")
        if name in OF_TASK:
            write("%s/%s" % (nth, name), text)
        elif word == "data":
            write("%s/data/%s" % (nth, arg), text)
        elif word == "page":
            path = "/" + arg.split("/", 1)[1]
            serves.append((path, "application/json" if path.endswith(".json") else "text/html", write("web" + path, text)))
        elif word == "npm":
            package, _, path = arg.partition("/")
            packages.setdefault(tuple(package.split("@")), {})[path] = text
        elif word.startswith("+"):
            branches.setdefault(d, {})["%s/%s" % (d, name[1:])] = text
        else:
            main["%s/%s" % (d, name)] = text

integrity, documents = {}, {}
for (name, version), files in packages.items():
    tgz = pack(files)
    integrity["%s@%s" % (name, version)] = "sha512-" + base64.b64encode(hashlib.sha512(tgz).digest()).decode()
    path = "/npm/%s/-/%s-%s.tgz" % (name, name, version)
    serves.append((path, "application/octet-stream", write("npm/%s-%s.tgz" % (name, version), tgz)))
    of = documents.setdefault(name, {"name": name, "dist-tags": {}, "versions": {}})
    of["dist-tags"]["latest"] = version  # the last one in mix.txt
    of["versions"][version] = dict(json.loads(files["package.json"]), dist={"tarball": "https://reg.gate.test" + path,
                                   "integrity": integrity["%s@%s" % (name, version)], "shasum": hashlib.sha1(tgz).hexdigest()})
for name, document in documents.items():
    serves.append(("/npm/" + name, "application/json", write("npm/%s.json" % name, json.dumps(document))))
write("serves", "".join("%s %s %s\n" % s for s in serves))

sums = open(gosum, encoding="utf-8").read().splitlines(True)
for d in {os.path.dirname(f) for f in main if f.endswith(".go")}:
    mod = main.setdefault(d + "/go.mod", GO_MOD % d)
    needs = re.findall(r"^(?:require)?\s+(\S+ v\S+)$", mod, flags=re.M)
    if needs:
        main[d + "/go.sum"] = "".join(s for s in sums if any(s.startswith((n + " ", n + "/go.mod ")) for n in needs))
os.makedirs(os.path.join(out, "repo"))
git("init", "-q", "-b", "main")
for branch, files in [("main", main)] + sorted(branches.items()):
    git("checkout", "-q", "-B", branch, *([] if branch == "main" else ["main"]))
    for path, text in files.items():
        write("repo/" + path, re.sub(r"INTEGRITY\((.+?)\)", lambda m: integrity[m[1]], text))
    git("add", "-A")
    git("commit", "-qm", "the projects" if branch == "main" else branch + ": a first version")
git("checkout", "-q", "main")
