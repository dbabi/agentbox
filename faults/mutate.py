"""mutate.py WORKTREE FAULTS.py [WORKERS [PART OF]]: plants each fault of FAULTS.py's M by go test -overlay and says which tests fail then.
M is a list of (name, file, old, new, package, tests); each named test must first pass, not skip, without a fault. PART OF: only each
OF-th fault from number PART on. A line comes as soon as its fault is done."""
import concurrent.futures, json, os, re, subprocess, sys, tempfile
os.chdir(sys.argv[1]); ns = {}; exec(open(sys.argv[2], encoding="utf-8").read(), ns); M = ns["M"]
if len(sys.argv) > 5: M = M[int(sys.argv[4])::int(sys.argv[5])]
def run(args, pkg, tests):
    p = subprocess.run(["nice", "-n", "15", "go", "test", "-count=1", "-v", *args, "-run", "^(%s)$" % tests, pkg], capture_output=True, text=True, errors="replace")
    return p.returncode, p.stdout + p.stderr
for pkg, tests in sorted({m[4:] for m in M}):
    rc, out = run([], pkg, tests); ok = set(re.findall(r"^--- PASS: (\w+)", out, re.M))
    if rc or ok != set(tests.split("|")): sys.exit("without a fault %s: exit %d, passed %s\n%s" % (pkg, rc, sorted(ok), out[-1500:]))
d = tempfile.mkdtemp()
def one(i):
    name, f, old, new, pkg, tests = M[i]; t = open(f, encoding="utf-8").read()
    if t.count(old) != 1: return name, "found %d times" % t.count(old), False
    src, ov = "%s/%d.go" % (d, i), "%s/%d.json" % (d, i)
    open(src, "w", encoding="utf-8").write(t.replace(old, new)); json.dump({"Replace": {os.path.abspath(f): src}}, open(ov, "w"))
    rc, out = run(["-overlay=" + ov], pkg, tests); failed = re.findall(r"^\s*--- FAIL: (\S+)", out, re.M)
    late = re.search(r"^panic: test timed out", out, re.M); crash = re.search(r"^(panic: .*|fatal error: .*)", out, re.M)
    if rc and failed: return name, "caught by " + ", ".join(failed), True
    if rc and late: return name, "caught: a test never ends", True
    if rc and crash: return name, "caught: " + crash.group(1)[:200], True
    return name, "BUILD FAILED " + out[-400:] if rc else "SURVIVED", False
bad = 0
with concurrent.futures.ThreadPoolExecutor(int(sys.argv[3]) if len(sys.argv) > 3 else 2) as ex:
    for f in concurrent.futures.as_completed([ex.submit(one, i) for i in range(len(M))]):
        n, v, k = f.result(); bad += not k; print("%-52s %s" % (n, v), flush=True)
print("%d faults, %d not caught" % (len(M), bad)); sys.exit(bad > 0)
