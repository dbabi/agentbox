# The packages of the uv.lock or the Cargo.lock on standard input as Python's tomllib reads it, one a line:
# name|version|hashes||direct, without the empty fields at the end. TestRealTOMLLocks compares them with the pins.
import sys, tomllib

lock = tomllib.load(sys.stdin.buffer)
folders = ("directory", "editable", "virtual")
direct = set()  # the names that a local folder asks for


def cargo(p):
    if p.get("source") == "registry+https://github.com/rust-lang/crates.io-index":
        return p["version"], [p["checksum"]]
    if "source" in p:
        return f"{p['version']} => {p['source']}", []
    direct.update(d.split()[0] for d in p.get("dependencies", []))
    return "=> path", []


def uv(p):
    ((kind, at),) = p["source"].items()
    files = p.get("wheels", []) + ([p["sdist"]] if "sdist" in p else [])
    hashes = sorted({f["hash"] for f in files})
    if kind in folders:
        for one in [p.get("dependencies", []), *p.get("optional-dependencies", {}).values(), *p.get("dev-dependencies", {}).values()]:
            direct.update(d["name"] for d in one)
        return f"=> file:{at}", hashes
    if kind == "git":
        at = "git+" + at
    if kind == "registry":
        own = "https://files.pythonhosted.org" if at == "https://pypi.org/simple" else at
        hosts = sorted({"/".join(f["url"].split("/")[:3]) for f in files} - {"/".join(own.split("/")[:3])})
        at = " ".join(([] if at == "https://pypi.org/simple" else [at]) + hosts)
    return p["version"] + (f" => {at}" if at else ""), hashes


read = uv if "requires-python" in lock else cargo
pins = [(p["name"], *read(p)) for p in lock["package"]]
for name, version, hashes in pins:
    print("|".join([name, version, " ".join(hashes), "", "direct" if name in direct else ""]).rstrip("|"))
