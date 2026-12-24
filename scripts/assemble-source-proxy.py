"""Package five source modules into a temporary, offline candidate Go proxy.

The source tree and real manifests are never changed. Existing trusted sums
seed real third-party dependencies; only synthetic FastCert versions have no
public checksum yet. This is not a published-source release proof.
"""
import datetime
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import zipfile

repo = Path(sys.argv[1]).resolve()
proxy = Path(sys.argv[2]).resolve()
cache = Path(sys.argv[3]).resolve()
scratch = proxy.parent
go = os.environ.get("GO", "go")
layout = json.loads((repo / "scripts/module-layout.json").read_text())
base = "github.com/fastabc/fastcert"
modules = {base if x["dir"] == "." else base + "/" + x["dir"]: x for x in layout}
source = {m: x for m, x in modules.items() if x["kind"] == "source"}

def run(*args):
    return subprocess.check_output([go, *args], env={**os.environ, "GOWORK": "off", "GOTOOLCHAIN": "local", "GOPROXY": "off"})

def module_json(path):
    return json.loads(run("mod", "edit", "-json", str(path)))

def escape(s):
    return "".join("!" + c.lower() if "A" <= c <= "Z" else c for c in s)

names = subprocess.check_output(
    ["git", "-C", str(repo), "ls-files", "-z", "--cached", "--others", "--exclude-standard"]
).decode().split("\0")
paths = []
for name in sorted(set(names)):
    if not name:
        continue
    path = repo / name
    if not path.exists():
        continue
    if path.is_symlink() or not path.is_file():
        raise SystemExit("unexpected non-regular candidate file: " + name)
    paths.append((name, path.read_bytes()))
digest = hashlib.sha256()
for name, data in paths:
    digest.update(name.encode())
    digest.update(b"\0")
    digest.update(hashlib.sha256(data).digest())
version = "v0.2.0-testrelease.g" + digest.hexdigest()[:16]
head_time = subprocess.check_output(["git", "-C", str(repo), "show", "-s", "--format=%ct", "HEAD"], text=True).strip()
when = datetime.datetime.fromtimestamp(int(head_time), datetime.timezone.utc).isoformat().replace("+00:00", "Z")
all_prefixes = [x["dir"] + "/" for x in layout if x["dir"] != "."]
trusted_sums = {}
external_versions = set()

for module, item in source.items():
    directory = repo / item["dir"]
    prefix = "" if item["dir"] == "." else item["dir"] + "/"
    manifest = module_json(directory / "go.mod")
    # Module graph metadata includes some unused transitive versions without
    # ZIP checksums in this source's go.sum. Seed their cached info/mod too,
    # but never trust unpinned code solely because it exists in the cache.
    graph = run("-C", str(directory), "list", "-mod=readonly", "-m", "-f", "{{.Path}} {{.Version}}", "all")
    for line in graph.decode().splitlines():
        fields = line.split()
        if len(fields) == 2 and fields[0] not in modules:
            external_versions.add((fields[0], fields[1]))
    if manifest.get("Exclude") or manifest.get("Toolchain"):
        raise SystemExit(f"unsupported development override in {module}")
    # Remove only known intentional same-repo replaces, including unused ones.
    # The published module archive must not rely on them.
    edits = []
    for r in manifest.get("Replace") or []:
        old, new = r["Old"], r["New"]
        target = source.get(old["Path"])
        if (not target or old.get("Version") or new.get("Version") or not new["Path"].startswith(".")
                or (directory / new["Path"]).resolve() != (repo / target["dir"]).resolve()):
            raise SystemExit("unsupported replacement for " + old["Path"])
        edits.append("-dropreplace=" + old["Path"])
    for r in manifest.get("Require") or []:
        if r["Path"] in source:
            edits.append(f"-require={r['Path']}@{version}")
        elif r["Path"] in modules:
            raise SystemExit("source closure references non-source module " + r["Path"])
        else:
            external_versions.add((r["Path"], r["Version"]))
    temp = scratch / ("module-" + item["dir"].replace("/", "_"))
    temp.mkdir()
    modfile = temp / "go.mod"
    shutil.copyfile(directory / "go.mod", modfile)
    if edits:
        run("mod", "edit", *edits, str(modfile))
    transformed = module_json(modfile)
    if transformed.get("Replace") or transformed.get("Exclude"):
        raise SystemExit("temporary source archive has overrides")
    if any(r["Path"] in modules and r["Version"] != version for r in transformed.get("Require") or []):
        raise SystemExit("temporary source archive has an inconsistent internal pin")

    # Source modules have independent archives; exclude all nested modules.
    items = {}
    for name, data in paths:
        if not name.startswith(prefix):
            continue
        relative = name[len(prefix):]
        if not relative or any(p.startswith(prefix) and p != prefix and name.startswith(p) for p in all_prefixes):
            continue
        if any(part in (".git", "vendor") for part in Path(relative).parts):
            continue
        items[relative] = data
    items["go.mod"] = modfile.read_bytes()
    if prefix and "LICENSE" not in items:
        items["LICENSE"] = (repo / "LICENSE").read_bytes()

    # Record real dependency checksums from reviewed, checked-out manifests,
    # never from a synthetic archive or the current global Go settings.
    sums = []
    for line in items.get("go.sum", b"").decode().splitlines():
        path, key, h = line.split()
        if path in modules:
            continue
        if not h.startswith("h1:"):
            raise SystemExit("unexpected checksum for " + path)
        prev = trusted_sums.setdefault((path, key), h)
        if prev != h:
            raise SystemExit("conflicting tracked checksums for " + path)
        external_versions.add((path, key.removesuffix("/go.mod")))
        sums.append(line)
    if sums:
        items["go.sum"] = ("\n".join(sums) + "\n").encode()

    dst = proxy / module / "@v"
    dst.mkdir(parents=True, exist_ok=True)
    (dst / (version + ".mod")).write_bytes(items["go.mod"])
    (dst / (version + ".info")).write_text(json.dumps({"Version": version, "Time": when}))
    (dst / "list").write_text(version + "\n")
    with zipfile.ZipFile(dst / (version + ".zip"), "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in sorted(items.items()):
            info = zipfile.ZipInfo(f"{module}@{version}/{name}", date_time=(2000, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            archive.writestr(info, data)

# Reuse only already-cached module downloads. Missing unused ZIPs are fine;
# any required download absent from the local proxy makes consumer tests fail.
# The copy is real data, not inherited module replacements or unverified
# source directories. A file proxy cannot silently access public mirrors.
for path, ver in sorted(external_versions):
    src = cache / "cache/download" / escape(path) / "@v"
    dst = proxy / escape(path) / "@v"
    dst.mkdir(parents=True, exist_ok=True)
    for ext in ("mod", "info", "zip"):
        if ext == "zip" and (path, ver) not in trusted_sums:
            continue
        candidate = src / (escape(ver) + "." + ext)
        if candidate.is_file():
            shutil.copyfile(candidate, dst / candidate.name)
(scratch / "trusted.go.sum").write_text("".join(f"{p} {v} {h}\n" for (p, v), h in sorted(trusted_sums.items())))
print(version)
