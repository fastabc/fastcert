"""Verify explicit module boundaries. Release mode checks a source closure."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess

root = Path(__file__).resolve().parent.parent
base = "github.com/fastabc/fastcert"
go = os.environ.get("GO", "go")
layout = json.loads((root / "scripts/module-layout.json").read_text())
modules = {base if item["dir"] == "." else base + "/" + item["dir"]: item for item in layout}
dirs = {item["dir"] for item in layout}
assert len(modules) == len(layout)
p = argparse.ArgumentParser(description=__doc__)
p.add_argument("mode", choices=["local", "release"])
p.add_argument("target", nargs="*", help="source module dirs (defaults to the five source modules)")
args = p.parse_args()
tracked = subprocess.check_output(
    ["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"]
).decode().split("\0")
discovered = {Path(path).parent.as_posix() for path in tracked if Path(path).name == "go.mod" and (root / path).is_file()}
if discovered != dirs:
    raise SystemExit(f"module inventory mismatch: missing={sorted(dirs-discovered)}, extra={sorted(discovered-dirs)}")
manifest = {}
errors = []
for module, item in modules.items():
    directory = root / item["dir"]
    m = json.loads(subprocess.check_output([go, "mod", "edit", "-json", str(directory / "go.mod")]))
    manifest[module] = m
    if m["Module"]["Path"] != module or m.get("Go") != item["go"]:
        errors.append(f"{item['dir']}: unexpected module path or minimum Go")
    if m.get("Toolchain") or m.get("Exclude"):
        errors.append(f"{item['dir']}: toolchain/exclude override not allowed")
    for r in m.get("Replace") or []:
        old, new = r["Old"], r["New"]
        target = modules.get(old["Path"])
        if (target is None or old.get("Version") or new.get("Version")
                or not new["Path"].startswith(".")
                or (directory / new["Path"]).resolve() != (root / target["dir"]).resolve()
                or target["kind"] == "integration"):
            errors.append(f"{item['dir']}: unexpected replacement for {old['Path']}")
    for r in m.get("Require") or []:
        if r["Path"].startswith(base + "/") and r["Path"] not in modules:
            errors.append(f"{item['dir']}: unknown internal requirement {r['Path']}")
        if r["Path"] in modules and modules[r["Path"]]["kind"] == "integration":
            errors.append(f"{item['dir']}: imports integration module")

fastkit = "github.com/fastabc/fastkit"
kit_versions = {r["Version"] for m in manifest.values() for r in m.get("Require") or [] if r["Path"] == fastkit}
root_req = manifest[base].get("Require") or []
if len(root_req) != 1 or root_req[0]["Path"] != fastkit or len(kit_versions) != 1:
    errors.append("root/child FastKit requirements must be consistent; root requires only FastKit")

if args.mode == "release":
    selected = args.target or [item["dir"] for item in layout if item["kind"] == "source"]
    if any(d not in dirs for d in selected):
        p.error("unknown module directory")
    closure = set()
    def visit(path):
        if path in closure:
            return
        closure.add(path)
        for r in manifest[path].get("Require") or []:
            if r["Path"] in modules:
                visit(r["Path"])
    for directory in selected:
        path = base if directory == "." else base + "/" + directory
        if modules[path]["kind"] == "integration":
            p.error("integration modules are not source releases")
        visit(path)
    # These checks deliberately fail in the checked-out development graph.
    # No local replacement or fabricated prerelease is a release version.
    for path in sorted(closure):
        m = manifest[path]
        name = modules[path]["dir"]
        if m.get("Replace"):
            errors.append(f"{name}: source release retains local replace")
        for r in m.get("Require") or []:
            ver = r["Version"]
            if not re.fullmatch(r"v\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.+-]+)?", ver) or ver == "v0.0.0" or "-testrelease" in ver:
                errors.append(f"{name}: nonrelease version for {r['Path']}: {ver}")
    if not errors:
        print("release manifest closure (static):", ", ".join(modules[path]["dir"] for path in sorted(closure)))
elif args.target:
    p.error("target only applies to release mode")
if errors:
    raise SystemExit("\n".join(errors))
if args.mode == "local":
    print(f"module layout verified: {len(modules)} modules, common FastKit {next(iter(kit_versions))}")
