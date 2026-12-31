"""Discover Go modules and validate the FastCert source release inventory.

Only Git-tracked/non-ignored working-tree manifests and the explicit role
policy are inputs. Parsing uses go mod edit -json with an explicit filename;
it is read-only and never resolves dependencies, selects a toolchain or
contacts a module proxy. It intentionally does not prove remote publication.
"""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import tempfile


BASE = "github.com/fastabc/fastcert"
FASTKIT = "github.com/fastabc/fastkit"
SDK_GO_MINIMUM = "1.26.0"
CLI_GO_MINIMUM = "1.27.5"
ROLES = frozenset(("sdk", "cli", "integration"))
POLICY = "tools/release-policy.json"
FASTRELEASE_VERSION = "v0.2.1"
_POLICY_ROLE_MAP = {"sdk": "sdk", "cli": "cli", "test": "integration"}
_GO_FLOOR = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*))?")
_VERSION = re.compile(
    r"v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)


def go_version(value: str) -> tuple[int, int, int]:
    if not isinstance(value, str) or not _GO_FLOOR.fullmatch(value):
        raise ValueError(f"invalid Go minimum: {value!r}")
    parts = [int(item) for item in value.split(".")]
    return tuple((parts + [0])[:3])


def remove_tree(path: Path) -> None:
    """Remove a tool-owned directory tree, including read-only Go module caches."""
    if not path.exists():
        return
    for root, dirs, files in os.walk(path, topdown=True):
        for name in [root, *(os.path.join(root, d) for d in dirs), *(os.path.join(root, f) for f in files)]:
            try:
                if not os.path.islink(name):
                    mode = os.stat(name).st_mode
                    os.chmod(name, mode | (stat.S_IRWXU if os.path.isdir(name) else stat.S_IWUSR))
            except FileNotFoundError:
                pass
    shutil.rmtree(path)


@contextmanager
def scratch(prefix: str, *, dir: Path | None = None):
    """Create and reliably remove a tool-owned temporary directory."""
    path = Path(tempfile.mkdtemp(prefix=prefix, dir=None if dir is None else str(dir))).resolve()
    try:
        yield path
    finally:
        remove_tree(path)


def canonical_version(value: str, *, build_metadata=False) -> bool:
    """Shared SemVer syntax; each caller owns its contextual version policy."""
    if not isinstance(value, str) or not _VERSION.fullmatch(value):
        return False
    if not build_metadata and "+" in value:
        return False
    # Numeric prerelease identifiers may not have leading zeroes.
    prerelease = value.split("+", 1)[0].partition("-")[2]
    return not any(len(p) > 1 and p.isdigit() and p.startswith("0") for p in prerelease.split("."))


def release_version(value: str) -> bool:
    """Canonical release pin shape (not proof that the version is published)."""
    return canonical_version(value, build_metadata=True) and value != "v0.0.0" and "-testrelease" not in value


def _valid_directory(value: str) -> bool:
    if value == ".":
        return True
    if not isinstance(value, str) or not value:
        return False
    path = PurePosixPath(value)
    return (
        not path.is_absolute()
        and path.as_posix() == value
        and all(part not in (".", "..") and re.fullmatch(r"[A-Za-z0-9_.-]+", part) for part in path.parts)
    )


def _unique_object(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def policy(root: Path) -> dict[str, str]:
    root = root.resolve()
    path = root / POLICY
    if path.is_symlink() or path.resolve() != path:
        raise ValueError("module role policy must be a regular in-repository file")
    try:
        doc = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_object)
    except (OSError, UnicodeError, ValueError) as exc:
        raise ValueError(f"cannot read module role policy: {exc}") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("roles"), dict):
        raise ValueError("module role policy must contain a roles object mapping directories to roles")
    roles = {}
    for directory, raw_role in doc["roles"].items():
        mapped = _POLICY_ROLE_MAP.get(raw_role) if isinstance(raw_role, str) else None
        if not _valid_directory(directory) or mapped not in ROLES:
            raise ValueError(f"invalid module role policy entry: {directory!r} -> {raw_role!r}")
        roles[directory] = mapped
    if roles.get(".") != "sdk" or list(roles.values()).count("cli") != 1:
        raise ValueError("module policy requires root SDK and exactly one CLI")
    return roles


def discover(root: Path) -> list[str]:
    """Tracked and non-ignored manifests, excluding working-tree deletions."""
    root = root.resolve()
    try:
        paths = subprocess.check_output(
            ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard",
             "--", "go.mod", "**/go.mod"], cwd=root, stderr=subprocess.PIPE,
        ).decode("utf-8").split("\0")
    except (OSError, UnicodeError, subprocess.CalledProcessError) as exc:
        raise ValueError(f"cannot discover Git-managed manifests in {root}") from exc
    directories = set()
    for name in paths:
        if not name or PurePosixPath(name).name != "go.mod":
            continue
        path = root / name
        if path.is_symlink() or (path.exists() and path.resolve() != path):
            raise ValueError(f"symlinked module manifest: {name}")
        if not path.is_file():
            continue
        directory = PurePosixPath(name).parent.as_posix()
        if not _valid_directory(directory):
            raise ValueError(f"invalid module directory: {directory!r}")
        directories.add(directory)
    if "." not in directories:
        raise ValueError("missing root go.mod")
    return sorted(directories)


def _manifest(root: Path, directory: str, go: str | None) -> dict:
    path = root / directory / "go.mod"
    env = dict(os.environ, GOWORK="off", GOTOOLCHAIN="local", GOPROXY="off", GOFLAGS="", GO111MODULE="on")
    try:
        data = subprocess.check_output(
            [go or os.environ.get("GO", "go"), "mod", "edit", "-json", str(path)],
            cwd=root, env=env, stderr=subprocess.PIPE,
        )
        doc = json.loads(data)
    except (OSError, UnicodeError, ValueError, subprocess.CalledProcessError) as exc:
        raise ValueError(f"{directory}: cannot parse manifest offline") from exc
    if not isinstance(doc, dict) or not (doc.get("Module") or {}).get("Path"):
        raise ValueError(f"{directory}: missing module path")
    if not doc.get("Go"):
        raise ValueError(f"{directory}: missing Go minimum")
    go_version(doc["Go"])
    return doc


def records(root: Path, go: str | None = None) -> dict[str, dict]:
    """Return directory-keyed records, without resolving the dependency graph."""
    root = Path(root).resolve()
    roles = policy(root)
    actual = set(discover(root))
    expected = set(roles)
    if actual != expected:
        raise ValueError(
            f"module inventory mismatch: missing={sorted(expected - actual)}, "
            f"unclassified={sorted(actual - expected)}"
        )
    out = {}
    for directory in sorted(actual):
        doc = _manifest(root, directory, go)
        path = BASE if directory == "." else f"{BASE}/{directory}"
        if doc["Module"]["Path"] != path:
            raise ValueError(f"{directory}: module path mismatch: expected {path}, got {doc['Module']['Path']}")
        requires = {}
        for req in doc.get("Require") or []:
            if req["Path"] in requires:
                raise ValueError(f"{directory}: duplicate requirement {req['Path']}")
            requires[req["Path"]] = req["Version"]
        out[directory] = {
            "path": path, "floor": doc["Go"], "role": roles[directory],
            "requires": requires, "manifest": doc,
        }
    return out


def _internal(path: str) -> bool:
    return path == BASE or path.startswith(BASE + "/")


def topology(modules: dict[str, dict], targets=()) -> list[str]:
    """Dependency-first topological order (including the selected closure)."""
    by_path = {record["path"]: directory for directory, record in modules.items()}
    selected = sorted(set(targets or modules))
    visited, visiting, result = set(), [], []

    def visit(directory):
        if directory not in modules:
            raise ValueError(f"unknown module directory: {directory}")
        if directory in visiting:
            cycle = visiting[visiting.index(directory):] + [directory]
            raise ValueError(f"module dependency cycle: {' -> '.join(cycle)}")
        if directory in visited:
            return
        visiting.append(directory)
        dependencies = []
        for path in modules[directory]["requires"]:
            if not _internal(path):
                continue
            target = by_path.get(path)
            if target is None:
                raise ValueError(f"{directory}: unknown internal requirement {path}")
            if modules[target]["role"] == "integration":
                raise ValueError(f"{directory}: requires integration module {path}")
            if modules[directory]["role"] == "sdk" and modules[target]["role"] == "cli":
                # All SDK tags must be independently consumable before the
                # final standalone CLI tag triggers artifact publication.
                raise ValueError(f"{directory}: SDK cannot require CLI module {path}")
            dependencies.append(target)
        for dependency in sorted(dependencies):
            visit(dependency)
        visiting.pop()
        visited.add(directory)
        result.append(directory)

    for directory in selected:
        visit(directory)
    return result


def _validate_replacements(root: Path, modules: dict[str, dict]) -> dict[str, set[str]]:
    by_path = {record["path"]: directory for directory, record in modules.items()}
    replaced = {}
    for directory, mod in modules.items():
        doc = mod["manifest"]
        if doc.get("Toolchain") or doc.get("Exclude"):
            raise ValueError(f"{directory}: toolchain/exclude overrides are not allowed")
        local = set()
        for replacement in doc.get("Replace") or []:
            old, new = replacement["Old"], replacement["New"]
            path = old["Path"]
            target = by_path.get(path)
            relative = new["Path"]
            if (
                path in local or target is None
                or modules[target]["role"] == "integration"
                or old.get("Version") or new.get("Version")
                or not (relative == "." or relative == ".." or relative.startswith(("./", "../")))
                or (root / directory / relative).resolve() != root / target
            ):
                raise ValueError(f"{directory}: invalid replacement for {path}")
            local.add(path)
        replaced[directory] = local
        for path, pin in mod["requires"].items():
            if _internal(path) and pin == "v0.0.0" and path not in local:
                raise ValueError(f"{directory}: placeholder version for {path} requires an exact local replacement")
    return replaced


def validate(root: Path, targets=(), release=False, version=None, go=None) -> dict[str, dict]:
    """Validate the checkout and, optionally, a static source-release closure.

    An explicit release version aligns the selected internal dependency pins.
    The default release closure contains all SDK and CLI modules (not tests).
    """
    root = Path(root).resolve()
    mods = records(root, go)
    topology(mods)
    root_req = mods["."]["requires"]
    if set(root_req) != {FASTKIT} or (mods["."]["manifest"]["Require"][0]).get("Indirect"):
        raise ValueError("root must require only FastKit directly")
    kit_versions = {
        mod["requires"][FASTKIT] for mod in mods.values() if FASTKIT in mod["requires"]
    }
    if len(kit_versions) != 1 or not release_version(root_req[FASTKIT]):
        raise ValueError("all explicit FastKit pins must match the root's valid release version")
    by_path = {record["path"]: directory for directory, record in mods.items()}
    for directory, mod in mods.items():
        floor = mod["floor"]
        minimum = CLI_GO_MINIMUM if mod["role"] == "cli" else SDK_GO_MINIMUM
        if floor.count(".") != 2 or go_version(floor) < go_version(minimum):
            raise ValueError(f"{directory}: Go minimum must be an exact patch version at least {minimum}")
        for path in mod["requires"]:
            if path in by_path:
                target = by_path[path]
                if go_version(mod["floor"]) < go_version(mods[target]["floor"]):
                    raise ValueError(f"{directory}: Go minimum below dependency {target}")
    replaced = _validate_replacements(root, mods)
    if version is not None and (not release_version(version) or "+" in version):
        raise ValueError(f"invalid candidate release version: {version!r}")
    selected = tuple(targets) or tuple(directory for directory, mod in mods.items() if mod["role"] != "integration")
    for directory in selected:
        if directory not in mods:
            raise ValueError(f"unknown module directory: {directory}")
        if release and mods[directory]["role"] == "integration":
            raise ValueError(f"{directory}: integration modules are not source release targets")
    pins = set()
    for directory in topology(mods, selected):
        mod = mods[directory]
        if release and replaced[directory]:
            raise ValueError(f"{directory}: release manifest retains local replace")
        for path, pin in mod["requires"].items():
            if release and not release_version(pin):
                raise ValueError(f"{directory}: nonrelease version for {path}: {pin}")
            if not _internal(path):
                continue
            if mod["role"] == "integration":
                continue
            if version is not None and pin != version:
                raise ValueError(f"{directory}: {path} pins {pin}, expected {version}")
            # Local replacement pins do not define a published dependency
            # version. Release mode has already forbidden these replacements.
            if not release and path in replaced[directory]:
                continue
            pins.add(pin)
    if release and len(pins) > 1:
        raise ValueError(f"internal source module version pins are inconsistent: {sorted(pins)}")
    return mods


def current_version(root: Path, go: str | None = None) -> str:
    """Find the coherent static SDK/CLI version without resolving remote tags."""
    mods = validate(root, release=True, go=go)
    pins = {
        pin
        for mod in mods.values()
        if mod["role"] != "integration"
        for path, pin in mod["requires"].items()
        if _internal(path)
    }
    if len(pins) != 1:
        raise ValueError("cannot determine one release version from internal source pins")
    version = next(iter(pins))
    if "+" in version:
        raise ValueError(f"invalid candidate release version: {version!r}")
    return version


def main(argv, root: Path) -> int:
    """Dispatch module manifest check/version under tools/fastcert.py.

    Read-only inventory listing, Go floor matrix and release topology planning
    live in fastrelease (modules/plan/status).
    """
    parser = argparse.ArgumentParser(description=__doc__, prog="fastcert.py modules")
    parser.add_argument("--go", help="Go executable used only to parse manifests")
    subcommands = parser.add_subparsers(dest="command", required=True)
    subcommands.add_parser("version", help="print the single coherent static release version (no local replaces)")
    check = subcommands.add_parser("check", help="validate the local inventory or a static release closure")
    check.add_argument("--release", action="store_true")
    check.add_argument("--version")
    check.add_argument("targets", nargs="*", metavar="DIR")
    args = parser.parse_args(argv)
    try:
        if args.command == "version":
            print(current_version(root, args.go))
            return 0
        mods = validate(root, args.targets, args.release, args.version, args.go)
        selected = args.targets or [d for d, m in mods.items() if m["role"] != "integration"]
        count = len(topology(mods, selected))
        print(f"module inventory verified: {len(mods)} modules; static {'release' if args.release else 'local'} closure {count}")
        return 0
    except ValueError as exc:
        parser.error(str(exc))
