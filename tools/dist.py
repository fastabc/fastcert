"""Build, verify, and stage FastCert CLI archives without shell globbing or third-party packages."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from dataclasses import asdict, dataclass
from pathlib import Path

from inventory import BASE, SDK_GO_MINIMUM, canonical_version, scratch

PLATFORMS = tuple(f"{osname}/{arch}" for osname in ("linux", "darwin", "windows") for arch in ("amd64", "arm64"))
VARIANTS = ("full", "lite")
PROVIDERS = {"full": 32, "lite": 26}
CLI_TAGS = ("", "fastcert_lite")
CLOUD = ("route53", "azure", "googleclouddns", "oraclecloud", "linode", "netlify")
HEAVY = (
    "github.com/aws/aws-sdk-go", "github.com/aws/aws-sdk-go-v2", "github.com/aws/smithy-go",
    "github.com/Azure/azure-sdk-for-go", "github.com/AzureAD/microsoft-authentication-library-for-go",
    "github.com/oracle/oci-go-sdk", "github.com/linode/linodego", "github.com/netlify/open-api",
    "google.golang.org/api", "cloud.google.com/go/dns",
) + tuple("github.com/libdns/" + p for p in CLOUD) + tuple(BASE + "/dns/libdns/" + p for p in CLOUD)
MODULE = BASE + "/cmd/fastcert"
PREFIX = "cmd/fastcert/"
MANIFEST = "manifest.json"
SUMS = "SHA256SUMS"
BUNDLE = "bundle.json"
NOTES = ("SDK.md", "CLI.md")
BUNDLE_FILES = {BUNDLE, "COMMIT", *NOTES}
DOCS = ("LICENSE", "README.md", "README.zh.md")
SMALL_LIMIT = 4 * 1024 * 1024
BINARY_LIMIT = 512 * 1024 * 1024
SHA = re.compile(r"[0-9a-f]{64}")
COMMIT = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")


def version_of(raw: str) -> str:
    value = raw.removeprefix(PREFIX)
    if len(value) > 96 or not canonical_version(value) or value == "v0.0.0":
        raise ValueError("invalid archive version (expected vX.Y.Z[-prerelease]; v0.0.0-dryrun is allowed)")
    return value


def commit_of(value: str) -> str:
    if not COMMIT.fullmatch(value):
        raise ValueError("expected an exact lowercase Git commit SHA")
    return value


def choices(values: list[str] | tuple[str, ...], allowed: tuple[str, ...], kind: str) -> tuple[str, ...]:
    if not values or len(values) != len(set(values)) or set(values) - set(allowed):
        raise ValueError(f"invalid or repeated {kind}; allowed: {', '.join(allowed)}")
    return tuple(v for v in allowed if v in values)


@dataclass(frozen=True)
class Artifact:
    variant: str
    platform: str
    goos: str
    goarch: str
    base: str
    archive: str
    binary: str


def matrix(version: str, platforms: tuple[str, ...] = PLATFORMS, variants: tuple[str, ...] = VARIANTS) -> list[Artifact]:
    version = version_of(version)
    result = []
    for variant in choices(variants, VARIANTS, "variant"):
        for target in choices(platforms, PLATFORMS, "platform"):
            goos, goarch = target.split("/")
            prefix = "fastcert" if variant == "full" else "fastcert-lite"
            base = f"{prefix}_{version[1:]}_{goos}_{goarch}"
            windows = goos == "windows"
            result.append(Artifact(variant, target, goos, goarch, base, base + (".zip" if windows else ".tar.gz"), "fastcert.exe" if windows else "fastcert"))
    return sorted(result, key=lambda a: a.archive)


def canonical_json(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode()


def unique_dict(pairs: list[tuple[str, object]]) -> dict:
    data = {}
    for name, value in pairs:
        if name in data:
            raise ValueError("duplicate JSON key in distribution metadata")
        data[name] = value
    return data


def regular(path: Path, limit: int | None = None) -> os.stat_result:
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or (limit is not None and st.st_size > limit):
        raise ValueError(f"not a bounded regular file: {path}")
    return st


def read_small(path: Path) -> bytes:
    regular(path, SMALL_LIMIT)
    with path.open("rb") as stream:
        raw = stream.read(SMALL_LIMIT + 1)
    if len(raw) > SMALL_LIMIT:
        raise ValueError(f"oversized metadata: {path}")
    return raw


def sha256(path: Path) -> str:
    regular(path)
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def json_file(path: Path) -> dict:
    result = json.loads(read_small(path), object_pairs_hook=unique_dict)
    if not isinstance(result, dict):
        raise ValueError("distribution metadata must be an object")
    return result


def output_path(root: Path, raw: str | Path | None) -> Path:
    requested = Path(raw).expanduser() if raw is not None else root / "dist"
    if not requested.is_absolute():
        requested = root / requested
    if ".." in requested.parts or requested.is_symlink():
        raise ValueError("output must not be a symlink or contain '..'")
    # Canonicalize the existing parent once (macOS /var also has a standard
    # system symlink). A missing parent is a configuration error, not a reason
    # to make an arbitrary directory tree.
    parent = requested.parent.resolve(strict=True)
    if not parent.is_dir() or not requested.name:
        raise ValueError("invalid output directory parent")
    dest = parent / requested.name
    root = root.resolve()
    if dest == root or dest in root.parents or dest == Path.home().resolve() or dest == Path(dest.anchor):
        raise ValueError("refusing a repository ancestor, home or filesystem root as output")
    if dest.is_symlink() or (dest.exists() and not dest.is_dir()):
        raise ValueError("output must be a real directory")
    return dest


def exact_files(directory: Path, expected: set[str]) -> None:
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError(f"expected a real distribution directory: {directory}")
    actual = {p.name for p in directory.iterdir()}
    if actual != expected:
        raise ValueError(f"unexpected artifact directory entries: missing={sorted(expected-actual)}, extra={sorted(actual-expected)}")
    for name in expected:
        regular(directory / name)


def git_state(root: Path, staging: Path | None = None) -> tuple[str, bool]:
    head = subprocess.check_output(["git", "-C", str(root), "rev-parse", "--verify", "HEAD"], text=True).strip()
    cmd = ["git", "-C", str(root), "status", "--porcelain=v1", "--untracked-files=normal"]
    if staging is not None and staging.is_relative_to(root):
        # Only this tool-owned temporary directory (created after initial status)
        # is excluded; all other tracked and untracked source changes count.
        cmd += ["--", ".", ":(top,literal,exclude)" + staging.relative_to(root).as_posix()]
    dirty = subprocess.check_output(cmd, text=True)
    return commit_of(head), bool(dirty)


def manifest_for(version: str, commit: str, dirty: bool, mode: str, plans: list[Artifact], directory: Path) -> dict:
    return {
        "schema": 1, "version": version, "tag": PREFIX + version, "archive_version": version[1:],
        "commit": commit, "dirty": dirty, "source_mode": mode,
        "artifacts": [dict(asdict(a), sha256=sha256(directory / a.archive)) for a in plans],
    }


def sums_for(metadata: dict) -> bytes:
    return "".join(f"{a['sha256']}  {a['archive']}\n" for a in metadata["artifacts"]).encode("ascii")


def validate_manifest(metadata: dict, version: str | None, complete: bool) -> list[Artifact]:
    if set(metadata) != {"schema", "version", "tag", "archive_version", "commit", "dirty", "source_mode", "artifacts"}:
        raise ValueError("unexpected artifact manifest fields")
    if type(metadata["schema"]) is not int or metadata["schema"] != 1 or type(metadata["dirty"]) is not bool:
        raise ValueError("invalid artifact manifest schema")
    if not isinstance(metadata["version"], str) or not isinstance(metadata["commit"], str):
        raise ValueError("invalid artifact version or commit")
    actual_version = version_of(metadata["version"])
    if metadata["version"] != actual_version or (version is not None and version_of(version) != actual_version):
        raise ValueError("artifact version mismatch")
    if metadata["tag"] != PREFIX + actual_version or metadata["archive_version"] != actual_version[1:]:
        raise ValueError("artifact tag or archive version mismatch")
    commit_of(metadata["commit"])
    if metadata["source_mode"] not in ("checkout", "published") or (metadata["source_mode"] == "published" and metadata["dirty"]):
        raise ValueError("invalid artifact source metadata")
    entries = metadata["artifacts"]
    if not isinstance(entries, list) or not entries or len(entries) > len(PLATFORMS) * len(VARIANTS):
        raise ValueError("invalid artifact matrix size")
    variants, platforms = set(), set()
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("variant"), str) or not isinstance(entry.get("platform"), str):
            raise ValueError("invalid artifact matrix row")
        variants.add(entry["variant"])
        platforms.add(entry["platform"])
    plans = matrix(actual_version, tuple(platforms), tuple(variants))
    if complete and plans != matrix(actual_version):
        raise ValueError("complete release requires all twelve artifacts")
    if len(entries) != len(plans):
        raise ValueError("incomplete or duplicate artifact matrix")
    for entry, artifact in zip(entries, plans):
        digest = entry.get("sha256")
        if not isinstance(digest, str) or not SHA.fullmatch(digest) or entry != dict(asdict(artifact), sha256=digest):
            raise ValueError("artifact manifest name, order, digest or layout mismatch")
    return plans


def consume(stream, size: int, limit: int) -> None:
    if size <= 0 or size > limit:
        raise ValueError("empty or oversized archive member")
    total = 0
    while block := stream.read(min(1024 * 1024, limit + 1 - total)):
        total += len(block)
        if total > limit:
            raise ValueError("oversized archive member")
    if total != size:
        raise ValueError("truncated archive member")


def verify_archive(path: Path, artifact: Artifact) -> None:
    expected = {f"{artifact.base}/{name}": BINARY_LIMIT if name == artifact.binary else SMALL_LIMIT for name in (artifact.binary, *DOCS)}
    remaining = set(expected)
    directory_seen = False
    regular(path, BINARY_LIMIT + SMALL_LIMIT * len(DOCS) + 1024 * 1024)
    if artifact.goos == "windows":
        with zipfile.ZipFile(path) as archive:
            members = archive.infolist()
            if len(members) != 5:
                raise ValueError("unexpected ZIP member count")
            for member in members:
                name = member.filename
                mode = member.external_attr >> 16
                if name == artifact.base + "/" and member.is_dir() and not directory_seen and stat.S_IFMT(mode) in (0, stat.S_IFDIR):
                    directory_seen = True
                    continue
                if name not in remaining or member.is_dir() or stat.S_IFMT(mode) not in (0, stat.S_IFREG) or member.flag_bits & 1:
                    raise ValueError("unsafe, duplicate or unexpected ZIP member")
                with archive.open(member) as stream:
                    consume(stream, member.file_size, expected[name])
                remaining.remove(name)
    else:
        with tarfile.open(path, "r:gz") as archive:
            for member in archive:
                name = member.name
                if name == artifact.base and member.isdir() and not directory_seen:
                    directory_seen = True
                    continue
                if name not in remaining or not member.isfile() or (name == f"{artifact.base}/{artifact.binary}" and not member.mode & 0o111):
                    raise ValueError("unsafe, duplicate or unexpected TAR member")
                stream = archive.extractfile(member)
                if stream is None:
                    raise ValueError("missing TAR file content")
                with stream:
                    consume(stream, member.size, expected[name])
                remaining.remove(name)
    if remaining or not directory_seen:
        raise ValueError("incomplete archive contents")


def verify(directory: Path, version: str | None = None, complete: bool = False, bundled: bool = False) -> dict:
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("expected a real distribution directory")
    metadata = json_file(directory / MANIFEST)
    plans = validate_manifest(metadata, version, complete)
    expected = {MANIFEST, SUMS, *(a.archive for a in plans)}
    if bundled:
        expected.update(BUNDLE_FILES)
    exact_files(directory, expected)
    if read_small(directory / SUMS) != sums_for(metadata):
        raise ValueError("checksum file must contain the exact canonical archive set")
    for plan, row in zip(plans, metadata["artifacts"]):
        path = directory / plan.archive
        regular(path, BINARY_LIMIT + SMALL_LIMIT * len(DOCS) + 1024 * 1024)
        if sha256(path) != row["sha256"]:
            raise ValueError(f"checksum mismatch: {plan.archive}")
        try:
            verify_archive(path, plan)
        except (tarfile.TarError, zipfile.BadZipFile, EOFError) as exc:
            raise ValueError(f"invalid archive: {plan.archive}") from exc
    return metadata


def tar_info(name: str, mode: int, size: int = 0, directory: bool = False) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.type = tarfile.DIRTYPE if directory else tarfile.REGTYPE
    info.mode, info.size, info.mtime = mode, size, 0
    return info


def write_archive(path: Path, artifact: Artifact, files: dict[str, Path]) -> None:
    for name, file in files.items():
        regular(file, BINARY_LIMIT if name == artifact.binary else SMALL_LIMIT)
    if artifact.goos == "windows":
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
            entry = zipfile.ZipInfo(artifact.base + "/")
            entry.create_system = 3
            entry.external_attr = (stat.S_IFDIR | 0o755) << 16 | 0x10
            archive.writestr(entry, b"")
            for name, file in sorted(files.items()):
                entry = zipfile.ZipInfo(f"{artifact.base}/{name}")
                entry.create_system = 3
                entry.compress_type = zipfile.ZIP_DEFLATED
                entry.external_attr = (stat.S_IFREG | (0o755 if name == artifact.binary else 0o644)) << 16
                with file.open("rb") as stream, archive.open(entry, "w") as out:
                    shutil.copyfileobj(stream, out)
    else:
        with path.open("wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=6) as gz, tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as archive:
            archive.addfile(tar_info(artifact.base, 0o755, directory=True))
            for name, file in sorted(files.items()):
                with file.open("rb") as stream:
                    archive.addfile(tar_info(f"{artifact.base}/{name}", 0o755 if name == artifact.binary else 0o644, file.stat().st_size), stream)


def go_environment() -> dict[str, str]:
    env = dict(os.environ)
    env.update(GOWORK="off", GOTOOLCHAIN="local", CGO_ENABLED="0")
    # GOFLAGS must not accidentally enable the lite tags in a full archive.
    env["GOFLAGS"] = "-mod=readonly"
    env.setdefault("GOPROXY", "direct")
    env.setdefault("GOPRIVATE", "github.com/fastabc/*")
    return env


def published_environment(env: dict[str, str]) -> dict[str, str]:
    if any(key.startswith("FASTCERT_CANDIDATE_") for key in env):
        raise ValueError("candidate module proxy/cache must not be used for published builds")
    if env.get("GOSUMDB") not in (None, "", "sum.golang.org"):
        raise ValueError("published builds require the public Go checksum database")
    proxy = os.environ.get("GOPROXY") or "https://proxy.golang.org,direct"
    if any(value != "direct" and not value.startswith("https://") for value in re.split(r"[,|]", proxy)):
        raise ValueError("published builds require a public HTTPS module proxy or direct resolution")
    return dict(env, GOENV="off", GOPROXY=proxy, GOPRIVATE="", GONOPROXY="none", GONOSUMDB="none",
                GOSUMDB="sum.golang.org", GOINSECURE="none")


def published_cache(go: str, version: str, work: Path, env: dict[str, str]) -> dict[str, str]:
    # Resolve immutable public source once in a newly created module cache.
    # An ambient cache may contain same-version candidate data, or a cached
    # parent module that shadows resolution of the nested command module.
    # Never seed or reuse it for a published artifact. All targets share this
    # invocation-owned cache; target GOPATH/bin directories stay separate.
    cache = work / "modcache"
    cache.mkdir()
    resolver = work / "resolve"
    resolver.mkdir()
    (resolver / "go.mod").write_text(f"module fastcert-release.invalid/resolve\n\ngo {SDK_GO_MINIMUM}\n", encoding="ascii")
    child = dict(env, GOMODCACHE=str(cache), GOPATH=str(work / "resolve-gopath"))
    child.pop("GOBIN", None)
    child.pop("GOFLAGS", None)
    result = subprocess.run([go, "mod", "download", "-json", f"{MODULE}@{version}"], cwd=resolver,
                            env=child, check=True, stdout=subprocess.PIPE, text=True)
    metadata = json.loads(result.stdout, object_pairs_hook=unique_dict)
    if (not isinstance(metadata, dict) or metadata.get("Path") != MODULE or metadata.get("Version") != version or
            metadata.get("Error") or any(not isinstance(metadata.get(key), str) or
                                         not re.fullmatch(r"h1:[A-Za-z0-9+/]{43}=", metadata[key]) for key in ("Sum", "GoModSum"))):
        raise ValueError("published source resolution did not prove its exact module version and checksums")
    return dict(env, GOMODCACHE=str(cache))


def within(path: str, base: str) -> bool:
    return path == base or path.startswith(base + "/")


def heavy(path: str) -> bool:
    return any(within(path, family) for family in HEAVY)


def assert_cli_packages(paths: set[str], tags: str) -> None:
    """Shared production CLI package/module boundary for source and binary checks."""
    if tags not in CLI_TAGS:
        raise ValueError(f"unsupported CLI tags {tags!r}")
    forbidden = sorted(p for p in paths if within(p, BASE + "/issuer/lego") or
                       within(p, BASE + "/dns/lego") or p.startswith("github.com/go-acme/lego"))
    if forbidden:
        raise ValueError(f"unexpected dependency in CLI {tags or 'full'}: {', '.join(forbidden)}")
    if tags:
        forbidden = sorted(p for p in paths if heavy(p))
        if forbidden:
            raise ValueError(f"unexpected dependency in CLI lite: {', '.join(forbidden)}")
    else:
        for provider in CLOUD:
            if BASE + "/dns/libdns/" + provider not in paths:
                raise ValueError(f"full CLI missing provider {provider}")


def verify_published_build_info(info: str, version: str, artifact: Artifact) -> None:
    rows = [line.split("\t")[1:] for line in info.splitlines() if line.startswith("\t")]
    if sum(row[:2] == ["path", MODULE] for row in rows) != 1 or not any(
            len(row) == 4 and row[:3] == ["mod", MODULE, version] and re.fullmatch(r"h1:[A-Za-z0-9+/]{43}=", row[3]) for row in rows):
        raise ValueError("published binary does not prove its exact source module and version")
    modules = {}
    for line in info.splitlines():
        fields = line.split()
        if not fields:
            continue
        if fields[0] == "=>":
            raise ValueError("published CLI has a dependency override")
        if fields[0] in ("mod", "dep"):
            if len(fields) < 3 or fields[1] in modules:
                raise ValueError("ambiguous published CLI module metadata")
            modules[fields[1]] = fields[2]
    if modules.get(MODULE) != version or any(pin != version for path, pin in modules.items() if within(path, BASE)):
        raise ValueError("published CLI contains mismatched internal source versions")
    settings = {}
    for row in rows:
        if len(row) == 2 and row[0] == "build":
            key, sep, value = row[1].partition("=")
            if not sep or key in settings:
                raise ValueError("ambiguous published binary build metadata")
            settings[key] = value
    expected_tags = "fastcert_lite" if artifact.variant == "lite" else ""
    if (settings.get("GOOS") != artifact.goos or settings.get("GOARCH") != artifact.goarch or
            settings.get("CGO_ENABLED") != "0" or settings.get("-tags", "") != expected_tags):
        raise ValueError("published binary platform or build variant metadata mismatch")
    assert_cli_packages(set(modules), expected_tags)


def published_binary(go: str, version: str, artifact: Artifact, work: Path, env: dict) -> Path:
    gopath = work / "gopath"
    child = dict(env, GOPATH=str(gopath))
    child.pop("GOBIN", None)
    # A version-qualified install does not use the current checkout's manifests.
    # GOFLAGS=-mod=readonly is unnecessary and incompatible with some Go versions
    # in this mode; source_module@version already disallows local replacements.
    child.pop("GOFLAGS", None)
    tags = ["-tags", "fastcert_lite"] if artifact.variant == "lite" else []
    subprocess.run([go, "install", "-trimpath", *tags, f"-ldflags=-s -w -X main.version={version}", f"{MODULE}@{version}"],
                   cwd=work, env=child, check=True)
    possible = (gopath / "bin" / artifact.binary, gopath / "bin" / f"{artifact.goos}_{artifact.goarch}" / artifact.binary)
    found = [p for p in possible if p.is_file() and not p.is_symlink()]
    if len(found) != 1:
        raise ValueError("version-qualified install did not produce exactly one expected binary")
    binary = found[0]
    info = subprocess.check_output([go, "version", "-m", str(binary)], cwd=work, env=child, text=True)
    verify_published_build_info(info, version, artifact)
    return binary


def build_one(root: Path, version: str, artifact: Artifact, work: Path, archive: Path, published: bool, env: dict) -> None:
    go = os.environ.get("GO", "go")
    child = dict(env, GOOS=artifact.goos, GOARCH=artifact.goarch)
    if published:
        binary = published_binary(go, version, artifact, work, child)
    else:
        binary = work / artifact.binary
        tags = ["-tags", "fastcert_lite"] if artifact.variant == "lite" else []
        subprocess.run([go, "build", "-mod=readonly", "-trimpath", *tags, f"-ldflags=-s -w -X main.version={version}", "-o", str(binary), "."],
                       cwd=root / "cmd/fastcert", env=child, check=True)
    files = {artifact.binary: binary, "LICENSE": root / "LICENSE", "README.md": root / "cmd/fastcert/README.md", "README.zh.md": root / "cmd/fastcert/README.zh.md"}
    write_archive(archive, artifact, files)


def remove_exact(directory: Path, names: set[str]) -> None:
    # Never recursively delete an existing user directory: remove verified
    # regular generated files only. Leave changed/unknown contents untouched.
    exact_files(directory, names)
    for name in sorted(names):
        (directory / name).unlink()
    directory.rmdir()


def previous_files(dest: Path, bundled: bool) -> set[str] | None:
    if dest.is_symlink():
        raise ValueError("output is a symlink")
    if not dest.exists():
        return None
    if not dest.is_dir():
        raise ValueError("output is not a directory")
    names = {p.name for p in dest.iterdir()}
    if names:
        if not {MANIFEST, SUMS}.issubset(names):
            raise ValueError("refusing to replace an unrecognized output directory")
        if bundled:
            verify_bundle(dest)
        else:
            verify(dest)
    return names


def publish_directory(stage: Path, dest: Path, bundled: bool) -> None:
    # Stage and destination are sibling-filesystem directories. An unrecognized
    # existing directory never gets renamed or deleted. Reverify immediately
    # before swapping, because build may take minutes.
    names = previous_files(dest, bundled)
    if names is None:
        stage.rename(dest)
        return
    backup = Path(tempfile.mkdtemp(prefix=".fastcert-previous-", dir=dest.parent))
    backup.rmdir()
    dest.rename(backup)
    try:
        exact_files(backup, names)
        stage.rename(dest)
    except BaseException:
        if not dest.exists():
            backup.rename(dest)
        raise
    # A conflicting writer changing the old directory causes a safe stop and
    # leaves the backup, rather than recursively removing anything unknown.
    remove_exact(backup, names)


def build(root: Path, dest: Path, version: str, platforms: tuple[str, ...], variants: tuple[str, ...], published: bool = False) -> dict:
    version = version_of(version)
    plans = matrix(version, platforms, variants)
    # Every validation above and the existing-output ownership check below
    # precede any writes or build invocations.
    previous_files(dest, False)
    commit, dirty = git_state(root)
    if published and (dirty or version == "v0.0.0-dryrun"):
        raise ValueError("published artifacts require a clean checkout and an actual version")
    env = go_environment()
    if published:
        env = published_environment(env)
    with scratch(".fastcert-build-", dir=dest.parent) as temp:
        staging = temp / "output"
        staging.mkdir()
        if published:
            # No inherited GOMODCACHE, persisted GOENV or candidate cache can
            # supply modules to the publish invocation.
            env = published_cache(os.environ.get("GO", "go"), version, temp, env)
        for artifact in plans:
            print(f"Building {artifact.archive}", flush=True)
            with scratch("target-", dir=temp) as work:
                build_one(root, version, artifact, work, staging / artifact.archive, published, env)
        after, after_dirty = git_state(root, temp)
        if after != commit or (published and after_dirty):
            raise ValueError("source checkout changed during artifact build")
        metadata = manifest_for(version, commit, dirty or after_dirty, "published" if published else "checkout", plans, staging)
        (staging / MANIFEST).write_bytes(canonical_json(metadata))
        (staging / SUMS).write_bytes(sums_for(metadata))
        verify(staging, version, len(plans) == 12)
        publish_directory(staging, dest, False)
    return metadata


def host_platform() -> str:
    osname = {"linux": "linux", "darwin": "darwin", "win32": "windows"}.get(sys.platform)
    arch = {"x86_64": "amd64", "amd64": "amd64", "arm64": "arm64", "aarch64": "arm64"}.get(platform.machine().lower())
    if not osname or not arch:
        raise ValueError("unsupported native smoke-test platform")
    return f"{osname}/{arch}"


def smoke_binary(binary: Path, artifact: Artifact, version: str, work: Path, env: dict) -> None:
    output = subprocess.check_output([str(binary), "version"], cwd=work, env=env, text=True).strip()
    if output != f"fastcert {version} ({PROVIDERS[artifact.variant]} built-in libdns providers)":
        raise ValueError(f"native {artifact.variant} version/provider count mismatch")
    listing = subprocess.check_output([str(binary), "dns", "list", "--json", "--no-dotenv", "--path", str(work / "empty-state")],
                                      cwd=work, env=env, text=True)
    rows = json.loads(listing, object_pairs_hook=unique_dict)
    if not isinstance(rows, list) or not all(isinstance(row, dict) and isinstance(row.get("name"), str) for row in rows):
        raise ValueError("DNS provider listing is invalid")
    names = {row["name"] for row in rows}
    if len(rows) != len(names) or "manual" not in names or len(names) != PROVIDERS[artifact.variant] + 1:
        raise ValueError(f"native {artifact.variant} provider listing differs from the release contract")
    if any((provider in names) != (artifact.variant == "full") for provider in CLOUD):
        raise ValueError(f"native {artifact.variant} cloud provider listing differs from the release contract")


def smoke_environment(work: Path, source: dict[str, str] | None = None) -> dict[str, str]:
    """Run only informational commands without consuming ambient credentials or state."""
    keys = {"PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "LANG", "LC_ALL"}
    env = {k: v for k, v in (os.environ if source is None else source).items() if k.upper() in keys}
    return dict(env, HOME=str(work), USERPROFILE=str(work), TMPDIR=str(work), TEMP=str(work), TMP=str(work),
                XDG_CONFIG_HOME=str(work / "config"))


def published_cli_smoke(version: str, go: str, source: dict[str, str]) -> None:
    """Independent native Full/Lite source installations without creating release artifacts."""
    version = version_of(version)
    if version == "v0.0.0-dryrun":
        raise ValueError("published CLI smoke requires an actual version")
    env = published_environment(dict(source, GOWORK="off", GOTOOLCHAIN="local", CGO_ENABLED="0"))
    with scratch("fastcert-published-cli-") as root:
        env = published_cache(go, version, root, env)
        for artifact in matrix(version, (host_platform(),)):
            work = root / artifact.variant
            work.mkdir()
            binary = published_binary(go, version, artifact, work, dict(env, GOOS=artifact.goos, GOARCH=artifact.goarch))
            smoke_binary(binary, artifact, version, work, smoke_environment(work, source))
            print(f"published CLI {artifact.variant} source installation verified: {version}", flush=True)


def extract_binary(directory: Path, artifact: Artifact, target: Path) -> None:
    name = f"{artifact.base}/{artifact.binary}"
    if artifact.goos == "windows":
        with zipfile.ZipFile(directory / artifact.archive) as archive, archive.open(name) as stream, target.open("xb") as out:
            shutil.copyfileobj(stream, out)
    else:
        with tarfile.open(directory / artifact.archive, "r:gz") as archive:
            stream = archive.extractfile(name)
            if stream is None:
                raise ValueError("missing archive binary")
            with stream, target.open("xb") as out:
                shutil.copyfileobj(stream, out)
    target.chmod(0o755)


def smoke_installer(root: Path, directory: Path, artifact: Artifact, version: str, work: Path, env: dict) -> None:
    # Test the real get.sh while isolating both downloads and "latest" lookup.
    # The curl fixture only answers this exact release's URLs using verified
    # local archive bytes; unknown URLs fail, never reach any remote service.
    if sys.platform == "win32":
        print("POSIX installer not exercised on Windows; native binary smoke passed")
        return
    shim = work / "shim"
    shim.mkdir()
    curl = shim / "curl"
    curl.write_text("""#!/usr/bin/env python3
import os, pathlib, shutil, sys
args = sys.argv[1:]
url = args[-1]
tag = os.environ["SMOKE_TAG"]
base = "https://github.com/fastabc/fastcert/releases/"
if url == base + "latest" and "-w" in args:
    print(base + "tag/" + tag.replace("/", "%2F"), end="")
    sys.exit(0)
prefix = base + "download/" + tag + "/"
if not url.startswith(prefix) or "-o" not in args:
    sys.exit(2)
name = url[len(prefix):]
if name not in (os.environ["SMOKE_ARCHIVE"], "SHA256SUMS"):
    sys.exit(2)
shutil.copyfile(pathlib.Path(os.environ["SMOKE_DIRECTORY"]) / name, args[args.index("-o") + 1])
""", encoding="utf-8")
    curl.chmod(0o755)
    child = dict(env, PATH=str(shim) + os.pathsep + env.get("PATH", ""), SMOKE_TAG=PREFIX + version,
                 SMOKE_ARCHIVE=artifact.archive, SMOKE_DIRECTORY=str(directory))
    for tag in (PREFIX + version, "latest"):
        install = work / ("install-explicit" if tag != "latest" else "install-latest")
        subprocess.run(["sh", str(root / "get.sh"), "--repo", "fastabc/fastcert", "--" + artifact.variant,
                        "--version", tag, "--dir", str(install)], cwd=work, env=child, check=True)
        binary = install / artifact.binary
        if sha256(binary) != sha256(work / artifact.binary):
            raise ValueError("installer did not install the verified archive binary")
        smoke_binary(binary, artifact, version, work, env)


def smoke(root: Path, directory: Path, version: str | None) -> None:
    metadata = verify(directory, version)
    plans = validate_manifest(metadata, version, False)
    native = [a for a in plans if a.platform == host_platform()]
    if {a.variant for a in native} != set(VARIANTS):
        raise ValueError("native smoke requires both full and lite host archives")
    with tempfile.TemporaryDirectory(prefix="fastcert-smoke-") as temp:
        for artifact in native:
            work = Path(temp) / artifact.variant
            work.mkdir()
            # No actual cloud credentials, config or .env files are read by the
            # CLI runtime or fixture installer during the smoke test.
            child = smoke_environment(work)
            binary = work / artifact.binary
            extract_binary(directory, artifact, binary)
            smoke_binary(binary, artifact, metadata["version"], work, child)
            smoke_installer(root, directory, artifact, metadata["version"], work, child)
    print("Native full/lite CLI smoke passed")


def note_bytes(path: Path) -> bytes:
    raw = read_small(path)
    if not raw.decode("utf-8").strip():
        raise ValueError("release notes must be nonempty UTF-8")
    return raw


def bundle_metadata(directory: Path, metadata: dict) -> dict:
    return {"schema": 1, "commit": metadata["commit"], "version": metadata["version"], "tag": metadata["tag"],
            "source_mode": metadata["source_mode"], "manifest_sha256": sha256(directory / MANIFEST),
            "checksums_sha256": sha256(directory / SUMS),
            "notes": {name: sha256(directory / name) for name in NOTES}}


def verify_bundle(directory: Path, commit: str | None = None, version: str | None = None, published: bool = False) -> dict:
    metadata = verify(directory, version, complete=True, bundled=True)
    if metadata["dirty"] or (commit is not None and metadata["commit"] != commit_of(commit)):
        raise ValueError("bundle commit mismatch or dirty source")
    if published and metadata["source_mode"] != "published":
        raise ValueError("release bundle does not contain published-source artifacts")
    if read_small(directory / "COMMIT") != (metadata["commit"] + "\n").encode("ascii"):
        raise ValueError("bundle COMMIT mismatch")
    for name in NOTES:
        note_bytes(directory / name)
    recorded = json_file(directory / BUNDLE)
    expected = bundle_metadata(directory, metadata)
    if recorded != expected or read_small(directory / BUNDLE) != canonical_json(expected):
        raise ValueError("bundle metadata, notes or checksum digest mismatch")
    return metadata


def bundle(source: Path, dest: Path, commit: str, version: str, sdk_notes: Path, cli_notes: Path, published: bool = False) -> None:
    commit, version = commit_of(commit), version_of(version)
    if source == dest or source in dest.parents or dest in source.parents:
        raise ValueError("bundle destination must be separate from source")
    metadata = verify(source, version, complete=True)
    if metadata["dirty"] or metadata["commit"] != commit or (published and metadata["source_mode"] != "published"):
        raise ValueError("bundle source commit or publication mode mismatch")
    notes = {name: note_bytes(path) for name, path in zip(NOTES, (sdk_notes, cli_notes))}
    previous_files(dest, True)
    with tempfile.TemporaryDirectory(prefix=".fastcert-bundle-", dir=dest.parent) as temp:
        stage = Path(temp) / "output"
        stage.mkdir()
        for name in (MANIFEST, SUMS, *(row["archive"] for row in metadata["artifacts"])):
            shutil.copyfile(source / name, stage / name)
        for name, raw in notes.items():
            (stage / name).write_bytes(raw)
        (stage / "COMMIT").write_text(commit + "\n", encoding="ascii")
        (stage / BUNDLE).write_bytes(canonical_json(bundle_metadata(stage, metadata)))
        verify_bundle(stage, commit, version, published)
        publish_directory(stage, dest, True)


def supplied_values(raw: list[str] | None, env: str, defaults: tuple[str, ...]) -> list[str] | tuple[str, ...]:
    if raw is not None:
        return raw
    if env in os.environ:
        return os.environ[env].split()
    return defaults


def main(argv: list[str], root: Path) -> int:
    root = Path(root).resolve()
    parser = argparse.ArgumentParser(prog="fastcert dist")
    subs = parser.add_subparsers(dest="action", required=True)

    b = subs.add_parser("build", help="build deterministic CLI archives in owned staging")
    b.add_argument("--version", default=os.environ.get("VERSION", "v0.0.0-dryrun"))
    b.add_argument("--output", default=os.environ.get("DIST_DIR"))
    b.add_argument("--platform", action="append")
    b.add_argument("--variant", action="append")
    b.add_argument("--published", action="store_true", help="build the real immutable module version via go install")

    for action in ("verify", "smoke"):
        p = subs.add_parser(action, help="check exact artifacts" if action == "verify" else "exercise native full/lite and the offline installer")
        p.add_argument("--output", default=os.environ.get("DIST_DIR"))
        p.add_argument("--version")
        if action == "verify":
            p.add_argument("--complete", action="store_true")

    p = subs.add_parser("bundle", help="stage exact archives, approved notes and commit metadata")
    p.add_argument("--output", default=os.environ.get("DIST_DIR"))
    p.add_argument("--destination", required=True)
    p.add_argument("--commit", required=True)
    p.add_argument("--version", required=True)
    p.add_argument("--sdk-notes", required=True, type=Path)
    p.add_argument("--cli-notes", required=True, type=Path)
    p.add_argument("--published", action="store_true")

    p = subs.add_parser("verify-bundle", help="recheck the sealed release bundle")
    p.add_argument("--output", required=True)
    p.add_argument("--commit", required=True)
    p.add_argument("--version", required=True)
    p.add_argument("--published", action="store_true")

    args = parser.parse_args(argv)
    directory = output_path(root, args.output)
    if args.action == "build":
        platforms = choices(supplied_values(args.platform, "PLATFORMS", PLATFORMS), PLATFORMS, "platform")
        variants = choices(supplied_values(args.variant, "VARIANTS", VARIANTS), VARIANTS, "variant")
        build(root, directory, args.version, platforms, variants, args.published)
    elif args.action == "verify":
        verify(directory, args.version, args.complete)
    elif args.action == "smoke":
        smoke(root, directory, args.version)
    elif args.action == "bundle":
        bundle(directory, output_path(root, args.destination), args.commit, args.version, args.sdk_notes, args.cli_notes, args.published)
    else:
        verify_bundle(directory, args.commit, args.version, args.published)
    return 0
