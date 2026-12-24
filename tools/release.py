"""Immutable FastCert release planning, signed tag preflight and pinned notes.

There is no GitHub Release write in this module. Only explicit --apply can
create local tags or send exact, previously verified tag objects to a remote.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import posixpath
import re
import subprocess
from urllib.parse import quote, urlsplit

import inventory

REPO = "fastabc/fastcert"
GITHUB = f"https://github.com/{REPO}"
CLI_DIR = "cmd/fastcert"
VERSION = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?\Z")
SHA = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
HEADING = re.compile(r"^ {0,3}(#{2,3})(?!#)[ \t]+(.+?)\s*$")
LINK = re.compile(r"(\]\([ \t]*)(<[^>\n]+>|[^\s()<>]+)(?=(?:\s+[\"'][^\n]*?[\"'])?\s*\))")
REFERENCE = re.compile(r"^( {0,3}\[[^\]\n]+\]:[ \t]*)(<[^>\n]+>|[^\s<>]+)")
INLINE_CODE = re.compile(r"(`+)(.*?)\1(?!`)")


class ReleaseError(ValueError):
    pass


def version(value):
    match = VERSION.fullmatch(value)
    if match is None or any(p.isdecimal() and len(p) > 1 and p[0] == "0"
                            for p in (match[4] or "").split(".")):
        raise ReleaseError("expected canonical vMAJOR.MINOR.PATCH[-PRERELEASE]")
    return value


def publication_version(value):
    version(value)
    if value == "v0.0.0" or value.startswith("v0.0.0-") or "-testrelease" in value.lower():
        raise ReleaseError("rehearsal versions cannot be tagged or published")
    return value


def full_sha(value):
    if not SHA.fullmatch(value):
        raise ReleaseError("an exact full commit SHA is required")
    return value


def command(root, executable, *args, check=True):
    # Do not expose command stderr or a remote URL containing credentials.
    env = os.environ.copy()
    env.update(GIT_TERMINAL_PROMPT="0", GIT_NO_REPLACE_OBJECTS="1")
    try:
        proc = subprocess.run([executable, *args], cwd=root, env=env, text=True,
                              encoding="utf-8", errors="replace", capture_output=True)
    except OSError as exc:
        raise ReleaseError(f"{executable} is unavailable") from exc
    if check and proc.returncode:
        action = args[2] if executable == "git" and args[0] == "-c" and len(args) > 2 else args[0]
        raise ReleaseError(f"{executable} {action} failed (exit {proc.returncode}); inspect locally")
    return proc


def git(root, *args):
    return command(root, "git", *args).stdout


def resolve_commit(root, ref):
    if ref != "HEAD":
        full_sha(ref)
    commit = git(root, "rev-parse", "--verify", "--end-of-options", ref + "^{commit}").strip()
    full_sha(commit)
    if ref != "HEAD" and commit != ref:
        raise ReleaseError("ref must identify the exact commit, not a tag object")
    return commit


def metadata(root, value, ref):
    value = version(value)
    commit = resolve_commit(root, ref)
    pre = "-" in value
    return {"version": value, "commit": commit, "prerelease": pre,
            "sdk": {"title": f"{value} (SDK)", "tag": value, "latest": False},
            "cli": {"title": f"{value} (CLI)", "tag": f"{CLI_DIR}/{value}", "latest": not pre}}


def markdown_lines(lines):
    """Yield (line, heading or None, fenced). Fence closers match type/length."""
    fence = None
    for line in lines:
        marker = FENCE.match(line)
        if fence is not None:
            yield line, None, True
            if marker and marker[1][0] == fence[0] and len(marker[1]) >= len(fence) and not marker[2].strip():
                fence = None
        elif marker and (marker[1][0] != "`" or "`" not in marker[2]):
            fence = marker[1]
            yield line, None, True
        else:
            heading = HEADING.match(line)
            item = None
            if heading:
                title = re.sub(r"\s+#+\s*$", "", heading[2]).strip()
                item = len(heading[1]), title
            yield line, item, False
    if fence is not None:
        raise ReleaseError("unclosed Markdown code fence")


def note_sections(changelog, value):
    version(value)
    lines = changelog.splitlines()
    headings = [(i, *h) for i, (_, h, _) in enumerate(markdown_lines(lines)) if h]
    version_header = re.compile(r"(?:\[" + re.escape(value) + r"\]|" + re.escape(value) + r")(?:\s+.*)?\Z")
    matches = [i for i, level, title in headings if level == 2 and version_header.fullmatch(title)]
    if len(matches) != 1:
        raise ReleaseError(f"expected exactly one changelog version section for {value}")
    start = matches[0]
    end = next((i for i, level, _ in headings if i > start and level == 2), len(lines))
    sub = [(i, title) for i, level, title in headings if start < i < end and level == 3]
    if len(sub) != 2 or {title for _, title in sub} != {"SDK", "CLI"}:
        raise ReleaseError("version section requires exactly one ### SDK and ### CLI (use #### for subsections)")
    sections = {}
    for n, (i, title) in enumerate(sub):
        stop = sub[n + 1][0] if n + 1 < len(sub) else end
        body = "\n".join(lines[i + 1:stop]).strip()
        if not body:
            raise ReleaseError(f"empty {title} notes for {value}")
        sections[title.lower()] = body
    return sections


def pinned_destination(destination, commit):
    bracket = destination.startswith("<")
    value = destination[1:-1] if bracket else destination
    try:
        parts = urlsplit(value)
    except ValueError as exc:
        raise ReleaseError("invalid changelog link") from exc
    if parts.scheme or parts.netloc or value.startswith("/"):
        return destination
    path = posixpath.normpath(parts.path or "CHANGELOG.md")
    if path == ".":
        path = ""
    if path == ".." or path.startswith("../"):
        raise ReleaseError("changelog link escapes repository root")
    fixed = f"{GITHUB}/blob/{commit}/{quote(path, safe='/%')}"
    if parts.query:
        fixed += "?" + parts.query
    if parts.fragment:
        fixed += "#" + parts.fragment
    return f"<{fixed}>" if bracket else fixed


def pin_links(text, commit):
    def replace(match):
        return match[1] + pinned_destination(match[2], commit)

    def plain(part):
        return LINK.sub(replace, part)

    out = []
    for line, _, fenced in markdown_lines(text.splitlines()):
        if fenced:
            out.append(line)
            continue
        line = REFERENCE.sub(replace, line)
        # Markdown inline code is not a link; preserve it verbatim.
        pieces, at = [], 0
        for code in INLINE_CODE.finditer(line):
            pieces.extend((plain(line[at:code.start()]), code[0]))
            at = code.end()
        pieces.append(plain(line[at:]))
        out.append("".join(pieces))
    return "\n".join(out)


def notes(root, value, component, ref):
    info = metadata(root, value, ref)
    if component not in ("sdk", "cli"):
        raise ReleaseError("unknown release component")
    changelog = git(root, "show", f"{info['commit']}:CHANGELOG.md")
    body = pin_links(note_sections(changelog, value)[component], info["commit"])
    other = "cli" if component == "sdk" else "sdk"
    counterpart = f"{GITHUB}/releases/tag/{info[other]['tag']}"
    return body + f"\n\nSee also [{info[other]['title']}]({counterpart}).\n"


def tag_specs(modules, value):
    """Dependency-first exact tags; integration modules can never be published."""
    value = version(value)
    targets = [d for d, m in modules.items() if m["role"] != "integration"]
    specs = [{"dir": d, "path": modules[d]["path"], "role": modules[d]["role"],
              "tag": value if d == "." else f"{d}/{value}"}
             for d in inventory.topology(modules, targets)]
    if (sum(s["role"] == "cli" for s in specs) != 1
            or not any(s["dir"] == CLI_DIR and s["role"] == "cli" for s in specs)
            or not any(s["dir"] == "." and s["role"] == "sdk" for s in specs)
            or any(s["role"] not in ("sdk", "cli") for s in specs)):
        raise ReleaseError("inventory has an invalid SDK/CLI release role")
    if any(s["role"] == "sdk" and modules[CLI_DIR]["path"] in modules[s["dir"]]["requires"]
           for s in specs):
        raise ReleaseError("SDK module must not depend on the CLI trigger module")
    # Even an independent SDK driver must precede the sole CLI trigger.
    return [s for s in specs if s["role"] == "sdk"] + [s for s in specs if s["role"] == "cli"]


def selected_signers(path):
    if path is None:
        return None
    try:
        resolved = Path(path).expanduser().resolve(strict=True)
        if resolved.is_file():
            return resolved
    except (OSError, RuntimeError):
        pass
    raise ReleaseError("selected allowed-signers path must be an existing regular file")


def verify_signature(root, kind, oid, allowed_signers):
    # An explicit trust file is scoped solely to verification. Never change
    # repository/global Git settings or select a replacement signing key.
    flags = ["-c", f"gpg.ssh.allowedSignersFile={allowed_signers}"] if allowed_signers else []
    git(root, *flags, f"verify-{kind}", oid)


def checked_candidate(root, value, commit, *, untracked, signatures, allowed_signers=None):
    publication_version(value)
    if Path(git(root, "rev-parse", "--show-toplevel").strip()).resolve() != Path(root).resolve():
        raise ReleaseError("release root is not the checked-out Git worktree")
    commit = resolve_commit(root, commit)
    if resolve_commit(root, "HEAD") != commit:
        raise ReleaseError("checkout HEAD is not the approved commit")
    status_args = ("--untracked-files=all",) if untracked else ("--untracked-files=no",)
    if git(root, "status", "--porcelain=v1", *status_args).strip():
        raise ReleaseError("commit all candidate changes before release")
    specs = tag_specs(inventory.validate(root, release=True, version=value), value)
    for component in ("sdk", "cli"):
        notes(root, value, component, commit)
    raw = git(root, "cat-file", "commit", commit).split("\n\n", 1)[0]
    if "gpgsig -----BEGIN SSH SIGNATURE-----" not in raw.splitlines():
        raise ReleaseError("candidate commit must carry an SSH signature")
    if signatures:
        verify_signature(root, "commit", commit, allowed_signers)
    return commit, specs


def local_objects(root):
    result = {}
    for line in git(root, "for-each-ref", "--format=%(refname) %(objectname)", "refs/tags").splitlines():
        ref, oid = line.split(" ", 1)
        result[ref.removeprefix("refs/tags/")] = full_sha(oid)
    return result


def verify_local_tag(root, tag, oid, commit, *, signature, allowed_signers):
    if git(root, "cat-file", "-t", oid).strip() != "tag":
        raise ReleaseError(f"{tag}: annotated SSH-signed tag required")
    raw = git(root, "cat-file", "tag", oid)
    header, _, body = raw.partition("\n\n")
    if (f"object {commit}" not in header.splitlines() or "type commit" not in header.splitlines()
            or f"tag {tag}" not in header.splitlines()
            or not body.rstrip().endswith("-----END SSH SIGNATURE-----")
            or "\n-----BEGIN SSH SIGNATURE-----\n" not in "\n" + body
            or git(root, "rev-parse", "--verify", oid + "^{commit}").strip() != commit):
        raise ReleaseError(f"{tag}: signed tag identity or commit differs from approved candidate")
    if signature:
        verify_signature(root, "tag", oid, allowed_signers)


def github_ssh_host(root, host):
    if host == "github.com":
        return True
    if host is None or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", host):
        return False
    # The user's Git remote uses an OpenSSH Host alias. -G resolves local
    # config without opening a connection. Never print the config output.
    config = command(root, "ssh", "-G", "-l", "git", host).stdout
    fields = {}
    for line in config.splitlines():
        key, _, value = line.partition(" ")
        if key in ("hostname", "user"):
            fields[key] = value.strip()
    return fields == {"hostname": "github.com", "user": "git"}


def remote_identity(root, url):
    # Compare fetch and push destinations without leaking their URLs. Local
    # filesystem remotes are supported for disposable/offline rehearsals.
    scp = re.fullmatch(r"git@([A-Za-z0-9][A-Za-z0-9.-]*):(fastabc/fastcert)(?:\.git)?", url)
    if scp and github_ssh_host(root, scp[1]):
        return ("github", REPO)
    try:
        p = urlsplit(url)
        path = p.path.rstrip("/").removesuffix(".git")
        if path == f"/{REPO}" and (
            (p.scheme == "https" and p.hostname == "github.com" and p.port in (None, 443))
            or (p.scheme == "ssh" and p.username == "git" and p.port in (None, 22, 443)
                and github_ssh_host(root, p.hostname))
        ):
            return ("github", REPO)
        if not p.scheme and not p.netloc and ":" not in url:
            return ("local", str((Path(root) / url).resolve()))
        if p.scheme == "file" and p.netloc in ("", "localhost"):
            return ("local", str(Path(p.path).resolve()))
    except ValueError:
        pass
    raise ReleaseError("release remote must be the FastCert GitHub repository or an explicit local fixture")


def preflight_remote(root, remote):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]*", remote) or remote not in git(root, "remote").splitlines():
        raise ReleaseError("select one configured Git remote name")
    fetched = git(root, "remote", "get-url", "--all", remote).splitlines()
    pushed = git(root, "remote", "get-url", "--push", "--all", remote).splitlines()
    if len(fetched) != 1 or len(pushed) != 1:
        raise ReleaseError("release remote must have one fetch and one push destination")
    identity = remote_identity(root, fetched[0])
    if identity != remote_identity(root, pushed[0]):
        raise ReleaseError("release fetch and push destinations differ")
    return identity[0]


def remote_objects(root, remote, tags):
    refs = [f"refs/tags/{tag}" for tag in tags]
    raw = git(root, "ls-remote", "--tags", remote, *[p for ref in refs for p in (ref, ref + "^{}")])
    found = {}
    for line in raw.splitlines():
        oid, ref = line.split("\t", 1)
        if ref.startswith("refs/tags/"):
            tag = ref.removeprefix("refs/tags/")
            found[tag] = full_sha(oid)
    return {tag: (found[tag], found.get(tag + "^{}")) for tag in tags if tag in found}


def inspect_tags(root, value, commit, specs, remote=None, *, signature=True, require_local=False, allowed_signers=None):
    tags = [s["tag"] for s in specs]
    locals_ = local_objects(root)
    remote_ = remote_objects(root, remote, tags) if remote else {}
    missing = []
    for tag in tags:
        oid = locals_.get(tag)
        published = remote_.get(tag)
        if oid:
            verify_local_tag(root, tag, oid, commit, signature=signature, allowed_signers=allowed_signers)
        else:
            missing.append(tag)
        if published is not None:
            obj, peeled = published
            if peeled != commit:
                raise ReleaseError(f"{tag}: remote tag is different or not annotated; never move it")
            if oid is None:
                raise ReleaseError(f"{tag}: remote tag exists; fetch that exact tag and verify its signature first")
            if oid != obj:
                raise ReleaseError(f"{tag}: remote tag object differs; never recreate a published signature")
    if require_local and missing:
        raise ReleaseError("missing local signed tag(s): " + ", ".join(missing))
    sdk = {s["tag"] for s in specs if s["role"] == "sdk"}
    cli = f"{CLI_DIR}/{value}"
    if cli in remote_ and not sdk <= remote_.keys():
        raise ReleaseError("CLI trigger already exists but SDK tag set is incomplete")
    return locals_, remote_, missing


def github_pages(root, endpoint):
    # Explicit paginated GET. Malformed responses must never look like an
    # absent Release or an empty asset set.
    raw = command(root, "gh", "api", "--paginate", "--slurp",
                  f"repos/{REPO}/{endpoint}?per_page=100").stdout
    try:
        pages = json.loads(raw)
        if not isinstance(pages, list) or any(not isinstance(page, list) for page in pages):
            raise ValueError("invalid pages")
        entries = [item for page in pages for item in page]
        if any(not isinstance(item, dict) for item in entries):
            raise ValueError("invalid item")
        return entries
    except (TypeError, ValueError) as exc:
        raise ReleaseError("could not verify paginated GitHub response") from exc


def github_releases(root, value, remote_):
    # A Release without the corresponding immutable tag needs explicit
    # owner reconciliation, not a new tag created by this tool.
    entries = github_pages(root, "releases")
    for tag in (value, f"{CLI_DIR}/{value}"):
        matches = [item for item in entries if item.get("tag_name") == tag]
        if len(matches) > 1 or (matches and tag not in remote_):
            raise ReleaseError(f"{tag}: existing GitHub Release needs explicit reconciliation")


def publication_check(root, value, commit, bundle):
    """Read-only retry guard. CI separately verifies exact remote Git tags."""
    import dist

    publication_version(value)
    info = metadata(root, value, full_sha(commit))
    bundle = Path(root) / bundle
    manifest = dist.verify_bundle(bundle, commit, value, published=True)
    expected_assets = {row["archive"]: row["sha256"] for row in manifest["artifacts"]}
    expected_assets[dist.SUMS] = dist.sha256(bundle / dist.SUMS)
    bodies = {}
    for component, filename in zip(("sdk", "cli"), dist.NOTES):
        body = notes(root, value, component, commit)
        if dist.note_bytes(bundle / filename) != body.encode("utf-8"):
            raise ReleaseError(f"{component}: bundle notes differ from pinned commit")
        bodies[component] = body

    releases = github_pages(root, "releases")
    result = {"commit": commit, "version": value, "sdk_exists": False, "cli_exists": False,
              "missing_assets": sorted(expected_assets), "cli_complete": False, "cli_draft": False}
    for component in ("sdk", "cli"):
        expected = info[component]
        matches = [entry for entry in releases if entry.get("tag_name") == expected["tag"]]
        if not matches:
            continue
        if len(matches) != 1:
            raise ReleaseError(f"{component}: duplicate GitHub releases require reconciliation")
        actual = matches[0]
        body = actual.get("body")
        draft = actual.get("draft")
        if (actual.get("name") != expected["title"] or type(draft) is not bool
                or (component == "sdk" and draft)
                or actual.get("prerelease") is not info["prerelease"]
                or not isinstance(body, str)
                or body.replace("\r\n", "\n").rstrip("\n") != bodies[component].rstrip("\n")):
            raise ReleaseError(f"{component}: existing GitHub release metadata differs from validated bundle")
        release_id = actual.get("id")
        if type(release_id) is not int or release_id <= 0:
            raise ReleaseError(f"{component}: invalid GitHub release identity")
        assets = github_pages(root, f"releases/{release_id}/assets")
        allowed = expected_assets if component == "cli" else {}
        seen = set()
        for asset in assets:
            name = asset.get("name")
            if (not isinstance(name, str) or name in seen or name not in allowed
                    or asset.get("state") != "uploaded" or asset.get("digest") != f"sha256:{allowed[name]}"):
                raise ReleaseError(f"{component}: existing release asset is extra, repeated, incomplete or has a different digest")
            seen.add(name)
        result[component + "_exists"] = True
        if component == "cli":
            result["cli_draft"] = draft
            result["missing_assets"] = sorted(expected_assets.keys() - seen)
            result["cli_complete"] = not result["missing_assets"]
    return result


def github_ci(root, commit, run_id, required):
    if run_id is None:
        if required:
            raise ReleaseError("real GitHub publication requires --ci-run for the approved commit")
        return
    if not re.fullmatch(r"[1-9][0-9]*", run_id):
        raise ReleaseError("CI run ID must be the exact numeric run ID")
    raw = command(root, "gh", "api", f"repos/{REPO}/actions/runs/{run_id}").stdout
    try:
        run = json.loads(raw)
    except ValueError as exc:
        raise ReleaseError("invalid GitHub CI response") from exc
    if (run.get("head_sha") != commit or run.get("head_branch") != "master"
            or run.get("event") != "push" or run.get("path") != ".github/workflows/ci.yml"
            or run.get("status") != "completed" or run.get("conclusion") != "success"):
        raise ReleaseError("CI must have completed successfully on the approved master commit")


def tag_candidate(root, value, commit, remote, *, apply=False, ci_run=None, allowed_signers=None):
    if apply and commit is None:
        raise ReleaseError("--apply requires an explicit full --commit SHA")
    allowed_signers = selected_signers(allowed_signers)
    commit, specs = checked_candidate(root, value, commit or "HEAD", untracked=True, signatures=True,
                                      allowed_signers=allowed_signers)
    remote_kind = preflight_remote(root, remote)
    _, remote_, missing = inspect_tags(root, value, commit, specs, remote, allowed_signers=allowed_signers)
    if remote_kind == "github":
        github_releases(root, value, remote_)
        github_ci(root, commit, ci_run, apply)
    if apply:
        for tag in missing:
            # No -f; a partially completed batch can be resumed at this SHA.
            git(root, "-c", "gpg.format=ssh", "tag", "-s", "-m", f"FastCert {tag}", "--", tag, commit)
        inspect_tags(root, value, commit, specs, remote, require_local=True, allowed_signers=allowed_signers)
    return {"commit": commit, "dry_run": not apply, "tags": specs, "missing": missing,
            "ci_verified": remote_kind == "github" and ci_run is not None}


def verify_tags(root, value, commit, remote=None, component="all", allowed_signers=None):
    allowed_signers = selected_signers(allowed_signers)
    commit, specs = checked_candidate(root, value, full_sha(commit), untracked=False,
                                      signatures=allowed_signers is not None, allowed_signers=allowed_signers)
    if component == "sdk":
        specs = [s for s in specs if s["role"] == "sdk"]
    elif component != "all":
        raise ReleaseError("unknown verify component")
    if remote:
        preflight_remote(root, remote)
    _, remote_, _ = inspect_tags(root, value, commit, specs, remote,
                                 signature=allowed_signers is not None, require_local=True, allowed_signers=allowed_signers)
    if remote and set(remote_) != {s["tag"] for s in specs}:
        raise ReleaseError("remote tag set is incomplete")
    # CI verifies annotated SSH signature presence and exact object/commit
    # identity. Actual local tag/push operations also verify signatures with
    # the repository's trusted SSH allowed-signers configuration.
    return {"commit": commit, "tags": [s["tag"] for s in specs], "remote": bool(remote)}


def published_sdk(root, value):
    import checks
    result = checks.main(["consumer", "--mode", "published", "--version", value,
                         "--component", "sdk"], root)
    if result not in (None, 0):
        raise ReleaseError("published SDK consumer verification failed")


def push_tags(root, value, commit, remote, component, *, apply=False, ci_run=None, allowed_signers=None):
    if component not in ("sdk", "cli"):
        raise ReleaseError("unknown release component")
    allowed_signers = selected_signers(allowed_signers)
    commit, specs = checked_candidate(root, value, full_sha(commit), untracked=True, signatures=True,
                                      allowed_signers=allowed_signers)
    remote_kind = preflight_remote(root, remote)
    locals_, remote_, _ = inspect_tags(root, value, commit, specs, remote, require_local=True, allowed_signers=allowed_signers)
    if remote_kind == "github":
        github_releases(root, value, remote_)
        github_ci(root, commit, ci_run, apply)
    sdk = {s["tag"] for s in specs if s["role"] == "sdk"}
    if component == "cli" and not sdk <= remote_.keys():
        raise ReleaseError("publish and independently verify all SDK modules before the CLI trigger")
    pending = [s["tag"] for s in specs if s["role"] == component and s["tag"] not in remote_]
    if apply and pending:
        if component == "cli":
            published_sdk(root, value)
            # Re-read both local and remote refs after source verification,
            # before emitting the independent CLI trigger.
            locals2, remote2, _ = inspect_tags(root, value, commit, specs, remote, require_local=True, allowed_signers=allowed_signers)
            if locals_ != locals2 or remote_ != remote2:
                raise ReleaseError("tag set changed during published SDK verification; re-run preflight")
        refspecs = [f"{locals_[tag]}:refs/tags/{tag}" for tag in pending]
        flags = ["--atomic"] if component == "sdk" else []
        # Pin verified object IDs as sources, not aliases which can move.
        git(root, "push", *flags, "--no-follow-tags", remote, *refspecs)
        _, after, _ = inspect_tags(root, value, commit, specs, remote, require_local=True, allowed_signers=allowed_signers)
        if not set(pending) <= after.keys():
            raise ReleaseError("remote verification incomplete; re-run same-commit preflight")
    return {"commit": commit, "component": component, "dry_run": not apply,
            "pending": pending, "ci_verified": remote_kind == "github" and ci_run is not None,
            "published_sdk_required": component == "cli" and bool(pending)}


def main(argv, root):
    parser = argparse.ArgumentParser(prog="fastcert.py release", allow_abbrev=False)
    subs = parser.add_subparsers(dest="action", required=True)
    p = subs.add_parser("plan", allow_abbrev=False)
    p.add_argument("version", type=version)
    p = subs.add_parser("metadata", allow_abbrev=False)
    p.add_argument("version", type=version)
    p.add_argument("--ref", default="HEAD")
    p = subs.add_parser("notes", allow_abbrev=False)
    p.add_argument("version", type=version)
    p.add_argument("--ref", default="HEAD")
    p.add_argument("--component", choices=("sdk", "cli"), required=True)
    for action in ("tag", "push"):
        p = subs.add_parser(action, allow_abbrev=False)
        p.add_argument("version", type=version)
        p.add_argument("--commit", type=full_sha, required=action == "push")
        p.add_argument("--remote", default="origin")
        p.add_argument("--ci-run")
        p.add_argument("--allowed-signers", help="verify signatures against this explicit local trust file")
        flags = p.add_mutually_exclusive_group()
        flags.add_argument("--dry-run", action="store_true")
        flags.add_argument("--apply", action="store_true")
        if action == "push":
            p.add_argument("--component", choices=("sdk", "cli"), required=True)
    p = subs.add_parser("publication-check", allow_abbrev=False)
    p.add_argument("version", type=version)
    p.add_argument("--commit", type=full_sha, required=True)
    p.add_argument("--bundle", type=Path, required=True)
    p = subs.add_parser("verify-tags", allow_abbrev=False)
    p.add_argument("version", type=version)
    p.add_argument("--commit", type=full_sha, required=True)
    p.add_argument("--remote")
    p.add_argument("--allowed-signers", help="also cryptographically verify using this explicit local trust file")
    p.add_argument("--component", choices=("sdk", "all"), default="all")
    opt = parser.parse_args(argv)
    value = opt.version
    if opt.action == "notes":
        print(notes(root, value, opt.component, opt.ref), end="")
        return 0
    if opt.action == "metadata":
        result = metadata(root, value, opt.ref)
    elif opt.action == "plan":
        result = metadata(root, value, "HEAD")
        modules = inventory.records(root)
        specs = tag_specs(modules, value)
        by_path = {m["path"]: d for d, m in modules.items()}
        result.update(tags=specs, clean=not bool(git(root, "status", "--porcelain=v1").strip()),
                      dependencies={s["dir"]: sorted(by_path[p] for p in modules[s["dir"]]["requires"] if p in by_path)
                                    for s in specs},
                      go_minimum={s["dir"]: modules[s["dir"]]["floor"] for s in specs},
                      pre_tag_ci="candidate", trigger="cli", push_order=["sdk", "cli"])
    elif opt.action == "tag":
        result = tag_candidate(root, value, opt.commit, opt.remote, apply=opt.apply, ci_run=opt.ci_run, allowed_signers=opt.allowed_signers)
    elif opt.action == "push":
        result = push_tags(root, value, opt.commit, opt.remote, opt.component, apply=opt.apply, ci_run=opt.ci_run, allowed_signers=opt.allowed_signers)
    elif opt.action == "publication-check":
        result = publication_check(root, value, opt.commit, opt.bundle)
    else:
        result = verify_tags(root, value, opt.commit, opt.remote, opt.component, opt.allowed_signers)
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return 0
