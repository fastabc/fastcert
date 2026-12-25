"""Offline release tests: signed commits/tags and disposable bare remotes only."""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import release
import inventory
import dist

VERSION = "v0.3.0"
BASE = inventory.BASE
CHANGELOG = """# Changelog

## Unreleased
### SDK
Unreleased text.

## [v0.3.0] — 2026-01-01

### SDK
- Pinned [integration](docs/host.md#setup).
- [外部](https://example.test/path)
- `[literal](not-a-link.md)`

[reference]: ./docs/other.md

```markdown
## [v0.3.0]
### SDK
[code](not-a-link.md)
```

#### API
SDK-only information.

### CLI
- [installer](get.sh).
- Full and Lite archives.

~~~sh
### CLI
~~~

## v0.2.0 — 2025-12-01
Historical content without new headings.
"""


class NotesTest(unittest.TestCase):
    def test_version_shape_and_unique_sections(self):
        for bad in ("Unreleased", "0.3.0", "v01.3.0", "v1.2.3-01", "v1.2.3-", "v1.2.3+metadata",
                    "v1.2.3/other", "v1.2.3-alpha..2"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                release.version(bad)
        for good in ("v0.3.0", "v1.2.3-alpha.1", "v1.2.3-rc.0"):
            self.assertEqual(release.version(good), good)
        sections = release.note_sections(CHANGELOG, VERSION)
        self.assertIn("SDK-only information", sections["sdk"])
        self.assertIn("### SDK", sections["sdk"])  # literal fenced text
        self.assertNotIn("Full and Lite", sections["sdk"])
        self.assertNotIn("Historical", sections["cli"])
        self.assertIn("~~~sh\n### CLI\n~~~", sections["cli"])
        for text in (
            "## v0.3.0\n### SDK\n\n### CLI\nhello",
            "## v0.3.0\n### SDK\nhello",
            "## v0.3.0\n### SDK\nhello\n### SDK\nrepeat\n### CLI\nhello",
            "## v0.3.0\n### SDK\nhello\n### CLI\nhello\n## v0.3.0\nagain",
            "## Unreleased\n### SDK\nhello\n### CLI\nhello",
            "## v0.3.0\n### SDK\nhello\n### CLI\n~~~\nunterminated",
        ):
            with self.subTest(text=text), self.assertRaises(ValueError):
                release.note_sections(text, VERSION)
        with self.assertRaises(ValueError):
            release.note_sections(CHANGELOG, "v0.2.0")

    def test_pin_relative_links_not_code_or_external(self):
        commit = "a" * 40
        text = release.pin_links(release.note_sections(CHANGELOG, VERSION)["sdk"], commit)
        base = release.GITHUB + "/blob/" + commit
        self.assertIn(base + "/docs/host.md#setup", text)
        self.assertIn(base + "/docs/other.md", text)
        self.assertIn("https://example.test/path", text)
        self.assertEqual(text.count("(not-a-link.md)"), 2)
        with self.assertRaisesRegex(ValueError, "escapes repository"):
            release.pin_links("[bad](../outside.md)", commit)

    def test_remote_ssh_alias_resolves_only_expected_host(self):
        url = "git@github-fastabc:fastabc/fastcert.git"
        with mock.patch.object(release, "command") as ssh:
            ssh.return_value.stdout = "hostname github.com\nuser git\nidentityfile discarded\n"
            self.assertEqual(release.remote_identity(Path("."), url), ("github", release.REPO))
            ssh.assert_called_once_with(Path("."), "ssh", "-G", "-l", "git", "github-fastabc")
            ssh.return_value.stdout = "hostname example.test\nuser git\n"
            with self.assertRaises(ValueError):
                release.remote_identity(Path("."), url)
        with self.assertRaises(ValueError):
            release.remote_identity(Path("."), "git@github.com:somebody/other.git")

    def test_ci_response_is_exact_approved_master_run(self):
        commit = "a" * 40
        response = dict(head_sha=commit, head_branch="master", event="push",
                        path=".github/workflows/ci.yml", status="completed", conclusion="success")
        with mock.patch.object(release, "command") as run:
            run.return_value.stdout = json.dumps(response)
            release.github_ci(Path("."), commit, "1234", True)
            for key, value in (("head_sha", "b"*40), ("head_branch", "other"), ("event", "pull_request"),
                               ("path", "other.yml"), ("status", "in_progress"), ("conclusion", "failure")):
                with self.subTest(key=key), self.assertRaises(ValueError):
                    run.return_value.stdout = json.dumps(response | {key: value})
                    release.github_ci(Path("."), commit, "1234", True)
        with self.assertRaisesRegex(ValueError, "--ci-run"):
            release.github_ci(Path("."), commit, None, True)


class PublicationTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="fastcert-publication-test-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.bundle = self.root / "bundle"
        self.bundle.mkdir()
        self.commit = "a" * 40
        self.info = {"version": VERSION, "commit": self.commit, "prerelease": False,
                     "sdk": {"title": VERSION + " (SDK)", "tag": VERSION},
                     "cli": {"title": VERSION + " (CLI)", "tag": "cmd/fastcert/" + VERSION}}
        self.bodies = {"sdk": "SDK note\n", "cli": "CLI note\n"}
        (self.bundle / "SDK.md").write_text(self.bodies["sdk"], encoding="utf-8")
        (self.bundle / "CLI.md").write_text(self.bodies["cli"], encoding="utf-8")
        names = ("fixture.tar.gz", "fixture.zip")
        for name in (*names, dist.SUMS):
            (self.bundle / name).write_bytes(name.encode())
        self.hashes = {name: dist.sha256(self.bundle / name) for name in (*names, dist.SUMS)}
        self.manifest = {"artifacts": [{"archive": name, "sha256": self.hashes[name]} for name in names]}
        for obj, method, replacement in (
            (dist, "verify_bundle", mock.Mock(return_value=self.manifest)),
            (release, "metadata", mock.Mock(return_value=self.info)),
            (release, "notes", mock.Mock(side_effect=lambda root, version, component, ref: self.bodies[component])),
        ):
            patch = mock.patch.object(obj, method, replacement)
            patch.start()
            self.addCleanup(patch.stop)
        self.releases = []
        self.assets = {}

    def release(self, component, **changes):
        info = self.info[component]
        return dict(id=1 if component == "sdk" else 2, name=info["title"], tag_name=info["tag"],
                    body=self.bodies[component], draft=False, prerelease=False) | changes

    def asset(self, name, **changes):
        return dict(name=name, state="uploaded", digest="sha256:" + self.hashes.get(name, "0"*64)) | changes

    def check(self):
        def github(root, executable, *args):
            self.assertEqual(root, self.root)
            self.assertEqual((executable, *args[:3]), ("gh", "api", "--paginate", "--slurp"))
            endpoint = args[3]
            if endpoint.endswith("/releases?per_page=100"):
                rows = self.releases
            else:
                ident = int(endpoint.split("/releases/")[1].split("/")[0])
                rows = self.assets.get(ident, [])
            return mock.Mock(stdout=json.dumps([rows[:1], rows[1:]]))
        with mock.patch.object(release, "command", side_effect=github):
            result = release.publication_check(self.root, VERSION, self.commit, self.bundle)
        dist.verify_bundle.assert_called_with(self.bundle, self.commit, VERSION, published=True)
        return result

    def test_absent_existing_sdk_and_partial_draft_resume(self):
        empty = self.check()
        self.assertFalse(empty["sdk_exists"])
        self.assertFalse(empty["cli_exists"])
        self.assertEqual(set(empty["missing_assets"]), set(self.hashes))
        self.releases = [self.release("sdk"), self.release("cli", draft=True)]
        self.assets = {2: [self.asset("fixture.zip")]}
        partial = self.check()
        self.assertTrue(partial["sdk_exists"])
        self.assertTrue(partial["cli_exists"])
        self.assertTrue(partial["cli_draft"])
        self.assertFalse(partial["cli_complete"])
        self.assertEqual(set(partial["missing_assets"]), {"fixture.tar.gz", dist.SUMS})
        self.assets[2] = [self.asset(name) for name in self.hashes]
        complete = self.check()
        self.assertTrue(complete["cli_complete"])
        self.assertTrue(complete["cli_draft"])
        self.assertEqual(complete["missing_assets"], [])
        self.releases[1]["draft"] = False
        self.assertFalse(self.check()["cli_draft"])

    def test_refuses_metadata_changes_and_sdk_draft(self):
        for field, value in (("name", "wrong"), ("body", "wrong"), ("prerelease", True), ("draft", None)):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "metadata differs"):
                self.releases = [self.release("cli", **{field: value})]
                self.check()
        self.releases = [self.release("sdk", draft=True)]
        with self.assertRaisesRegex(ValueError, "metadata differs"):
            self.check()
        self.releases = [self.release("cli"), self.release("cli", id=3)]
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.check()

    def test_refuses_unverifiable_or_extra_assets(self):
        self.releases = [self.release("cli")]
        for rows in (
            [self.asset("extra.zip")],
            [self.asset("fixture.zip", digest=None)],
            [self.asset("fixture.zip", digest="sha256:" + "0"*64)],
            [self.asset("fixture.zip", state="starter")],
            [self.asset("fixture.zip"), self.asset("fixture.zip")],
        ):
            with self.subTest(rows=rows), self.assertRaisesRegex(ValueError, "release asset"):
                self.assets = {2: rows}
                self.check()
        self.releases = [self.release("sdk")]
        self.assets = {1: [self.asset("fixture.zip")]}
        with self.assertRaisesRegex(ValueError, "release asset"):
            self.check()

    def test_rejects_unverified_bundle_notes_and_reserved_versions(self):
        (self.bundle / "CLI.md").write_text("different", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "bundle notes differ"), mock.patch.object(release, "command") as gh:
            release.publication_check(self.root, VERSION, self.commit, self.bundle)
        gh.assert_not_called()
        for value in ("v0.0.0", "v0.0.0-dryrun", "v0.3.0-testrelease.foo"):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "rehearsal"):
                release.publication_check(self.root, value, self.commit, self.bundle)


@unittest.skipUnless(all(shutil.which(c) for c in ("git", "ssh-keygen", "go")),
                     "Git, SSH signature tooling, and Go manifest parser are required")
class ReleaseTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="fastcert-release-fixture-")
        self.addCleanup(scratch.cleanup)
        self.base = Path(scratch.name).resolve()
        self.root = self.base / "checkout"
        self.remote = self.base / "remote.git"
        self.root.mkdir()
        self.git("init", "-q", "-b", "master")
        self.git("init", "--bare", "-q", str(self.remote), cwd=self.base)
        self.git("remote", "add", "origin", str(self.remote))
        self.git("config", "user.name", "FastCert Release Test")
        self.git("config", "user.email", "fixture@example.invalid")
        self.git("config", "gpg.format", "ssh")
        self.git("config", "commit.gpgsign", "false")
        self.git("config", "tag.gpgsign", "false")
        self.git("config", "push.followTags", "true")
        self.git("config", "core.hooksPath", ".git/hooks")
        key = self.base / "key"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                       check=True, capture_output=True)
        allowed = self.base / "allowed_signers"
        self.allowed = allowed
        allowed.write_text("fixture@example.invalid " + key.with_suffix(".pub").read_text(), encoding="utf-8")
        self.git("config", "user.signingkey", str(key))
        self.git("config", "gpg.ssh.allowedSignersFile", str(allowed))
        roles = {".": "sdk", "optional/driver": "sdk", "cmd/fastcert": "cli", "test/local": "test"}
        self.write("tools/release-policy.json", json.dumps({"roles": roles}))
        self.write("go.mod", f"module {BASE}\n\ngo 1.25.5\n\nrequire {inventory.FASTKIT} v0.2.0\n")
        self.write("optional/driver/go.mod", f"module {BASE}/optional/driver\n\ngo 1.26.0\n\nrequire {BASE} {VERSION}\n")
        self.write("cmd/fastcert/go.mod", f"module {BASE}/cmd/fastcert\n\ngo 1.27.5\n\nrequire {BASE}/optional/driver {VERSION}\n")
        self.write("test/local/go.mod", f"module {BASE}/test/local\n\ngo 1.26.0\n\nrequire {BASE} v0.0.0\n\nreplace {BASE} => ../..\n")
        self.write("CHANGELOG.md", CHANGELOG)
        self.commit = self.sign_commit("initial candidate")
        self.sdk = {VERSION, "optional/driver/" + VERSION}
        self.cli = "cmd/fastcert/" + VERSION

    def git(self, *args, cwd=None):
        return subprocess.run(["git", *args], cwd=cwd or self.root, text=True,
                              check=True, capture_output=True).stdout.strip()

    def write(self, name, text):
        p = self.root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")

    def sign_commit(self, message):
        self.git("add", ".")
        self.git("commit", "-q", "-S", "-m", message)
        return self.git("rev-parse", "HEAD")

    def tags(self, remote=False):
        return set(self.git("tag", "--list", cwd=self.remote if remote else self.root).splitlines())

    def apply_tags(self):
        return release.tag_candidate(self.root, VERSION, self.commit, "origin", apply=True)

    def push(self, component, apply=False):
        return release.push_tags(self.root, VERSION, self.commit, "origin", component, apply=apply)

    def test_notes_from_approved_commit_not_worktree_and_latest(self):
        old = release.notes(self.root, VERSION, "sdk", self.commit)
        self.assertIn(self.commit, old)
        self.assertIn(f"/releases/tag/{self.cli}", old)
        self.write("CHANGELOG.md", CHANGELOG.replace("SDK-only information", "Changed later"))
        self.sign_commit("later content")
        self.assertEqual(release.notes(self.root, VERSION, "sdk", self.commit), old)
        self.assertIn("Changed later", release.notes(self.root, VERSION, "sdk", "HEAD"))
        stable = release.metadata(self.root, VERSION, self.commit)
        prerelease = release.metadata(self.root, VERSION + "-alpha.1", self.commit)
        self.assertEqual(stable["sdk"]["title"], VERSION + " (SDK)")
        self.assertEqual(stable["cli"]["title"], VERSION + " (CLI)")
        self.assertTrue(stable["cli"]["latest"])
        self.assertFalse(stable["sdk"]["latest"])
        self.assertTrue(prerelease["prerelease"])
        self.assertFalse(prerelease["cli"]["latest"])

    def test_dryrun_dirty_unsigned_and_wrong_sha_stop(self):
        result = release.tag_candidate(self.root, VERSION, None, "origin")
        self.assertTrue(result["dry_run"])
        self.assertEqual(set(result["missing"]), self.sdk | {self.cli})
        self.assertEqual(self.tags(), set())
        self.assertEqual(self.tags(True), set())
        with self.assertRaisesRegex(ValueError, "explicit full"):
            release.tag_candidate(self.root, VERSION, None, "origin", apply=True)
        self.write("dirty.txt", "untracked")
        with self.assertRaisesRegex(ValueError, "commit all"):
            self.apply_tags()
        self.git("add", "dirty.txt")
        self.git("commit", "-q", "--no-gpg-sign", "-m", "unsigned")
        with self.assertRaisesRegex(ValueError, "SSH signature"):
            release.tag_candidate(self.root, VERSION, self.git("rev-parse", "HEAD"), "origin")
        with self.assertRaisesRegex(ValueError, "checkout HEAD"):
            self.apply_tags()
        self.assertEqual(self.tags(), set())

    def test_rehearsal_versions_never_reach_tag_push_or_verify(self):
        self.assertEqual(release.metadata(self.root, "v0.0.0-dryrun", self.commit)["version"], "v0.0.0-dryrun")
        for value in ("v0.0.0", "v0.0.0-dryrun", "v0.3.0-testrelease.synthetic"):
            with self.subTest(value=value):
                for action in (
                    lambda: release.tag_candidate(self.root, value, self.commit, "origin", apply=True),
                    lambda: release.push_tags(self.root, value, self.commit, "origin", "sdk", apply=True),
                    lambda: release.verify_tags(self.root, value, self.commit, "origin"),
                ):
                    with self.assertRaisesRegex(ValueError, "rehearsal"):
                        action()
        self.assertFalse(self.tags())
        self.assertFalse(self.tags(True))

    def test_signed_tags_resume_atomic_sdk_one_cli_trigger(self):
        result = self.apply_tags()
        self.assertEqual(set(result["missing"]), self.sdk | {self.cli})
        self.assertEqual(self.tags(), self.sdk | {self.cli})
        self.assertEqual(self.apply_tags()["missing"], [])
        with self.assertRaisesRegex(ValueError, "SDK modules"):
            self.push("cli", apply=True)
        with self.assertRaisesRegex(ValueError, "remote tag set"):
            release.verify_tags(self.root, VERSION, self.commit, "origin")
        # Simulate resumed publication with a previously verified SDK subset.
        self.git("push", "-q", "--no-follow-tags", "origin", f"refs/tags/{VERSION}:refs/tags/{VERSION}")
        self.assertEqual(self.tags(True), {VERSION})
        self.assertEqual(set(self.push("sdk")["pending"]), self.sdk - {VERSION})
        self.assertEqual(self.tags(True), {VERSION})
        self.push("sdk", apply=True)
        self.assertEqual(self.tags(True), self.sdk)
        self.assertEqual(self.push("sdk", apply=True)["pending"], [])
        release.verify_tags(self.root, VERSION, self.commit, "origin", component="sdk")
        with mock.patch.object(release, "published_sdk", side_effect=ValueError("SDK proof failed")):
            with self.assertRaisesRegex(ValueError, "proof failed"):
                self.push("cli", apply=True)
        self.assertEqual(self.tags(True), self.sdk)
        with mock.patch.object(release, "published_sdk") as proof:
            self.push("cli")  # default dry-run never invokes source consumers
            proof.assert_not_called()
            self.push("cli", apply=True)
            proof.assert_called_once_with(self.root, VERSION)
        self.assertEqual(self.tags(True), self.sdk | {self.cli})
        release.verify_tags(self.root, VERSION, self.commit, "origin")

    def test_explicit_signers_override_never_changes_git_config(self):
        missing = self.base / "missing_signers"
        self.git("config", "gpg.ssh.allowedSignersFile", str(missing))
        with self.assertRaisesRegex(ValueError, "verify-commit"):
            self.apply_tags()
        with self.assertRaisesRegex(ValueError, "existing regular"):
            release.tag_candidate(self.root, VERSION, self.commit, "origin", allowed_signers=missing)
        self.assertEqual(self.tags(), set())
        release.tag_candidate(self.root, VERSION, self.commit, "origin", apply=True,
                              allowed_signers=self.allowed)
        release.push_tags(self.root, VERSION, self.commit, "origin", "sdk", apply=True,
                          allowed_signers=self.allowed)
        release.verify_tags(self.root, VERSION, self.commit, "origin", "sdk", self.allowed)
        self.assertEqual(self.git("config", "--get", "gpg.ssh.allowedSignersFile"), str(missing))
        self.assertEqual(self.tags(True), self.sdk)

    def test_atomic_rejection_preserves_remote_refs(self):
        self.apply_tags()
        hook = self.remote / "hooks/update"
        hook.write_text(f"#!/bin/sh\n[ \"$1\" != \"refs/tags/optional/driver/{VERSION}\" ]\n", encoding="utf-8")
        hook.chmod(0o700)
        with self.assertRaisesRegex(ValueError, "git push failed"):
            self.push("sdk", apply=True)
        self.assertEqual(self.tags(True), set())
        hook.unlink()
        self.push("sdk", apply=True)
        self.assertEqual(self.tags(True), self.sdk)

    def test_conflicting_remote_or_unsigned_local_never_retagged(self):
        self.git("tag", VERSION)
        with self.assertRaisesRegex(ValueError, "annotated SSH"):
            self.apply_tags()
        self.git("tag", "-d", VERSION)
        self.write("new.txt", "new candidate")
        second = self.sign_commit("other commit")
        self.git("tag", "-s", "-m", "other", VERSION, second)
        self.git("push", "--no-follow-tags", "origin", f"refs/tags/{VERSION}:refs/tags/{VERSION}")
        remote_before = self.git("rev-parse", f"refs/tags/{VERSION}", cwd=self.remote)
        self.git("tag", "-d", VERSION)
        self.git("checkout", "-q", "--detach", self.commit)
        with self.assertRaisesRegex(ValueError, "remote tag is different"):
            self.apply_tags()
        self.assertEqual(self.tags(), set())
        self.assertEqual(self.git("rev-parse", f"refs/tags/{VERSION}", cwd=self.remote), remote_before)

    def test_remote_same_commit_different_tag_object_requires_reconciliation(self):
        self.apply_tags()
        self.git("push", "--no-follow-tags", "origin", f"refs/tags/{VERSION}:refs/tags/{VERSION}")
        self.git("tag", "-d", VERSION)
        with self.assertRaisesRegex(ValueError, "fetch that exact tag"):
            self.apply_tags()
        self.git("tag", "-s", "-m", "different signature object", VERSION, self.commit)
        with self.assertRaisesRegex(ValueError, "remote tag object differs"):
            self.apply_tags()
        self.assertEqual(self.tags(True), {VERSION})


if __name__ == "__main__":
    unittest.main()
