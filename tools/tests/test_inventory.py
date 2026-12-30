"""Offline inventory tests against small disposable Git worktrees."""

import contextlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import inventory
import candidate
import dist
import release


BASE = inventory.BASE
KIT = inventory.FASTKIT
VERSION = "v0.2.0"


class VersionSyntaxTest(unittest.TestCase):
    def test_shared_version_syntax_and_contexts(self):
        for value in ("v1.2.3", "v1.2.3-alpha.1", "v1.2.3-rc.0"):
            self.assertTrue(inventory.release_version(value))
            self.assertEqual(candidate.version_arg(value, writeback=True), value)
            self.assertEqual(dist.version_of(value), value)
            self.assertEqual(release.publication_version(value), value)
        for value in ("", "v01.2.3", "v1.2.3-01", "v1.2.3-rc..1", "v1.2.3-", "v1.2.3/other", "v1.2.3\n"):
            self.assertFalse(inventory.release_version(value))
            for parse in (candidate.version_arg, dist.version_of, release.version):
                with self.subTest(value=value, parse=parse), self.assertRaises(ValueError):
                    parse(value)
        metadata = "v1.2.3+incompatible"
        self.assertTrue(inventory.release_version(metadata))
        for parse in (candidate.version_arg, dist.version_of, release.version):
            with self.subTest(parse=parse), self.assertRaises(ValueError):
                parse(metadata)
        rehearsal = "v0.0.0-dryrun"
        self.assertEqual(candidate.version_arg(rehearsal), rehearsal)
        self.assertEqual(dist.version_of("cmd/fastcert/" + rehearsal), rehearsal)
        self.assertEqual(release.version(rehearsal), rehearsal)
        with self.assertRaises(ValueError):
            candidate.version_arg(rehearsal, writeback=True)
        with self.assertRaises(ValueError):
            release.publication_version(rehearsal)
        self.assertFalse(inventory.release_version("v0.0.0"))
        for parse in (candidate.version_arg, dist.version_of, release.publication_version):
            with self.subTest(parse=parse), self.assertRaises(ValueError):
                parse("v0.0.0")
        self.assertEqual(release.version("v0.0.0"), "v0.0.0")  # metadata-only preview
        self.assertEqual(candidate.toolchain_version("go1.27rc1"), (1, 27, 0))
        with self.assertRaises(ValueError):
            inventory.go_version("go1.27rc1")


@unittest.skipUnless(shutil.which("go") and shutil.which("git"), "Go and Git are required")
class InventoryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="fastcert-inventory-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.git("init", "-q")
        self.roles = {".": "sdk", "optional/driver": "sdk", "tools-bin": "cli", "test/local": "integration"}
        self.write_policy()
        self.mod(".", "1.26.0", [(KIT, VERSION)])
        self.mod("optional/driver", "1.26.0", [(BASE, VERSION), (KIT, VERSION)])
        self.mod("tools-bin", "1.27.5", [(BASE, VERSION), (BASE + "/optional/driver", VERSION)])
        self.mod("test/local", "1.26.0", [(BASE, "v0.0.0")], extra=f"replace {BASE} => ../..")
        self.git("add", ".")

    def git(self, *args):
        subprocess.run(["git", *args], cwd=self.root, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def write_policy(self):
        p = self.root / inventory.POLICY
        p.parent.mkdir(parents=True, exist_ok=True)
        policy_roles = {d: ("test" if r == "integration" else r) for d, r in self.roles.items()}
        p.write_text(json.dumps({"roles": policy_roles}), encoding="utf-8")

    def mod(self, directory, floor, requirements=(), *, extra="", path=None):
        p = self.root / directory / "go.mod"
        p.parent.mkdir(parents=True, exist_ok=True)
        module = path or (BASE if directory == "." else BASE + "/" + directory)
        text = f"module {module}\n\ngo {floor}\n\n"
        if requirements:
            text += "require (\n" + "".join(f"\t{name} {version}\n" for name, version in requirements) + ")\n"
        if extra:
            text += "\n" + extra + "\n"
        p.write_text(text, encoding="utf-8")

    def assert_invalid(self, match, **kwargs):
        with self.assertRaisesRegex(ValueError, match):
            inventory.validate(self.root, **kwargs)

    def test_records_dependency_order_matrix_and_static_release(self):
        before = {p: p.read_bytes() for p in self.root.rglob("go.mod")}
        records = inventory.records(self.root)
        self.assertEqual(set(records), set(self.roles))
        self.assertEqual(records["tools-bin"]["role"], "cli")
        self.assertEqual(records["optional/driver"]["floor"], "1.26.0")
        self.assertEqual(records["test/local"]["manifest"]["Replace"][0]["New"]["Path"], "../..")
        self.assertEqual(inventory.topology(records, ["tools-bin"]), [".", "optional/driver", "tools-bin"])
        # A test-only manifest's local replacement and placeholder do not
        # block a valid static release closure.
        self.assertEqual(inventory.validate(self.root, release=True, version=VERSION), records)
        self.assertEqual(inventory.validate(self.root, targets=["."], release=True, version="v0.3.0"), records)
        self.assertEqual({p: p.read_bytes() for p in before}, before)
        self.assertEqual(list(self.root.rglob("go.sum")), [])

    def test_cli_check_and_version_are_read_only(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(inventory.main(["check", "--release", "--version", VERSION], self.root), 0)
        self.assertIn("4 modules", out.getvalue())
        self.assertIn("closure 3", out.getvalue())
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(inventory.main(["version"], self.root), 0)
        self.assertEqual(out.getvalue().strip(), VERSION)

    def test_ignore_untracked_and_deletion_are_distinct(self):
        (self.root / ".gitignore").write_text("scratch/\n", encoding="utf-8")
        self.mod("scratch/local", "1.27.5")
        self.assertEqual(set(inventory.records(self.root)), set(self.roles))
        self.mod("new/driver", "1.26.0")
        self.assert_invalid("unclassified=.*new/driver")
        self.roles["new/driver"] = "sdk"
        self.write_policy()
        self.assertIn("new/driver", inventory.validate(self.root))
        # Deleting a tracked manifest is not silently interpreted as a module.
        (self.root / "optional/driver" / "go.mod").unlink()
        self.assert_invalid("missing=.*optional/driver")

    def test_renamed_manifest_and_path_mismatch_fail(self):
        self.git("mv", "optional/driver", "optional/renamed")
        self.assert_invalid("inventory mismatch")
        del self.roles["optional/driver"]
        self.roles["optional/renamed"] = "sdk"
        self.write_policy()
        self.assert_invalid("module path mismatch")

    def test_missing_root_and_symlinked_manifest(self):
        p = self.root / "optional/driver/go.mod"
        p.unlink()
        p.symlink_to(self.root / "go.mod")
        self.assert_invalid("symlinked module manifest")
        p.unlink()
        (self.root / "go.mod").unlink()
        self.assert_invalid("missing root go.mod")

    def test_unknown_duplicate_or_missing_role_fails(self):
        self.roles["optional/driver"] = "optional"
        self.write_policy()
        self.assert_invalid("invalid module role")
        self.roles["optional/driver"] = "cli"
        self.write_policy()
        self.assert_invalid("exactly one CLI")
        self.roles["optional/driver"] = "sdk"
        self.roles["tools-bin"] = "sdk"
        self.write_policy()
        self.assert_invalid("exactly one CLI")
        (self.root / inventory.POLICY).write_text('{"roles":{".":"sdk",".":"sdk","tools-bin":"cli"}}', encoding="utf-8")
        self.assert_invalid("duplicate JSON key")

    def test_declared_floor_must_not_regress_and_must_name_exact_toolchain(self):
        manifests = {
            ".": [(KIT, VERSION)],
            "optional/driver": [(BASE, VERSION)],
            "tools-bin": [(BASE, VERSION)],
            "test/local": [(BASE, VERSION)],
        }
        for directory, requirements in manifests.items():
            original = (self.root / directory / "go.mod").read_text()
            minimum = "1.27.5" if directory == "tools-bin" else "1.26.0"
            too_low = "1.27.4" if directory == "tools-bin" else "1.25.5"
            for floor in (too_low, "1.27" if directory == "tools-bin" else "1.26"):
                with self.subTest(directory=directory, floor=floor):
                    self.mod(directory, floor, requirements)
                    self.assert_invalid(f"exact patch version at least {minimum}")
            (self.root / directory / "go.mod").write_text(original)

    def test_path_policy_and_floor_use_manifest_as_authority(self):
        self.mod("optional/driver", "1.26.1", [(BASE, VERSION)])
        self.assertEqual(inventory.validate(self.root)["optional/driver"]["floor"], "1.26.1")
        self.mod("optional/driver", "1.28.0", [(BASE, VERSION)])
        self.assert_invalid("Go minimum below dependency")
        self.mod("optional/driver", "1.26.0", [(BASE, VERSION)], path="github.com/fastabc/wrong")
        self.assert_invalid("module path mismatch")
        self.roles["../outside"] = "sdk"
        self.write_policy()
        self.assert_invalid("invalid module role policy")

    def test_integration_and_unknown_dependency_rejected(self):
        self.mod("optional/driver", "1.26.0", [(BASE + "/unclassified", VERSION)])
        self.assert_invalid("unknown internal requirement")
        self.mod("optional/driver", "1.26.0", [(BASE + "/test/local", VERSION)])
        self.assert_invalid("requires integration module")
        self.mod("optional/driver", "1.26.0", [(BASE, VERSION), (BASE + "-elsewhere", VERSION)])
        # A lookalike name is external, not a same-repository DAG edge.
        inventory.validate(self.root, release=True)
        self.assert_invalid("not source release targets", targets=["test/local"], release=True)

    def test_sdk_cannot_depend_on_cli_even_without_cycle(self):
        self.mod("tools-bin", "1.27.5", [(BASE, VERSION)])
        self.mod("optional/driver", "1.27.5", [(BASE + "/tools-bin", VERSION)])
        self.assert_invalid("SDK cannot require CLI module")

    def test_cycle_detection_includes_self_cycle(self):
        self.roles["other/driver"] = "sdk"
        self.write_policy()
        self.mod("other/driver", "1.26.0", [(BASE + "/optional/driver", VERSION)])
        self.mod("optional/driver", "1.26.0", [(BASE + "/other/driver", VERSION)])
        self.assert_invalid("module dependency cycle")
        self.mod("optional/driver", "1.26.0", [(BASE + "/optional/driver", VERSION)])
        self.assert_invalid("module dependency cycle")

    def test_root_and_child_fastkit_pins(self):
        self.mod(".", "1.26.0", [(KIT, VERSION), ("example.test/extra", "v1.0.0")])
        self.assert_invalid("root must require only FastKit")
        self.mod(".", "1.26.0", [(KIT, VERSION)])
        self.mod("optional/driver", "1.26.0", [(BASE, VERSION), (KIT, "v0.1.0")])
        self.assert_invalid("FastKit pins must match")

    def test_manifest_resolution_overrides_not_allowed(self):
        for directive in ("toolchain go1.28.0", f"exclude {KIT} v0.1.0"):
            with self.subTest(directive=directive):
                self.mod("optional/driver", "1.26.0", [(BASE, VERSION)], extra=directive)
                self.assert_invalid("toolchain/exclude")

    def test_replacements_exact_relative_same_repo_only(self):
        for bad in (
            f"replace {BASE} => ..",
            f"replace {BASE} => {self.root}",
            f"replace {BASE} {VERSION} => ../..",
            f"replace {BASE} => {BASE} v0.1.0",
            f"replace {KIT} => ../..",
            f"replace {BASE}/test/local => ../../test/local",
        ):
            with self.subTest(replacement=bad):
                self.mod("optional/driver", "1.26.0", [(BASE, VERSION)], extra=bad)
                self.assert_invalid("invalid replacement")
        self.mod("optional/driver", "1.26.0", [(BASE, "v0.0.0")])
        self.assert_invalid("placeholder version")
        self.mod("optional/driver", "1.26.0", [(BASE, "v0.0.0")], extra=f"replace {BASE} => ../..")
        inventory.validate(self.root)
        self.assert_invalid("expected v0.2.0", version=VERSION)
        self.assert_invalid("release manifest retains local replace", release=True)
        with self.assertRaisesRegex(ValueError, "release manifest retains local replace"):
            inventory.current_version(self.root)
        # Static selection validates only the selected publishable closure,
        # while all inventory/graph/role checks still apply.
        inventory.validate(self.root, targets=["."], release=True)

    def test_target_version_and_synthetic_release_pin_block(self):
        self.assert_invalid("expected v0.3.0", release=True, version="v0.3.0")
        self.assert_invalid("invalid candidate release version", release=True, version="v0.3.0-testrelease.g123")
        self.mod("optional/driver", "1.26.0", [(BASE, "v0.2.0-testrelease.g123")])
        self.assert_invalid("nonrelease version", release=True)
        self.mod("optional/driver", "1.26.0", [(BASE, "v0.1.0")])
        # Mixed real pins are a valid editable local graph. Only a release
        # closure or explicit requested version requires one same-repo version.
        inventory.validate(self.root)
        self.assert_invalid("version pins are inconsistent", release=True)
        with self.assertRaisesRegex(ValueError, "version pins are inconsistent"):
            inventory.current_version(self.root)
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as raised:
                inventory.main(["version"], self.root)
        self.assertEqual(raised.exception.code, 2)
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("version pins are inconsistent", stderr.getvalue())
        self.assert_invalid("unknown module directory", targets=["missing"], release=True)

    def test_release_version_shape(self):
        for version in ("v0.2.0", "v0.3.0-alpha.1", "v0.0.0-20261225123456-0123456789ab", "v2.0.0+incompatible"):
            self.assertTrue(inventory.release_version(version), version)
        for version in ("v0.0.0", "0.3.0", "v01.0.0", "v0.3.0-testrelease.g123", "v0.1.0-alpha.01", "v0.1.0/../bad"):
            self.assertFalse(inventory.release_version(version), version)

    def test_scratch_cleans_readonly_module_cache(self):
        with inventory.scratch("fastcert-ro-cache-") as tmp:
            nested = tmp / "modcache" / "pkg"
            nested.mkdir(parents=True)
            item = nested / "go.mod"
            item.write_text("module example.test/ro\n", encoding="utf-8")
            item.chmod(0o444)
            nested.chmod(0o555)
            created = tmp
        self.assertFalse(created.exists())


if __name__ == "__main__":
    unittest.main()
