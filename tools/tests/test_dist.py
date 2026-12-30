"""Local deterministic fixtures for archive and release-bundle handling."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import shutil
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

# Discover with both unittest from tools/tests and python -m unittest.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import dist


class DistTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        self.root = self.base / "repo"
        self.root.mkdir()
        (self.root / "cmd/fastcert").mkdir(parents=True)
        (self.root / "LICENSE").write_text("fixture license\n")
        (self.root / "cmd/fastcert/README.md").write_text("English fixture\n")
        (self.root / "cmd/fastcert/README.zh.md").write_text("中文 fixture\n")
        (self.root / ".gitignore").write_text("/dist/\n")
        shutil.copyfile(Path(__file__).resolve().parents[2] / "get.sh", self.root / "get.sh")
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        subprocess.run(["git", "-C", str(self.root), "add", "."], check=True)
        subprocess.run(["git", "-C", str(self.root), "-c", "user.name=fixture", "-c", "user.email=fixture@example.test", "-c", "commit.gpgsign=false",
                        "commit", "-qm", "fixture"], check=True)
        self.commit = dist.git_state(self.root)[0]
        self.output = self.root / "dist"
        self.version = "v0.2.1"
        self.go = self.base / "fake-go"
        self.log = self.base / "go-invocations"
        # No actual Go compile/download: fixture checks build invocation and emits
        # bounded synthetic files for each target, including Windows ZIP.
        self.go.write_text("""#!/usr/bin/env python3
import json, os, pathlib, sys
args = sys.argv[1:]
with open(os.environ["DIST_TEST_LOG"], "a") as out:
    out.write(json.dumps([args, os.environ.get("GOOS"), os.environ.get("GOARCH"), os.environ.get("GOMODCACHE"), os.environ.get("GOENV")]) + "\\n")
if args[0] == "mod":
    assert args == ["mod", "download", "-json", "github.com/fastabc/fastcert/cmd/fastcert@v0.2.1"]
    cache = pathlib.Path(os.environ["GOMODCACHE"])
    assert cache.is_dir() and not list(cache.iterdir())
    assert os.environ["GOENV"] == "off" and os.environ["GOINSECURE"] == "none"
    assert not pathlib.Path(os.environ["DIST_TEST_CACHE"]) == cache
    assert pathlib.Path("go.mod").read_text() == "module fastcert-release.invalid/resolve\\n\\ngo 1.26.0\\n"
    (cache/"resolved").write_text("fixture")
    print(json.dumps({"Path": "github.com/fastabc/fastcert/cmd/fastcert", "Version": os.environ.get("DIST_TEST_RESOLVE_VERSION", "v0.2.1"), "Sum": "h1:"+"A"*43+"=", "GoModSum": "h1:"+"B"*43+"="}))
elif args[0] == "version":
    print(args[-1] + ": go1.27.5\\n\\tpath\\tgithub.com/fastabc/fastcert/cmd/fastcert\\n\\tmod\\tgithub.com/fastabc/fastcert/cmd/fastcert\\t" + os.environ.get("DIST_TEST_SOURCE_VERSION","v0.2.1") + "\\th1:" + "A"*43 + "=")
    print("\\tbuild\\tGOOS=" + os.environ.get("DIST_TEST_GOOS", os.environ["GOOS"]))
    print("\\tbuild\\tGOARCH=" + os.environ["GOARCH"])
    print("\\tbuild\\tCGO_ENABLED=0")
    lite = pathlib.Path(args[-1]).read_bytes().endswith(b"-lite")
    print("\\tdep\\tgithub.com/fastabc/fastcert\\tv0.2.1\\th1:" + "C"*43 + "=")
    if lite:
        print("\\tbuild\\t-tags=fastcert_lite")
    else:
        for name in ("route53", "azure", "googleclouddns", "oraclecloud", "linode", "netlify"):
            print("\\tdep\\tgithub.com/fastabc/fastcert/dns/libdns/" + name + "\\tv0.2.1\\th1:" + "D"*43 + "=")
else:
    if args[0] == "install":
        assert args[-1] == "github.com/fastabc/fastcert/cmd/fastcert@v0.2.1"
        assert "GOBIN" not in os.environ
        assert os.environ["GOSUMDB"] == "sum.golang.org"
        assert os.environ["GOPRIVATE"] == "" and os.environ["GONOSUMDB"] == "none"
        assert os.environ["GONOPROXY"] == "none"
        assert os.environ["GOENV"] == "off" and os.environ["GOINSECURE"] == "none"
        assert (pathlib.Path(os.environ["GOMODCACHE"])/"resolved").read_text() == "fixture"
        path = pathlib.Path(os.environ["GOPATH"])/"bin"/(os.environ["GOOS"]+"_"+os.environ["GOARCH"])/("fastcert.exe" if os.environ["GOOS"]=="windows" else "fastcert")
        path.parent.mkdir(parents=True)
    else:
        assert args[0] == "build" and "-mod=readonly" in args
        path = pathlib.Path(args[args.index("-o")+1])
    if os.environ.get("DIST_TEST_FAIL") == "1":
        sys.exit(4)
    if os.environ.get("DIST_TEST_EXECUTABLE") == "1":
        count = 26 if "-tags" in args else 32
        script = "#!/usr/bin/env python3\\nimport json,sys\\n"
        script += f"n={count}\\n"
        script += "if sys.argv[1]=='version': print(f'fastcert v0.2.1 ({n} built-in libdns providers)')\\n"
        script += "else: print(json.dumps([{'name': str(i)} for i in range(26)] + [{'name': p} for p in ('route53','azure','googleclouddns','oraclecloud','linode','netlify')[:n-26]] + [{'name':'manual'}]))\\n"
        script += "# fixture-lite" if count == 26 else "# fixture-full"
        path.write_text(script)
        path.chmod(0o755)
    else:
        path.write_bytes(("fixture-" + os.environ["GOOS"] + "-" + os.environ["GOARCH"] + ("-lite" if "-tags" in args else "-full")).encode())
""", encoding="utf-8")
        self.go.chmod(0o755)
        self.env = patch.dict(os.environ, {"GO": str(self.go), "GOSUMDB": "sum.golang.org", "GOPROXY": "https://proxy.golang.org,direct", "DIST_TEST_LOG": str(self.log), "DIST_TEST_CACHE": str(self.base / "cache")}, clear=False)
        self.env.start()
        self.addCleanup(self.env.stop)

    def run_dist(self, *args):
        return dist.main(list(args), self.root)

    def build(self, *args):
        self.assertEqual(self.run_dist("build", "--version", self.version, "--output", str(self.output), *args), 0)

    def rehash(self, artifact_name):
        """Model tampering where both manifest and SHA256SUMS were rewritten."""
        metadata = json.loads((self.output / dist.MANIFEST).read_bytes())
        for row in metadata["artifacts"]:
            if row["archive"] == artifact_name:
                row["sha256"] = dist.sha256(self.output / artifact_name)
        (self.output / dist.MANIFEST).write_bytes(dist.canonical_json(metadata))
        (self.output / dist.SUMS).write_bytes(dist.sums_for(metadata))

    def test_validate_version_and_matrix_before_any_writes(self):
        for version in ("dev", "v0.0.0", "../v0.1.0", "v01.2.3", "v1.2.3-01", "v1.2.3-.", "v1.2.3+meta", "v1.2.3\n"):
            with self.subTest(version=version):
                with self.assertRaises(ValueError):
                    self.run_dist("build", "--output", str(self.output), "--version", version)
                self.assertFalse(self.output.exists())
                self.assertFalse(self.log.exists())
        for args in (("--platform", "linux/386"), ("--variant", "other"), ("--platform", "linux/amd64", "--platform", "linux/amd64"), ("--variant", "lite", "--variant", "lite")):
            with self.subTest(args=args), self.assertRaises(ValueError):
                self.run_dist("build", "--version", self.version, "--output", str(self.output), *args)
        with patch.dict(os.environ, PLATFORMS=""):
            with self.assertRaises(ValueError):
                self.run_dist("build", "--version", dist.version_of("cmd/fastcert/v0.0.0-dryrun"), "--output", str(self.output))
        self.assertFalse(self.output.exists())
        self.assertFalse(self.log.exists())

    def test_exact_full_matrix_and_idempotent_rebuild(self):
        self.build()
        metadata = dist.verify(self.output, self.version, complete=True)
        self.assertEqual(len(metadata["artifacts"]), 12)
        self.assertEqual(metadata["commit"], self.commit)
        self.assertFalse(metadata["dirty"])
        self.assertEqual(metadata["tag"], "cmd/fastcert/" + self.version)
        calls = [json.loads(line) for line in self.log.read_text().splitlines()]
        self.assertEqual(len(calls), 12)
        for row in metadata["artifacts"]:
            self.assertTrue(row["archive"].endswith(".zip" if row["goos"] == "windows" else ".tar.gz"))
            self.assertEqual(row["binary"], "fastcert.exe" if row["goos"] == "windows" else "fastcert")
        first = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in self.output.iterdir()}
        self.build()
        self.assertEqual(first, {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in self.output.iterdir()})

    def test_subset_uses_env_defaults_and_complete_fails(self):
        with patch.dict(os.environ, VERSION="cmd/fastcert/v0.2.1", PLATFORMS="linux/amd64 windows/arm64", VARIANTS="lite", DIST_DIR=str(self.output)):
            self.assertEqual(self.run_dist("build"), 0)
            self.assertEqual(self.run_dist("verify"), 0)
        data = dist.verify(self.output, self.version)
        self.assertEqual(len(data["artifacts"]), 2)
        self.assertTrue(all(a["variant"] == "lite" for a in data["artifacts"]))
        with self.assertRaises(ValueError):
            dist.verify(self.output, self.version, complete=True)
        with self.assertRaises(ValueError):
            dist.verify(self.output, "v0.2.2")

    def test_unowned_output_and_symlink_are_preserved(self):
        self.output.mkdir()
        sentinel = self.output / "user.txt"
        sentinel.write_text("keep me")
        with self.assertRaises(ValueError):
            self.build()
        self.assertEqual(sentinel.read_text(), "keep me")
        target = self.base / "target"
        target.mkdir()
        (target / "keep").write_text("fixture")
        link = self.base / "link"
        link.symlink_to(target, target_is_directory=True)
        with self.assertRaises(ValueError):
            self.run_dist("build", "--version", self.version, "--output", str(link))
        self.assertTrue((target / "keep").exists())
        self.assertFalse(self.log.exists())

    def test_failed_build_retains_previous_exact_archives(self):
        self.build("--variant", "lite", "--platform", "linux/amd64")
        old = (self.output / dist.MANIFEST).read_bytes()
        with patch.dict(os.environ, DIST_TEST_FAIL="1"):
            with self.assertRaises(subprocess.CalledProcessError):
                self.build("--variant", "full", "--platform", "linux/arm64")
        self.assertEqual(old, (self.output / dist.MANIFEST).read_bytes())
        dist.verify(self.output)

    def test_checksum_missing_extra_and_duplicate_rejected(self):
        self.build("--variant", "lite", "--platform", "linux/amd64")
        metadata = dist.verify(self.output)
        file = self.output / metadata["artifacts"][0]["archive"]
        valid = (self.output / dist.SUMS).read_bytes()
        for value in (valid + valid, b"", valid.replace(b"fastcert", b"../fastcert"), valid + b"0"*64 + b"  extra.zip\n"):
            with self.subTest(value=value):
                (self.output / dist.SUMS).write_bytes(value)
                with self.assertRaises(ValueError):
                    dist.verify(self.output)
        (self.output / dist.SUMS).write_bytes(valid)
        extra = self.output / "extra.zip"
        extra.write_bytes(b"fixture")
        with self.assertRaises(ValueError):
            dist.verify(self.output)
        extra.unlink()
        original = file.read_bytes()
        file.write_bytes(original + b"tampered")
        with self.assertRaises(ValueError):
            dist.verify(self.output)
        file.write_bytes(original)
        dist.verify(self.output)

    def test_archive_shape_cannot_be_bypassed_with_rewritten_hash(self):
        self.build("--variant", "full", "--platform", "linux/amd64", "--platform", "windows/arm64")
        metadata = dist.verify(self.output)
        for row in metadata["artifacts"]:
            path = self.output / row["archive"]
            original = path.read_bytes()
            if row["goos"] == "windows":
                with zipfile.ZipFile(path, "a") as archive:
                    archive.writestr("../outside", b"fixture")
            else:
                with tarfile.open(path, "w:gz") as archive:
                    member = tarfile.TarInfo(row["base"] + "/" + row["binary"])
                    member.type = tarfile.SYMTYPE
                    member.linkname = "../outside"
                    archive.addfile(member)
            self.rehash(row["archive"])
            with self.assertRaises(ValueError):
                dist.verify(self.output)
            self.assertFalse((self.base / "outside").exists())
            path.write_bytes(original)
            self.rehash(row["archive"])

    def test_bundle_binds_manifest_commit_notes_and_exact_assets(self):
        self.build("--published")
        metadata = dist.verify(self.output, complete=True)
        self.assertEqual(metadata["source_mode"], "published")
        sdk, cli = self.base / "sdk.md", self.base / "cli.md"
        sdk.write_text("SDK fixture")
        cli.write_text("CLI fixture")
        bundle = self.base / "release-bundle"
        self.assertEqual(self.run_dist("bundle", "--output", str(self.output), "--destination", str(bundle), "--commit", self.commit,
                                       "--version", self.version, "--sdk-notes", str(sdk), "--cli-notes", str(cli), "--published"), 0)
        self.assertEqual(self.run_dist("verify-bundle", "--output", str(bundle), "--commit", self.commit, "--version", self.version, "--published"), 0)
        with self.assertRaises(ValueError):
            dist.verify_bundle(bundle, "f"*40, self.version, True)
        with self.assertRaises(ValueError):
            dist.verify_bundle(bundle, self.commit, "v0.2.2", True)
        (bundle / "SDK.md").write_text("changed")
        with self.assertRaises(ValueError):
            dist.verify_bundle(bundle, self.commit, self.version, True)
        (bundle / "SDK.md").write_text("SDK fixture")
        (bundle / "extra").write_text("fixture")
        with self.assertRaises(ValueError):
            dist.verify_bundle(bundle, self.commit, self.version, True)
        self.assertEqual((bundle / "extra").read_text(), "fixture")

    def test_real_publish_rejects_checkout_mode_and_dirty_source(self):
        self.build()
        sdk, cli = self.base / "sdk.md", self.base / "cli.md"
        sdk.write_text("SDK fixture")
        cli.write_text("CLI fixture")
        target = self.base / "bundle"
        with self.assertRaises(ValueError):
            dist.bundle(self.output, target, self.commit, self.version, sdk, cli, published=True)
        self.assertFalse(target.exists())
        (self.root / "LICENSE").write_text("dirty")
        with self.assertRaises(ValueError):
            self.build("--published")
        self.assertEqual(dist.verify(self.output)["source_mode"], "checkout")

    def test_published_resolves_exact_module_once_in_fresh_shared_cache(self):
        stale = self.base / "cache"
        stale.mkdir()
        sentinel = stale / "untouched"
        sentinel.write_text("stale candidate")
        with patch.dict(os.environ, GOMODCACHE=str(stale), GOENV=str(self.base / "stale-go-env"), GOINSECURE="*"):
            self.build("--published", "--platform", "linux/amd64", "--platform", "windows/arm64")
        calls = [json.loads(line) for line in self.log.read_text().splitlines()]
        self.assertEqual(calls[0][0][:3], ["mod", "download", "-json"])
        self.assertEqual(sum(row[0][0] == "mod" for row in calls), 1)
        self.assertEqual(sum(row[0][0] == "install" for row in calls), 4)
        self.assertEqual(len({row[3] for row in calls}), 1)
        self.assertNotEqual(Path(calls[0][3]), stale)
        self.assertFalse(Path(calls[0][3]).exists())
        self.assertTrue(all(row[4] == "off" for row in calls))
        self.assertEqual(list(stale.iterdir()), [sentinel])
        self.assertEqual(sentinel.read_text(), "stale candidate")
        self.assertEqual(dist.verify(self.output)["source_mode"], "published")

    def test_published_resolution_failure_stops_before_any_binary_build(self):
        with patch.dict(os.environ, DIST_TEST_RESOLVE_VERSION="v0.2.0"):
            with self.assertRaises(ValueError):
                self.build("--published", "--platform", "linux/amd64", "--variant", "lite")
        calls = [json.loads(line) for line in self.log.read_text().splitlines()]
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][0][:3], ["mod", "download", "-json"])
        self.assertFalse(self.output.exists())

    def test_published_build_requires_exact_module_version(self):
        with patch.dict(os.environ, DIST_TEST_SOURCE_VERSION="v0.2.0"):
            with self.assertRaises(ValueError):
                self.build("--published", "--platform", "linux/amd64", "--variant", "lite")
        self.assertFalse(self.output.exists())

    def test_published_build_rejects_candidate_environment_and_wrong_platform(self):
        for env in ({"FASTCERT_CANDIDATE_VERSION": self.version}, {"GOPROXY": "file:///synthetic"}, {"GOSUMDB": "off"}):
            with self.subTest(env=env), patch.dict(os.environ, env), self.assertRaises(ValueError):
                self.build("--published", "--platform", "linux/amd64", "--variant", "lite")
            self.assertFalse(self.log.exists())
        with patch.dict(os.environ, DIST_TEST_GOOS="windows"):
            with self.assertRaises(ValueError):
                self.build("--published", "--platform", "linux/amd64", "--variant", "lite")
        self.assertFalse(self.output.exists())

    def test_published_build_info_requires_same_source_and_variant_dependencies(self):
        digest = "h1:" + "A" * 43 + "="
        def dep(module, version=self.version):
            return f"\tdep\t{module}\t{version}\t{digest}\n"

        for variant in dist.VARIANTS:
            artifact = dist.matrix(self.version, ("linux/amd64",), (variant,))[0]
            body = (f"\tpath\t{dist.MODULE}\n\tmod\t{dist.MODULE}\t{self.version}\t{digest}\n"
                    + dep(dist.BASE) + "\tbuild\tGOOS=linux\n\tbuild\tGOARCH=amd64\n\tbuild\tCGO_ENABLED=0\n")
            clouds = "".join(dep(dist.BASE + "/dns/libdns/" + p) for p in dist.CLOUD)
            if variant == "full":
                body += clouds
            else:
                body += "\tbuild\t-tags=fastcert_lite\n"
            dist.verify_published_build_info(body, self.version, artifact)
            cases = [
                body + dep(dist.BASE),                         # duplicate dependency
                body + dep(dist.MODULE),                       # duplicate main module
                body + "\t=>\t../../local\n",                # replaced dependency
                body.replace(dep(dist.BASE), dep(dist.BASE, "v0.2.0")),
                body + dep(dist.BASE + "/issuer/lego"),         # forbidden issuer
                body + dep("github.com/go-acme/lego/v5"),       # forbidden external provider family
                body.replace(digest, "h1:bad", 1),              # exact main checksum is required
                body.replace("GOOS=linux", "GOOS=windows"),
                body.replace("GOARCH=amd64", "GOARCH=arm64"),
                body.replace("CGO_ENABLED=0", "CGO_ENABLED=1"),
                body + "\tbuild\tGOOS=linux\n",                 # duplicate setting
            ]
            if variant == "full":
                cases += [body.replace(clouds, ""), body + "\tbuild\t-tags=fastcert_lite\n"]
            else:
                cases += [body + dep("github.com/aws/aws-sdk-go-v2"), body + clouds,
                          body.replace("\tbuild\t-tags=fastcert_lite\n", "")]
            for bad in cases:
                with self.subTest(variant=variant, bad=bad), self.assertRaises(ValueError):
                    dist.verify_published_build_info(bad, self.version, artifact)

    def test_native_smoke_requires_cloud_provider_names_not_only_count(self):
        for variant in dist.VARIANTS:
            artifact = dist.matrix(self.version, ("linux/amd64",), (variant,))[0]
            names = [str(i) for i in range(26)] + ["manual"]
            if variant == "full":
                names.extend(dist.CLOUD)
            version = f"fastcert {self.version} ({dist.PROVIDERS[variant]} built-in libdns providers)"
            def run_smoke(items):
                listing = json.dumps([{"name": name} for name in items])
                with patch.object(dist.subprocess, "check_output", side_effect=[version, listing]):
                    dist.smoke_binary(self.base / "unused", artifact, self.version, self.base, {})
            run_smoke(names)
            # Preserve the correct total and uniqueness while breaking the
            # exact expensive-provider membership, which a count alone misses.
            bad = list(names)
            if variant == "full":
                bad[bad.index(dist.CLOUD[0])] = "not-a-cloud-provider"
            else:
                bad[0] = dist.CLOUD[0]
            with self.subTest(variant=variant), self.assertRaises(ValueError):
                run_smoke(bad)

    @unittest.skipIf(sys.platform == "win32", "synthetic executable uses a POSIX shebang")
    def test_independent_published_cli_smoke_reuses_verified_native_installs(self):
        with patch.dict(os.environ, DIST_TEST_EXECUTABLE="1"):
            dist.published_cli_smoke(self.version, str(self.go), dict(os.environ))
        calls = [json.loads(line) for line in self.log.read_text().splitlines()]
        self.assertEqual(sum(row[0][0] == "mod" for row in calls), 1)
        self.assertEqual(sum(row[0][0] == "install" for row in calls), 2)
        self.assertEqual(sum(row[0][0] == "version" for row in calls), 2)
        self.assertEqual(len({row[3] for row in calls}), 1)
        self.assertFalse(self.output.exists())
        self.assertFalse(Path(calls[0][3]).exists())

    @unittest.skipIf(sys.platform == "win32", "POSIX installer fixture needs shell tools")
    def test_native_smoke_executes_both_variants_and_installer(self):
        native = dist.host_platform()
        with patch.dict(os.environ, DIST_TEST_EXECUTABLE="1"):
            self.build("--platform", native)
        self.assertEqual(self.run_dist("smoke", "--output", str(self.output), "--version", self.version), 0)


if __name__ == "__main__":
    unittest.main()
