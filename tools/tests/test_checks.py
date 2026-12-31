"""Negative controls for dependency boundaries, matrices and consumer evidence."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import textwrap
import types
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import checks
import inventory
import dist

BASE = checks.BASE
KIT = checks.KIT
VERSION = "v0.3.0"


def record(directory, requires=(), floor="1.26.0", role="sdk"):
    return {"path": BASE if directory == "." else f"{BASE}/{directory}", "floor": floor,
            "role": role, "requires": dict.fromkeys(requires, VERSION), "manifest": {}}


class DependencyGates(unittest.TestCase):
    def test_root_exact_identities_not_count_or_prefix(self):
        checks.assert_root_modules([{"Path": BASE}, {"Path": KIT}])
        for rows in ([{"Path": BASE}, {"Path": KIT + "-lookalike"}],
                     [{"Path": BASE}, {"Path": BASE}],
                     [{"Path": BASE}, {"Path": KIT}, {"Path": "example.test/unexpected"}]):
            with self.assertRaises(ValueError):
                checks.assert_root_modules(rows)
        checks.assert_root_packages({BASE, BASE + ".test", KIT + "/fsx"})
        with self.assertRaisesRegex(ValueError, "root/test"):
            checks.assert_root_packages({BASE, KIT + "-lookalike/fsx"})

    def https_paths(self, tags):
        paths = {BASE + "/https", BASE + "/https.test", KIT + "/tlsstore", KIT + "/fsx"}
        if tags:
            paths.update({BASE, BASE + "/issuer/acmex", "golang.org/x/crypto/acme", "golang.org/x/sys/unix", *checks.HTTPS_ACME_INTERNAL})
        if "dns_" in tags:
            paths.update({BASE + "/dns/libdns", BASE + "/dns/prop", "github.com/libdns/libdns",
                          "github.com/miekg/dns", *checks.X_NET_DNS})
        for provider in ("cloudflare", "tencentcloud"):
            if "dns_" + provider in tags:
                paths.add("github.com/libdns/" + provider)
        return paths

    def test_https_all_five_matrices_and_negative_imports(self):
        for tags in checks.HTTPS_TAGS:
            paths = self.https_paths(tags)
            checks.assert_https_packages(paths, tags)
            for bad in ("golang.org/x/net/http2", "github.com/fastabc/fastcert/issuer/lego",
                        "github.com/libdns/route53", "example.test/unexpected"):
                with self.subTest(tags=tags, bad=bad), self.assertRaises(ValueError):
                    checks.assert_https_packages(paths | {bad}, tags)
            with self.assertRaisesRegex(ValueError, "missing or unexpected"):
                checks.assert_https_packages(paths - {KIT + "/tlsstore"}, tags)

    def test_https_default_excludes_core_and_providers(self):
        paths = self.https_paths("")
        with self.assertRaises(ValueError):
            checks.assert_https_packages(paths | {BASE}, "")
        for dep in (BASE + "/httpapi", BASE + "/issuer/acmex", BASE + "/dns/prop",
                    BASE + "/dns/libdns", "golang.org/x/crypto/acme"):
            with self.subTest(dep=dep), self.assertRaises(ValueError):
                checks.assert_https_packages(paths | {dep}, "")

    def test_acme_internal_shared_helpers_are_exact_and_tagged(self):
        for path in checks.HTTPS_ACME_INTERNAL:
            with self.assertRaises(ValueError):
                checks.assert_https_packages(self.https_paths("") | {path}, "")
            for tags in checks.HTTPS_TAGS[1:]:
                with self.assertRaises(ValueError):
                    checks.assert_https_packages(self.https_paths(tags) - {path}, tags)
                with self.assertRaises(ValueError):
                    checks.assert_https_packages(self.https_paths(tags) | {path + "/unexpected"}, tags)

    def test_dns_socket_and_public_suffix_exceptions_are_exact_and_tagged(self):
        for tags in ("", "fastcert_acme"):
            for path in checks.X_NET_DNS:
                with self.assertRaises(ValueError):
                    checks.assert_https_packages(self.https_paths(tags) | {path}, tags)
        for tags in checks.HTTPS_TAGS[2:]:
            checks.assert_https_packages(self.https_paths(tags) | checks.X_NET_DNS, tags)
            for forbidden in ("golang.org/x/net/ipv4/extra", "golang.org/x/net/publicsuffix/extra", "golang.org/x/net/http2"):
                with self.subTest(tags=tags, forbidden=forbidden), self.assertRaises(ValueError):
                    checks.assert_https_packages(self.https_paths(tags) | {forbidden}, tags)

    def test_provider_must_be_included_only_for_declared_tag(self):
        for tags, provider, other in (("fastcert_acme,dns_cloudflare", "cloudflare", "tencentcloud"),
                                     ("fastcert_acme,dns_tencentcloud", "tencentcloud", "cloudflare")):
            paths = self.https_paths(tags)
            with self.assertRaises(ValueError):
                checks.assert_https_packages(paths - {"github.com/libdns/" + provider}, tags)
            with self.assertRaises(ValueError):
                checks.assert_https_packages(paths | {"github.com/libdns/" + other}, tags)

    def test_feature_cli_rejects_mixed_lego_and_heavy_graphs(self):
        cloud = {BASE + "/dns/libdns/" + p for p in dist.CLOUD}
        checks.assert_cli_packages(cloud | {BASE}, "")
        for p in cloud:
            with self.assertRaisesRegex(ValueError, "missing provider"):
                checks.assert_cli_packages(cloud - {p}, "")
        checks.assert_cli_packages({BASE, KIT}, "fastcert_lite")
        for path in cloud | {"github.com/aws/aws-sdk-go-v2/config", "google.golang.org/api/dns/v1",
                             "github.com/go-acme/lego/v5/acme", BASE + "/issuer/lego"}:
            with self.assertRaises(ValueError):
                checks.assert_cli_packages({BASE, path}, "fastcert_lite")

    def test_structured_output_parser(self):
        self.assertEqual(checks.json_stream('{"Path":"one"}\n {"Path":"two"} '),
                         [{"Path": "one"}, {"Path": "two"}])
        for raw in ("", "[]", "{}", "{}false"):
            if raw == "{}":  # a structured object is valid; consumers check required fields
                self.assertEqual(checks.json_stream(raw), [{}])
            else:
                with self.assertRaises(ValueError):
                    checks.json_stream(raw)


class TestMatrix(unittest.TestCase):
    def test_module_matrix_once_each_and_pebble_floor(self):
        runner = mock.Mock()
        for directory, tags in checks.TAG_MATRIX.items():
            runner.reset_mock()
            with mock.patch.object(checks, "gate_module") as gate:
                checks.test_module(runner, directory)
                gate.assert_called_once_with(runner, directory)
            commands = [call.args[1:] for call in runner.run.call_args_list]
            self.assertEqual(len(commands), 2 * len(tags))
            for tag in tags:
                self.assertIn(("vet", "-mod=readonly", "-tags", tag, "./..."), commands)
                self.assertIn(("test", "-mod=readonly", "-race", "-count=1", "-tags", tag, "./..."), commands)
        runner.reset_mock()
        with (mock.patch.object(checks, "gate_module"),
              mock.patch.object(checks, "pebble_cli_exec", return_value="env GOTOOLCHAIN=local") as child):
            checks.test_module(runner, "test/pebble", floor=True,
                               records={"cmd/fastcert": {"floor": "1.27.5"}})
            child.assert_called_once_with(runner, "1.27.5")
        test = runner.run.call_args_list[-1].args
        self.assertIn("-race", test)
        self.assertIn("env GOTOOLCHAIN=local", test)

    def test_test_all_and_floor_visit_each_selected_module_once(self):
        records = {
            ".": record("."),
            "https": record("https", floor="1.26.0"),
            "dns/libdns": record("dns/libdns"),
            "cmd/fastcert": record("cmd/fastcert", role="cli", floor="1.27.5"),
            "test/pebble": record("test/pebble", role="integration", floor="1.26.0"),
        }
        r = mock.Mock()
        r.run.return_value = "go1.26.0\n"
        with mock.patch.object(checks, "validate_layout", return_value=records), \
                mock.patch.object(checks, "test_module") as test:
            checks.test_all(r)
            self.assertCountEqual([c.args[1] for c in test.call_args_list], list(records))
            self.assertEqual(test.call_count, len(records))
            test.reset_mock()
            checks.module_minimum(r)
            self.assertCountEqual([c.args[1] for c in test.call_args_list], [".", "https", "dns/libdns", "test/pebble"])
            self.assertTrue(all(c.kwargs["floor"] for c in test.call_args_list))
            r.run.return_value = "go1.26.1\n"
            with self.assertRaisesRegex(ValueError, "exact Go minimum"):
                checks.module_minimum(r)

    def test_platform_compile_only_and_reject_duplicates(self):
        r = mock.Mock()
        r.run.return_value = "\n".join(checks.PLATFORMS)
        with self.assertRaises(ValueError):
            checks.root_platforms(r, ["linux/amd64", "linux/amd64"])
        r.reset_mock()
        checks.root_platforms(r)
        tests = [c for c in r.run.call_args_list if c.args[1] == "test"]
        builds = [c for c in r.run.call_args_list if c.args[1] == "build"]
        self.assertEqual(len(tests), 6)
        self.assertEqual(len(builds), 6)
        for c in tests:
            self.assertIn("-c", c.args)
            self.assertEqual(c.kwargs["extra"]["CGO_ENABLED"], "0")


class ChildToolchain(unittest.TestCase):
    def test_resolve_explicit_launcher_checks_actual_binary_offline(self):
        with tempfile.TemporaryDirectory(prefix="fastcert-cli-toolchain-") as tmp:
            root = Path(tmp).resolve() / "Go Directory"
            r = checks.Runner(Path(tmp), env={
                "PATH": "/usr/bin:/bin", "GOROOT": "/wrong/root", "FASTCERT_CLI_GO": "/launcher"
            })
            result = mock.Mock(stdout=json.dumps({"GOVERSION": "go1.27.5", "GOROOT": str(root)}))
            with mock.patch.object(checks.shutil, "which", return_value="/launcher"), \
                    mock.patch.object(checks.subprocess, "run", return_value=result) as run:
                self.assertEqual(checks.resolve_cli_toolchain(r, "1.27.5"), root)
                self.assertEqual(run.call_count, 2)
                self.assertEqual(run.call_args_list[-1].args[0][0],
                                 str(root / "bin" / ("go.exe" if sys.platform.startswith("win") else "go")))
                for call in run.call_args_list:
                    env = call.kwargs["env"]
                    self.assertEqual(env["GOTOOLCHAIN"], "local")
                    self.assertEqual(env["GOPROXY"], "off")
                    self.assertNotIn("GOROOT", env)
                result.stdout = json.dumps({"GOVERSION": "go1.27.4", "GOROOT": str(root)})
                with self.assertRaisesRegex(ValueError, "installed Go 1.27.5"):
                    checks.resolve_cli_toolchain(r, "1.27.5")

    def test_go_exec_quotes_paths_and_does_not_use_shell_expansion(self):
        r = checks.Runner(Path.cwd(), env={"PATH": "/some dir/bin:/usr/bin"})
        with mock.patch.object(checks, "resolve_cli_toolchain", return_value=Path("/Go Toolchain")), \
                mock.patch.object(checks.shutil, "which", return_value="/usr/bin/env"):
            command = checks.pebble_cli_exec(r, "1.27.5")
            self.assertIn("GOTOOLCHAIN=local", command)
            self.assertIn("'GOROOT=/Go Toolchain'", command)
            self.assertIn("'PATH=/Go Toolchain/bin:/some dir/bin:/usr/bin'", command)
            self.assertNotIn("GOTOOLCHAIN=go1.27.5", command)
        self.assertEqual(checks.go_exec_command(("literal", "a ' b")), 'literal "a \' b"')
        with self.assertRaisesRegex(ValueError, "both quote"):
            checks.go_exec_command(("a ' \" b",))


class Consumers(unittest.TestCase):
    def setUp(self):
        self.records = {
            ".": record("."),
            "https": record("https", (BASE, BASE + "/issuer/acmex"), floor="1.26.0"),
            "issuer/acmex": record("issuer/acmex", (BASE,), floor="1.26.0"),
            "cmd/fastcert": record("cmd/fastcert", (BASE,), role="cli", floor="1.27.5"),
        }

    def test_exact_consumer_graph_and_no_replace(self):
        graph = [{"Path": "example.test/fastcert-https"}, {"Path": KIT},
                 *[{"Path": self.records[d]["path"], "Version": VERSION} for d in (".", "https", "issuer/acmex")]]
        checks.assert_consumer_graph(graph, self.records, VERSION, published=True)
        for bad in ({"Path": BASE, "Version": "v0.2.0"},
                    {"Path": BASE, "Version": VERSION, "Replace": {"Path": "../.."}}):
            with self.assertRaises(ValueError):
                checks.assert_consumer_graph([*graph[:2], bad, *graph[3:]], self.records, VERSION, published=True)
        for bad in ([*graph, {"Path": BASE + "/unrelated", "Version": VERSION}],
                    graph[:-1], graph + [graph[0]]):
            with self.assertRaises(ValueError):
                checks.assert_consumer_graph(bad, self.records, VERSION, published=True)

    def test_candidate_sum_seed_only_exact_synthetic_exemption(self):
        with tempfile.TemporaryDirectory() as tmp:
            trusted, current = Path(tmp) / "trusted.go.sum", Path(tmp) / "go.sum"
            real = f"{KIT} v0.2.0 h1:fixture\n"
            trusted.write_text(real)
            current.write_text(real + f"{BASE} {VERSION} h1:fixture\n{BASE} {VERSION}/go.mod h1:mod\n")
            checks.verify_candidate_sums(current, trusted, VERSION, self.records)
            for bad in (f"{BASE} v0.2.1 h1:unseeded", f"{BASE}/test/pebble {VERSION} h1:unseeded",
                        "example.test/other v1.0.0 h1:unseeded"):
                current.write_text(real + bad + "\n")
                with self.assertRaisesRegex(ValueError, "unseeded"):
                    checks.verify_candidate_sums(current, trusted, VERSION, self.records)
            trusted.write_text(real + f"{BASE} {VERSION} h1:synthetic\n")
            with self.assertRaisesRegex(ValueError, "trusted seed"):
                checks.verify_candidate_sums(current, trusted, VERSION, self.records)

    def test_published_checksum_policy_cannot_disable(self):
        r = checks.Runner(Path.cwd(), env={"GOPRIVATE": "github.com/fastabc/*", "GONOSUMDB": "*"})
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(checks.Runner, "run", return_value="off\n"):
            with self.assertRaisesRegex(ValueError, "checksum"):
                checks.consumer_environment(r, "published", Path(tmp))
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(checks.Runner, "run", return_value="sum.golang.org\n"):
            env = checks.consumer_environment(r, "published", Path(tmp))
            for key in ("GOPRIVATE", "GONOSUMDB", "GONOPROXY"):
                self.assertEqual(env[key], "")
            self.assertEqual(env["GOENV"], "off")
            self.assertTrue(env["GOMODCACHE"].startswith(tmp))

    def test_candidate_mode_delegates_sdk_gate_to_fastrelease(self):
        @contextmanager
        def workspace(*args, **kwargs):
            yield Path.cwd(), {"GOPROXY": "off"}
        r = checks.Runner(Path.cwd())
        with self.assertRaisesRegex(ValueError, "fastrelease candidate"):
            checks.consumers(r, "candidate", "sdk", VERSION)
        with mock.patch.dict(sys.modules, candidate=types.SimpleNamespace(workspace=workspace)), \
                mock.patch.object(checks, "validate_layout", return_value=self.records), \
                mock.patch.object(checks, "test_all") as all_tests, \
                mock.patch.object(checks, "candidate_cli_smoke") as smoke, \
                mock.patch.object(checks, "verify_published_sdk") as verification, \
                mock.patch.object(checks, "https_consumer") as consumer:
            checks.consumers(r, "candidate", "https", VERSION)
            all_tests.assert_not_called()
            smoke.assert_not_called()
            verification.assert_not_called()
            consumer.assert_called_once_with(mock.ANY, "candidate", VERSION, self.records)
            consumer.reset_mock()
            checks.consumers(r, "candidate", "all", VERSION)
            all_tests.assert_called_once()
            smoke.assert_called_once()
            verification.assert_not_called()
            consumer.assert_called_once_with(mock.ANY, "candidate", VERSION, self.records)

    def sdk_report(self, floor, evidence_sha256="e"*64):
        targets = checks.sdk_targets(self.records)[floor]
        rows = []
        for directory, module in targets.items():
            row = dict(directory=directory, module=module, version=VERSION, commit="a"*40, go="go"+floor,
                       sum="h1:"+"A"*43+"=", go_mod_sum="h1:"+"A"*43+"=")
            if directory == ".":
                row.update(scope="fixture-tests", fixture_blob="c"*40, tests_passed=1)
            else:
                row.update(scope="build-only-no-fixture", packages_built=[module])
            rows.append(row)
        return dict(version=VERSION, policy_sha256="p"*64, policy_blob="b"*40,
                    evidence_sha256=evidence_sha256,
                    scope="public-proxy-sumdb-and-direct-origin", targets=rows)

    def test_sdk_targets_require_one_declared_floor_and_include_every_sdk(self):
        self.assertEqual(checks.sdk_targets(self.records), {
            "1.26.0": {d: rec["path"] for d, rec in self.records.items() if rec["role"] == "sdk"}
        })
        for unsupported in ("1.25.5", "1.26.1", "1.27.5"):
            records = dict(self.records, **{".": record(".", floor=unsupported)})
            with self.assertRaisesRegex(ValueError, "no approved SDK verification toolchain"):
                checks.sdk_targets(records)
        with self.assertRaisesRegex(ValueError, "missing SDK verification floor"):
            checks.sdk_targets({"cmd/fastcert": self.records["cmd/fastcert"]})

    def test_sdk_report_rejects_partial_wrong_source_or_skipped_fixture(self):
        floor = "1.26.0"
        def validate(report):
            checks.assert_sdk_report(report, VERSION, "a"*40, floor, checks.sdk_targets(self.records)[floor],
                                     "p"*64, "b"*40, "c"*40, "e"*64)
        report = self.sdk_report(floor)
        validate(report)
        for mutate in (lambda d: d.update(targets=[]),
                       lambda d: d.update(scope="local-file-proxy-candidate"),
                       lambda d: d.update(policy_blob="wrong"),
                       lambda d: d.update(evidence_sha256="f"*64),
                       lambda d: d["targets"][0].update(commit="other"),
                       lambda d: d["targets"][0].update(fixture_blob="wrong"),
                       lambda d: d["targets"][0].update(tests_passed=0),
                       lambda d: d["targets"][0].update(tests_skipped=["TestRoot"]),
                       lambda d: d["targets"][0].update(go="go1.27.5")):
            bad = self.sdk_report(floor)
            mutate(bad)
            with self.assertRaises(ValueError):
                validate(bad)
        report = self.sdk_report(floor)
        validate(report)
        next(row for row in report["targets"] if row["directory"] == "https")["packages_built"] = []
        with self.assertRaises(ValueError):
            validate(report)

    def test_publication_requires_sdk_toolchain_and_full_report_before_https(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            policy = root / checks.inventory.POLICY
            policy.parent.mkdir()
            policy.write_text("{}")
            policy_sha = checks.hashlib.sha256(policy.read_bytes()).hexdigest()
            env = {"FASTRELEASE": "/explicit/fastrelease"}
            r = checks.Runner(root, go="/installed/go1.27.5", env=env)
            with mock.patch.object(checks, "published_sdk_source", return_value="a"*40), \
                    mock.patch.object(checks, "sdk_git", side_effect=["b"*40, "c"*40]), \
                    mock.patch.object(checks.subprocess, "check_output") as call:
                with self.assertRaisesRegex(ValueError, "FASTCERT_SDK_GO_1260"):
                    checks.verify_published_sdk(r, VERSION, self.records)
                call.assert_not_called()
            for floor, key in checks.SDK_TOOLCHAINS.items():
                executable = root / ("go"+floor)
                executable.touch()
                r.env[key] = str(executable)

            digests = {"1.26.0": "e"*64}

            def report(command, **kwargs):
                if command[1] == "version":
                    return f"{inventory.FASTRELEASE_VERSION}\n"
                floor = Path(command[-1]).name.removeprefix("go")
                self.assertEqual(command[1], "qualify")
                self.assertIn("--version", command)
                self.assertIn(VERSION, command)
                self.assertIn("--published", command)
                self.assertIn("--network", command)
                self.assertIn("--trust-fixtures", command)
                self.assertIn("--match-go", command)
                self.assertNotIn("--source-mode", command)
                prefetch = dict(commit="a"*40, policy_sha256=policy_sha,
                                policy_blob="b"*40, evidence_sha256=digests[floor],
                                targets=list(checks.sdk_targets(self.records)[floor]))
                value = self.sdk_report(floor, evidence_sha256=digests[floor])
                value["policy_sha256"] = policy_sha
                return json.dumps(dict(scope=value["scope"], prefetch=prefetch, verification=value))
            with mock.patch.object(checks, "published_sdk_source", return_value="a"*40), \
                    mock.patch.object(checks, "sdk_git", side_effect=["b"*40, "c"*40]), \
                    mock.patch.object(checks.subprocess, "check_output", side_effect=report) as call, \
                    mock.patch.object(checks, "root_deps") as deps, \
                    mock.patch.object(checks, "https_consumer") as consumer:
                checks.verify_published_sdk(r, VERSION, self.records)
                self.assertEqual([c.args[0][1] for c in call.call_args_list],
                                 ["version", "qualify"])
                deps.assert_called_once_with(r)
                consumer.assert_called_once_with(r, "published", VERSION, self.records)
            for stale in ("v0.1.4\n", "v0.1.5\n"):
                with mock.patch.object(checks, "published_sdk_source", return_value="a"*40), \
                        mock.patch.object(checks, "sdk_git", side_effect=["b"*40, "c"*40]), \
                        mock.patch.object(checks.subprocess, "check_output", return_value=stale) as call, \
                        mock.patch.object(checks, "https_consumer") as consumer:
                    with self.assertRaisesRegex(ValueError, inventory.FASTRELEASE_VERSION):
                        checks.verify_published_sdk(r, VERSION, self.records)
                    self.assertEqual(call.call_count, 1)
                    consumer.assert_not_called()
            with mock.patch.object(checks, "published_sdk_source", return_value="a"*40), \
                    mock.patch.object(checks, "sdk_git", side_effect=["b"*40, "c"*40]), \
                    mock.patch.object(checks.subprocess, "check_output", side_effect=[f"{inventory.FASTRELEASE_VERSION}\n", "{}"]), \
                    mock.patch.object(checks, "https_consumer") as consumer:
                with self.assertRaisesRegex(ValueError, "evidence SHA-256"):
                    checks.verify_published_sdk(r, VERSION, self.records)
                consumer.assert_not_called()
            good_prefetch = dict(commit="a"*40, policy_sha256=policy_sha,
                                 policy_blob="b"*40, evidence_sha256="d"*64, targets=list(checks.sdk_targets(self.records)["1.26.0"]))
            with mock.patch.object(checks, "published_sdk_source", return_value="a"*40), \
                    mock.patch.object(checks, "sdk_git", side_effect=["b"*40, "c"*40]), \
                    mock.patch.object(checks.subprocess, "check_output", side_effect=[f"{inventory.FASTRELEASE_VERSION}\n", json.dumps(dict(prefetch=good_prefetch, verification={}))]), \
                    mock.patch.object(checks, "https_consumer") as consumer:
                with self.assertRaisesRegex(ValueError, "provenance"):
                    checks.verify_published_sdk(r, VERSION, self.records)
                consumer.assert_not_called()


REPO_ROOT = Path(__file__).resolve().parents[2]


class FormatAndMakefileGates(unittest.TestCase):
    @unittest.skipUnless(shutil.which("git") and shutil.which("gofmt"), "Git and gofmt are required")
    def test_fmt_check_validates_tracked_and_untracked_skips_deleted(self):
        with tempfile.TemporaryDirectory(prefix="fastcert-fmt-") as tmp:
            root = Path(tmp).resolve()
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            old = root / "old.go"
            old.write_text("package sample\n", encoding="utf-8")
            subprocess.run(["git", "add", "old.go"], cwd=root, check=True)
            old.unlink()
            r = checks.Runner(root)
            checks.fmt_check(r)
            dirty = root / "sub" / "dirty.go"
            dirty.parent.mkdir()
            dirty.write_text("package sub\nfunc v()int{return 1}\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "need gofmt"):
                checks.fmt_check(r)
            subprocess.run(["gofmt", "-w", str(dirty)], check=True)
            checks.fmt_check(r)

    @unittest.skipUnless(shutil.which("make"), "Make is required")
    def test_fastrelease_and_api_check_makefile_flags(self):
        with tempfile.TemporaryDirectory(prefix="fastcert-make-") as tmp:
            stub = Path(tmp) / "fastrelease"
            stub.write_text(textwrap.dedent("""\
                #!/usr/bin/env python3
                import json, os, sys
                if os.environ.get("STUB_FAIL_CMD") == sys.argv[1]:
                    print("forced failure", file=sys.stderr)
                    sys.exit(7)
                print(json.dumps(sys.argv[1:]))
            """), encoding="utf-8")
            stub.chmod(0o755)
            base_env = dict(os.environ)
            for key in ("VERSION", "BASE", "API_VERSION", "API_PREFETCH", "API_SKIP_PIN_ONLY", "API_JOBS",
                        "FASTRELEASE", "FASTRELEASE_VERSION", "FASTRELEASE_TARGET", "FASTRELEASE_BASE",
                        "FASTRELEASE_BASE_POLICY", "FASTRELEASE_APIDIFF", "FASTRELEASE_EVIDENCE",
                        "FASTRELEASE_EVIDENCE_SHA256", "FASTRELEASE_TIMEOUT", "PUBLISHED", "RELEASE_CHECK",
                        "MAKEFLAGS", "MAKEOVERRIDES"):
                base_env.pop(key, None)
            base_env["FASTRELEASE"] = str(stub)

            def run_make(*args, expect=0, extra_env=None):
                env = dict(base_env, **(extra_env or {}))
                proc = subprocess.run(["make", "-s", *args], cwd=REPO_ROOT, env=env,
                                      stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
                self.assertEqual(proc.returncode, expect, (args, proc.stdout))
                return proc.stdout

            evidence = str(Path(tmp) / "external checksums.json")
            digest = "a" * 64
            for action in ("prefetch", "candidate", "verify"):
                extra = ["VERSION=v0.3.0"] if action == "verify" else ["FASTRELEASE_VERSION=v0.3.0"]
                args = json.loads(run_make(
                    "fastrelease-" + action, *extra, "FASTRELEASE_TARGET=https",
                    f"FASTRELEASE_EVIDENCE={evidence}", f"FASTRELEASE_EVIDENCE_SHA256={digest}",
                ))
                self.assertEqual(args[0], action)
                self.assertEqual(args[args.index("--version") + 1], "v0.3.0")
                self.assertEqual(args[args.index("--target") + 1], "https")
                if action == "prefetch":
                    self.assertIn("--network", args)
                    self.assertEqual(args[args.index("--evidence-out") + 1], evidence)
                else:
                    self.assertEqual(args[args.index("--evidence") + 1], evidence)
                    self.assertEqual(args[args.index("--evidence-sha256") + 1], digest)
                    if action == "candidate":
                        self.assertNotIn("--network", args)
                    else:
                        self.assertIn("--published", args)
                        self.assertIn("--network", args)

            rehearsal = json.loads(run_make("fastrelease-qualify"))
            self.assertIn("--source-mode", rehearsal)
            self.assertIn("--match-go", rehearsal)
            self.assertEqual(rehearsal[rehearsal.index("--version") + 1], "auto")
            for mode in ("PUBLISHED=1", "RELEASE_CHECK=1"):
                self.assertIn("exact VERSION", run_make("fastrelease-qualify", mode, expect=2))
            run_make("fastrelease-qualify", "PUBLISHED=1", "RELEASE_CHECK=1", "VERSION=v0.5.0", expect=2)
            formal = json.loads(run_make("fastrelease-qualify", "RELEASE_CHECK=1", "VERSION=v0.5.0"))
            self.assertNotIn("--source-mode", formal)
            self.assertIn("--ref", formal)
            published = json.loads(run_make("fastrelease-qualify", "PUBLISHED=1", "VERSION=v0.4.0"))
            self.assertIn("--published", published)
            self.assertNotIn("--ref", published)

            pub_prefetch = json.loads(run_make(
                "fastrelease-prefetch", "PUBLISHED=1", "VERSION=v0.3.0",
                f"FASTRELEASE_EVIDENCE={evidence}",
            ))
            self.assertEqual(pub_prefetch[pub_prefetch.index("--ref") + 1], "refs/tags/v0.3.0")
            self.assertEqual(pub_prefetch[pub_prefetch.index("--version") + 1], "v0.3.0")
            self.assertIn("--match-go", pub_prefetch)

            run_make("fastrelease-prepare-checksums", expect=2)
            prep = json.loads(run_make("fastrelease-prepare-checksums", "VERSION=v0.3.0"))
            self.assertEqual(prep[0], "prepare-checksums")
            self.assertEqual(prep[prep.index("--version") + 1], "v0.3.0")

            self.assertIn("not evaluated (BASE=none", run_make("api-check"))
            self.assertIn("not evaluated (BASE=none", run_make("api-check", "BASE=none", "API_PREFETCH=1"))
            hist_default = json.loads(run_make("api-check", "BASE=v0.2.0"))
            self.assertEqual(hist_default[hist_default.index("--base") + 1], "v0.2.0")
            self.assertEqual(Path(hist_default[hist_default.index("--base-policy") + 1]),
                             REPO_ROOT / "tools" / "baselines" / "v0.2.0.json")

            lossless = json.loads(run_make("api-check", "BASE=v0.3.0", "API_VERSION=v0.4.0"))
            self.assertEqual(lossless[0], "api-check")
            self.assertEqual(lossless[lossless.index("--base") + 1], "v0.3.0")
            self.assertEqual(lossless[lossless.index("--version") + 1], "v0.4.0")
            self.assertIn("--trust-source", lossless)
            self.assertIn("--tool-network", lossless)
            self.assertNotIn("--skip-pin-only", lossless)

            fast = json.loads(run_make(
                "api-check", "BASE=v0.3.0", "API_VERSION=v0.4.0", "API_SKIP_PIN_ONLY=1",
                "API_JOBS=2", "FASTRELEASE_TARGET=https", "FASTRELEASE_APIDIFF=/tmp/pinned-apidiff",
            ))
            self.assertIn("--skip-pin-only", fast)
            self.assertEqual(fast[fast.index("--jobs") + 1], "2")
            self.assertEqual(fast[fast.index("--target") + 1], "https")
            self.assertEqual(fast[fast.index("--apidiff") + 1], "/tmp/pinned-apidiff")
            self.assertNotIn("--tool-network", fast)

            prefetched = [json.loads(line) for line in run_make(
                "api-check", "BASE=v0.3.0", "API_VERSION=v0.4.0", "API_PREFETCH=1",
            ).splitlines()]
            self.assertEqual([cmd[0] for cmd in prefetched], ["prefetch", "api-check"])
            self.assertEqual(prefetched[0][prefetched[0].index("--base") + 1], "v0.3.0")
            self.assertEqual(prefetched[0][prefetched[0].index("--target") + 1], "all")
            self.assertIn("--network", prefetched[0])

            hist = [json.loads(line) for line in run_make(
                "api-check", "BASE=v0.2.0", "API_VERSION=v0.3.0", "API_PREFETCH=1",
                "FASTRELEASE_BASE_POLICY=/tmp/v0.2.0-policy.json",
            ).splitlines()]
            self.assertEqual([cmd[0] for cmd in hist], ["prefetch", "prefetch", "api-check"])
            self.assertEqual(hist[0][hist[0].index("--policy") + 1], "/tmp/v0.2.0-policy.json")
            self.assertEqual(hist[0][hist[0].index("--ref") + 1], "refs/tags/v0.2.0")
            self.assertEqual(hist[0][hist[0].index("--base") + 1], "v0.2.0")
            self.assertNotIn("--base", hist[1])
            self.assertEqual(hist[2][hist[2].index("--base-policy") + 1], "/tmp/v0.2.0-policy.json")

            run_make("api-check", "BASE=v0.3.0", "API_VERSION=v0.4.0", "API_PREFETCH=1",
                     expect=2, extra_env={"STUB_FAIL_CMD": "prefetch"})


if __name__ == "__main__":
    unittest.main()
