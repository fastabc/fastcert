"""Negative controls for dependency boundaries, matrices and consumer evidence."""
from contextlib import contextmanager
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import checks

BASE = checks.BASE
KIT = checks.KIT
VERSION = "v0.3.0"


def record(directory, requires=(), floor="1.25.5", role="sdk"):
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
        paths = {BASE + "/https", BASE + "/https.test", BASE + "/tlsstore", KIT + "/fsx"}
        if tags:
            paths.update({BASE, BASE + "/issuer/xacme", "golang.org/x/crypto/acme", "golang.org/x/sys/unix"})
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
                checks.assert_https_packages(paths - {BASE + "/tlsstore"}, tags)

    def test_linux_dns_socket_exception_is_exact_and_tagged(self):
        for tags in ("", "fastcert_acme"):
            for path in checks.X_NET_DNS:
                with self.assertRaises(ValueError):
                    checks.assert_https_packages(self.https_paths(tags) | {path}, tags)
        for tags in checks.HTTPS_TAGS[2:]:
            checks.assert_https_packages(self.https_paths(tags) | checks.X_NET_DNS, tags)
            with self.assertRaises(ValueError):
                checks.assert_https_packages(self.https_paths(tags) | {"golang.org/x/net/ipv4/extra"}, tags)

    def test_provider_must_be_included_only_for_declared_tag(self):
        for tags, provider, other in (("fastcert_acme,dns_cloudflare", "cloudflare", "tencentcloud"),
                                     ("fastcert_acme,dns_tencentcloud", "tencentcloud", "cloudflare")):
            paths = self.https_paths(tags)
            with self.assertRaises(ValueError):
                checks.assert_https_packages(paths - {"github.com/libdns/" + provider}, tags)
            with self.assertRaises(ValueError):
                checks.assert_https_packages(paths | {"github.com/libdns/" + other}, tags)

    def test_feature_cli_rejects_mixed_lego_and_heavy_graphs(self):
        cloud = {BASE + "/dns/libdns/" + p for p in checks.CLOUD}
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
            self.assertCountEqual([c.args[1] for c in test.call_args_list], ["https", "test/pebble"])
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
            "https": record("https", (BASE, BASE + "/issuer/xacme"), floor="1.26.0"),
            "issuer/xacme": record("issuer/xacme", (BASE,), floor="1.26.0"),
            "cmd/fastcert": record("cmd/fastcert", (BASE,), role="cli", floor="1.27.5"),
        }

    def test_exact_consumer_graph_and_no_replace(self):
        graph = [{"Path": "example.test/fastcert-root"}, {"Path": BASE, "Version": VERSION}, {"Path": KIT}]
        checks.assert_consumer_graph(graph, self.records, "root", VERSION, published=True)
        for bad in ({"Path": BASE, "Version": "v0.2.0"},
                    {"Path": BASE, "Version": VERSION, "Replace": {"Path": "../.."}}):
            with self.assertRaises(ValueError):
                checks.assert_consumer_graph([graph[0], bad, graph[2]], self.records, "root", VERSION, published=True)
        with self.assertRaises(ValueError):
            checks.assert_consumer_graph(graph + [{"Path": "example.test/extra"}], self.records,
                                         "root", VERSION, published=True)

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

    def test_candidate_sdk_legacy_does_not_repeat_full_matrix(self):
        @contextmanager
        def workspace(*args, **kwargs):
            yield Path.cwd(), {"GOPROXY": "off"}
        r = checks.Runner(Path.cwd())
        with mock.patch.dict(sys.modules, candidate=types.SimpleNamespace(workspace=workspace)), \
                mock.patch.object(checks, "validate_layout", return_value=self.records), \
                mock.patch.object(checks, "test_all") as all_tests, \
                mock.patch.object(checks, "candidate_cli_smoke") as smoke, \
                mock.patch.object(checks, "run_consumers") as consumer:
            checks.consumers(r, "candidate", "sdk", VERSION)
            all_tests.assert_not_called()
            smoke.assert_not_called()
            consumer.assert_called_once()
            consumer.reset_mock()
            checks.consumers(r, "candidate", "all", VERSION)
            all_tests.assert_called_once()
            smoke.assert_called_once()
            consumer.assert_called_once()

    def test_cli_installed_metadata_is_immutable_and_complete(self):
        module = BASE + "/cmd/fastcert"
        body = f"\tmod\t{module}\t{VERSION}\th1:fixture\n\tdep\t{BASE}\t{VERSION}\th1:fixture\n"
        checks.assert_cli_build_info(body, module, VERSION, "fastcert_lite")
        full = body + "".join(f"\tdep\t{BASE}/dns/libdns/{p}\t{VERSION}\th1:fixture\n" for p in checks.CLOUD)
        checks.assert_cli_build_info(full, module, VERSION, "")
        for bad in (body.replace(VERSION, "v0.2.0"), body + "\t=>\t../..\n"):
            with self.assertRaises(ValueError):
                checks.assert_cli_build_info(bad, module, VERSION, "fastcert_lite")
        with self.assertRaises(ValueError):
            checks.assert_cli_build_info(body, module, VERSION, "")


if __name__ == "__main__":
    unittest.main()
