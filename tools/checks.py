"""FastCert dependency boundaries, native test matrices and independent consumers."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

import inventory

BASE = inventory.BASE
KIT = inventory.FASTKIT
HTTPS_TAGS = ("", "fastcert_acme", "fastcert_acme,dns_cloudflare",
              "fastcert_acme,dns_tencentcloud",
              "fastcert_acme,dns_cloudflare,dns_tencentcloud")
LIBDNS_TAGS = ("", "all_dns")
LEGO_DNS_TAGS = ("", "lego_dns_curated", "lego_dnslight lego_dns_cloudflare")
CLI_TAGS = ("", "fastcert_lite")
TAG_MATRIX = {
    "https": HTTPS_TAGS,
    "dns/libdns": LIBDNS_TAGS,
    "dns/lego": LEGO_DNS_TAGS,
    "cmd/fastcert": CLI_TAGS,
}
CLOUD = ("route53", "azure", "googleclouddns", "oraclecloud", "linode", "netlify")
X_NET_DNS = frozenset("golang.org/x/net/" + p for p in
                     ("bpf", "internal/iana", "internal/socket", "ipv4", "ipv6"))
PLATFORMS = ("linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64",
             "windows/amd64", "windows/arm64")
HEAVY = (
    "github.com/aws/aws-sdk-go", "github.com/aws/aws-sdk-go-v2", "github.com/aws/smithy-go",
    "github.com/Azure/azure-sdk-for-go", "github.com/AzureAD/microsoft-authentication-library-for-go",
    "github.com/oracle/oci-go-sdk", "github.com/linode/linodego", "github.com/netlify/open-api",
    "google.golang.org/api", "cloud.google.com/go/dns",
) + tuple("github.com/libdns/" + p for p in CLOUD) + tuple(BASE + "/dns/libdns/" + p for p in CLOUD)
LEGO_DNS_FORBIDDEN = re.compile(
    r"github[.]com/go-acme/lego/v5/providers/dns/|alibabacloud-go|bce-sdk-go|"
    r"softlayer-go|tencentcloud-sdk-go|govultr|aws-sdk-go|azure-sdk-for-go|oci-go-sdk"
)


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def within(path: str, base: str) -> bool:
    return path == base or path.startswith(base + "/")


def within_test(path: str, base: str) -> bool:
    return within(path, base) or path in (base + ".test", base + "_test")


def json_stream(raw: str) -> list[dict]:
    """Go's -json prints adjacent JSON objects, not a JSON array."""
    decoder = json.JSONDecoder()
    result = []
    offset = 0
    while offset < len(raw):
        while offset < len(raw) and raw[offset].isspace():
            offset += 1
        if offset == len(raw):
            break
        obj, offset = decoder.raw_decode(raw, offset)
        require(isinstance(obj, dict), "expected a structured Go list object")
        result.append(obj)
    require(bool(result), "empty Go list response")
    return result


class Runner:
    def __init__(self, root: Path, go: str | None = None, env: dict | None = None):
        self.root = Path(root).resolve()
        self.go = go or os.environ.get("GO", "go")
        if "/" in self.go or "\\" in self.go:
            self.go = str(Path(self.go).resolve())
        self.env = dict(os.environ if env is None else env, GOWORK="off", GOTOOLCHAIN="local",
                        GO111MODULE="on")

    def run(self, directory, *args, capture=False, extra=None):
        path = self.root / directory
        env = dict(self.env)
        env.update(extra or {})
        proc = subprocess.run(
            [self.go, "-C", str(path), *args], env=env, check=True,
            text=True, stdout=subprocess.PIPE if capture else None,
        )
        return proc.stdout if capture else None

    def binary(self, path, *args, cwd=None, env=None):
        return subprocess.run([str(path), *args], cwd=cwd, env=env or self.env,
                              check=True, text=True, stdout=subprocess.PIPE).stdout

    def modules(self, directory):
        rows = json_stream(self.run(directory, "list", "-mod=readonly", "-m", "-json", "all", capture=True))
        return rows

    def packages(self, directory, *, tags="", tests=False, pattern="./..."):
        args = ["list", "-mod=readonly", "-tags", tags, "-deps", "-json=ImportPath,Standard"]
        if tests:
            args.append("-test")
        args.append(pattern)
        return {row["ImportPath"].split(" [", 1)[0] for row in
                json_stream(self.run(directory, *args, capture=True)) if not row.get("Standard", False)}


def assert_root_modules(rows):
    paths = [row["Path"] for row in rows]
    require(len(paths) == 2 and set(paths) == {BASE, KIT},
            f"unexpected core dependency graph: {paths}")


def reject(paths, forbidden, label):
    bad = sorted(p for p in paths if forbidden(p))
    require(not bad, f"unexpected dependency in {label}: {', '.join(bad)}")


def assert_root_packages(paths):
    reject(paths, lambda p: not within_test(p, BASE) and not within_test(p, KIT), "root/test")


def root_deps(r):
    assert_root_modules(r.modules("."))
    assert_root_packages(r.packages(".", tests=True))
    print("root module and package boundaries verified", flush=True)


def assert_https_packages(paths, tags):
    require(tags in HTTPS_TAGS, f"unsupported HTTPS tag matrix entry: {tags!r}")
    acme = bool(tags)
    cf, tc = "dns_cloudflare" in tags, "dns_tencentcloud" in tags
    dns = cf or tc

    def allowed(p):
        if any(within_test(p, item) for item in (BASE + "/https", BASE + "/tlsstore", KIT)):
            return True
        if not acme:
            return False
        if within(p, BASE + "/dns/libdns") or within(p, BASE + "/dns/prop"):
            return dns
        if p == BASE or within(p, BASE + "/issuer/xacme"):
            return True
        if within(p, "golang.org/x/crypto") or within(p, "golang.org/x/sys"):
            return True
        if p in X_NET_DNS:
            return dns
        if within(p, "github.com/libdns/cloudflare"):
            return cf
        if within(p, "github.com/libdns/tencentcloud"):
            return tc
        if within(p, "github.com/libdns/libdns") or within(p, "github.com/miekg/dns"):
            return dns
        return False

    reject(paths, lambda p: not allowed(p), f"HTTPS tags={tags or 'default'}")
    expected = {
        BASE + "/tlsstore": True,
        BASE + "/issuer/xacme": acme,
        "github.com/libdns/cloudflare": cf,
        "github.com/libdns/tencentcloud": tc,
    }
    require(all((p in paths) == want for p, want in expected.items()),
            f"missing or unexpected verified feature imports: HTTPS tags={tags or 'default'}")


def https_deps(r):
    for tags in HTTPS_TAGS:
        print(f"HTTPS package boundary tags={tags or 'default'}", flush=True)
        assert_https_packages(r.packages("https", tags=tags, tests=True), tags)


def heavy(path):
    return any(within(path, family) for family in HEAVY)


def libdns_deps(r):
    reject({row["Path"] for row in r.modules("dns/libdns")}, heavy, "dns/libdns modules")
    reject(r.packages("dns/libdns", tags="all_dns", tests=True), heavy, "dns/libdns all_dns")


def lego_dns_deps(r):
    reject(r.packages("dns/lego"), lambda p: bool(LEGO_DNS_FORBIDDEN.search(p)), "dns/lego default")


def assert_cli_packages(paths, tags):
    require(tags in CLI_TAGS, f"unsupported CLI tags {tags!r}")
    reject(paths, lambda p: within(p, BASE + "/issuer/lego") or within(p, BASE + "/dns/lego")
           or p.startswith("github.com/go-acme/lego"), f"CLI {tags or 'full'}")
    if tags:
        reject(paths, heavy, "CLI lite")
    else:
        for provider in CLOUD:
            require(BASE + "/dns/libdns/" + provider in paths, f"full CLI missing provider {provider}")


def cli_deps(r):
    for tags in CLI_TAGS:
        # Production main closure only; internal tests intentionally instantiate registries.
        assert_cli_packages(r.packages("cmd/fastcert", tags=tags, pattern="."), tags)


def feature_deps(r):
    libdns_deps(r)
    lego_dns_deps(r)
    cli_deps(r)
    print("DNS/CLI provider feature boundaries verified", flush=True)


@contextmanager
def scratch(prefix):
    """Erase only a tool-owned temporary root, including read-only Go cache dirs."""
    with tempfile.TemporaryDirectory(prefix=prefix) as raw:
        path = Path(raw)
        try:
            yield path
        finally:
            for base, dirs, files in os.walk(path, topdown=True):
                os.chmod(base, os.stat(base).st_mode | 0o700)
                if os.name == "nt":
                    for f in files:
                        p = Path(base) / f
                        if not p.is_symlink():
                            p.chmod(p.stat().st_mode | 0o200)


def root_platforms(r, targets=()):
    targets = tuple(targets or PLATFORMS)
    supported = set(r.run(".", "tool", "dist", "list", capture=True).splitlines())
    require(len(targets) == len(set(targets)) and all(t in supported for t in targets),
            f"unsupported or duplicate root platform target: {targets}")
    with scratch("fastcert-root-platforms-") as tmp:
        for i, target in enumerate(targets):
            goos, goarch = target.split("/")
            out = tmp / f"target-{i}"
            out.mkdir()
            env = dict(CGO_ENABLED="0", GOOS=goos, GOARCH=goarch)
            print(f"root compile-only: {target}", flush=True)
            r.run(".", "build", "-mod=readonly", "./...", extra=env)
            r.run(".", "test", "-mod=readonly", "-c", "-o", str(out) + os.sep, "./...", extra=env)


def validate_layout(r):
    return inventory.validate(r.root, go=r.go)


def gate_module(r, directory):
    if directory == ".":
        root_deps(r)
    elif directory == "https":
        https_deps(r)
    elif directory == "dns/libdns":
        libdns_deps(r)
        r.run(directory, "run", "-mod=readonly", "./internal/genall", "-check")
    elif directory == "dns/lego":
        lego_dns_deps(r)
    elif directory == "cmd/fastcert":
        cli_deps(r)


def go_exec_command(arguments):
    """Encode argv for cmd/go's quoted.Split, not shell/shlex syntax."""
    out = []
    for argument in arguments:
        if argument and not any(c.isspace() or c in ("'", '"') for c in argument):
            out.append(argument)
        elif "'" not in argument:
            out.append("'" + argument + "'")
        elif '"' not in argument:
            out.append('"' + argument + '"')
        else:
            raise ValueError("Go -exec argument contains both quote types")
    return " ".join(out)


def resolve_cli_toolchain(r, floor):
    """Resolve an independently installed exact Go, never download one."""
    env = dict(r.env, GOTOOLCHAIN="local", GOWORK="off", GOPROXY="off", GOENV="off")
    env.pop("GOROOT", None)
    env.pop("GOFLAGS", None)
    path = env.get("PATH") or os.defpath
    explicit = env.get("FASTCERT_CLI_GO")
    launchers = [explicit] if explicit else [
        shutil.which("go" + floor, path=path), shutil.which("go", path=path), r.go
    ]

    def facts(executable):
        try:
            proc = subprocess.run(
                [str(executable), "env", "-json", "GOVERSION", "GOROOT"],
                cwd=r.root, env=env, check=True, text=True, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            return json.loads(proc.stdout)
        except (OSError, subprocess.CalledProcessError, ValueError):
            return {}

    tested = set()
    for launcher in launchers:
        if not launcher or launcher in tested:
            continue
        tested.add(launcher)
        resolved = shutil.which(launcher, path=path)
        if not resolved:
            continue
        info = facts(resolved)
        if info.get("GOVERSION") != "go" + floor or not info.get("GOROOT"):
            continue
        goroot = Path(info["GOROOT"]).resolve()
        binary = goroot / "bin" / ("go.exe" if os.name == "nt" else "go")
        # A shim or launcher need not itself live next to the toolchain. Check
        # and return the real executable's installation directory.
        direct = facts(binary)
        if (direct.get("GOVERSION") == "go" + floor and direct.get("GOROOT")
                and Path(direct["GOROOT"]).resolve() == goroot):
            return goroot
    raise ValueError(f"Pebble CLI build requires installed Go {floor}; set FASTCERT_CLI_GO to its executable")


def pebble_cli_exec(r, floor):
    goroot = resolve_cli_toolchain(r, floor)
    path = r.env.get("PATH") or os.defpath
    env_executable = shutil.which("env", path=path)
    require(bool(env_executable), "Pebble minimum test: env executable unavailable")
    # cmd/go prepends its own GOROOT/bin to the test's environment. An exec
    # wrapper must overwrite PATH *after* that, and GOROOT must match the
    # independently installed toolchain. Keep the candidate proxy/cache.
    return go_exec_command((
        env_executable, "GOTOOLCHAIN=local", f"GOROOT={goroot}",
        "PATH=" + str(goroot / "bin") + os.pathsep + path,
    ))


def test_module(r, directory, *, floor=False, records=None):
    gate_module(r, directory)
    for tags in TAG_MATRIX.get(directory, ("",)):
        print(f"=== {directory} tags={tags or 'default'} ===", flush=True)
        r.run(directory, "vet", "-mod=readonly", "-tags", tags, "./...")
        args = ["test", "-mod=readonly", "-race", "-count=1", "-tags", tags]
        if directory == "test/pebble":
            args.append("-v")
            if floor:
                # The current module's tests run at its minimum; the spawned
                # CLI source build has a distinct higher declared minimum.
                cli = records["cmd/fastcert"]["floor"]
                args.extend(["-exec", pebble_cli_exec(r, cli)])
        r.run(directory, *args, "./...")


def test_root(r):
    test_module(r, ".")


def test_cli(r):
    libdns_deps(r)
    lego_dns_deps(r)
    test_module(r, "cmd/fastcert")


def test_submodules(r, records=None):
    records = records or validate_layout(r)
    for directory in records:
        if directory not in (".", "test/pebble"):
            test_module(r, directory)


def test_all(r):
    records = validate_layout(r)
    test_root(r)
    test_submodules(r, records)
    test_module(r, "test/pebble")


def vet_all(r):
    for directory in validate_layout(r):
        for tags in TAG_MATRIX.get(directory, ("",)):
            r.run(directory, "vet", "-mod=readonly", "-tags", tags, "./...")


def module_minimum(r):
    current = r.run(".", "env", "GOVERSION", capture=True).strip().removeprefix("go")
    records = validate_layout(r)
    # Exact declared toolchain (patch inclusive), rather than a prefix match.
    selected = [d for d, row in records.items() if row["floor"] == current]
    require(bool(selected), f"no modules declare exact Go minimum {current}")
    for directory in selected:
        print(f"minimum go{current}: {directory}", flush=True)
        test_module(r, directory, floor=True, records=records)


def consumer_requirements(records, target):
    dirs = inventory.topology(records, (target,))
    return {records[d]["path"]: d for d in dirs}


def assert_consumer_graph(rows, records, name, version, *, published):
    paths = {row["Path"]: row for row in rows}
    require(len(paths) == len(rows), "duplicate consumer module paths")
    expected = consumer_requirements(records, "." if name == "root" else "https")
    require(KIT in paths, "consumer lacks FastKit")
    actual = {p for p in paths if within(p, BASE)}
    require(actual == set(expected), f"{name} consumer internal graph differs: {sorted(actual)}")
    if name == "root":
        require(set(paths) == set(expected) | {KIT, "example.test/fastcert-root"},
                "root consumer contains additional modules")
    if published:
        require(all(paths[p].get("Version") == version and not paths[p].get("Replace") for p in expected),
                "consumer does not resolve exact same-version internal releases")
        require(not any(row.get("Replace") for row in rows), "no-replace consumer has an override")


def verify_candidate_sums(sumfile, trusted_file, version, records):
    trusted = set(Path(trusted_file).read_text().splitlines())
    known = {row["path"] for row in records.values() if row["role"] != "integration"}
    for line in trusted:
        path, pin, _ = line.split()
        require(not (path in known and pin in (version, version + "/go.mod")),
                "trusted seed must not contain candidate target checksums")
    for line in Path(sumfile).read_text().splitlines():
        path, pin, checksum = line.split()
        if path in known and pin in (version, version + "/go.mod"):
            require(checksum.startswith("h1:"), "invalid candidate checksum")
        else:
            require(line in trusted, f"unseeded real dependency checksum: {path}@{pin}")


def consumer_environment(r, mode, tmp):
    env = dict(r.env, GOMODCACHE=str(tmp / "modcache"))
    env.pop("GOFLAGS", None)
    if mode == "published":
        # Empty environment values alone may fall back to persisted go env
        # settings. Disable that file so inherited exemptions cannot return.
        env.update(GOENV="off", GOPRIVATE="", GONOSUMDB="", GONOPROXY="")
        # A real published release must use normal, trusted checksum policy.
        cr = Runner(tmp, r.go, env)
        require(cr.run(".", "env", "GOSUMDB", capture=True).strip() not in ("", "off"),
                "normal trusted checksum policy required")
    elif mode == "local":
        env.pop("GOMODCACHE", None)
        if r.env.get("GOMODCACHE"):
            env["GOMODCACHE"] = r.env["GOMODCACHE"]
    return env


def init_consumer(r, tmp, mode, name, version, records):
    target = "." if name == "root" else "https"
    cr = Runner(tmp, r.go, consumer_environment(r, mode, tmp))
    if name == "root":
        shutil.copyfile(r.root / "tools/testdata/root_consumer_test.go", tmp / "root_consumer_test.go")
    else:
        source = r.root / "https/examples/server"
        for file in ("main.go", "main_test.go", "proxy.json"):
            shutil.copyfile(source / file, tmp / file)
    cr.run(".", "mod", "init", "example.test/fastcert-" + name)
    floor = records[target]["floor"]
    module = records[target]["path"]
    pin = "v0.0.0" if mode == "local" else version
    cr.run(".", "mod", "edit", f"-go={floor}", f"-require={module}@{pin}")
    if mode == "local":
        for path, directory in consumer_requirements(records, target).items():
            cr.run(".", "mod", "edit", f"-replace={path}={r.root / directory}")
    elif mode == "candidate":
        shutil.copyfile(r.env["FASTCERT_CANDIDATE_SUMS"], tmp / "go.sum")
    cr.run(".", "mod", "tidy", f"-go={floor}")
    cr.run(".", "mod", "verify")
    manifest = json.loads(cr.run(".", "mod", "edit", "-json", capture=True))
    require(not manifest.get("Exclude"), "consumer has dependency exclude")
    if mode != "local":
        require(not manifest.get("Replace"), "consumer has dependency replace")
    if mode == "candidate":
        verify_candidate_sums(tmp / "go.sum", r.env["FASTCERT_CANDIDATE_SUMS"], version, records)
    assert_consumer_graph(cr.modules("."), records, name, version, published=mode != "local")
    return cr


def run_consumer(r, mode, name, version, records):
    with scratch(f"fastcert-{mode}-{name}-consumer-") as tmp:
        cr = init_consumer(r, tmp, mode, name, version, records)
        if name == "root":
            cr.run(".", "test", "-mod=readonly", "-race", "-count=1", ".")
        else:
            binary = tmp / ("consumer.exe" if os.name == "nt" else "consumer")
            for tags in HTTPS_TAGS:
                print(f"{mode} HTTPS consumer tags={tags or 'default'}", flush=True)
                cr.run(".", "build", "-mod=readonly", "-tags", tags, "-trimpath",
                       "-o", str(binary), ".", extra={"CGO_ENABLED": "0"})
                print(cr.binary(binary, "-config", "proxy.json", "-check", cwd=tmp).strip(), flush=True)
                cr.run(".", "test", "-mod=readonly", "-race", "-count=1", "-tags", tags, ".")
                cr.run(".", "version", "-m", str(binary))
        print(f"independent {mode} {name} consumer passed", flush=True)


def sdk_downloads(r, mode, version, records):
    require(mode in ("published", "candidate"), "SDK downloads require a versioned proxy/tag")
    sdk = sorted(row["path"] for row in records.values() if row["role"] == "sdk")
    with scratch(f"fastcert-{mode}-sdk-") as tmp:
        cr = Runner(tmp, r.go, consumer_environment(r, mode, tmp))
        cr.run(".", "mod", "init", "example.test/fastcert-sdk")
        if mode == "candidate":
            shutil.copyfile(r.env["FASTCERT_CANDIDATE_SUMS"], tmp / "go.sum")
        requested = {p + "@" + version for p in sdk}
        rows = json_stream(cr.run(".", "mod", "download", "-json", *sorted(requested), capture=True))
        require(len(rows) == len(sdk) and {row.get("Path", "") + "@" + row.get("Version", "") for row in rows} == requested,
                "SDK download set does not match exact source inventory/version")
        for row in rows:
            require(not row.get("Error") and row.get("Sum", "").startswith("h1:") and
                    row.get("GoModSum", "").startswith("h1:"), "SDK download missing verified checksums")
            mod = json.loads(cr.run(".", "mod", "edit", "-json", row["GoMod"], capture=True))
            require(mod.get("Module", {}).get("Path") == row["Path"] and
                    not mod.get("Replace") and not mod.get("Exclude") and not mod.get("Toolchain"),
                    f"downloaded SDK module has invalid identity/overrides: {row['Path']}")
            require(all(req["Version"] == version for req in mod.get("Require", []) or []
                        if within(req["Path"], BASE)),
                    f"downloaded SDK module contains mismatched internal release pins: {row['Path']}")
        if mode == "candidate":
            verify_candidate_sums(tmp / "go.sum", r.env["FASTCERT_CANDIDATE_SUMS"], version, records)
        print(f"{mode} SDK module downloads verified: {len(sdk)} exact modules at {version}", flush=True)


def assert_cli_build_info(info, module, version, tags):
    modules = {}
    for line in info.splitlines():
        fields = line.split()
        if not fields:
            continue
        require(fields[0] != "=>", "installed CLI has a dependency override")
        if fields[0] in ("mod", "dep") and len(fields) >= 3:
            require(fields[1] not in modules, "installed CLI contains duplicate module entries")
            modules[fields[1]] = fields[2]
    require(modules.get(module) == version, "installed CLI source version does not match requested version")
    require(all(pin == version for p, pin in modules.items() if within(p, BASE)),
            "installed CLI contains mismatched internal source versions")
    assert_cli_packages(set(modules), tags)


def smoke_cli(r, binary, base, tags):
    # Only local informational commands, never issuance.
    smoke_env = {k: v for k, v in r.env.items() if not k.startswith("FASTCERT_")}
    smoke_env.update(HOME=str(base), XDG_CONFIG_HOME=str(base / "config"))
    expected = 26 if tags else 32
    output = r.binary(binary, "version", cwd=base, env=smoke_env)
    require(f"({expected} built-in libdns providers)" in output, "installed CLI provider count mismatch")
    provider_list = r.binary(binary, "dns", "list", "--json", cwd=base, env=smoke_env)
    names = [x["name"] for x in json.loads(provider_list)]
    require(len(names) == expected + 1 and len(set(names)) == len(names) and "manual" in names,
            "installed CLI provider inventory mismatch")
    require(all((provider in names) == (not tags) for provider in CLOUD),
            "installed CLI cloud provider inventory mismatch")


def candidate_cli_smoke(r, version):
    with scratch("fastcert-candidate-cli-") as tmp:
        for i, tags in enumerate(CLI_TAGS):
            base = tmp / f"variant-{i}"
            base.mkdir()
            binary = base / ("fastcert.exe" if os.name == "nt" else "fastcert")
            r.run("cmd/fastcert", "build", "-mod=readonly", "-trimpath", "-tags", tags,
                  "-ldflags", f"-X main.version={version}", "-o", str(binary), ".")
            smoke_cli(r, binary, base, tags)
            print(f"candidate checkout CLI {tags or 'full'} smoke passed", flush=True)


def cli_install(r, version, records):
    module = next(row["path"] for row in records.values() if row["role"] == "cli")
    with scratch("fastcert-published-cli-") as tmp:
        for i, tags in enumerate(CLI_TAGS):
            base = tmp / f"variant-{i}"
            bin_dir = base / "bin"
            bin_dir.mkdir(parents=True)
            env = consumer_environment(r, "published", base)
            env["GOBIN"] = str(bin_dir)
            cr = Runner(base, r.go, env)
            cr.run(".", "install", "-tags", tags, module + "@" + version)
            binary = bin_dir / ("fastcert.exe" if os.name == "nt" else "fastcert")
            info = cr.run(".", "version", "-m", str(binary), capture=True)
            assert_cli_build_info(info, module, version, tags)
            smoke_cli(cr, binary, base, tags)
            print(f"published CLI {tags or 'full'} source installation verified: {version}", flush=True)


def run_consumers(r, mode, component, version, records):
    if component in ("sdk", "all") and mode != "local":
        sdk_downloads(r, mode, version, records)
    if component in ("root", "sdk", "all"):
        run_consumer(r, mode, "root", version, records)
    if component in ("https", "sdk", "all"):
        run_consumer(r, mode, "https", version, records)
    if mode == "published" and component in ("cli", "all"):
        cli_install(r, version, records)


def consumers(r, mode, component, version):
    if mode == "local":
        require(not version, "local consumer does not accept a published version")
        require(component != "cli", "use test-cli for a checkout-backed CLI test")
        run_consumers(r, mode, component, version, validate_layout(r))
    else:
        require(inventory.release_version(version), "a valid explicit release version is required")
        if mode == "published":
            run_consumers(r, mode, component, version, validate_layout(r))
        else:
            import candidate
            with candidate.workspace(r.root, version, go=r.go) as (checkout, env):
                cr = Runner(checkout, r.go, env)
                records = validate_layout(cr)
                if component == "all":
                    test_all(cr)
                    candidate_cli_smoke(cr, version)
                elif component == "cli":
                    test_cli(cr)
                    candidate_cli_smoke(cr, version)
                run_consumers(cr, mode, component, version, records)


def main(argv, root):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    actions = {
        "root-deps": root_deps, "feature-deps": feature_deps, "https-deps": https_deps,
        "module-minimum": module_minimum, "test-root": test_root,
        "test-https": lambda r: test_module(r, "https"),
        "test-dns": lambda r: [test_module(r, d) for d in ("dns/libdns", "dns/lego")],
        "test-cli": test_cli,
        "test-submodules": test_submodules, "test-pebble": lambda r: test_module(r, "test/pebble"),
        "test-all": test_all, "vet-all": vet_all,
    }
    for name in actions:
        commands.add_parser(name)
    platforms = commands.add_parser("root-platforms")
    platforms.add_argument("targets", nargs="*", help="compile-only GOOS/GOARCH targets")
    consumer = commands.add_parser("consumer")
    consumer.add_argument("--mode", choices=("local", "published", "candidate"), required=True)
    consumer.add_argument("--component", choices=("root", "https", "sdk", "cli", "all"), default="all")
    consumer.add_argument("--version")
    args = parser.parse_args(argv)
    runner = Runner(root)
    if args.command == "root-platforms":
        root_platforms(runner, args.targets)
    elif args.command == "consumer":
        consumers(runner, args.mode, args.component, args.version)
    else:
        actions[args.command](runner)
    return 0


if __name__ == "__main__":
    import sys
    raise SystemExit(main(sys.argv[1:], Path(__file__).resolve().parent.parent))
