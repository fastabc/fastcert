"""Prospective-version fixtures use real Go, a temporary Git tree and no network."""
import json
import base64
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import candidate
import inventory


BASE = "github.com/fastabc/fastcert"
TARGET = "v0.99.91-testrelease"
HASH_A = "h1:" + "A" * 43 + "="
HASH_B = "h1:" + "B" * 43 + "="


class CandidateFixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="fastcert-tool-fixture-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.env = patch.dict(os.environ, {"GOPROXY":"off", "GOMODCACHE":str(self.root / ".gomodcache")})
        self.env.start()
        self.addCleanup(self.env.stop)
        # The toy module intentionally has no FastKit dependency; inventory
        # still applies actual Git discovery, roles, exact paths and topology.
        def checked(root, **kwargs):
            modules = inventory.records(root, go=kwargs.get("go"))
            inventory.topology(modules)
            return modules
        self.policy = patch.object(candidate.inventory, "validate", checked)
        self.policy.start()
        self.addCleanup(self.policy.stop)
        go = candidate.go_path()
        self.go = go
        self.floor = "1.25.5"
        self.write(".gitignore",".gomodcache/\n.external-proxy/\nignored.txt\n")
        self.write("go.mod", f"module {BASE}\n\ngo {self.floor}\n")
        self.write("kit.go", "package fastcert\nconst Value=42\n")
        self.write("LICENSE","fixture license\n")
        self.write("tools/release-policy.json",json.dumps({"roles":{".":"sdk","sdk":"sdk","cmd/fastcert":"cli","tests/integration":"test"}}))
        for d, role in (("sdk","sdk"),("cmd/fastcert","cli"),("tests/integration","integration")):
            self.write(d+"/go.mod", f"module {BASE}/{d}\n\ngo {self.floor}\n\nrequire {BASE} v0.1.0\n")
        self.write("sdk/sdk.go", f'package sdk\nimport "{BASE}"\nconst V=fastcert.Value\n')
        self.write("cmd/fastcert/main.go", f'package main\nimport "{BASE}"\nfunc main(){{_ = fastcert.Value}}\n')
        self.write("tests/integration/check_test.go", f'package integration\nimport ("testing";"{BASE}")\nfunc TestCandidate(t *testing.T){{if fastcert.Value!=42{{t.Fatal("unexpected")}}}}\n')
        self.write("ignored.txt","must not archive")
        self.git("init","-q")
        self.git("add","--all")
        self.git("-c","user.name=Fixture","-c","user.email=fixture@example.invalid","-c","core.hooksPath=/dev/null","-c","commit.gpgsign=false","commit","-qm","fixture")

    def git(self,*args):
        return subprocess.check_output(["git", "-C", str(self.root), *args], text=True)

    def write(self,path,text):
        dest=self.root/path
        dest.parent.mkdir(parents=True,exist_ok=True)
        dest.write_text(text,encoding="utf-8")

    def test_proxy_boundaries_and_real_candidate_consumer(self):
        original=self.git("status","--porcelain")
        with candidate.workspace(self.root,TARGET,go=self.go) as (checkout,env):
            from urllib.parse import urlparse
            from urllib.request import url2pathname
            proxy=Path(url2pathname(urlparse(env["GOPROXY"]).path))
            archives=list(proxy.rglob(TARGET+".zip"))
            self.assertEqual(len(archives),3)
            rootzip=proxy/BASE/"@v"/(TARGET+".zip")
            with zipfile.ZipFile(rootzip) as archive:
                self.assertIn(BASE+"@"+TARGET+"/kit.go",archive.namelist())
                self.assertFalse(any("/sdk/sdk.go" in n or "/tests/integration/" in n or n.endswith("ignored.txt") for n in archive.namelist()))
            child=proxy/BASE/"sdk"/"@v"/(TARGET+".zip")
            with zipfile.ZipFile(child) as archive:
                self.assertEqual(archive.read(BASE+"/sdk@"+TARGET+"/LICENSE"),b"fixture license\n")
            self.assertIn(TARGET,(checkout/"sdk/go.mod").read_text())
            self.assertTrue((checkout/".git").is_dir())
            candidate.run(self.go,"test","-mod=readonly","./...",cwd=checkout/"tests/integration",env=env)
            # A missing future version can never fall back to a public proxy.
            failed=subprocess.run([self.go,"mod","download",BASE+"@v0.99.92-testrelease"],cwd=checkout/"sdk",env=env,capture_output=True,text=True)
            self.assertNotEqual(failed.returncode,0)
            self.assertIn("file:",failed.stderr)
            self.assertTrue(checkout.exists())
            parent=checkout.parent
        self.assertFalse(parent.exists())
        self.assertEqual(self.git("status","--porcelain"),original)

    def test_fresh_cache_prewarm_uses_real_tracked_external_sums(self):
        dep, version = "example.test/pinned", "v1.0.0"
        prefix = dep+"@"+version+"/"
        gomod = f"module {dep}\n\ngo {self.floor}\n".encode()
        source = b"package pinned\nconst V=99\n"

        # Independent Hash1 fixture of the two real, pinned files. A tiny
        # local proxy provides the ordinary dependency to an empty cache;
        # no external checksum-service exception is granted to this module.
        def hash1(files):
            text = "".join(hashlib.sha256(data).hexdigest()+"  "+name+"\n"
                           for name,data in sorted(files.items()))
            return "h1:"+base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()
        files={prefix+"go.mod":gomod,prefix+"pinned.go":source}
        external=self.root/".external-proxy"
        dest=external/dep/"@v"
        dest.mkdir(parents=True)
        (dest/(version+".mod")).write_bytes(gomod)
        (dest/(version+".info")).write_text(json.dumps({"Version":version,"Time":"2024-01-01T00:00:00Z"}))
        with zipfile.ZipFile(dest/(version+".zip"),"w") as archive:
            for name,data in files.items():
                archive.writestr(name,data)
        self.write("go.mod",(self.root/"go.mod").read_text()+f"\nrequire {dep} {version}\n")
        for module in ("sdk","cmd/fastcert","tests/integration"):
            path=module+"/go.mod"
            self.write(path,(self.root/path).read_text()+f"\nrequire {dep} {version} // indirect\n")
        metadata_only="example.test/historic"
        metadata_mod=f"module {metadata_only}\n\ngo {self.floor}\n".encode()
        metadata_dir=external/metadata_only/"@v"
        metadata_dir.mkdir(parents=True)
        (metadata_dir/(version+".mod")).write_bytes(metadata_mod)
        (metadata_dir/(version+".info")).write_text(json.dumps({"Version":version,"Time":"2024-01-01T00:00:00Z"}))
        # Deliberately no historical ZIP, only an authentic go.mod sum.
        self.write("go.sum",f"{dep} {version} {hash1(files)}\n{dep} {version}/go.mod {hash1({'go.mod':gomod})}\n"
                            f"{metadata_only} {version}/go.mod {hash1({'go.mod':metadata_mod})}\n")
        self.write("kit.go",f'package fastcert\nimport "{dep}"\nconst Value=42\nvar Probe=pinned.V\n')
        self.assertFalse((Path(os.environ["GOMODCACHE"])/"cache").exists())
        calls = []
        real_run = subprocess.run
        def recorded(args, *pos, **kwargs):
            calls.append([str(a) for a in args])
            return real_run(args,*pos,**kwargs)
        with patch.dict(os.environ,{"GOPROXY":external.as_uri(),"GONOPROXY":"none",
                                    "GOSUMDB":"sum.golang.org http://127.0.0.1:0","GONOSUMDB":"none","GOPRIVATE":""}), patch.object(candidate.subprocess,"run",recorded):
            with candidate.workspace(self.root,TARGET,go=self.go) as (checkout,env):
                self.assertNotEqual(env["GOPROXY"],external.as_uri())
                candidate.run(self.go,"test","-mod=readonly","./...",cwd=checkout/"sdk",env=env)
        full = [c for c in calls if c[1:4] == ["mod","download","-json"]]
        metadata = [c for c in calls if c[1:5] == ["list","-e","-m","-json"]]
        self.assertTrue(any(f"{dep}@{version}" in c for c in full))
        self.assertFalse(any(f"{metadata_only}@{version}" in c for c in full))
        self.assertTrue(any(f"{metadata_only}@{version}" in c for c in metadata))
        cache=Path(os.environ["GOMODCACHE"])/"cache/download"/metadata_only/"@v"
        self.assertTrue((cache/(version+".mod")).is_file())
        self.assertTrue((cache/(version+".info")).is_file())
        self.assertFalse((cache/(version+".zip")).exists())
        self.assertIn(dep,(self.root/"go.sum").read_text())

    def test_failure_does_not_write_back_and_cleans_temporary_tree(self):
        original=self.git("status","--porcelain")
        with self.assertRaisesRegex(RuntimeError,"fixture"):
            with candidate.workspace(self.root,TARGET,go=self.go) as (checkout,_):
                parent=checkout.parent
                raise RuntimeError("fixture rejection")
        self.assertFalse(parent.exists())
        self.assertEqual(self.git("status","--porcelain"),original)

    def test_missing_external_checksum_rejected(self):
        self.write("sdk/go.mod", (self.root/"sdk/go.mod").read_text()+ "\nrequire example.test/external v1.0.0\n")
        with self.assertRaisesRegex(ValueError,"missing tracked dependency checksum"):
            with candidate.workspace(self.root,TARGET,go=self.go):
                self.fail("candidate accepted unverified dependency")

    def test_unexpected_replacement_rejected(self):
        path=self.root/"sdk/go.mod"
        self.write("sdk/go.mod",path.read_text()+"\nreplace "+BASE+" => ../cmd/fastcert\n")
        with self.assertRaisesRegex(ValueError,"unexpected candidate replacement"):
            with candidate.workspace(self.root,TARGET,go=self.go):
                self.fail("candidate accepted foreign replacement")

    def test_prepare_tidy_preserves_integration_replace_and_historic_sums(self):
        rel="tests/integration/go.mod"
        self.write(rel,(self.root/rel).read_text()+"\nreplace "+BASE+" => ../..\n")
        # An unused historical checksum must not be removed by tidy.
        sum_path="sdk/go.sum"
        self.write(sum_path,BASE+" v0.1.0 "+HASH_A+"\n")
        # Historical artifact is not needed in target candidate. Actual new
        # synthetic checksum is never written back; verify only a real
        # prior checksum remains.
        target="v0.99.90"
        candidate.tidy(self.root,target,go=self.go)
        self.assertIn(target,(self.root/"sdk/go.mod").read_text())
        self.assertIn("replace "+BASE+" => ../..",(self.root/rel).read_text())
        self.assertNotIn(target,(self.root/sum_path).read_text())
        self.assertIn(HASH_A,(self.root/sum_path).read_text())

    def test_prepare_failure_keeps_all_manifests(self):
        # Invalid source discovered by Go tidy after earlier modules succeed.
        self.write("sdk/sdk.go",'package sdk\nimport "example.test/missing/source"\n')
        before={p:p.read_bytes() for p in self.root.rglob("go.mod")}
        with self.assertRaises((subprocess.CalledProcessError,ValueError)):
            candidate.tidy(self.root,"v0.99.90",go=self.go)
        self.assertTrue(all(path.read_bytes()==data for path,data in before.items()))


class CandidateSumsTest(unittest.TestCase):
    def test_only_candidate_version_exempt_from_writeback(self):
        original=f"{BASE} v0.2.0 {HASH_A}\n"
        trusted={(BASE,"v0.2.0"):HASH_A,("example.test/real","v1.0.0"):HASH_B}
        updated=f"{BASE} {TARGET} {HASH_B}\nexample.test/real v1.0.0 {HASH_B}\n"
        result=candidate.merge_sums(original,updated,trusted,{BASE},TARGET)
        self.assertIn(original,result)
        self.assertNotIn(TARGET,result)
        self.assertIn("example.test/real v1.0.0",result)
        with self.assertRaisesRegex(ValueError,"untrusted real"):
            candidate.merge_sums(original,f"example.test/other v1.0.0 {HASH_B}\n",trusted,{BASE},TARGET)
        with self.assertRaisesRegex(ValueError,"untrusted real"):
            candidate.merge_sums(original,f"{BASE} v0.2.0 {HASH_B}\n",trusted,{BASE},TARGET)
        # A published checksum at the candidate version stays unchanged.
        existing=f"{BASE} {TARGET} {HASH_A}\n"
        self.assertEqual(candidate.merge_sums(existing,f"{BASE} {TARGET} {HASH_B}\n",{}, {BASE},TARGET),existing)

    def test_cached_manifest_checked_before_graph_parse(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache = root / "cache"
            path = cache / "cache/download/example.test/dep/@v"
            path.mkdir(parents=True)
            (path / "v1.0.0.mod").write_text("module example.test/changed")
            with self.assertRaisesRegex(ValueError, "cached Go manifest checksum mismatch"):
                candidate.copy_known(cache, root/"proxy", "example.test/dep", "v1.0.0",
                                     {("example.test/dep","v1.0.0/go.mod"):HASH_A})

    def test_unsafe_sum_identity_rejected(self):
        with self.assertRaises(ValueError):
            candidate.sum_records(f"../outside v1.0.0 {HASH_A}\n")


if __name__=="__main__":
    unittest.main()
