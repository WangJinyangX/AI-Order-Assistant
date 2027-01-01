import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from unittest.mock import patch
from xml.etree import ElementTree as ET

from maven_plugin_realms import bind, NS, COMPILER, DEPENDENCY, RESOURCES, CDX, JAR, BOOT, APACHE, TEST_COMPRESS
from maven_toolchain import fetch, SPEC

ROOT = Path(__file__).resolve().parents[1]
POM = (ROOT/"java-gateway/pom.xml").read_bytes()


def sample(phase):
    required = {COMPILER, DEPENDENCY, RESOURCES} if phase == "test" else {COMPILER, DEPENDENCY, RESOURCES, CDX, JAR, BOOT}
    source = ET.fromstring(POM)
    rows = []
    files = {}
    def item(g,a,v):
        files[f"{g.replace('.', '/')}/{a}/{v}/{a}-{v}.jar"] = "sha256:" + hashlib.sha256((g+a+v).encode()).hexdigest()
    for p in source.findall("m:build/m:plugins/m:plugin",NS):
        g,a=(p.findtext("m:"+k,namespaces=NS) for k in ("groupId","artifactId"))
        if (g,a) not in required:continue
        v=p.findtext("m:version",namespaces=NS) or source.findtext("m:parent/m:version",namespaces=NS)
        item(g,a,v)
        if (g,a)==DEPENDENCY:
            rows.append(f"plugin>{g}:{a}:{v}|{g}:{a}:jar:{v}")
        for d in p.findall("m:dependencies/m:dependency",NS):
            dg,da,dv=(d.findtext("m:"+k,namespaces=NS) for k in ("groupId","artifactId","version"))
            rows.append(f"plugin>{g}:{a}:{v}|{dg}:{da}:jar:{dv}")
            item(dg,da,dv)
    if phase=="test":
        item(*TEST_COMPRESS)
        item(APACHE,"maven-surefire-plugin","3.5.4")
        rows.append("plugin>org.apache.maven.plugins:maven-surefire-plugin:3.5.4|org.apache.maven.plugins:maven-surefire-plugin:jar:3.5.4")
    return rows,files


class PluginRoles(unittest.TestCase):
    def test_all_real_observed_rows_bind_to_exact_hash(self):
        for phase in ("test","package"):
            rows,files=sample(phase)
            result=bind("\n".join(rows),files,POM,phase)
            self.assertEqual(result["phase"],phase)
            self.assertEqual(len(result["realms"]),4 if phase=="test" else 6)
            self.assertEqual(bool(result["testResolverInputs"]),phase == "test")
            for row in result["testResolverInputs"].values():
                self.assertEqual(row["sha256"], files[row["file"]])
            for realm in result["realms"].values():
                for x in [realm["plugin"],*realm["included"].values()]:
                    self.assertEqual(x["sha256"], files[x["file"]])
    def test_missing_wrong_version_mixed_goal_and_unredacted_rejected(self):
        rows,files=sample("package")
        for input in [rows[1:],rows+rows[:1],["private/settings.xml"]+rows,
                      [x.replace("cyclonedx-core-java:jar:11.0.1","cyclonedx-core-java:jar:10.0.0") for x in rows]]:
            with self.assertRaises(ValueError): bind("\n".join(input),files,POM,"package")
        wrong=dict(files)
        del wrong[next(k for k in wrong if k.endswith("jackson-dataformat-xml-2.21.7.jar"))]
        with self.assertRaises(ValueError):bind("\n".join(rows),wrong,POM,"package")
        rows,files=sample("test")
        with self.assertRaisesRegex(ValueError,"Surefire"):bind("\n".join(rows[:-1]),files,POM,"test")
    def test_dependency_properties_role_required_in_both_lifecycles(self):
        for phase in ("test", "package"):
            rows, files = sample(phase)
            self.assertIn("plugin>org.apache.maven.plugins:maven-dependency-plugin:3.11.0", "\n".join(rows))
            for changed in (
                [line for line in rows if "maven-dependency-plugin" not in line],
                [line.replace("maven-dependency-plugin:3.11.0", "maven-dependency-plugin:3.10.0") for line in rows],
            ):
                oldpath = "org/apache/maven/plugins/maven-dependency-plugin/3.10.0/maven-dependency-plugin-3.10.0.jar"
                with self.assertRaises(ValueError):
                    bind("\n".join(changed), dict(files, **{oldpath: "sha256:" + "1"*64}), POM, phase)
            missing = {k:v for k,v in files.items() if "maven-dependency-plugin/" not in k}
            with self.assertRaises(ValueError):bind("\n".join(rows),missing,POM,phase)
    def test_remediated_real_plugins_require_exact_realms_and_files(self):
        for phase in ("test", "package"):
            rows, files = sample(phase)
            for token, old_version, new_version in (
                ("commons-beanutils:jar:", "1.9.4", "1.11.0"),
                ("plexus-utils:jar:", "3.6.0", "3.6.2"),
                ("commons-lang3:jar:", "3.16.0", "3.20.0"),
            ):
                if not any(token + new_version in line for line in rows):
                    continue
                bad_rows = [line.replace(token + new_version, token + old_version) for line in rows]
                # Even when both old and corrected artifacts physically exist,
                # the plugin must actually load the corrected realm member.
                previous_files = dict(files)
                for line in bad_rows:
                    dep = line.split("|", 1)[1].split(":")
                    if token + old_version in line and len(dep) == 4:
                        g, a, _, v = dep
                        previous_files[f"{g.replace('.', '/')}/{a}/{v}/{a}-{v}.jar"] = "sha256:" + "2" * 64
                with self.assertRaisesRegex(ValueError, "Reviewed plugin input not loaded"):
                    bind("\n".join(bad_rows), previous_files, POM, phase)
            with self.assertRaises(ValueError):
                bind("\n".join(line for line in rows if "maven-resources-plugin:" not in line), files, POM, phase)
        rows, files = sample("test")
        missing = {k:v for k,v in files.items() if not k.endswith("commons-compress-1.28.0.jar")}
        with self.assertRaises(ValueError):
            bind("\n".join(rows), missing, POM, "test")
        altered_pom = POM.replace(b"<artifactId>commons-compress</artifactId>\n            <version>1.28.0</version>\n            <scope>test</scope>",
                                  b"<artifactId>commons-compress</artifactId>\n            <version>1.28.0</version>\n            <scope>compile</scope>")
        self.assertNotEqual(altered_pom,POM)
        with self.assertRaises(ValueError):
            bind("\n".join(rows), files, altered_pom, "test")

    def test_allowlist_discards_settings_and_unrelated_realms(self):
        awk=shutil.which("awk") or (str(Path("C:/Program Files/Git/usr/bin/awk.exe")) if Path("C:/Program Files/Git/usr/bin/awk.exe").is_file() else None)
        if not awk:self.skipTest("POSIX awk not installed")
        lines="[DEBUG] Populating class realm plugin>org.example:demo:1\n[DEBUG] synthetic-private-value=never-emit\n[DEBUG]   Included: org.example:lib:jar:2\n[DEBUG] Populating class realm extension>org.example:other:1\n[DEBUG]   Included: org.example:other:jar:3\n"
        r=subprocess.run([awk,"-f","java-gateway/maven-realm.awk"],cwd=ROOT,text=True,input=lines,capture_output=True)
        self.assertEqual((r.returncode,r.stdout.splitlines()),(0,["plugin>org.example:demo:1|org.example:lib:jar:2"]))
        r=subprocess.run([awk,"-f","java-gateway/maven-realm.awk"],cwd=ROOT,text=True,input=lines.replace("org.example:lib:jar:2","not/a/coordinate"),capture_output=True)
        self.assertNotEqual(r.returncode,0)
    def test_gosu_build_and_role_use_stage_cgo(self):
        stage=(ROOT/"deploy/docker/mysql/Dockerfile").read_text().split("FROM scratch",1)[0]
        self.assertIn("\nENV CGO_ENABLED=0\n", stage)
        self.assertLess(stage.index("ENV CGO_ENABLED=0"),stage.index("go build"))
        self.assertLess(stage.index("ENV CGO_ENABLED=0"),stage.index("go list -mod=readonly -deps"))
        self.assertNotIn("CGO_ENABLED=1",stage)

class ArchiveAcquisition(unittest.TestCase):
    def test_canonical_same_attempt_http_retry_and_hash_fail(self):
        official=json.loads(SPEC.read_bytes());url=official["source"];data=b"public synthetic archive"
        spec=dict(official,bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),sha512=hashlib.sha512(data).hexdigest())
        def response():
            f=io.BytesIO(data);f.status=200;f.url=url;return f
        with tempfile.TemporaryDirectory() as t:
            target=Path(t)/"archive.zip"
            exc=urllib.error.HTTPError(url,429,"wait",{"Retry-After":"3"},None)
            with patch("urllib.request.build_opener") as opener,patch("time.sleep") as pause:
                opener.return_value.open.side_effect=[exc,response()]
                fetch(target,spec);self.assertEqual(target.read_bytes(),data);pause.assert_called_once_with(3)
            for i,bad in enumerate((dict(spec,sha512="f"*128),dict(spec,bytes=len(data)+1),dict(spec,source="http://example.invalid/"))):
                dest=Path(t)/f"bad{i}.zip"
                with patch("urllib.request.build_opener") as opener:
                    opener.return_value.open.return_value=response()
                    with self.assertRaises(ValueError):fetch(dest,bad)
                self.assertFalse(dest.exists())
            with patch("urllib.request.build_opener") as opener,patch("time.sleep") as pause:
                opener.return_value.open.side_effect=urllib.error.HTTPError(url,429,"wait",{"Retry-After":"300"},None)
                with self.assertRaises(urllib.error.HTTPError):fetch(Path(t)/"cooldown.zip",spec)
                pause.assert_not_called()

if __name__=="__main__":unittest.main()
