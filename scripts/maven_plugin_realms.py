"""Bind only real Maven plugin roles to their resolver JARs and reviewed overrides."""
import hashlib
import re
from xml.etree import ElementTree as ET

PART = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*")
HASH = re.compile(r"sha256:[0-9a-f]{64}")
NS = {"m": "http://maven.apache.org/POM/4.0.0"}
APACHE = "org.apache.maven.plugins"
COMPILER = (APACHE, "maven-compiler-plugin")
DEPENDENCY = (APACHE, "maven-dependency-plugin")
RESOURCES = (APACHE, "maven-resources-plugin")
TEST_COMPRESS = ("org.apache.commons", "commons-compress", "1.28.0")
CDX = ("org.cyclonedx", "cyclonedx-maven-plugin")
JAR = (APACHE, "maven-jar-plugin")
BOOT = ("org.springframework.boot", "spring-boot-maven-plugin")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def component(s):
    parts = s.split(":")
    require(all(PART.fullmatch(x) and x not in (".", "..") for x in parts), "Unexpected Maven role or coordinate")
    return parts


def bind(text, files, pom, phase):
    require(phase in ("test", "package"), "Unknown Maven lifecycle")
    rows = {}
    def physical(g, a, v, classifier=""):
        rel = g.replace(".", "/") + f"/{a}/{v}/{a}-{v}" + ("-" + classifier if classifier else "") + ".jar"
        digest = files.get(rel, "")
        require(HASH.fullmatch(digest), "Actual plugin role JAR missing from the same physical resolver inventory: " + rel)
        return {"file": rel, "sha256": digest}
    for line in text.splitlines():
        require(line.startswith("plugin>") and line.count("|") == 1, "Unsanitized Maven role record")
        realm, dep = line[len("plugin>"):].split("|")
        parent, child = component(realm), component(dep)
        require(len(parent) == 3 and len(child) in (4, 5), "Incomplete Maven role record")
        g, artifact, kind = child[:3]
        require(kind in ("jar", "bundle", "maven-plugin", "test-jar", "ejb"), "Unexpected classpath packaging")
        cf = child[3] if len(child) == 5 else ("tests" if kind == "test-jar" else "")
        role = rows.setdefault(realm, {"plugin": physical(*parent), "included": {}})
        require(dep not in role["included"], "Duplicate Maven role member")
        role["included"][dep] = physical(g, artifact, child[-1], cf)
    require(rows, "No actual Maven plugin realm observed")
    required = {COMPILER, DEPENDENCY, RESOURCES} if phase == "test" else {COMPILER, DEPENDENCY, RESOURCES, CDX, JAR, BOOT}
    by_plugin = {}
    for realm in rows:
        g,a,v = component(realm)
        require((g,a) not in by_plugin, "Ambiguous plugin version in same lifecycle")
        by_plugin[(g,a)] = (v, realm)
    # Even if the test goal exited successfully, a missing test-executor role
    # cannot be used to certify which actual libraries ran the Java tests.
    if phase == "test":
        require((APACHE, "maven-surefire-plugin") in by_plugin, "Actual Surefire test executor role missing")
    root = ET.fromstring(pom)
    # The test-only compression JAR must physically be present in the actual
    # isolated test resolver. This is not a claim about the Surefire classpath;
    # its genuine suite reports separately establish what the tests executed.
    test_inputs = {}
    if phase == "test":
        compress = [d for d in root.findall("m:dependencies/m:dependency", NS)
                    if tuple(d.findtext("m:" + k, namespaces=NS) for k in ("groupId", "artifactId"))
                    == TEST_COMPRESS[:2]]
        require(len(compress) == 1 and compress[0].findtext("m:version", namespaces=NS) == TEST_COMPRESS[2]
                and compress[0].findtext("m:scope", namespaces=NS) == "test",
                "Reviewed test-only compression dependency changed")
        test_inputs[":".join(TEST_COMPRESS)] = physical(*TEST_COMPRESS)
    for plugin in root.findall("m:build/m:plugins/m:plugin", NS):
        ga = tuple(plugin.findtext("m:" + k, namespaces=NS) for k in ("groupId", "artifactId"))
        if ga not in required:
            continue
        require(ga in by_plugin, "Required Maven plugin did not run")
        actual_version, role = by_plugin[ga]
        pinned = plugin.findtext("m:version", namespaces=NS)
        if not pinned and ga == BOOT:
            pinned = root.findtext("m:parent/m:version", namespaces=NS)
        require(pinned == actual_version, "Different Maven plugin version observed")
        members = [component(x) for x in rows[role]["included"]]
        deps = plugin.findall("m:dependencies/m:dependency", NS)
        require(deps, "Reviewed explicit plugin inputs disappeared from the POM")
        if ga == DEPENDENCY:
            require(actual_version == "3.11.0" and "properties" in {
                x.text for x in plugin.findall("m:executions/m:execution/m:goals/m:goal", NS)
            }, "Reviewed dependency-plugin properties goal or version changed")
        for d in deps:
            g,a,v = (d.findtext("m:" + k, namespaces=NS) for k in ("groupId","artifactId","version"))
            values = {x[-1] for x in members if x[:2] == [g,a] and len(x) == 4}
            require(values == {v}, "Reviewed plugin input not loaded at its exact declared version: " + str(ga) + " / " + str((g,a)))
        required.remove(ga)
    require(not required, "Required Maven plugin is absent from this POM")
    return {"phase": phase, "pomSHA256":"sha256:" + hashlib.sha256(pom).hexdigest(),
            "roleSHA256":"sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest(), "realms":rows,
            "testResolverInputs":test_inputs}
