"""Coverage fails when a scanner sees OS packages but omits resolved plugins or test libraries."""
import json
from pathlib import Path
import tempfile
import unittest

from dependency_scan_coverage import audit_coverage, coordinate, cyclone_components, go_graph, inventory_purls, maven_realm


class ActualCoordinates(unittest.TestCase):
    def test_coordinates_cover_resolved_plugin_parent_and_classifier(self):
        rows = ["org/acme/plugin/3.6.1/plugin-3.6.1.jar","org/acme/plugin/3.6.1/plugin-3.6.1-tests.jar",
                "org/acme/parent/2/parent-2.pom"]
        self.assertEqual(maven_realm(rows), {"pkg:maven/org.acme/plugin@3.6.1","pkg:maven/org.acme/parent@2"})
        graph = "local/module\nexample.org/pkg v1.2.1 => example.org/replacement v1.3.1\n"
        self.assertEqual(go_graph(graph), {"pkg:golang/example.org/replacement@v1.3.1"})
        with self.assertRaises(ValueError):
            go_graph("local/module\nexample.org/remote v1 => ./local\n")
        self.assertEqual(coordinate("npm","@Scope/Package","1.0.0"),"pkg:npm/%40scope/package@1.0.0")
        self.assertEqual(coordinate("pypi","A_pkg","3"),"pkg:pypi/a-pkg@3")

    def test_nonempty_os_only_report_cannot_pass_missing_plugin(self):
        keys = {"pkg:maven/org.acme/plugin@3"}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            raw = root/"raw.json"
            os_only = {"SchemaVersion":2,"ArtifactName":"target","Results":[{"Target":"OS","Class":"os-pkgs",
                       "Packages":[{"Name":"openssl","Version":"3","Identifier":{"PURL":"pkg:apk/alpine/openssl@3"}}]}]}
            raw.write_text(json.dumps(os_only))
            self.assertFalse(inventory_purls(os_only))
            def missing(_):
                (root/"check-exact-inputs.trivy.json").write_text(json.dumps(os_only | {
                    "ArtifactName":"/reports/check-exact-inputs.cdx.json","ArtifactType":"cyclonedx"}))
            with self.assertRaisesRegex(ValueError,"actually resolved coordinate"):
                audit_coverage(root,"cache","check",keys,[raw],missing,"scanner",["LOW"])
            result = json.loads((root/"check-coverage.json").read_bytes())
            self.assertEqual(sorted(keys), result["stillMissing"])
            self.assertEqual(os_only, json.loads(raw.read_bytes()))

    def test_supplement_reconciles_exact_version_and_preserves_observed_advisories(self):
        keys = {"pkg:pypi/a-pkg@1","pkg:npm/%40scope/tool@2"}
        raw = {"SchemaVersion":2,"ArtifactName":"component inventory","Results":[
               {"Target":"Python","Class":"lang-pkgs","Packages":[{"Identifier":{"PURL":"pkg:pypi/a_pkg@1"}}]}]}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root/"raw.json"
            path.write_text(json.dumps(raw))
            def scanned(_):
                sbom = json.loads((root/"check-exact-inputs.cdx.json").read_bytes())
                self.assertEqual([{"bom-ref":"pkg:npm/%40scope/tool@2","group":"@scope","name":"tool",
                                 "purl":"pkg:npm/%40scope/tool@2","type":"library","version":"2"}],sbom["components"])
                result = {"SchemaVersion":2,"ArtifactName":"/reports/check-exact-inputs.cdx.json",
                          "ArtifactType":"cyclonedx","Results":[{"Target":"","Class":"lang-pkgs",
                          "Packages":[{"Identifier":{"PURL":"pkg:npm/%40scope/tool@2"}}],
                          "Vulnerabilities":[{"VulnerabilityID":"SYNTHETIC-EXAMPLE","PkgName":"@scope/tool","Severity":"LOW"}]}]}
                (root/"check-exact-inputs.trivy.json").write_text(json.dumps(result))
            result = audit_coverage(root,"cache","check",keys,[path],scanned,"scanner",["LOW"])
            self.assertEqual((1,1,1),(result["matchedPrimary"],result["matchedSupplement"],result["findings"]))


    def test_go_workspace_roots_must_match_actual_declared_main_modules(self):
        graph = "workspace/a\nworkspace/b\nexample.net/dep v1.2.3\n"
        with self.assertRaises(ValueError): go_graph(graph)
        with self.assertRaises(ValueError): go_graph(graph, mains={"workspace/a"})
        self.assertEqual(go_graph(graph, mains={"workspace/a","workspace/b"}),
                         {"pkg:golang/example.net/dep@v1.2.3"})
        with self.assertRaises(ValueError):
            go_graph(graph+"workspace/a\n", mains={"workspace/a","workspace/b"})

    def test_go_scanner_lowercase_purl_keeps_actual_case_sensitive_module_name(self):
        raw = {"Results":[{"Packages":[{"Name":"github.com/Owner/Module","Version":"v1.2.3",
                  "Identifier":{"PURL":"pkg:golang/github.com/owner/module@v1.2.3"}}]}]}
        self.assertEqual(inventory_purls(raw),{"pkg:golang/github.com/Owner/Module@v1.2.3"})
        raw["Results"][0]["Packages"][0]["Name"]="github.com/Other/Module"
        with self.assertRaises(ValueError): inventory_purls(raw)


    def test_actual_role_graph_keeps_full_graph_and_rejects_unknown_module(self):
        from dependency_scan_coverage import go_role_graph
        expected={"pkg:golang/example.net/dep@v1.2.3","pkg:golang/example.net/other@v2.0.0"}
        self.assertEqual(go_role_graph("\nworkspace/a \nexample.net/dep v1.2.3\n",expected,{"workspace/a"}),{"pkg:golang/example.net/dep@v1.2.3"})
        with self.assertRaises(ValueError):go_role_graph("workspace/a\n",expected,{"workspace/a"})
        with self.assertRaises(ValueError):go_role_graph("example.net/dep v1.2.4\n",expected,{"workspace/a"})
        with self.assertRaises(ValueError):go_role_graph("unknown/root\nexample.net/dep v1.2.3\n",expected,{"workspace/a"})
