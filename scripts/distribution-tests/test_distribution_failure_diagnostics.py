"""Failure evidence contains only fixed public-image package inventories and ELF metadata."""

import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location(
    "diagnostics", Path(__file__).resolve().parents[1] / "inspect-distribution-failure.py")
diagnostics = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(diagnostics)


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")


class DistributionFailureDiagnosticsTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name).resolve()
        self.inspection = self.root / "inspection"
        self.output = self.root / "diagnostics"
        self.layer = "a" * 64
        self.image = "b" * 64
        self.diff_id = "sha256:" + "c" * 64
        self.db = b"P:fixture-package\nV:1.0\no:fixture\nc:abc\nL:MIT\n"
        self.db_hash = hashlib.sha256(self.db).hexdigest()
        self.metadata = f"layers/{self.layer}/metadata/0/lib/apk/db/installed"
        self.db_path = self.inspection / self.metadata
        self.db_path.parent.mkdir(parents=True)
        self.db_path.write_bytes(self.db)
        self.image_inventory = self.inspection / "images" / self.image / "inventory.json"
        write_json(self.image_inventory, {
            "imageId": "sha256:" + self.image, "repoTags": ["ai-order-assistant-proxy:latest"],
            "layers": [{"sha256": self.layer, "diffId": self.diff_id,
                        "inventoryPath": f"layers/{self.layer}/inventory.json"}],
        })
        self.layer_inventory = self.inspection / "layers" / self.layer / "inventory.json"
        self.layer_content = {"diffId": self.diff_id, "files": [
            {"path": "lib/apk/db/installed", "sha256": self.db_hash, "bytes": len(self.db),
             "metadataPath": self.metadata},
            {"path": "usr/bin/fixture", "sha256": "d" * 64, "bytes": 123, "elf": True},
            {"path": "private-config", "sha256": "e" * 64, "bytes": 5, "metadataPath": "never-exported"},
        ]}
        write_json(self.layer_inventory, self.layer_content)
        (self.image_inventory.parent / "config.json").write_text("not exported", encoding="utf-8")

    def tearDown(self):
        self.temp.cleanup()

    def test_extracts_only_matching_public_database_and_elf_inventory(self):
        diagnostics.collect(self.inspection, self.output)
        self.assertEqual({"inventory.json", self.db_hash + ".apk-installed"},
                         {p.name for p in self.output.iterdir()})
        self.assertEqual(self.db, (self.output / (self.db_hash + ".apk-installed")).read_bytes())
        report = json.loads((self.output / "inventory.json").read_text(encoding="utf-8"))
        self.assertFalse(report["verified"])
        layer = report["images"][0]["layers"][0]
        self.assertEqual(self.diff_id, layer["diffId"])
        self.assertEqual([{"name":"fixture-package","version":"1.0","origin":"fixture",
                           "commit":"abc","license":"MIT"}], layer["packages"][0]["inventory"])
        self.assertEqual([{"path":"usr/bin/fixture","sha256":"d"*64,"bytes":123,
                           "goBuildInfoDetected":False}], layer["elf"])

    def test_rejects_changed_package_database(self):
        self.db_path.write_bytes(b"other")
        with self.assertRaises(ValueError):
            diagnostics.collect(self.inspection, self.output)

    def test_rejects_unreviewed_images_or_paths(self):
        image = json.loads(self.image_inventory.read_text(encoding="utf-8"))
        image["repoTags"] = ["unreviewed-example:latest"]
        write_json(self.image_inventory, image)
        with self.assertRaises(ValueError):
            diagnostics.collect(self.inspection, self.output)
        with self.assertRaises(ValueError):
            diagnostics.known_file(self.inspection, "../outside")


if __name__ == "__main__":
    unittest.main()
