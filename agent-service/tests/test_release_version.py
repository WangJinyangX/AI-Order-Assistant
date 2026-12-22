"""Synchronize the observed API version with Maven and any formal source tag."""

import os
from pathlib import Path
import unittest
from xml.etree import ElementTree

from app.main import app


class ReleaseVersionTest(unittest.TestCase):
    def test_gateway_agent_and_formal_source_tag_share_one_application_version(self):
        pom = Path(__file__).resolve().parents[2] / "java-gateway/pom.xml"
        project = ElementTree.parse(pom).getroot()
        version = project.findtext("{http://maven.apache.org/POM/4.0.0}version")
        self.assertIsNotNone(version)
        self.assertRegex(version, r"^\d+\.\d+\.\d+$")
        self.assertEqual(version, app.openapi()["info"]["version"])
        ref = os.environ.get("GITHUB_REF", "")
        if ref.startswith("refs/tags/v"):
            self.assertEqual("refs/tags/v" + version, ref)


if __name__ == "__main__":
    unittest.main()
