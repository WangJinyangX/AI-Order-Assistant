import json
from pathlib import Path
import tempfile
import unittest
from python_installer_evidence import receipt_coordinates,INSTALLER
from scan_build_stages import read_bytes_hash


class ExactPythonEvidence(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup); d=Path(self.temp.name)
        self.receipt=d/"receipt.json";self.inventory=d/"inventory.json";self.lock=d/"lock.json";self.roots=d/"requirements.txt";self.pins=d/"requirements.lock.txt"
        self.roots.write_bytes(b"packaging==26.3\n");self.pins.write_bytes(b"packaging==26.3\nuvloop==0.23.0; sys_platform != \"win32\"\n")
        self.packaging={"name":"packaging","version":"26.3","filename":"packaging-26.3-py3-none-any.whl","size":100,"sha256":"sha256:"+"1"*64,"url":"https://files.pythonhosted.org/packages/p/packaging.whl","wheelMetadataSHA256":"sha256:"+"2"*64,"registryMetadataSHA256":"3"*64,"vendorComponents":[{"name":"test-embedded","version":"1.0","path":"packaging/vendor/test_embedded-1.0.dist-info/METADATA","metadataSHA256":"sha256:"+"4"*64}]}
        self.uvloop={"name":"uvloop","version":"0.23.0","filename":"uvloop-0.23.0.whl","size":10,"sha256":"sha256:"+"5"*64,"url":"https://files.pythonhosted.org/packages/u/uvloop.whl","wheelMetadataSHA256":"sha256:"+"6"*64,"registryMetadataSHA256":"7"*64,"vendorComponents":[]}
        def locked(row, marker):
            return {"name":row["name"],"version":row["version"],"marker":marker,"metadataSHA256":row["registryMetadataSHA256"],"wheels":[{"filename":row["filename"],"url":row["url"],"size":row["size"],"hash":row["sha256"]}]}
        self.lock.write_text(json.dumps({"requirementsSHA256":read_bytes_hash(self.roots),"pinnedRequirementsSHA256":read_bytes_hash(self.pins),"packages":[locked(self.packaging,None),locked(self.uvloop,'sys_platform != "win32" and sys_platform != "cygwin" and platform_python_implementation != "PyPy"')]}),encoding="utf8")
        self.tools=[dict(self.packaging,vendorComponents=[],notices=["license"],license="MIT"),{"name":INSTALLER[0],"version":INSTALLER[1],"filename":INSTALLER[2],"size":INSTALLER[3],"sha256":INSTALLER[4],"vendorComponents":[],"notices":["license"],"license":"MIT"}]
    def receipt_for(self,rows,platform):
        self.inventory.write_text(json.dumps([{"name":r["name"],"version":r["version"]} for r in rows]),encoding="utf8")
        self.receipt.write_text(json.dumps({"requirementsSHA256":read_bytes_hash(self.roots),"pinnedRequirementsSHA256":read_bytes_hash(self.pins),"wheelLockSHA256":read_bytes_hash(self.lock),"actualInventorySHA256":read_bytes_hash(self.inventory),"actualSelectedWheels":rows,"toolchain":self.tools,"environment":{"platform_python_implementation":"CPython","python_version":"3.13","sys_platform":platform}}),encoding="utf8")
    def run_check(self,platform=None):return receipt_coordinates(self.receipt,self.inventory,self.lock,self.roots,self.pins,expected_platform=platform)
    def test_actual_embedded_and_tool_scope_is_retained(self):
        self.receipt_for([self.packaging],"win32");selected,app,tools=self.run_check("win32")
        self.assertEqual((len(selected),len(app),len(tools)),(1,2,2))
        self.assertIn("pkg:pypi/test-embedded@1.0",app)
    def test_cannot_omit_an_applicable_pin_or_change_platform(self):
        self.receipt_for([self.packaging],"linux")
        with self.assertRaises(ValueError):self.run_check("linux")
        self.receipt_for([self.packaging,self.uvloop],"linux")
        self.assertEqual(len(self.run_check("linux")[0]),2)
        with self.assertRaises(ValueError):self.run_check("win32")
    def test_reject_unbound_wheel_or_embedded_metadata(self):
        self.receipt_for([dict(self.packaging,sha256="sha256:"+"8"*64)],"win32")
        with self.assertRaises(ValueError):self.run_check()
        bad=dict(self.packaging,vendorComponents=[dict(self.packaging["vendorComponents"][0],metadataSHA256="bad")]);self.receipt_for([bad],"win32")
        with self.assertRaises(ValueError):self.run_check()
