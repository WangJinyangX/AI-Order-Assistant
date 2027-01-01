"""Bind actual wheel materialization and embedded package coordinates to stage evidence."""
import hashlib
import json
from pathlib import PurePosixPath
from build_stage_evidence import DIGEST, checked
from dependency_scan_coverage import coordinate
from scan_build_stages import read_bytes_hash

INSTALLER=("installer","1.1.0","installer-1.1.0-py3-none-any.whl",464466,
           "sha256:f55f5728ff61d3dd54dbc5a397cf3f7307cb64b180c20b72afbebf01c9e2c8a0")


def receipt_coordinates(receipt_file, inventory_file, lock_file, requirements_file, pins_file, *, expected_platform=None):
    report=json.loads(receipt_file.read_bytes()); inventory=json.loads(inventory_file.read_bytes()); lock=json.loads(lock_file.read_bytes())
    def normalized_sha(path):return "sha256:"+hashlib.sha256(path.read_text(encoding="utf-8").encode("utf-8")).hexdigest()
    checked(report["wheelLockSHA256"]==read_bytes_hash(lock_file) and report["actualInventorySHA256"]==read_bytes_hash(inventory_file)
            and (report["requirementsSHA256"],report["pinnedRequirementsSHA256"])==(normalized_sha(requirements_file),normalized_sha(pins_file))
            and (lock["requirementsSHA256"],lock["pinnedRequirementsSHA256"])==(report["requirementsSHA256"],report["pinnedRequirementsSHA256"]),"Wheel install receipt is not bound to current actual inputs/inventory")
    expected={coordinate("pypi",r["name"],r["version"]):r for r in lock["packages"]}
    checked(len(expected)==len(lock["packages"]),"Duplicate exact wheel coordinate")
    def identity(row):return coordinate("pypi",row["name"],row["version"])
    def file_identity(row):return (row["filename"],row["size"],row["sha256"])
    def actual_embedded(row):
        result=set(); paths=set()
        for vendor in row["vendorComponents"]:
            path=PurePosixPath(vendor["path"])
            checked(not path.is_absolute() and ".." not in path.parts and len(path.parts)>2 and path.parts[-1]=="METADATA"
                    and path.parts[-2].endswith(".dist-info") and vendor["path"] not in paths and DIGEST.fullmatch(vendor["metadataSHA256"]),"Invalid actual embedded distribution evidence")
            paths.add(vendor["path"]);result.add(identity(vendor))
        return result
    def locked_wheel(row,lockrow):
        checked(any((w["filename"],w["size"],w["hash"],w["url"])==(*file_identity(row),row["url"]) for w in lockrow["wheels"]),"Actual wheel bytes differ from the vetted exact lock")
    env=report["environment"]
    checked(env["platform_python_implementation"]=="CPython" and env["python_version"]=="3.13" and (expected_platform is None or env["sys_platform"]==expected_platform),"Actual interpreter and recorded platform do not match")
    applicable=set()
    for key,row in expected.items():
        marker=row["marker"]
        if marker is None:applicable.add(key)
        else:
            checked(row["name"]=="uvloop" and marker=='sys_platform != "win32" and sys_platform != "cygwin" and platform_python_implementation != "PyPy"',"New marker requires independent platform coverage review")
            if env["sys_platform"] not in ("win32","cygwin"): applicable.add(key)
    selected=set(); embedded=set()
    for row in report["actualSelectedWheels"]:
        key=identity(row)
        checked(key not in selected and key in expected and DIGEST.fullmatch(row["wheelMetadataSHA256"]) and row["registryMetadataSHA256"]==expected[key]["metadataSHA256"],"Actual selected wheel absent from exact source lock")
        locked_wheel(row,expected[key]); selected.add(key);embedded|=actual_embedded(row)
    actual={identity(x) for x in inventory}
    checked(selected and len(inventory)==len(actual) and actual==selected==applicable,"Actual installed Python packages differ from all applicable exact pins")
    tools=set(); tool_embedded=set()
    for row in report["toolchain"]:
        key=identity(row);checked(key not in tools and row["notices"] and row["license"],"Missing exact wheel tool identity or license")
        if row["name"]=="installer":
            checked((row["name"],row["version"],*file_identity(row))==INSTALLER,"Unexpected official installer release")
        else:
            checked(row["name"]=="packaging" and key in expected,"Unexpected tool wheel");locked_wheel(row,expected[key])
        tools.add(key);tool_embedded|=actual_embedded(row)
    checked({coordinate("pypi","installer","1.1.0"),coordinate("pypi","packaging","26.3")}==tools,"Incomplete actual tool inventory")
    return selected,selected|embedded,tools|tool_embedded
