"""Materialize the existing exact A1 requirements using maintained official wheel tools.

The narrow download/bootstrap helpers are shared with the independently reviewed
CareContinuo implementation. This is not a dependency resolver: all A1 pins,
root constraints, actual wheel metadata/extra edges and exact installed inventory
are independently checked. The existing developer pip requirements remain valid.
"""
import argparse
import email
import hashlib
import http.client
import importlib.metadata
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import sys
import urllib.request
import urllib.error
import ssl
import time
from urllib.parse import urlsplit
import venv
import zipfile

DOWNLOAD_EVENTS=[]
INSTALLER = {
    "name": "installer", "version": "1.1.0",
    "url": "https://files.pythonhosted.org/packages/d7/7a/63547a792a12148882205d79e07644091d5b7690f40c2bb9d41452a8bdc2/installer-1.1.0-py3-none-any.whl",
    "hash": "sha256:f55f5728ff61d3dd54dbc5a397cf3f7307cb64b180c20b72afbebf01c9e2c8a0",
    "size": 464466,
}

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def file_sha(path):
    with path.open("rb") as stream:return "sha256:"+hashlib.file_digest(stream,"sha256").hexdigest()

def verified_wheel(item, cache):
    parsed=urlsplit(item["url"])
    filename=PurePosixPath(parsed.path).name
    if (parsed.scheme!="https" or parsed.netloc!="files.pythonhosted.org" or parsed.query or
            parsed.fragment or not parsed.path.startswith("/packages/") or not filename.endswith(".whl") or
            not item["hash"].startswith("sha256:") or len(item["hash"])!=71 or
            not isinstance(item["size"],int) or item["size"]<=0):
        raise ValueError("Unexpected locked wheel source/identity")
    p=cache/filename;partial=p.with_suffix(".whl.partial")
    if p.exists():
        if p.stat().st_size!=item["size"] or file_sha(p)!=item["hash"]:raise ValueError("Cached wheel differs from lock")
        DOWNLOAD_EVENTS.append({"wheel":filename,"verifiedReuse":item["size"],"sha256":item["hash"]})
        return p
    done=partial.stat().st_size if partial.exists() else 0
    if done<0 or done>item["size"]:raise ValueError("Invalid partial wheel")
    opener=urllib.request.build_opener(NoRedirect())
    short_reads=0
    while done<item["size"]:
        start=done
        end=min(done+4*1024*1024,item["size"])-1
        headers={"Accept-Encoding":"identity"}
        full=done==0 and end+1==item["size"]
        if not full:headers["Range"]=f"bytes={done}-{end}"
        req=urllib.request.Request(item["url"],headers=headers)
        # A verified object may have transient connection interruption. Retry
        # only the same official HTTPS request; no certificate weakening,
        # redirects, alternative identities, or HTTP/rate-limit retries.
        for connection_attempt in range(3):
            try:
                response=opener.open(req,timeout=90);break
            except urllib.error.HTTPError:raise
            except urllib.error.URLError as error:
                if not isinstance(error.reason,(ssl.SSLEOFError,TimeoutError,ConnectionResetError,ConnectionAbortedError)) or connection_attempt==2:raise
                DOWNLOAD_EVENTS.append({"wheel":filename,"rangeStart":start,"networkRetry":type(error.reason).__name__,"attempt":connection_attempt+1})
                time.sleep(2**connection_attempt)
        with response:
            if full and response.status!=200:raise ValueError("Expected complete official wheel response")
            if not full and (response.status!=206 or response.headers.get("Content-Range")!=f"bytes {done}-{end}/{item['size']}"):
                raise ValueError("Official server did not honor the exact wheel range")
            with partial.open("ab") as stream:
                while True:
                    short=False
                    try:block=response.read(256*1024)
                    except http.client.IncompleteRead as error:block=error.partial;short=True
                    if not block:break
                    done+=len(block)
                    if done>end+1:raise ValueError("Wheel response exceeded locked length")
                    stream.write(block)
                    if short:break
        DOWNLOAD_EVENTS.append({"wheel":filename,"rangeStart":start,"rangeReceivedEnd":done-1,"expectedEnd":end})
        if done!=end+1:
            short_reads+=1
            if done==start or short_reads>8:raise ValueError("Wheel response was incomplete without further safe progress")
            print("Resuming verified-source wheel partial",filename,done,flush=True)
    if done!=item["size"] or file_sha(partial)!=item["hash"]:raise ValueError("Wheel checksum differs from exact lock")
    partial.rename(p)
    return p

def unpack_tool(wheel, root):
    with zipfile.ZipFile(wheel) as archive:
        for row in archive.infolist():
            path=PurePosixPath(row.filename)
            if not path.parts or path.is_absolute() or ".." in path.parts or "\\" in row.filename or (row.external_attr>>16)&0o170000==0o120000:
                raise ValueError("Unsafe tool wheel member")
        archive.extractall(root)

def normalize(value):
    import re
    return re.sub(r"[-_.]+","-",value).lower()

def bootstrap(packages,work,cache):
    packaging=packages["packaging"]
    if packaging["version"]!="26.3" or packaging.get("dependencies") or len(packaging["wheels"])!=1:
        raise ValueError("Pinned build packaging tool changed; review before accepting")
    tools=work/"tool-root";tools.mkdir()
    rows=[]
    for name,version,item in (("installer",INSTALLER["version"],INSTALLER),
                              ("packaging",packaging["version"],packaging["wheels"][0])):
        wheel=verified_wheel(item,cache);unpack_tool(wheel,tools)
        rows.append({"name":name,"version":version,"filename":wheel.name,"sha256":item["hash"],"size":item["size"],"url":item["url"]})
    sys.path.insert(0,str(tools))
    import packaging as module
    import installer as install_module
    if not Path(module.__file__).resolve().is_relative_to(tools) or not Path(install_module.__file__).resolve().is_relative_to(tools):
        raise ValueError("Verified wheel tools not selected")
    distributions={normalize(x.metadata["Name"]):x for x in importlib.metadata.distributions(path=[str(tools)])}
    actual={n:d.version for n,d in distributions.items()}
    if actual!={r["name"]:r["version"] for r in rows}:raise ValueError("Actual tool inventory differs")
    for row in rows:
        dist=distributions[row["name"]]
        row["license"]=dist.metadata.get("License-Expression") or dist.metadata.get("License")
        notices=[]
        for item in dist.files or []:
            path=tools/item
            if ("license" in str(item).lower() or "notice" in str(item).lower() or "copying" in str(item).lower()) and path.is_file():
                if not path.resolve().is_relative_to(tools):raise ValueError("Tool notice outside actual wheel")
                notices.append({"path":Path(item).as_posix(),"sha256":file_sha(path)})
        if not row["license"] or not notices:raise ValueError("Actual installer tool license evidence incomplete")
        row["notices"]=notices
    return tools,rows

def select_wheel(row):
    from packaging.tags import sys_tags
    from packaging.utils import parse_wheel_filename
    ranked={tag:i for i,tag in enumerate(sys_tags())}
    candidates=[]
    for item in row["wheels"]:
        name,version,build,tags=parse_wheel_filename(PurePosixPath(urlsplit(item["url"]).path).name)
        if normalize(name)!=normalize(row["name"]) or str(version)!=row["version"]:
            raise ValueError("Wheel filename differs from locked package")
        match=[ranked[tag] for tag in tags if tag in ranked]
        if match:candidates.append((min(match),item))
    if not candidates:raise ValueError("No exact compatible locked wheel for "+row["name"])
    candidates.sort(key=lambda x:x[0])
    if len(candidates)>1 and candidates[0][0]==candidates[1][0]:raise ValueError("Ambiguous compatible locked wheel")
    return candidates[0][1]

def normalized_sha(path):
    return "sha256:"+hashlib.sha256(path.read_text(encoding="utf-8").encode("utf-8")).hexdigest()


def read_requirements(path):
    from packaging.requirements import Requirement
    return [Requirement(line) for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")]


def applicable(req, environment, extras=()):
    return req.marker is None or any(req.marker.evaluate(environment={**environment,"extra":extra})
                                     for extra in {"", *extras})


def verified_plan(lock, requirements, pins, environment):
    from packaging.version import Version
    expected = {}
    for req in pins:
        name=normalize(req.name); specs=list(req.specifier)
        if name in expected or req.url or req.extras or len(specs)!=1 or specs[0].operator!="==" or "*" in specs[0].version:
            raise ValueError("Unsupported or duplicate fixed requirement")
        expected[name]=(str(Version(specs[0].version)),str(req.marker) if req.marker else None)
    packages={row["name"]:row for row in lock["packages"]}
    if len(packages)!=len(lock["packages"]) or {n:(r["version"],r["marker"]) for n,r in packages.items()}!=expected:
        raise ValueError("Official wheel lock does not exactly represent all original pinned coordinates")
    active={normalize(req.name) for req in pins if applicable(req,environment)}
    extras={n:set() for n in active}
    for req in requirements:
        if not applicable(req,environment): continue
        n=normalize(req.name)
        if req.url or n not in active or not req.specifier.contains(packages[n]["version"],prereleases=True):
            raise ValueError("Locked package fails an actual root requirement: "+n)
        extras[n].update(req.extras)
    return packages,active,extras


def actual_metadata(wheel, row, environment):
    from packaging.specifiers import SpecifierSet
    from packaging.version import Version
    with zipfile.ZipFile(wheel) as archive:
        paths=set();metadata=[];vendors=[]
        for item in archive.infolist():
            path=PurePosixPath(item.filename)
            if (not path.parts or path.is_absolute() or ".." in path.parts or "\\" in item.filename or
                (item.external_attr>>16)&0o170000==0o120000 or path.as_posix().casefold() in paths):
                raise ValueError("Unsafe or duplicate actual wheel archive member")
            paths.add(path.as_posix().casefold())
            if not item.filename.endswith(".dist-info/METADATA"):continue
            if len(path.parts)==2:metadata.append(item)
            else:
                # Setuptools and other distribution wheels may contain their
                # own real vendored distributions. Record every nested identity
                # for all-severity advisory coverage; they are not extra root
                # packages in the venv metadata inventory.
                raw_vendor=archive.read(item); vendor=email.message_from_bytes(raw_vendor)
                vendor_name=normalize(vendor["Name"]);vendor_version=str(Version(vendor["Version"]))
                dist=path.parts[-2].removesuffix(".dist-info")
                expected_stem=normalize(vendor_name+"-"+vendor_version)
                if normalize(dist)!=expected_stem:raise ValueError("Nested distribution metadata and path disagree")
                vendors.append({"name":vendor_name,"version":vendor_version,"path":item.filename,
                                "metadataSHA256":"sha256:"+hashlib.sha256(raw_vendor).hexdigest(),
                                "license":vendor.get("License-Expression") or vendor.get("License")})
        if len(metadata)!=1:raise ValueError("Expected unique outer distribution metadata")
        raw=archive.read(metadata[0]); m=email.message_from_bytes(raw)
        if normalize(m["Name"])!=row["name"] or str(Version(m["Version"]))!=row["version"]:
            raise ValueError("Actual metadata does not match exact locked coordinate")
        if m.get("Requires-Python") and not SpecifierSet(m["Requires-Python"]).contains(environment["python_full_version"]):
            raise ValueError("Actual wheel is not compatible with this interpreter")
        return m,"sha256:"+hashlib.sha256(raw).hexdigest(),vendors


def verify_edges(metadata, packages, active, extras, environment):
    from packaging.requirements import Requirement
    # Monotonic extra propagation only; no dynamic version selection or resolver.
    while True:
        changes=False; relationships={n:[] for n in active}
        for n in sorted(active):
            m=metadata[n]
            provided={normalize(x) for x in m.get_all("Provides-Extra",[])}
            if not {normalize(x) for x in extras[n]}<=provided:
                raise ValueError("An actual requested extra is absent from wheel metadata: "+n)
            for value in m.get_all("Requires-Dist",[]):
                req=Requirement(value)
                if not applicable(req,environment,extras[n]):continue
                child=normalize(req.name)
                if req.url or child not in active or not req.specifier.contains(packages[child]["version"],prereleases=True):
                    raise ValueError("Actual locked dependency edge cannot be satisfied: "+n+" -> "+child)
                before=len(extras[child]);extras[child].update(req.extras);changes |= len(extras[child])!=before
                relationships[n].append(str(req))
        if not changes:return {n:sorted(set(rows)) for n,rows in relationships.items()}


def main():
    parser=argparse.ArgumentParser();parser.add_argument("--venv",type=Path,required=True);parser.add_argument("--work",type=Path,required=True);parser.add_argument("--inventory",type=Path,required=True);parser.add_argument("--resume-cache",type=Path);args=parser.parse_args()
    if sys.version_info[:2]!=(3,13):raise ValueError("Use actual Python 3.13")
    work=args.work.resolve();target=args.venv.resolve();inventory=args.inventory.resolve()
    if (work.exists() or target.exists() or inventory.exists() or work==target or work.is_relative_to(target) or target.is_relative_to(work)):
        raise ValueError("Use separate new, scoped installation paths")
    lock_path=Path("wheel-lock.json");roots=Path("requirements.txt");pins=Path("requirements.lock.txt");lock=json.loads(lock_path.read_bytes())
    if set(lock)!={"format","requirementsSHA256","pinnedRequirementsSHA256","packages"} or lock["format"]!=1 or (normalized_sha(roots),normalized_sha(pins))!=(lock["requirementsSHA256"],lock["pinnedRequirementsSHA256"]):
        raise ValueError("Exact original input requirements changed; independently review the wheel lock")
    packages={}
    for row in lock["packages"]:
        if set(row)!={"name","version","marker","wheels","metadataSHA256"} or not row["wheels"] or row["name"] in packages:
            raise ValueError("Unexpected official wheel lock shape")
        packages[row["name"]]=row
    work.mkdir()
    if args.resume_cache:
        cache=args.resume_cache.resolve()
        if not cache.is_relative_to((Path.cwd().parent/".local").resolve()) or not cache.is_dir():raise ValueError("Resume only the own project-local cache")
    else:
        cache=work/"wheels";cache.mkdir()
    tools,tool_rows=bootstrap(packages,work,cache)
    for tool in tool_rows:
        wheel=cache/tool["filename"]
        # Recheck the actual bootstrap's own wheel metadata for embedded inputs.
        from packaging.markers import default_environment
        _,_,tool_vendors=actual_metadata(wheel,tool,default_environment());tool["vendorComponents"]=tool_vendors
    from packaging.markers import default_environment
    environment=default_environment()
    packages,active,extras=verified_plan(lock,read_requirements(roots),read_requirements(pins),environment)
    selected=[];wheels=[];metadata={}
    for name in sorted(active):
        row=packages[name];item=select_wheel(row);wheel=verified_wheel(item,cache)
        m,sha,vendors=actual_metadata(wheel,row,environment);metadata[name]=m;wheels.append(wheel)
        selected.append({"name":name,"version":row["version"],"filename":wheel.name,"url":item["url"],"sha256":item["hash"],"size":item["size"],"wheelMetadataSHA256":sha,"registryMetadataSHA256":row["metadataSHA256"],"vendorComponents":vendors})
    edges=verify_edges(metadata,packages,active,extras,environment)
    for row in selected:row.update({"extra":sorted(extras[row["name"]]),"actualDependencyEdges":edges[row["name"]]})
    venv.EnvBuilder(with_pip=False,clear=False,symlinks=os.name!="nt").create(target)
    py=target/("Scripts/python.exe" if os.name=="nt" else "bin/python")
    env=os.environ.copy();env["PYTHONPATH"]=str(tools);env["PYTHONNOUSERSITE"]="1"
    subprocess.run([str(py),"-B","-m","installer","--validate-record","all","--no-compile-bytecode",*[str(w) for w in wheels]],cwd=work,env=env,check=True)
    env.pop("PYTHONPATH",None)
    code="import importlib.metadata as m,json; print(json.dumps([{'name':x.metadata['Name'],'version':x.version,'license':x.metadata.get('License-Expression') or x.metadata.get('License')} for x in m.distributions()]))"
    actual=json.loads(subprocess.check_output([str(py),"-I","-B","-c",code],env=env,cwd=work))
    if len(actual)!=len(active) or {(normalize(x["name"]),x["version"]) for x in actual}!={(x["name"],x["version"]) for x in selected}:
        raise ValueError("Actual installed inventory differs from exact applicable lock")
    inventory.write_text(json.dumps(actual,indent=2)+"\n",encoding="utf-8")
    report={"wheelLockSHA256":file_sha(lock_path),"requirementsSHA256":normalized_sha(roots),"pinnedRequirementsSHA256":normalized_sha(pins),"environment":environment,"toolchain":tool_rows,"actualSelectedWheels":selected,"actualInventorySHA256":file_sha(inventory),"downloadEvents":DOWNLOAD_EVENTS}
    (work/"installer-inputs.json").write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
    print("Actual installed locked packages",len(actual),"official wheel tools",len(tool_rows),flush=True)


if __name__=="__main__":main()
