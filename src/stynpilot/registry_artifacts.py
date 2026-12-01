"""Prepare exact public registry artifacts without executing package code.

The portable route is a deliberate alternative to host-global package managers.
It does not resolve or install dependencies, run lifecycle hooks, or claim that
a source archive is a built executable. The existing exact-file approval/import
path is the sole mutation path.
"""
from __future__ import annotations
import base64
import hashlib
import json
import re
from urllib.parse import quote, urlsplit
from . import foreign_software as fs

MAX_METADATA = 2 << 20
MAX_ARTIFACT = 256 << 20

def _need(ok, code="registry_metadata_invalid"):
    if not ok:
        raise fs.ForeignError(code)

def _json(url, opener):
    with opener(url) as response:
        _need(getattr(response,"status",200)==200,"registry_lookup_failed")
        raw=response.read(MAX_METADATA+1)
    _need(len(raw)<=MAX_METADATA,"registry_metadata_too_large")
    try:
        result=json.loads(raw)
    except (ValueError, UnicodeError):
        raise fs.ForeignError("registry_metadata_invalid") from None
    _need(type(result) is dict)
    return result

def _artifact(url, host):
    _need(type(url) is str and fs.URL.fullmatch(url) and
          urlsplit(url).hostname==host and urlsplit(url).port in (None,443)
          and not urlsplit(url).query and "%" not in urlsplit(url).path
          and ".." not in urlsplit(url).path,"registry_artifact_source_invalid")
    return url

def _identity(name):
    return re.sub(r"[-_.]+","-",name).lower()

def resolve(source, *, opener=None):
    source=fs.check_source(source)
    kind,name=source["kind"],source.get("name","")
    version=source.get("version","")
    _need(kind in ("pipx","npm","cargo") and version,"registry_exact_version_required")
    _need(not fs.protected_name(name),"software_protects_stynpilot")
    opener=opener or fs.open_https
    # A version selector such as latest is not an exact version.
    _need(bool(re.fullmatch(r"[0-9][A-Za-z0-9.+~_-]{0,63}",version)),"registry_exact_version_required")
    encoded=quote(name,safe="")
    if kind=="npm":
        meta=_json("https://registry.npmjs.org/"+encoded+"/"+quote(version,safe=""),opener)
        _need(meta.get("name")==name and meta.get("version")==version)
        dist=meta.get("dist")
        _need(type(dist) is dict)
        integrity=dist.get("integrity","")
        _need(type(integrity) is str and integrity.startswith("sha512-"),"registry_integrity_missing")
        try:
            sha=base64.b64decode(integrity[7:],validate=True).hex()
        except ValueError:
            raise fs.ForeignError("registry_integrity_invalid") from None
        _need(len(sha)==128,"registry_integrity_invalid")
        url=_artifact(dist.get("tarball"),"registry.npmjs.org")
        dep_fields=[meta.get(field) or {} for field in ("dependencies","optionalDependencies","peerDependencies")]
        _need(all(type(field) is dict and all(type(k) is str and type(v) is str for k,v in field.items())
                  for field in dep_fields))
        deps=sorted({key for field in dep_fields for key in field})[:100]
        return {"kind":kind,"name":name,"version":version,"url":url,"algorithm":"sha512","digest":sha,
                "dependencies":deps,"format":"tar","note":"Node package archive; no lifecycle scripts or dependencies run."}
    if kind=="pipx":
        meta=_json("https://pypi.org/pypi/"+encoded+"/"+quote(version,safe="")+"/json",opener)
        info=meta.get("info")
        _need(type(info) is dict and type(info.get("name")) is str and
              _identity(info["name"])==_identity(name) and info.get("version")==version)
        urls=meta.get("urls")
        _need(type(urls) is list)
        # Only a universally compatible pure Python wheel is selected. No source builds.
        choices=[item for item in urls if type(item) is dict and not item.get("yanked")
                 and item.get("packagetype")=="bdist_wheel" and type(item.get("filename")) is str
                 and item["filename"].endswith("-py3-none-any.whl")]
        _need(len(choices)==1,"registry_unambiguous_pure_wheel_required")
        chosen=choices[0]
        url=_artifact(chosen.get("url"),"files.pythonhosted.org")
        _need(urlsplit(url).path.rsplit("/",1)[-1]==chosen["filename"])
        sha=(chosen.get("digests") or {}).get("sha256","")
        _need(fs._match(sha,fs.SHA256),"registry_integrity_missing")
        deps=info.get("requires_dist") or []
        _need(type(deps) is list and all(type(x) is str for x in deps))
        return {"kind":kind,"name":name,"version":version,"url":url,"algorithm":"sha256","digest":sha,
                "dependencies":[x[:250] for x in deps[:100]],"format":"zip",
                "note":"Pure Python wheel; portable import only, not a pipx environment or dependency install."}
    meta=_json("https://crates.io/api/v1/crates/"+encoded+"/"+quote(version,safe=""),opener)
    record=meta.get("version")
    _need(type(record) is dict and record.get("crate")==name and record.get("num")==version and not record.get("yanked"))
    sha=record.get("checksum","")
    _need(fs._match(sha,fs.SHA256),"registry_integrity_missing")
    url=_artifact("https://static.crates.io/crates/"+name+"/"+name+"-"+version+".crate","static.crates.io")
    return {"kind":kind,"name":name,"version":version,"url":url,"algorithm":"sha256","digest":sha,
            "dependencies":None,"format":"tar","note":"Rust source archive only; no compilation or dependency resolution."}

def prepare(source, downloads, *, opener=None, scope="user", staged_sha=None, search=True):
    opener=opener or fs.open_https
    _need(scope in ("auto","user"),"registry_portable_user_scope_only")
    plan=resolve(source,opener=opener)
    url=plan["url"]
    sha,path,size=fs.download(url,downloads,opener=opener,limit=MAX_ARTIFACT)
    if staged_sha is not None:
        _need(sha==staged_sha,"software_download_changed")
    with path.open("rb") as stream:
        actual=hashlib.file_digest(stream,plan["algorithm"]).hexdigest()
    _need(actual==plan["digest"],"registry_artifact_integrity_mismatch")
    _need(fs.detect(path)==plan["format"],"registry_artifact_format_mismatch")
    # The canonical URL/byte digest, not a mutable registry tag, is passed to the
    # existing root-staged file approval. Preserve readable package identity.
    label=re.sub(r"[^a-z0-9._-]+","-",plan["name"].lower()).strip("._-") or "package"
    label=(plan["kind"]+"-"+label+"-"+plan["version"].lower())[:48].strip("._-")
    result=fs.assess({"kind":"url","url":url,"name":label},downloads,scope="user",
                     opener=opener,staged_sha=sha,search=search)
    if result["tier"]=="blocked":
        return result
    result["registry"]={**plan,"sha256":sha,"size":size}
    result["risks"].insert(0,fs._r("caution","Registry artifact: %s %s %s. %s" %
                                 (plan["kind"],plan["name"],plan["version"],plan["note"])))
    if plan["dependencies"] is None or plan["dependencies"]:
        result["risks"].insert(1,fs._r("caution","Dependencies were not installed or fully resolved; the package may not run."))
    result["undo"]="Portable archive import into a new folder; manual removal preserves later user data."
    result["decision"]="Approve the verified portable artifact import, not a global package-manager installation."
    return result
