#!/usr/bin/env python3
"""Trusted operator only: fetch a digest-pinned public image without running it,
then bind the archive to one workspace/repository/commit using existing approval.
Requires skopeo; no Docker socket or registry credentials are read.
"""
import argparse
import hashlib
import json
import os
import pathlib
import re
import resource
import shutil
import subprocess
import tempfile
import uuid
import importlib.util

MAX_ARCHIVE = 200 * 1024**2
REF = re.compile(r"(?:docker\.io|ghcr\.io|quay\.io)/[a-z0-9]+(?:(?:[._-]|/)[a-z0-9]+)*@sha256:([a-f0-9]{64})", re.ASCII)

def validate_reference(reference):
    match = REF.fullmatch(reference)
    if match is None or len(reference)>300:
        raise ValueError("Use an allowed public registry path and immutable manifest digest, never a tag")
    return match[1]

def limited():
    resource.setrlimit(resource.RLIMIT_FSIZE,(MAX_ARCHIVE,MAX_ARCHIVE))
    resource.setrlimit(resource.RLIMIT_CPU,(180,180))

def fetch_and_approve(folder,owner,repository,commit,reference,confirm_source_binding):
    digest=validate_reference(reference)
    if not confirm_source_binding:
        raise ValueError("Explicitly confirm the independently verified image-to-commit binding")
    if str(uuid.UUID(owner))!=owner or not re.fullmatch(r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+",repository) or not re.fullmatch("[a-f0-9]{40}",commit):
        raise ValueError("Exact workspace owner, repository and commit required")
    binary=shutil.which("skopeo")
    if not binary or not pathlib.Path(binary).is_absolute():
        raise ValueError("Install the trusted skopeo package first")
    folder=pathlib.Path(folder)
    folder.mkdir(mode=0o700,parents=True,exist_ok=True)
    if folder.resolve()!=folder or (folder.stat().st_mode&0o777)!=0o700 or folder.stat().st_uid!=os.getuid():
        raise ValueError("Use a private absolute approval directory")
    with tempfile.TemporaryDirectory(prefix="registry-",dir=folder) as temp:
        temp=pathlib.Path(temp)
        auth=temp/"auth.json"
        auth.write_text('{"auths":{}}')
        auth.chmod(0o600)
        home=str(temp)
        env={"PATH":"/usr/bin:/bin:/usr/local/bin","HOME":home,"XDG_RUNTIME_DIR":home,"REGISTRY_AUTH_FILE":str(auth),"LANG":"C"}
        source="docker://"+reference
        def run(args,out):
            subprocess.run([binary,*args],env=env,stdout=out,stderr=subprocess.DEVNULL,timeout=180,check=True,preexec_fn=limited,start_new_session=True)
        manifest=temp/"manifest.json"
        with manifest.open("xb") as out:
            run(["inspect","--raw","--authfile",str(auth),"--tls-verify=true",source],out)
        if manifest.stat().st_size>2*1024**2:
            raise ValueError("Registry manifest too large")
        raw=manifest.read_bytes()
        if hashlib.sha256(raw).hexdigest()!=digest:
            raise ValueError("Registry manifest digest differs")
        data=json.loads(raw)
        # An index can refer to different images. Approve the exact platform's
        # child manifest digest, not an ambiguous multi-platform index.
        if data.get("schemaVersion")!=2 or not isinstance(data.get("layers"),list) or not isinstance(data.get("config"),dict):
            raise ValueError("Supply the platform-specific image manifest digest, not a manifest list")
        layers=data["layers"]
        if len(layers)>200 or any(not isinstance(x.get("size"),int) or x["size"]<0 for x in layers) or sum(x["size"] for x in layers)>MAX_ARCHIVE:
            raise ValueError("Registry image exceeds bounded scan size")
        archive=temp/"image.tar"
        run(["copy","--src-authfile",str(auth),"--src-tls-verify=true",source,"docker-archive:"+str(archive)+":depscope-approved:verified"],subprocess.DEVNULL)
        if not archive.is_file() or archive.is_symlink() or not 0<archive.stat().st_size<=MAX_ARCHIVE:
            raise ValueError("Registry archive exceeds scan limit")
        h=hashlib.sha256()
        with archive.open("rb") as f:
            while block:=f.read(1024**2):h.update(block)
        spec=importlib.util.spec_from_file_location("depscope_approve_image",pathlib.Path(__file__).with_name("approve-image.py"))
        module=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        module.approve(str(folder),owner,repository,commit,str(archive),h.hexdigest())
    print("Registry image verified and approved. Queue a new scan of the exact bound commit.")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for key in ("folder","owner","repository","commit","reference"):p.add_argument("--"+key,required=True)
    p.add_argument("--confirm-source-binding",action="store_true")
    try:fetch_and_approve(**vars(p.parse_args()))
    except (ValueError, OSError, subprocess.SubprocessError) as e:
        p.exit(1,"Registry approval rejected: "+(str(e) if isinstance(e,ValueError) else "fetch or verification failed")+"\n")
if __name__=="__main__":main()
