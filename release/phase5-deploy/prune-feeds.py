"""Run only with refresh lock held on the dedicated operator Docker daemon."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

GEN=re.compile(r"generation-[0-9]{8}T[0-9]{6}-[A-Za-z0-9]{8}")
IMG=re.compile(r"sha256:[0-9a-f]{64}")
def main():
    root=Path(sys.argv[1]);days=int(sys.argv[2]);ack=Path(sys.argv[3])
    if not 14<=days<=365 or root.resolve()!=root or root==Path("/"):raise ValueError("invalid retention configuration")
    # Fail closed with absent, stale or malformed worker acknowledgement.
    if not ack.is_file() or ack.resolve()!=ack or ack.stat().st_size>4096 or time.time()-ack.stat().st_mtime>7200:
        print("Feed pruning skipped: active worker acknowledgement unavailable")
        return
    active_image,active=ack.read_text().splitlines()
    current=json.loads((root/"manifest.json").read_text())
    cur=Path(current["catalog_path"]).parent.name
    if not GEN.fullmatch(active) or not GEN.fullmatch(cur) or not IMG.fullmatch(active_image):raise ValueError("invalid generation")
    generations=sorted((p for p in root.iterdir() if GEN.fullmatch(p.name) and p.is_dir() and not p.is_symlink()),key=lambda p:p.name,reverse=True)
    keep={cur,active,*[p.name for p in generations[:2]]}
    for p in generations:
        if p.name in keep or time.time()-p.stat().st_mtime<days*86400:continue
        receipt=p/"generation.json"
        if not receipt.is_file() or receipt.is_symlink() or receipt.stat().st_size>4096:continue
        d=json.loads(receipt.read_text());tag="depscope-p5-feed:"+p.name;image=d["image"]
        if d["tag"]!=tag or not IMG.fullmatch(image) or image in (active_image,current["image"]):continue
        result=subprocess.run(["docker","image","inspect","--format","{{.Id}}",tag],capture_output=True,text=True,timeout=30)
        if result.returncode or result.stdout.strip()!=image:continue
        # Never force and never invoke system-wide prune.
        r=subprocess.run(["docker","image","rm",tag],capture_output=True,timeout=60)
        if r.returncode==0:shutil.rmtree(p);print("Pruned expired DEPSCOPE generation",p.name)
if __name__=="__main__":main()
