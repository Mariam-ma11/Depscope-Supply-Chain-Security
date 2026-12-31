"""Run locally as the trusted operator with an independently attested archive."""
import argparse, hashlib, json, os, pathlib, re, tempfile, uuid

def approve(folder, owner, repository, commit, archive, digest):
    if str(uuid.UUID(owner)) != owner or not re.fullmatch(r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
        raise ValueError("Use the exact workspace owner UUID and canonical GitHub repository URL")
    if not re.fullmatch("[a-f0-9]{40}", commit) or not re.fullmatch("[a-f0-9]{64}", digest):
        raise ValueError("Expected full commit and independently verified SHA-256")
    folder = pathlib.Path(folder)
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    if folder.resolve()!=folder or (folder.stat().st_mode & 0o777)!=0o700 or folder.stat().st_uid!=os.getuid():
        raise ValueError("Use a private absolute approval directory")
    src = pathlib.Path(archive)
    if not src.is_file() or src.is_symlink() or not 0<src.stat().st_size<=200*1024**2:
        raise ValueError("Use a regular, non-empty image tar up to 200 MiB")
    key=hashlib.sha256("\0".join([owner,repository,commit]).encode()).hexdigest()
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        tmp=pathlib.Path(tmp)
        h=hashlib.sha256()
        with src.open("rb") as inp,(tmp/"image").open("xb") as out:
            while block:=inp.read(1024**2):
                if out.tell()+len(block)>200*1024**2: raise ValueError("Archive too large")
                h.update(block)
                out.write(block)
        if h.hexdigest()!=digest: raise ValueError("Archive digest mismatch")
        (tmp/"image").chmod(0o600)
        os.replace(tmp/"image",folder/(digest+".tar"))
        approval=tmp/"approval"
        approval.write_text(json.dumps(dict(owner=owner,repository=repository,commit=commit,sha256=digest)))
        approval.chmod(0o600)
        os.replace(approval,folder/(key+".json"))

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for key in ["folder","owner","repository","commit","archive","digest"]:
        p.add_argument("--"+key,required=True)
    approve(**vars(p.parse_args()))
    print("Approval saved. Run a new scan of that exact commit.")
