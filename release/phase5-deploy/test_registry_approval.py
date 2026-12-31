import hashlib
import importlib.util
import json
import pathlib
import tempfile
import unittest
from unittest.mock import patch

path=pathlib.Path(__file__).with_name("approve-registry-image.py")
spec=importlib.util.spec_from_file_location("registry_approval",path)
mod=importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

class RegistryApprovalTest(unittest.TestCase):
    def test_reference_and_confirmation(self):
        for ref in ("alpine:latest","ghcr.io/foo/bar:latest","http://ghcr.io/foo/bar","evil.example/foo@sha256:"+"a"*64):
            with self.assertRaises(ValueError):mod.validate_reference(ref)
        with self.assertRaises(ValueError):
            mod.fetch_and_approve("/tmp/no-write","bad","bad","bad","ghcr.io/example/image@sha256:"+"a"*64,False)

    def test_digest_and_scoped_binding(self):
        manifest=json.dumps({"schemaVersion":2,"config":{"digest":"sha256:"+"d"*64},"layers":[{"size":9}]}).encode()
        digest=hashlib.sha256(manifest).hexdigest()
        owner="11111111-1111-1111-1111-111111111111"
        repo="https://github.com/example/repo"
        commit="a"*40
        image=b"test archive contents"
        with tempfile.TemporaryDirectory() as directory:
            folder=pathlib.Path(directory)
            def fake_run(args,**kwargs):
                if args[1]=="inspect":kwargs["stdout"].write(manifest)
                elif args[1]=="copy":
                    target=args[-1].removeprefix("docker-archive:").removesuffix(":depscope-approved:verified")
                    pathlib.Path(target).write_bytes(image)
                else: self.fail("unexpected registry command")
            with patch.object(mod.shutil,"which",return_value="/usr/bin/skopeo"),patch.object(mod.subprocess,"run",side_effect=fake_run):
                with self.assertRaises(ValueError):
                    mod.fetch_and_approve(str(folder),owner,repo,commit,"ghcr.io/example/image@sha256:"+"a"*64,True)
                self.assertEqual(list(folder.iterdir()),[])
                mod.fetch_and_approve(str(folder),owner,repo,commit,"ghcr.io/example/image@sha256:"+digest,True)
            # Use the NUL separator defined by approve-image.py.
            key=hashlib.sha256(chr(0).join([owner,repo,commit]).encode()).hexdigest()
            data=json.loads((folder/(key+".json")).read_text())
            self.assertEqual(data,dict(owner=owner,repository=repo,commit=commit,sha256=hashlib.sha256(image).hexdigest()))
            self.assertEqual((folder/(data["sha256"]+".tar")).read_bytes(),image)
if __name__=="__main__":unittest.main()
