import hashlib,json, pathlib, subprocess, sys, tempfile, unittest, zipfile
class MultiEcosystemCatalog(unittest.TestCase):
    def test_exact_versions_and_withdrawn(self):
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d); out=root/"catalog.json"
            ecosystems=("npm","PyPI","Go","Maven","NuGet","RubyGems","crates.io","Packagist")
            for i,eco in enumerate(ecosystems):
                p=root/eco;p.mkdir()
                with zipfile.ZipFile(p/"all.zip","w") as z:
                    for suffix,withdrawn in ((1,False),(2,True)):
                        ad=f"MAL-2024-{i*10+suffix}"
                        row={"id":ad,"affected":[{"package":{"ecosystem":eco,"name":"fixture"},"versions":["1.2.3"],"ranges":[{"events":[{"introduced":"0"}]}]}]}
                        if withdrawn:row["withdrawn"]="2025-01-01"
                        z.writestr(ad+".json",json.dumps(row))
            subprocess.run([sys.executable,str(pathlib.Path(__file__).with_name("m6_catalog.py")),"--db-root",str(root),"--out",str(out)],check=True)
            data=json.loads(out.read_text())
            self.assertEqual(len(data["entries"]),8)
            self.assertFalse(data["truncated"])
            self.assertEqual({x["ecosystem"] for x in data["entries"]},{"npm","pypi","go","maven","nuget","gem","cargo","composer"})
            self.assertTrue(all(x["version"]=="1.2.3" for x in data["entries"]))
if __name__=="__main__":unittest.main()
