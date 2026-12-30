package phase5
import("testing";"strings")
func TestPnpmAndRequirements(t *testing.T){
 raw:=[]byte("lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      a:\n        version: 1.0.0\n    devDependencies:\n      test:\n        version: 1.0.0\nsnapshots:\n  a@1.0.0:\n    dependencies:\n      b: 2.0.0\n  b@2.0.0: {}\n  test@1.0.0: {}\n")
 p:=pnpmPaths(raw);b:=p[coord("npm","b","2.0.0")];d:=p[coord("npm","test","1.0.0")]
 if strings.Join(b.Path,"/")!="pnpm-lock.yaml/a@1.0.0/b@2.0.0"||b.Dev==nil||*b.Dev||d.Dev==nil||!*d.Dev{t.Fatal(p)}
 if len(pnpmPaths([]byte("x: &x [a]\ny: *x")))>0{t.Fatal("alias accepted")}
 req:=requirementsPaths([]byte("Some_Pkg==1.0.0\nother>=1\n-r more.txt\n"))
 v:=req[coord("pypi","some-pkg","1.0.0")];if len(req)!=1||v.Relationship!="declared"||v.Dev!=nil{t.Fatal(req)}
}
