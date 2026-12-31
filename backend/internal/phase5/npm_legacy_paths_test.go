package phase5
import "testing"
func TestNpmV1HoistedPaths(t *testing.T){
 lock:=[]byte(`{"name":"fixture","version":"1.0.0","lockfileVersion":1,"dependencies":{"express":{"version":"4.0.0","requires":{"proxy-addr":"~2.0.7"}},"proxy-addr":{"version":"2.0.7"},"orphan":{"version":"1.0.0"},"test-tool":{"version":"1.0.0","dev":true}}}`)
 manifest:=[]byte(`{"name":"fixture","version":"1.0.0","dependencies":{"express":"4.0.0"},"devDependencies":{"test-tool":"1.0.0"}}`)
 got:=npmV1Paths(lock,manifest,"package-lock.json")
 dep:=got[coord("npm","proxy-addr","2.0.7")];if dep.Relationship!="transitive"||len(dep.Path)!=3||dep.Path[1]!="express@4.0.0"||dep.Dev==nil||*dep.Dev{t.Fatalf("bad transitive path: %+v",dep)}
 if _,ok:=got[coord("npm","orphan","1.0.0")];ok{t.Fatal("hoisted orphan is not a direct requirement")}
 if got[coord("npm","test-tool","1.0.0")].Dev!=nil{t.Fatal("legacy lockfile cannot certify dev-only")}
 if len(npmV1Paths(lock,[]byte(`{"name":"other","version":"1.0.0"}`),"package-lock.json"))!=0{t.Fatal("unmatched root manifest")}
}
