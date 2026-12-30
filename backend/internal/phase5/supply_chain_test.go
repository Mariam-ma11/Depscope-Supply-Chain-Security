package phase5
import("testing";"strings";"time";"scanova/backend/internal/m3graph")
func TestNPMShortestAndDevPath(t *testing.T){
 raw:=[]byte(`{"lockfileVersion":3,"packages":{"":{"dependencies":{"a":"1"},"devDependencies":{"test":"1"}},"node_modules/a":{"version":"1","dependencies":{"b":"1"}},"node_modules/b":{"version":"1","dependencies":{"a":"1"}},"node_modules/test":{"version":"1","dev":true,"dependencies":{"deep":"1"}},"node_modules/deep":{"version":"1","dev":true}}}`)
 p:=npmPaths(raw,"package-lock.json");b:=p[coord("npm","b","1")];if strings.Join(b.Path,"/")!="package-lock.json/a@1/b@1"||b.Relationship!="transitive"||b.Dev==nil||*b.Dev{t.Fatalf("incorrect runtime path: %+v",b)}
 d:=p[coord("npm","deep","1")];if d.Dev==nil||!*d.Dev||len(d.Path)!=3{t.Fatalf("incorrect development path: %+v",d)}
 if _,ok:=p[coord("npm","missing","1")];ok{t.Fatal("invented path")}
}
func TestGraphShortestCycle(t *testing.T){
 g:=m3graph.Graph{Roots:[]string{"r"},Nodes:[]m3graph.Node{{ID:"r",Root:true},{ID:"a",Name:"a",Version:"1",PURL:"pkg:npm/a@1"},{ID:"b",Name:"b",Version:"1",PURL:"pkg:npm/b@1"},{ID:"c",Name:"c",Version:"1",PURL:"pkg:npm/c@1"}},Edges:[]m3graph.Edge{{From:"r",To:"a"},{From:"a",To:"b"},{From:"b",To:"a"},{From:"r",To:"b"}}}
 p:=graphPaths(g);if len(p["pkg:npm/b@1"].Path)!=2||p["pkg:npm/b@1"].Dev!=nil{t.Fatal(p)};if _,ok:=p["pkg:npm/c@1"];ok{t.Fatal("orphan has path")}
}
func TestActionPriorityAliasesAndUnknown(t *testing.T){
 a:=map[string]*RemediationAction{}
 v:=intelJoin{kev:map[string]bool{"CVE-2025-1234":true},epss:map[string][]float64{"CVE-2025-1234":{.2,.9}}}
 x:=IntelFinding{AdvisoryIDs:[]string{"CVE-2025-1234","GHSA-abcd-efgh-ijkl"},InstalledVersion:"1.0.0",Severity:"high"}
 v.enrich(&x);if x.IsKEV==nil||!*x.IsKEV||x.EPSS==nil||*x.EPSS!=.2{t.Fatal(x)}
 addAction(a,"scan","npm","example","1.1.0",x);x.AdvisoryIDs=[]string{"CVE-2025-1234"};addAction(a,"scan","npm","example","1.1.0",x)
 for _,r:=range a{finishAction(r);if r.Count!=1||r.rank!=1||r.Command!=""{t.Fatal(r)}}
 m:=IntelFinding{Malicious:true};rank,_:=fixPriority(m);if rank!=0{t.Fatal("MAL not first")}
 y:=IntelFinding{AdvisoryIDs:[]string{"CVE-2025-4567"}};intelJoin{}.enrich(&y);if y.IsKEV!=nil||y.EPSS!=nil{t.Fatal("invented intelligence")}
}
func TestManifestDirectNoInventedTransitive(t *testing.T){
 p:=goManifestPaths([]byte("module example.org/x\nrequire (\n example.org/a v1.2.3\n example.org/b v1.0.0 // indirect\n)"))
 if len(p)!=1||p[coord("go","example.org/a","v1.2.3")].Relationship!="direct"{t.Fatal(p)}
 m:=mavenManifestPaths([]byte(`<project><dependencies><dependency><groupId>org.test</groupId><artifactId>a</artifactId><version>1.0</version></dependency><dependency><groupId>org.test</groupId><artifactId>b</artifactId><version>${version}</version></dependency></dependencies></project>`))
 if len(m)!=1{t.Fatal(m)}
}
func TestRejectIncompleteFeeds(t *testing.T){
 if _,_,_,e:=parseKEV([]byte(`{"dateReleased":"2026-01-01","count":1,"vulnerabilities":[{"cveID":"CVE-2025-1234"}]}`),time.Now());e==nil{t.Fatal("incomplete KEV accepted")}
 if _,_,_,e:=parseEPSS([]byte("not gzip"),time.Now());e==nil{t.Fatal("invalid gzip accepted")}
}
