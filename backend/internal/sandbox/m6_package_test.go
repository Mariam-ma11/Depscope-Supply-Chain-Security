package sandbox
import("archive/zip";"bytes";"context";"encoding/json";"os";"regexp";"testing";"time";"scanova/backend/internal/m6phase5";"scanova/backend/internal/sourceprep";"scanova/backend/pkg/scannercontract")
func TestDockerPhase5M6Catalog(t *testing.T){
 image,path,sha:=os.Getenv("DEPSCOPE_PHASE5_ALL_IMAGE"),os.Getenv("DEPSCOPE_M6_CATALOG_PATH"),os.Getenv("DEPSCOPE_M6_CATALOG_SHA256");if image==""||path==""{t.Skip("real scanner and exact version catalog required")}
 cat,e:=m6phase5.LoadCatalog(path,sha);if e!=nil{t.Fatal(e)}
 b,e:=os.ReadFile(path);if e!=nil{t.Fatal(e)};var doc struct{Entries []m6phase5.CatalogEntry};if json.Unmarshal(b,&doc)!=nil{t.Fatal("catalog decode")}
 var fixture m6phase5.CatalogEntry;for _,x:=range doc.Entries{if x.Ecosystem=="npm"&&regexp.MustCompile("^[a-z][a-z0-9_-]{3,60}$").MatchString(x.Name)&&regexp.MustCompile("^[0-9]+[.][0-9]+[.][0-9]+$").MatchString(x.Version){fixture=x;break}};if fixture.Name==""{t.Fatal("no real exact-version advisory fixture")}
 // Only a manifest coordinate from a public feed; no dependency ever installed.
 var z bytes.Buffer;w:=zip.NewWriter(&z)
 lock:=map[string]any{"name":"fixture","version":"1.0.0","lockfileVersion":2,"packages":map[string]any{"":map[string]any{"name":"fixture","version":"1.0.0","dependencies":map[string]string{fixture.Name:fixture.Version}},"node_modules/"+fixture.Name:map[string]string{"version":fixture.Version}}}
 raw,_:=json.Marshal(lock);f,_:=w.Create("package-lock.json");f.Write(raw);f,_=w.Create("package.json");f.Write([]byte(`{"name":"fixture","version":"1.0.0"}`));if e=w.Close();e!=nil{t.Fatal(e)}
 src,e:=sourceprep.ZIP(context.Background(),&z,true);if e!=nil{t.Fatal(e)};defer src.Close()
 runner,e:=New(Config{Image:image,Socket:"/var/run/docker.sock",Timeout:3*time.Minute});if e!=nil{t.Fatal(e)}
 r,e:=runner.ScanContract(context.Background(),src,scannercontract.SBOM,"11111111-2222-3333-4444-555555555555",t.TempDir());if e!=nil{t.Fatal(e)}
 root,e:=src.OwnedRoot();if e!=nil{t.Fatal(e)};review,e:=m6phase5.Analyze(context.Background(),root,r.Components,cat,m6phase5.Policy{});if e!=nil{t.Fatal(e)}
 hit:=false;for _,row:=range review.Rows{if row.Name==fixture.Name&&row.Version==fixture.Version{for _,s:=range row.Signals{if s.Rule=="published-mal-advisory"&&s.Reference==fixture.Advisory{hit=true}}}};if !hit{t.Fatal("real Syft inventory did not match catalog advisory")}
 t.Logf("PASS real Syft inventory matched exact-version public advisory %s; no package download or execution",fixture.Advisory);noContainers(t)
}
