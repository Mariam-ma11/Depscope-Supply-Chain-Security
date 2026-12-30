package sandbox
import(
 "archive/zip"
 "bytes"
 "context"
 "encoding/json"
 "os"
 "testing"
 "time"
 "scanova/backend/internal/sourceprep"
 "scanova/backend/internal/vulnerabilityprocessing"
 "scanova/backend/pkg/scannercontract"
)
func TestDockerPhase5M2Ecosystems(t *testing.T){
 image:=os.Getenv("DEPSCOPE_PHASE5_ALL_IMAGE");if image==""{t.Skip("requires real scanner image")}
 runner,e:=New(Config{Image:image,Socket:"/var/run/docker.sock",Timeout:3*time.Minute});if e!=nil{t.Fatal(e)}
 cases:=[]struct{eco,file,content string;required bool}{
 {"npm","package-lock.json",`{"name":"fixture","version":"1.0.0","lockfileVersion":2,"packages":{"":{"name":"fixture","version":"1.0.0","dependencies":{"lodash":"4.17.20"}},"node_modules/lodash":{"version":"4.17.20"}}}`,true},
 {"Go","go.mod","module fixture.example/test\n\ngo 1.23.0\n\nrequire golang.org/x/net v0.17.0\n",true},
 {"PyPI","requirements.txt","requests==2.19.1\n",true},
 {"Maven","gradle.lockfile","org.apache.logging.log4j:log4j-core:2.14.1=runtimeClasspath\nempty=\n",false},
 {"NuGet","packages.lock.json",`{"version":1,"dependencies":{"net6.0":{"Newtonsoft.Json":{"type":"Direct","requested":"[12.0.1, )","resolved":"12.0.1","contentHash":""}}}}`,false},
 {"RubyGems","Gemfile.lock","GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.0.8)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack (= 2.0.8)\n\nBUNDLED WITH\n   2.4.0\n",false},
 {"crates.io","Cargo.lock","version = 3\n\n[[package]]\nname = \"time\"\nversion = \"0.1.42\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",false},
 {"Packagist","composer.lock",`{"packages":[{"name":"symfony/http-foundation","version":"v2.7.0"}],"packages-dev":[]}`,false},
 }
 for _,c:=range cases{t.Run(c.eco,func(t *testing.T){
  var b bytes.Buffer;z:=zip.NewWriter(&b);f,e:=z.Create(c.file);if e!=nil{t.Fatal(e)};if _,e=f.Write([]byte(c.content));e!=nil{t.Fatal(e)};if e=z.Close();e!=nil{t.Fatal(e)}
  w,e:=sourceprep.ZIP(context.Background(),&b,true);if e!=nil{t.Fatal(e)};defer w.Close()
  result,e:=runner.ScanContract(context.Background(),w,scannercontract.Dependency,"11111111-2222-3333-4444-555555555555",t.TempDir())
  if e!=nil||len(result.Findings)==0{t.Fatalf("required ecosystem %s not detected: %v",c.eco,e)}
  var report vulnerabilityprocessing.Report;if e=json.Unmarshal(result.DependencyAnalysis,&report);e!=nil||report.Coverage==nil||result.Status!=scannercontract.Partial{t.Fatal("missing partial evidence")}
  hit:=false;for _,row:=range report.Findings{if row.Ecosystem==c.eco{hit=true}}
  if !hit{t.Fatal("wrong ecosystem")};if len(report.Coverage.CheckedCoordinates)==0{t.Fatal("missing coordinate evidence")}
  t.Logf("PASS real ecosystem %s: %d normalized findings, %d with reported fixed endpoints",c.eco,len(report.Findings),report.Summary.WithReportedFix)
 })}
 noContainers(t)
}

