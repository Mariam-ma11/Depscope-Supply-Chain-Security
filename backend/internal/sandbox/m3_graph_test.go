package sandbox
import(
 "archive/zip"
 "bytes"
 "context"
 "crypto/sha256"
 "fmt"
 "os"
 "path/filepath"
 "strings"
 "testing"
 "time"
 "scanova/backend/internal/sourceprep"
 "scanova/backend/internal/m3graph"
 "scanova/backend/pkg/scannercontract"
)
func TestDockerPhase5M3Graph(t *testing.T){
 image:=os.Getenv("DEPSCOPE_PHASE5_ALL_IMAGE");if image==""{t.Skip("requires approved all-scanner image")}
 r,e:=New(Config{Image:image,Socket:"/var/run/docker.sock",Timeout:3*time.Minute});if e!=nil{t.Fatal(e)}
 var b bytes.Buffer;z:=zip.NewWriter(&b)
 for name,content:=range map[string]string{
 "package.json":`{"name":"fixture","version":"1.0.0","dependencies":{"lodash":"4.17.20"}}`,
 "package-lock.json":`{"name":"fixture","version":"1.0.0","lockfileVersion":2,"packages":{"":{"name":"fixture","version":"1.0.0","dependencies":{"lodash":"4.17.20"}},"node_modules/lodash":{"version":"4.17.20","license":"MIT"}}}`,
 "backend/go.mod":"module fixture.example/test\n\ngo 1.23.0\n\nrequire golang.org/x/net v0.17.0\n",
 "requirements.txt":"requests==2.19.1\n",
 }{f,e:=z.Create(name);if e!=nil{t.Fatal(e)};if _,e=f.Write([]byte(content));e!=nil{t.Fatal(e)}}
 if e=z.Close();e!=nil{t.Fatal(e)}
 w,e:=sourceprep.ZIP(context.Background(),&b,true);if e!=nil{t.Fatal(e)};defer w.Close()
 scan:="11111111-2222-3333-4444-555555555555";artifacts:=t.TempDir()
 result,e:=r.ScanContract(context.Background(),w,scannercontract.SBOM,scan,artifacts)
 if e!=nil||result.SBOM==nil{t.Fatalf("Syft failed: %v",e)}
 raw,e:=os.ReadFile(filepath.Join(artifacts,result.SBOM.RelativePath));if e!=nil{t.Fatal(e)}
 g,e:=m3graph.Build(raw,fmt.Sprintf("%x",sha256.Sum256(raw)));if e!=nil{t.Fatal(e)}
 observed:=map[string]bool{}
 for _,n:=range g.Nodes{for _,prefix:=range []string{"pkg:npm/","pkg:golang/","pkg:pypi/"}{if strings.HasPrefix(n.PURL,prefix){observed[prefix]=true}}}
 if len(observed)!=3{t.Fatalf("expected npm, Go and PyPI; got %v",observed)}
 if len(g.Edges)==0{t.Fatal("expected explicit dependency edges")}
 t.Logf("PASS actual Syft npm, Go, PyPI SBOM: %d graph nodes, %d edges",len(g.Nodes),len(g.Edges))
 noContainers(t)
}
