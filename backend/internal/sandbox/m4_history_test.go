package sandbox
import("archive/zip";"bytes";"context";"encoding/json";"os";"strings";"testing";"time";"scanova/backend/internal/m4secret";"scanova/backend/internal/sourceprep";"scanova/backend/pkg/scannercontract")
func TestDockerPhase5M4History(t *testing.T){
 image:=os.Getenv("DEPSCOPE_PHASE5_ALL_IMAGE");if image==""{t.Skip("requires real scanner image")}
 r,e:=New(Config{Image:image,Socket:"/var/run/docker.sock",Timeout:3*time.Minute});if e!=nil{t.Fatal(e)}
 scan:="11111111-2222-3333-4444-555555555555"
 snapshot:=func(sha,content string)scannercontract.Result{
  var b bytes.Buffer;z:=zip.NewWriter(&b);f,e:=z.Create("fixture.env");if e!=nil{t.Fatal(e)};if _,e=f.Write([]byte(content));e!=nil{t.Fatal(e)};if e=z.Close();e!=nil{t.Fatal(e)}
  w,e:=sourceprep.ZIP(context.Background(),&b,true);if e!=nil{t.Fatal(e)};defer w.Close();w.Summary.Commit=sha
  result,e:=r.ScanContract(context.Background(),w,scannercontract.Secret,scan,t.TempDir());if e!=nil{t.Fatal(e)};return result
 }
 a,b:=strings.Repeat("a",40),strings.Repeat("b",40)
 current:=snapshot(a,"APP_MODE=demo\n");old:=snapshot(b,"AWS_ACCESS_KEY_ID=AKIA"+"J4K7W2M5Q6T3V2P5\n")
 if len(current.Findings)!=0||len(old.Findings)==0{t.Fatal("current/ancestor expected detection mismatch")}
 if !m4secret.Append(&current,b,&old){t.Fatal("history merge")}
 current.SecretAnalysis.HistoryStatus="bounded";current.Status=scannercontract.Partial
 if e=current.Validate();e!=nil{t.Fatal(e)}
 data,_:=json.Marshal(current);if bytes.Contains(data,[]byte("J4K7W2M5Q6T3V2P5"))||bytes.Contains(data,[]byte("fixture.env")){t.Fatal("secret/path escaped redaction")}
 t.Logf("PASS actual Gitleaks: current clean, historic synthetic credential detected, %d redacted occurrences",len(old.Findings));noContainers(t)
}
