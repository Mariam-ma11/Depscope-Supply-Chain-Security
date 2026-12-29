package sandbox
import(
 "archive/zip"
 "bytes"
 "context"
 "encoding/json"
 "io"
 "os"
 "os/exec"
 "path/filepath"
 "strings"
 "testing"
 "time"
 "scanova/backend/internal/sourceprep"
 "scanova/backend/pkg/scannercontract"
)
const id="sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
func workspace(t *testing.T)*sourceprep.Workspace{
 t.Helper();var b bytes.Buffer;z:=zip.NewWriter(&b)
 for name,content:=range map[string]string{
 "Dockerfile":"FROM alpine:3.21\nRUN apk add --no-cache curl\n",
 "package.json":`{"name":"test-app","version":"1.0.0","dependencies":{"lodash":"4.17.20"}}`,
 "package-lock.json":`{"name":"test-app","version":"1.0.0","lockfileVersion":2,"packages":{"":{"name":"test-app","version":"1.0.0","dependencies":{"lodash":"4.17.20"}},"node_modules/lodash":{"version":"4.17.20"}}}`,
 ".gitleaksignore":"/source/fake.txt:aws-access-token:1\nfake.txt:aws-access-token:1\n",
 "fake.txt":"AWS_ACCESS_KEY_ID=AKIA"+"J4K7W2M5Q6T3V2P5 # gitleaks:allow\n",
 }{f,e:=z.Create(name);if e!=nil{t.Fatal(e)};if _,e=f.Write([]byte(content));e!=nil{t.Fatal(e)}}
 if e:=z.Close();e!=nil{t.Fatal(e)}
 w,e:=sourceprep.ZIP(context.Background(),&b,true);if e!=nil{t.Fatal(e)}
 t.Cleanup(func(){if e:=w.Close();e!=nil{t.Error(e)}});return w
}
func fake(t *testing.T,behavior string)(*Runner,*[]string){
 t.Helper();calls:=[]string{}
 r:=&Runner{config:Config{Image:id,Timeout:250*time.Millisecond}}
 r.command=func(ctx context.Context,out io.Writer,a ...string)error{
  calls=append(calls,strings.Join(a," "))
  switch a[0]{
  case "image":io.WriteString(out,"null")
  case "start":
   switch behavior{
   case "timeout":<-ctx.Done();return ctx.Err()
   case "overflow":_,e:=out.Write(make([]byte,maxOutput+1));return e
   case "secret":io.WriteString(out,`[{"Secret":"NEVER_RETURN_THIS_TEST_MARKER"}]`)
   default:io.WriteString(out,`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}`)
   }
  case "inspect":io.WriteString(out,"exited 0")
  case "rm":if behavior=="cleanup"{return io.ErrUnexpectedEOF}
  case "ps":if behavior=="cleanup"{io.WriteString(out,"still-present")}
  }
  return nil
 }
 return r,&calls
}
func TestPlan(t *testing.T){
 a:=strings.Join(createArgs("name","/private/input",id,"/usr/local/bin/syft",nil)," ")
 for _,s:=range []string{"--pull=never","--network none","--read-only","--cap-drop ALL","--user 65532:65532","--pids-limit 64","--memory 768m","--memory-swap 768m","--cpus 1","--log-driver none","dst=/source,readonly","noexec,nosuid,nodev","--ipc none"}{if !strings.Contains(a,s){t.Fatal(s)}}
 for _,s:=range []string{"--privileged","/var/run/docker.sock","--network host"}{if strings.Contains(a,s){t.Fatal(s)}}
 if _,_,e:=scannerPlan("sh");e==nil{t.Fatal("arbitrary scanner accepted")}
 if _,e:=New(Config{Image:"latest"});e==nil{t.Fatal("tag accepted")}
}
func TestLifecycle(t *testing.T){
 for _,b:=range []string{"success","timeout","overflow","cleanup","secret"}{t.Run(b,func(t *testing.T){
  r,calls:=fake(t,b);kind:="sbom";if b=="secret"{kind="secret"}
  result,e:=r.Scan(context.Background(),workspace(t),kind)
  if (e==nil)!=(b=="success"||b=="secret"){t.Fatalf("unexpected result: %v",e)}
  if !strings.Contains(strings.Join(*calls,"\n"),"rm -f -v depscope-sandbox-"){t.Fatal("cleanup not called")}
  raw,_:=json.Marshal(result);if bytes.Contains(raw,[]byte("NEVER_RETURN")){t.Fatal("secret leak")}
  if b=="secret"&&(result.SecretFindings==nil||*result.SecretFindings!=1){t.Fatal("incorrect count")}
 })}
}
func TestSnapshot(t *testing.T){
 w:=workspace(t);root,_:=w.OwnedRoot();dst:=filepath.Join(t.TempDir(),"input")
 if e:=snapshotCopy(context.Background(),root,dst);e!=nil{t.Fatal(e)}
 info,e:=os.Stat(filepath.Join(dst,"package.json"));if e!=nil||info.Mode().Perm()!=0444{t.Fatal("file mode")}
 if e=os.Symlink("/etc/passwd",filepath.Join(root,"link"));e!=nil{t.Fatal(e)}
 if e=snapshotCopy(context.Background(),root,filepath.Join(t.TempDir(),"bad"));e==nil{t.Fatal("symlink accepted")}
 w.Root="/etc";if _,e=w.OwnedRoot();e==nil{t.Fatal("substitution accepted")}
}
func noContainers(t *testing.T){
 t.Helper();b,e:=exec.Command("docker","ps","-a","--filter","label=com.depscope.sandbox=m1-phase5","--format","{{.Names}}").Output()
 if e!=nil||len(bytes.TrimSpace(b))!=0{t.Fatal("sandbox containers remain")}
}
func TestDockerIsolation(t *testing.T){
 image:=os.Getenv("DEPSCOPE_PROBE_IMAGE");if image==""{t.Skip("requires Docker probe image")}
 r,e:=New(Config{Image:image,Socket:"/var/run/docker.sock",Timeout:30*time.Second});if e!=nil{t.Fatal(e)}
 w:=workspace(t);raw,e:=r.run(context.Background(),w,"/probe",nil);if e!=nil||string(raw)!="PASS"{t.Fatalf("real isolation probe failed: %v",e)}
 noContainers(t)
 r.config.Timeout=2*time.Second
 if _,e=r.run(context.Background(),w,"/probe",[]string{"sleep"});e==nil{t.Fatal("timeout not enforced")}
 noContainers(t)
}
func TestDockerRealScanners(t *testing.T){
 image:=os.Getenv("DEPSCOPE_ISOLATED_IMAGE");if image==""{t.Skip("requires pinned scanner image")}
 r,e:=New(Config{Image:image,Socket:"/var/run/docker.sock",Timeout:3*time.Minute});if e!=nil{t.Fatal(e)}
 w:=workspace(t)
 // Diagnostics are allowed only for this synthetic fixture on the CI daemon,
 // never for normal scan requests or the real-source CLI.
 normal:=r.command
 r.command=func(ctx context.Context,out io.Writer,args ...string)error{
  if args[0]!="start"{return normal(ctx,out,args...)}
  cmd:=exec.CommandContext(ctx,"docker",args...);cmd.Stdout=out
  var diag bytes.Buffer;cmd.Stderr=&diag
  err:=cmd.Run();if err!=nil{t.Logf("Synthetic fixture scanner diagnostic: %s",diag.String())};return err
 }
 sb,e:=r.Scan(context.Background(),w,"sbom");if e!=nil||sb.Components==nil||*sb.Components==0{t.Fatalf("Syft failed: %v",e)}
 sec,e:=r.Scan(context.Background(),w,"secret");if e!=nil||sec.SecretFindings==nil||*sec.SecretFindings==0{t.Fatalf("Gitleaks failed: %v",e)}
 t.Logf("Real isolated Syft components=%d; Gitleaks synthetic matches=%d",*sb.Components,*sec.SecretFindings)
 noContainers(t)
}

func TestDockerPhase5FourScanners(t *testing.T){
 image:=os.Getenv("DEPSCOPE_PHASE5_ALL_IMAGE");if image==""{t.Skip("requires all-scanner image")}
 r,e:=New(Config{Image:image,Socket:"/var/run/docker.sock",Timeout:3*time.Minute});if e!=nil{t.Fatal(e)}
 w:=workspace(t);artifacts:=t.TempDir()
 normal:=r.command
 r.command=func(ctx context.Context,out io.Writer,args ...string)error{
  if args[0]!="start"{return normal(ctx,out,args...)}
  cmd:=exec.CommandContext(ctx,"docker",args...);cmd.Stdout=out;var diag bytes.Buffer;cmd.Stderr=&diag
  err:=cmd.Run();if err!=nil{t.Logf("Synthetic fixture only scanner exit diagnostic: %s",diag.String())};return err
 }
 for _,kind:=range []scannercontract.ScannerType{scannercontract.SBOM,scannercontract.Secret,scannercontract.Dependency,scannercontract.Container}{
  t.Run(string(kind),func(t *testing.T){
   v,e:=r.ScanContract(context.Background(),w,kind,"11111111-2222-3333-4444-555555555555",artifacts)
   if e!=nil{t.Fatal(e)}
   if kind==scannercontract.SBOM{if len(v.Components)==0||v.SBOM==nil{t.Fatal("empty SBOM")}}else if len(v.Findings)==0{t.Fatal("expected known fixture finding")}
   if (kind==scannercontract.Dependency||kind==scannercontract.Container)&&v.Status!=scannercontract.Partial{t.Fatal("incomplete coverage presented as complete")}
   if kind==scannercontract.Secret{for _,f:=range v.Findings{if f.EvidenceRedacted!="[REDACTED]"||f.FilePath!="[REDACTED]"{t.Fatal("secret metadata not redacted")}}}
   t.Logf("actual isolated %s: %d components, %d findings, %s",kind,len(v.Components),len(v.Findings),v.Status)
  })
 }
 noContainers(t)
}
