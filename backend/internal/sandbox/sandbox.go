// Package sandbox runs only operator-approved offline scanners on inert snapshots.
// It is a local worker primitive, not a public execution endpoint.
package sandbox

import (
 "bytes"
 "context"
 "crypto/rand"
 "encoding/hex"
 "encoding/json"
 "errors"
 "io"
 "os"
 "os/exec"
 "path/filepath"
 "regexp"
 "strings"
 "time"
 "sync"

 "scanova/backend/internal/m3sbomcheck"
 "scanova/backend/internal/sourceprep"
 "scanova/backend/internal/scanners"
 "scanova/backend/internal/vulnerabilityprocessing"
 "scanova/backend/pkg/scannercontract"
 "scanova/backend/internal/m4secret"
 "scanova/backend/internal/m5container"
)

const maxOutput = 16 << 20
const maxBytes = 250 << 20
const maxFile = 25 << 20
const maxEntries = 40000
var imageID = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
// Four independent scanners may run concurrently; per-container isolation and limits are unchanged.
var slots = make(chan struct{},4)

type Config struct {
 Image string // immutable local image ID, selected by operator, never by requester
 Socket string // absolute local Unix Docker socket
 Timeout time.Duration
 AdvisoryProvider vulnerabilityprocessing.Provider // operator opt-in, advisory IDs only
}
type Result struct {
 Scanner string `json:"scanner"`
 Components *int `json:"components,omitempty"`
 UniquePURLs *int `json:"unique_purls,omitempty"`
 Edges *int `json:"edges,omitempty"`
 SecretFindings *int `json:"secret_findings,omitempty"`
}
type Runner struct {
 config Config
 versionMu sync.Mutex
 versions map[string]string
 command func(context.Context,io.Writer,...string)error
}
func New(c Config)(*Runner,error){
 if !imageID.MatchString(c.Image){return nil,errors.New("approved immutable image ID required")}
 if c.Timeout<=0||c.Timeout>5*time.Minute{return nil,errors.New("scanner timeout outside limit")}
 if !filepath.IsAbs(c.Socket)||strings.ContainsAny(c.Socket,"\r\n"){return nil,errors.New("local Unix socket required")}
 info,e:=os.Stat(c.Socket);if e!=nil||info.Mode()&os.ModeSocket==0{return nil,errors.New("local Docker socket unavailable")}
 path,e:=exec.LookPath("docker");if e!=nil||!filepath.IsAbs(path){return nil,errors.New("trusted Docker executable unavailable")}
 // Empty client configuration prevents Docker CLI proxy injection/credential forwarding.
 r:=&Runner{config:c}
 r.command=func(ctx context.Context,out io.Writer,args ...string)error{
  dir,e:=os.MkdirTemp("","depscope-docker-config-");if e!=nil{return errors.New("client config unavailable")};defer os.RemoveAll(dir)
  cmd:=exec.CommandContext(ctx,path,append([]string{"--config",dir,"--host","unix://"+c.Socket},args...)...)
  cmd.Env=[]string{"PATH=/usr/bin:/bin:/usr/local/bin","HOME="+dir}
  cmd.Stdout=out;cmd.Stderr=io.Discard;cmd.WaitDelay=3*time.Second
  return cmd.Run()
 }
 return r,nil
}
func scannerPlan(kind string)(string,[]string,error){
 switch kind{
 case "sbom":return "/usr/local/bin/syft",[]string{"scan","dir:/source","-o","cyclonedx-json","--quiet"},nil
 case "secret":return "/usr/local/bin/gitleaks",[]string{"dir","/source","--config","/rules/gitleaks.toml","--gitleaks-ignore-path","/rules/ignore","--report-format","json","--report-path","-","--exit-code","0","--no-banner","--ignore-gitleaks-allow","--redact=100","--log-level","error"},nil
 case "dependency":return "/usr/local/bin/osv-scanner",[]string{"scan","source","--offline","--all-packages","--config","/rules/osv.toml","-r","--format=json","/source"},nil
 case "container":return "/usr/local/bin/trivy",[]string{"--config","/rules/trivy.yaml","config","--skip-check-update","--ignorefile","/rules/ignore","--cache-dir","/tmp/trivy","--format","json","--quiet","--exit-code","0","/source"},nil
 default:return "",nil,errors.New("scanner not enabled for isolated execution")
 }
}
func createArgs(name,src,image,entry string,args []string)[]string{
 return append([]string{"create","--pull=never","--name",name,"--label","com.depscope.sandbox=m1-phase5","--network","none","--ipc","none","--read-only","--cap-drop","ALL","--security-opt","no-new-privileges=true","--user","65532:65532","--pids-limit","64","--memory","768m","--memory-swap","768m","--cpus","1","--ulimit","nofile=256:256","--ulimit","fsize=16777216:16777216","--tmpfs","/tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777","--log-driver","none","--mount","type=bind,src="+src+",dst=/source,readonly","--workdir","/tmp","--env","HOME=/tmp","--env","USER=depscope","--env","GOMAXPROCS=1","--env","SYFT_CHECK_FOR_APP_UPDATE=false","--env","OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/osv-db","--entrypoint",entry,image},args...)
}
type bounded struct{buf bytes.Buffer; limit int; cancel context.CancelFunc; overflow bool}
func(b *bounded)Write(p []byte)(int,error){
 if len(p)>b.limit-b.buf.Len(){b.overflow=true;b.cancel();return 0,errors.New("output limit exceeded")}
 return b.buf.Write(p)
}
func(r *Runner) Scan(ctx context.Context,w *sourceprep.Workspace,kind string)(Result,error){
 if kind!="sbom"&&kind!="secret"{return Result{},errors.New("use normalized task worker")}
 entry,args,e:=scannerPlan(kind);if e!=nil{return Result{},e}
 raw,e:=r.run(ctx,w,entry,args);if e!=nil{return Result{},e}
 // Only aggregate data leaves this primitive. No scanner stdout, diagnostics or matches.
 result:=Result{Scanner:kind}
 if kind=="sbom"{
  _,s,e:=sbomcheck.Inspect(raw,"");if e!=nil{return Result{},errors.New("invalid SBOM result")}
  result.Components=&s.Components;result.UniquePURLs=&s.UniquePURLs;result.Edges=&s.Edges
 }else{
  var findings []json.RawMessage
  if json.Unmarshal(raw,&findings)!=nil||findings==nil||len(findings)>200000{return Result{},errors.New("invalid secret report")}
  count:=len(findings);result.SecretFindings=&count
 }
 return result,nil
}
func(r *Runner)run(parent context.Context,w *sourceprep.Workspace,entry string,args []string)(raw []byte,err error){
 src,e:=w.OwnedRoot();if e!=nil{return nil,e}
 return r.runPrepared(parent,entry,args,func(ctx context.Context,dst string)error{return snapshotCopy(ctx,src,dst)})
}
func(r *Runner)runPrepared(parent context.Context,entry string,args []string,prepare func(context.Context,string)error)(raw []byte,err error){
 select{case slots<-struct{}{}:defer func(){<-slots}();case <-parent.Done():return nil,errors.New("scan cancelled")}
 ctx,cancel:=context.WithTimeout(parent,r.config.Timeout);defer cancel()
 dir,e:=os.MkdirTemp("","depscope-sandbox-");if e!=nil{return nil,errors.New("snapshot unavailable")}
 defer func(){if os.RemoveAll(dir)!=nil{raw=nil;err=errors.New("snapshot cleanup failed")}}()
 dirCanonical,e:=filepath.EvalSymlinks(dir);if e!=nil||strings.ContainsAny(dirCanonical,",\r\n"){return nil,errors.New("unsupported snapshot path")}
 snapshot:=filepath.Join(dirCanonical,"input")
 if e=prepare(ctx,snapshot);e!=nil{return nil,e}
 // Gitleaks automatically loads /source/.gitleaksignore even with an
 // explicit trusted ignore file. Preserve its bytes under an inert name.
 if entry=="/usr/local/bin/gitleaks"{
  ignore:=filepath.Join(snapshot,".gitleaksignore")
  if info,e:=os.Lstat(ignore);e==nil&&info.Mode().IsRegular(){
   f,e:=os.CreateTemp(snapshot,".depscope-source-ignore-");if e!=nil{return nil,errors.New("cannot neutralize repository ignore policy")}
   target:=f.Name();if f.Close()!=nil||os.Rename(ignore,target)!=nil{return nil,errors.New("cannot neutralize repository ignore policy")}
  }else if e!=nil&&!os.IsNotExist(e){return nil,errors.New("repository ignore policy unavailable")}
 }
 var nonce [16]byte;if _,e=rand.Read(nonce[:]);e!=nil{return nil,errors.New("cannot allocate sandbox")}
 name:="depscope-sandbox-"+hex.EncodeToString(nonce[:])
 // Always remove the container, including after timeout or a partially successful create.
 defer func(){
  clean,stop:=context.WithTimeout(context.Background(),20*time.Second);defer stop()
  if r.command(clean,io.Discard,"rm","-f","-v",name)!=nil{
   var b bytes.Buffer
   if r.command(clean,&b,"ps","-a","--filter","name=^/"+name+"$","--format","{{.Names}}")!=nil||strings.TrimSpace(b.String())!=""{raw=nil;err=errors.New("sandbox cleanup failed; operator recovery required")}
  }
 }()
 // Reject images declaring anonymous volumes; they would introduce writable storage.
 var volumes bytes.Buffer
 if r.command(ctx,&volumes,"image","inspect","--format","{{json .Config.Volumes}}",r.config.Image)!=nil||!(strings.TrimSpace(volumes.String())=="null"||strings.TrimSpace(volumes.String())=="{}"){
  return nil,errors.New("approved image unavailable or declares volumes")
 }
 if r.command(ctx,io.Discard,createArgs(name,snapshot,r.config.Image,entry,args)...)!=nil{return nil,errors.New("sandbox creation failed")}
 out:=&bounded{limit:maxOutput,cancel:cancel}
 e=r.command(ctx,out,"start","--attach",name)
 if out.overflow{return nil,errors.New("scanner output limit exceeded")}
 if ctx.Err()!=nil{return nil,errors.New("scanner deadline exceeded or cancelled")}
 var state bytes.Buffer
 if r.command(ctx,&state,"inspect","--format","{{.State.Status}} {{.State.ExitCode}}",name)!=nil{return nil,errors.New("isolated scanner state unavailable")}
 exit:=strings.TrimSpace(state.String())
 if exit!="exited 0"&&!(entry=="/usr/local/bin/osv-scanner"&&exit=="exited 1"){return nil,errors.New("isolated scanner did not exit successfully")}
 if e!=nil&&exit=="exited 0"{return nil,errors.New("scanner attachment failed")}
 return out.buf.Bytes(),nil
}
func snapshotCopy(ctx context.Context,src,dst string)error{
 if e:=os.Mkdir(dst,0755);e!=nil{return errors.New("snapshot creation failed")};if e:=os.Chmod(dst,0755);e!=nil{return errors.New("snapshot mode failed")}
 entries:=0;var total int64
 return filepath.WalkDir(src,func(path string,d os.DirEntry,e error)error{
  if e!=nil||ctx.Err()!=nil{return errors.New("snapshot read cancelled or failed")};if path==src{return nil}
  entries++;if entries>maxEntries{return errors.New("snapshot entry limit exceeded")}
  rel,e:=filepath.Rel(src,path);if e!=nil{return errors.New("snapshot path invalid")}
  target:=filepath.Join(dst,rel)
  info,e:=d.Info();if e!=nil{return errors.New("snapshot metadata unavailable")}
  if info.IsDir(){if os.Mkdir(target,0755)!=nil||os.Chmod(target,0755)!=nil{return errors.New("snapshot directory failed")};return nil}
  if !info.Mode().IsRegular()||info.Size()>maxFile||info.Size()>maxBytes-total{return errors.New("snapshot contains unsupported file or exceeds limit")}
  in,e:=os.Open(path);if e!=nil{return errors.New("snapshot file unavailable")};defer in.Close()
  opened,e:=in.Stat();if e!=nil||!os.SameFile(info,opened){return errors.New("snapshot source changed")}
  out,e:=os.OpenFile(target,os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600);if e!=nil{return errors.New("snapshot file creation failed")}
  n,e:=io.Copy(out,io.LimitReader(in,info.Size()+1));closeErr:=out.Close()
  if e!=nil||closeErr!=nil||n!=info.Size()||os.Chmod(target,0444)!=nil{return errors.New("snapshot file copy failed")}
  total+=n;return nil
 })
}


// ScanContract returns only normalized results into the original persistence path.
func(r *Runner)ScanContract(ctx context.Context,w *sourceprep.Workspace,kind scannercontract.ScannerType,scanID,artifacts string)(scannercontract.Result,error){
 entry,args,e:=scannerPlan(string(kind));if e!=nil{return scannercontract.Result{},e}
 raw,e:=r.run(ctx,w,entry,args);if e!=nil{return scannercontract.Result{},e}
 src,e:=w.OwnedRoot();if e!=nil{return scannercontract.Result{},e}
 if kind==scannercontract.Container{return m5container.Source(scanID,raw)}
 if kind==scannercontract.Secret{return m4secret.Normalize(scanID,w.Summary.Commit,raw)}
 if kind==scannercontract.Dependency{return scanners.NormalizeIsolatedDependency(ctx,scanID,src,raw,r.config.AdvisoryProvider)}
 return scanners.NormalizeIsolated(kind,scanID,src,artifacts,raw)
}

// CleanupOrphans is used ONLY by a single operator-designated dedicated worker
// after taking its database lock. Never run on a shared Docker daemon.
func(r *Runner)CleanupOrphans(ctx context.Context)error{
 var b bytes.Buffer
 if e:=r.command(ctx,&b,"ps","-aq","--filter","label=com.depscope.sandbox=m1-phase5");e!=nil{return errors.New("cannot list sandbox orphans")}
 ids:=strings.Fields(b.String());if len(ids)>256{return errors.New("too many orphan containers")}
 re:=regexp.MustCompile(`^[a-f0-9]{12,64}$`)
 for _,id:=range ids{if !re.MatchString(id)||r.command(ctx,io.Discard,"rm","-f","-v",id)!=nil{return errors.New("sandbox orphan cleanup failed")}}
 return nil
}

