package phase5

import(
 "context"
 "bytes"
 "errors"
 "encoding/json"
 "scanova/backend/internal/m6phase5"
 "log/slog"
 "os"
 "path/filepath"
 "strings"
 "sync"
 "time"

 "scanova/backend/internal/sourceprep"
 "scanova/backend/internal/m4secret"
 "scanova/backend/pkg/scannercontract"
)

// Scanner and Acquire are injectable only by trusted worker code, not HTTP.
type Scanner interface{
 ScanContract(context.Context,*sourceprep.Workspace,scannercontract.ScannerType,string,string)(scannercontract.Result,error)
}
type Worker struct{
 Store *Store
 // ConcurrentJobs bounds jobs in the sole daemon-owning worker process.
 ConcurrentJobs int
 Scanner Scanner
 ScannerForJob func(Job) Scanner
 HistorySnapshots func(context.Context,Job,sourceprep.Request,int)([]string,bool,func(context.Context,string)(*sourceprep.Workspace,error),func()error,error)
 Artifacts string
 Acquire func(context.Context,Job,sourceprep.Request)(*sourceprep.Workspace,error)
 IncludeMergeParents bool
 FeedCreated string
 TrivyUpdated string
 History func(context.Context,Job,sourceprep.Request,int)([]string,bool,error)
 ImageScan func(context.Context,Job,string,*scannercontract.Result)
 PackageReview func(context.Context,Job,*sourceprep.Workspace,[]scannercontract.Component)(m6phase5.Report,error)
 Logger *slog.Logger
 // Health checks the exclusive worker connection, so a lost lock stops claims.
 Health func(context.Context)error
 Refresh func(context.Context)error
}
func(w *Worker)Run(ctx context.Context)error{
 if w.Store==nil||w.Scanner==nil||w.Acquire==nil||w.Logger==nil||w.Health==nil||!filepath.IsAbs(w.Artifacts){return ErrInvalid}
 limit:=w.ConcurrentJobs;if limit==0{limit=2};if limit<1||limit>4{return ErrInvalid}
 for{
  if ctx.Err()!=nil{return nil}
  if e:=w.Health(ctx);e!=nil{return e}
  if e:=w.Store.Reap(ctx);e!=nil{return e}
  if w.Refresh!=nil{if e:=w.Refresh(ctx);e!=nil{w.Logger.Warn("advisory_refresh_unavailable")}}
  // Refresh is exclusively between batches: runner, catalog and feed generation
  // cannot change while any scanner or report projection is active.
  jobs:=make([]Job,0,limit);var claimErr error
  for len(jobs)<limit&&ctx.Err()==nil{
   j,e:=w.Store.Claim(ctx)
   if errors.Is(e,ErrNotFound){break}
   if e!=nil{claimErr=e;break}
   jobs=append(jobs,j)
  }
  if len(jobs)>0{
   runJobBatch(ctx,jobs,func(c context.Context,j Job){
    jobWorker:=*w
    if w.ScannerForJob!=nil{if s:=w.ScannerForJob(j);s!=nil{jobWorker.Scanner=s}}
    jobWorker.execute(c,j)
   })
  }
  if claimErr!=nil{return claimErr}
  if len(jobs)>0{continue}
  timer:=time.NewTimer(time.Second);select{case <-ctx.Done():timer.Stop();return nil;case <-timer.C:}
 }
}
// Each job has a distinct lease and artifact directory. Never run a second
// daemon owner or startup janitor; join every job before refreshing feeds.
func runJobBatch(ctx context.Context,jobs []Job,execute func(context.Context,Job)){
 var wg sync.WaitGroup
 for _,j:=range jobs{wg.Add(1);go func(j Job){defer wg.Done();execute(ctx,j)}(j)}
 wg.Wait()
}
func(w *Worker)execute(parent context.Context,j Job){
 ctx,cancel:=context.WithTimeout(parent,18*time.Minute);defer cancel()
 stopped:=make(chan struct{})
 go func(){
  defer close(stopped);ticker:=time.NewTicker(5*time.Second);defer ticker.Stop()
  for{select{case <-ctx.Done():return;case <-ticker.C:
   check,end:=context.WithTimeout(ctx,4*time.Second);e:=w.Health(check);if e==nil{e=w.Store.Pulse(check,j)};end()
   if e!=nil{cancel();return}
  }}
 }()
 code:="WORKER_INTERRUPTED"
 defer func(){
  cancel();<-stopped
  clean,stop:=context.WithTimeout(context.Background(),15*time.Second);defer stop()
  if e:=w.Store.Finish(clean,j,code);e!=nil{w.Logger.Warn("phase5_job_finish_deferred","code","LEASE_OR_DB_UNAVAILABLE")}else{reportCtx,end:=context.WithTimeout(context.Background(),30*time.Second);defer end();if e:=w.Store.saveSupplyReportWithFeed(reportCtx,j,w.FeedCreated,w.TrivyUpdated);e!=nil{w.Logger.Warn("supply_chain_projection_unavailable")}}
 }()
 if e:=w.Store.Pulse(ctx,j);e!=nil{return}
 req:=sourceprep.Request{Repository:j.RepositoryURL,Branch:j.Branch,Authorized:true}
 if j.RequestedCommit!=nil{req.Branch="";req.Commit=*j.RequestedCommit}
 var src *sourceprep.Workspace;var e error
 if j.SourceKind=="zip"{var raw []byte;raw,e=w.Store.ReadZIP(ctx,j);if e==nil{src,e=sourceprep.ZIP(ctx,bytes.NewReader(raw),true)}}else{src,e=w.Acquire(ctx,j,req)}
 if e!=nil{code="SOURCE_ACQUISITION_FAILED";return}
 defer func(){if src.Close()!=nil{code="SOURCE_CLEANUP_FAILED"}}()
 if j.SourceKind=="zip"{if src.Summary.Source!="zip"||j.ArchiveSHA256==nil||src.Summary.ArchiveSHA256!=*j.ArchiveSHA256{code="SOURCE_ACQUISITION_FAILED";return};if e=w.Store.VerifyZIP(ctx,j,src.Summary.ArchiveSHA256);e!=nil{return}}else if e=w.Store.Pin(ctx,j,strings.ToLower(src.Summary.Commit));e!=nil{return}
 if root,err:=src.OwnedRoot();err==nil{pctx,stop:=context.WithTimeout(ctx,10*time.Second);paths:=collectPaths(pctx,root);stop();if b,err:=json.Marshal(paths);err==nil&&len(b)<=8<<20{if err=w.Store.persistPaths(ctx,j,string(b));err!=nil{w.Logger.Warn("dependency_paths_unavailable")}}}
 // Begin every task under the existing lease before dispatching any scanner.
 for _,kind:=range kinds{
  if ctx.Err()!=nil{return}
  if e=w.Store.BeginTask(ctx,j,kind);e!=nil{return}
 }
 // Each scanner owns its result and isolated temporary snapshot. Only this
 // coordinator writes results to PostgreSQL in the established SBOM-first order.
 sbomAttempted:=false
 defer func(){
  // Workers have joined before source cleanup. Keep artifacts if a database
  // commit may have succeeded; otherwise discard an unpublished SBOM.
  if !sbomAttempted{_ = os.Remove(filepath.Join(w.Artifacts,j.ScanID,"bom.cdx.json"))}
 }()
 e=runParallelTasks(ctx,kinds,func(c context.Context,kind string)parallelTaskResult{
  var version string
  if probe,ok:=w.Scanner.(interface{ToolVersion(context.Context,string)string});ok{version=probe.ToolVersion(c,kind)}
  started:=time.Now()
  result,err:=w.Scanner.ScanContract(c,src,scannercontract.ScannerType(kind),j.ScanID,w.Artifacts)
  if err==nil&&kind=="secret"&&result.SecretAnalysis!=nil{if j.SourceKind=="zip"{result.SecretAnalysis.HistoryStatus="unavailable";result.Status=scannercontract.Partial}else if w.History!=nil{w.scanHistory(c,j,req,src.Summary.Commit,j.ScanID,&result)}}
  if err==nil&&kind=="container"&&result.ContainerAnalysis!=nil&&w.ImageScan!=nil&&j.SourceKind!="zip"{w.ImageScan(c,j,src.Summary.Commit,&result)}
  if err==nil&&kind=="sbom"&&w.PackageReview!=nil{if report,err:=w.PackageReview(c,j,src,result.Components);err==nil{if b,err:=json.Marshal(report);err==nil&&len(b)<=4<<20{result.PackageReview=b}}}
  var r *scannercontract.Result;taskCode:="SCANNER_FAILED"
  if err==nil{r=&result;taskCode="";if result.Status==scannercontract.Partial{taskCode="COVERAGE_INCOMPLETE"}}
  return parallelTaskResult{kind:kind,version:version,result:r,code:taskCode,durationMS:time.Since(started).Milliseconds()}
 },func(item parallelTaskResult)error{
  if err:=w.Store.recordTool(ctx,j,item.kind,item.version);err!=nil{return err}
  if item.kind=="sbom"{sbomAttempted=true}
  return w.Store.finishTaskWithMetadata(ctx,j,item.kind,item.result,item.code,w.Artifacts,item.durationMS)
 })
 if e!=nil{
  if ctx.Err()==nil{code="RESULT_PERSISTENCE_FAILED"}
  return
 }
 code=""
}

// History is separately time-bounded; incomplete coverage is reported, never clean.
func(w *Worker)scanHistory(ctx context.Context,j Job,req sourceprep.Request,commit,scan string,r *scannercontract.Result){
 c,cancel:=context.WithTimeout(ctx,3*time.Minute);defer cancel()
 req.Branch="";req.Commit=commit
 limit:=8
 if w.IncludeMergeParents{limit=scannercontract.MaxSecretSnapshots-1}
 var commits []string;var complete bool;var e error
 var snapshot func(context.Context,string)(*sourceprep.Workspace,error)
 var closePack func()error
 if w.IncludeMergeParents&&w.HistorySnapshots!=nil{
  commits,complete,snapshot,closePack,e=w.HistorySnapshots(c,j,req,limit)
 }
 if snapshot==nil{commits,complete,e=w.History(c,j,req,limit)}
 p:=r.SecretAnalysis;p.HistoryStatus="bounded"
 if w.IncludeMergeParents{p.HistoryStatus="ancestry-bounded"}
 if e!=nil{p.HistoryStatus="unavailable"}
 all:=e==nil
 for _,sha:=range commits{
  req.Commit=sha
  var a *scannercontract.Result
  if c.Err()==nil{
   var src *sourceprep.Workspace;var err error
   if snapshot!=nil{src,err=snapshot(c,sha)}else{src,err=w.Acquire(c,j,req)}
   if err==nil{
    if src.Summary.Commit==sha{if v,err:=w.Scanner.ScanContract(c,src,scannercontract.Secret,scan,w.Artifacts);err==nil{a=&v}}
    if src.Close()!=nil{a=nil}
  }}
  if !m4secret.Append(r,sha,a){all=false}
 }
 if closePack!=nil&&closePack()!=nil{all=false}
 if complete&&all&&c.Err()==nil{
  p.HistoryStatus="first-parent-complete"
  if w.IncludeMergeParents{p.HistoryStatus="ancestry-complete"}
 }else{
  if w.IncludeMergeParents&&(!all||c.Err()!=nil){p.HistoryStatus="ancestry-interrupted"}
  r.Status=scannercontract.Partial
 }
}
