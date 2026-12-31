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
 Scanner Scanner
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
 for{
  if ctx.Err()!=nil{return nil}
  if e:=w.Health(ctx);e!=nil{return e}
  if e:=w.Store.Reap(ctx);e!=nil{return e}
  if w.Refresh!=nil{if e:=w.Refresh(ctx);e!=nil{w.Logger.Warn("advisory_refresh_unavailable")}}
  j,e:=w.Store.Claim(ctx)
  if e==nil{w.execute(ctx,j);continue}
  if !errors.Is(e,ErrNotFound){return e}
  timer:=time.NewTimer(time.Second);select{case <-ctx.Done():timer.Stop();return nil;case <-timer.C:}
 }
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
 for _,kind:=range kinds{
  if ctx.Err()!=nil{return}
  if e=w.Store.BeginTask(ctx,j,kind);e!=nil{return}
  var version string
  if probe,ok:=w.Scanner.(interface{ToolVersion(context.Context,string)string});ok{version=probe.ToolVersion(ctx,kind)}
  if e=w.Store.recordTool(ctx,j,kind,version);e!=nil{return}
  started:=time.Now()
  result,e:=w.Scanner.ScanContract(ctx,src,scannercontract.ScannerType(kind),j.ScanID,w.Artifacts)
  if e==nil&&kind=="secret"&&result.SecretAnalysis!=nil{if j.SourceKind=="zip"{result.SecretAnalysis.HistoryStatus="unavailable";result.Status=scannercontract.Partial}else if w.History!=nil{w.scanHistory(ctx,j,req,src.Summary.Commit,j.ScanID,&result)}}
  if e==nil&&kind=="container"&&result.ContainerAnalysis!=nil&&w.ImageScan!=nil&&j.SourceKind!="zip"{w.ImageScan(ctx,j,src.Summary.Commit,&result)}
  if e==nil&&kind=="sbom"&&w.PackageReview!=nil{if report,err:=w.PackageReview(ctx,j,src,result.Components);err==nil{if b,err:=json.Marshal(report);err==nil&&len(b)<=4<<20{result.PackageReview=b}}}
  if ctx.Err()!=nil{if kind=="sbom"{_ = os.Remove(filepath.Join(w.Artifacts,j.ScanID,"bom.cdx.json"))};return}
  var r *scannercontract.Result;taskCode:="SCANNER_FAILED"
  if e==nil{r=&result;taskCode="";if result.Status==scannercontract.Partial{taskCode="COVERAGE_INCOMPLETE"}}
  if e=w.Store.finishTaskWithMetadata(ctx,j,kind,r,taskCode,w.Artifacts,time.Since(started).Milliseconds());e!=nil{
   // A database commit may be ambiguous after a network interruption.
   // Do not delete an artifact that might already be referenced by committed rows.
   code="RESULT_PERSISTENCE_FAILED";return
  }
 }
 code=""
}

// History is separately time-bounded; incomplete coverage is reported, never clean.
func(w *Worker)scanHistory(ctx context.Context,j Job,req sourceprep.Request,commit,scan string,r *scannercontract.Result){
 c,cancel:=context.WithTimeout(ctx,3*time.Minute);defer cancel()
 req.Branch="";req.Commit=commit
 limit:=8
 if w.IncludeMergeParents{limit=scannercontract.MaxSecretSnapshots-1}
 commits,complete,e:=w.History(c,j,req,limit);p:=r.SecretAnalysis;p.HistoryStatus="bounded"
 if w.IncludeMergeParents{p.HistoryStatus="ancestry-bounded"}
 if e!=nil{p.HistoryStatus="unavailable"}
 all:=e==nil
 for _,sha:=range commits{
  req.Commit=sha
  var a *scannercontract.Result
  if c.Err()==nil{if src,err:=w.Acquire(c,j,req);err==nil{
    if src.Summary.Commit==sha{if v,err:=w.Scanner.ScanContract(c,src,scannercontract.Secret,scan,w.Artifacts);err==nil{a=&v}}
    if src.Close()!=nil{a=nil}
  }}
  if !m4secret.Append(r,sha,a){all=false}
 }
 if complete&&all&&c.Err()==nil{
  p.HistoryStatus="first-parent-complete"
  if w.IncludeMergeParents{p.HistoryStatus="ancestry-complete"}
 }else{
  if w.IncludeMergeParents&&(!all||c.Err()!=nil){p.HistoryStatus="ancestry-interrupted"}
  r.Status=scannercontract.Partial
 }
}
