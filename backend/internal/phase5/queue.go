package phase5

import(
 "context"
 "errors"
 "fmt"
 "strings"
 "time"

 "gorm.io/gorm"
 "scanova/backend/internal/models"
 "scanova/backend/internal/orchestrator"
 "scanova/backend/internal/sourceprep"
 "scanova/backend/internal/validation"
 "scanova/backend/pkg/scannercontract"
)

const leaseSeconds=45
const queueLock=75801634
var kinds=[]string{"sbom","secret","dependency","container"}
type Job struct{
 ScanID string `json:"scan_id"`
 OwnerID string `json:"-"`
 RequestID string `json:"request_id"`
 RepositoryURL string `json:"repository_url"`
 Branch string `json:"branch"`
 SourceKind string `json:"source_kind" gorm:"default:github"`
 ArchiveSHA256 *string `json:"archive_sha256,omitempty"`
 ArchiveVerified bool `json:"archive_verified"`
 RequestedCommit *string `json:"requested_commit,omitempty"`
 ResolvedCommit *string `json:"resolved_commit,omitempty"`
 Status string `json:"status"`
 LeaseID *string `json:"-"`
 LeaseUntil *time.Time `json:"-"`
 CancelRequestedAt *time.Time `json:"cancel_requested_at,omitempty"`
 RetryOf *string `json:"retry_of,omitempty"`
 ErrorCode *string `json:"error_code,omitempty"`
 CreatedAt time.Time `json:"created_at"`
 UpdatedAt time.Time `json:"updated_at"`
}
type Submission struct{ Job Job `json:"job"`; Scan models.Scan `json:"scan"`; Reused bool `json:"reused"` }
func dbJob(tx *gorm.DB,owner,id string,lock bool)(Job,error){
 var j Job;sql:="SELECT j.* FROM phase5_jobs j JOIN scans s ON s.id=j.scan_id JOIN projects p ON p.id=s.project_id WHERE j.scan_id=? AND j.owner_id=? AND p.owner_id=?"
 if lock{sql+=" FOR UPDATE OF j"}
 q:=tx.Raw(sql,id,owner,owner).Scan(&j);if q.Error!=nil{return j,q.Error};if q.RowsAffected!=1{return j,ErrNotFound};return j,nil
}
func(s *Store)Get(ctx context.Context,owner,id string)(Job,error){
 if !validation.UUID(owner)||!validation.UUID(id){return Job{},ErrInvalid}
 return dbJob(s.DB.WithContext(ctx),owner,id,false)
}
type Selection struct { Branch, Commit, ExpectedRepository, ExpectedBranch string }
func(s *Store)Submit(ctx context.Context,owner,project,request string,retry *string)(Submission,error){
 return s.submit(ctx,owner,project,request,retry,Selection{})
}
func(s *Store)SubmitSelected(ctx context.Context,owner,project,request string,selection Selection)(Submission,error){
 return s.submit(ctx,owner,project,request,nil,selection)
}
func(s *Store)submit(ctx context.Context,owner,project,request string,retry *string,selection Selection)(Submission,error){
 if !validation.UUID(owner)||!validation.UUID(project)||!validation.UUID(request)||(retry!=nil&&!validation.UUID(*retry)){return Submission{},ErrInvalid}
 if selection.Commit!=strings.ToLower(selection.Commit)||selection.Commit==strings.Repeat("0",40){return Submission{},ErrInvalid}
 var out Submission
 e:=s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB)error{
  // A short transaction lock makes per-owner and global admission limits exact.
  if e:=tx.Exec("SELECT pg_advisory_xact_lock(?)",queueLock).Error;e!=nil{return e}
  var p models.Project
  q:=tx.Where("id=? AND owner_id=?",project,owner).First(&p)
  if errors.Is(q.Error,gorm.ErrRecordNotFound){return ErrNotFound};if q.Error!=nil{return q.Error}
  if selection.ExpectedRepository!=""&&(p.RepositoryURL!=selection.ExpectedRepository||p.DefaultBranch!=selection.ExpectedBranch){return ErrConflict}
  var old Job
  q=tx.Raw("SELECT * FROM phase5_jobs WHERE owner_id=? AND request_id=?",owner,request).Scan(&old)
  if q.Error!=nil{return q.Error}
  if q.RowsAffected==1{
   if old.SourceKind!="github"{return ErrConflict}
   if e:=tx.Where("id=? AND project_id=?",old.ScanID,project).First(&out.Scan).Error;e!=nil{return ErrConflict}
   if (retry==nil)!=(old.RetryOf==nil)||(retry!=nil&&*retry!=*old.RetryOf){return ErrConflict}
   if selection.Commit!=""&&(old.RequestedCommit==nil||*old.RequestedCommit!=selection.Commit){return ErrConflict}
   if selection.Commit==""&&retry==nil&&old.RequestedCommit!=nil{return ErrConflict}
   if selection.Branch!=""&&old.Branch!=selection.Branch{return ErrConflict}
   if selection.ExpectedRepository!=""&&old.RepositoryURL!=selection.ExpectedRepository{return ErrConflict}
   out.Job=old;out.Reused=true;return nil
  }
  repo,branch,commit:=p.RepositoryURL,p.DefaultBranch,selection.Commit
  if selection.Branch!=""{branch=selection.Branch}
  if retry!=nil{
   prev,e:=dbJob(tx,owner,*retry,false);if e!=nil{return e}
   var oldScan models.Scan;if e=tx.Where("id=? AND project_id=?",prev.ScanID,project).First(&oldScan).Error;e!=nil{return ErrNotFound}
   if prev.SourceKind=="zip"{return ErrConflict}
   if prev.Status!="failed"&&prev.Status!="partial"&&prev.Status!="cancelled"{return ErrConflict}
   repo,branch=prev.RepositoryURL,prev.Branch
   if prev.ResolvedCommit!=nil{commit=*prev.ResolvedCommit}else if prev.RequestedCommit!=nil{commit=*prev.RequestedCommit}
  }
  if sourceprep.Validate(sourceprep.Request{Repository:repo,Branch:branch,Authorized:true})!=nil{return ErrInvalid}
  r:=sourceprep.Request{Repository:repo,Branch:branch,Authorized:true};if commit!=""{r.Branch="";r.Commit=commit}
  if sourceprep.Validate(r)!=nil{return ErrInvalid}
  var global,owned int64
  if e:=tx.Raw("SELECT count(*) FROM phase5_jobs WHERE status IN ('queued','running')").Scan(&global).Error;e!=nil{return e}
  if e:=tx.Raw("SELECT count(*) FROM phase5_jobs WHERE owner_id=? AND status IN ('queued','running')",owner).Scan(&owned).Error;e!=nil{return e}
  if global>=32||owned>=3{return ErrCapacity}
  var pin *string;if commit!=""{pin=&commit}
  out.Scan=models.Scan{ProjectID:project,Status:"pending",ExecutionMode:"isolated",CommitSHA:pin}
  if e:=tx.Create(&out.Scan).Error;e!=nil{return e}
  for _,kind:=range kinds{if e:=tx.Create(&models.ScanTask{ScanID:out.Scan.ID,ScannerType:kind,Status:"pending"}).Error;e!=nil{return e}}
  out.Job=Job{ScanID:out.Scan.ID,OwnerID:owner,RequestID:request,RepositoryURL:repo,Branch:branch,RequestedCommit:pin,Status:"queued",SourceKind:"github",RetryOf:retry}
  if e:=tx.Table("phase5_jobs").Create(&out.Job).Error;e!=nil{return e}
  return nil
 })
 return out,e
}
func terminal(status string)bool{return status=="completed"||status=="partial"||status=="failed"||status=="cancelled"}
// finishJob always runs with the job row locked; the scan and tasks share the transaction.
func finishJob(tx *gorm.DB,j Job,code string,cancelled bool)error{
 now:=time.Now().UTC()
 if j.SourceKind=="zip"{if e:=tx.Exec("DELETE FROM phase5_zip_inputs WHERE scan_id=?",j.ScanID).Error;e!=nil{return e}}
 taskStatus:="failed";if cancelled{taskStatus="cancelled"}
 if e:=tx.Exec("UPDATE scan_tasks SET execution_status=CASE WHEN status='pending' THEN 'not_run' ELSE 'failed' END,status_reason=CASE WHEN status='pending' THEN 'Scanner was not started' ELSE 'Scanner interrupted before results were saved' END,status=?,error_code=?,error_message='Scanner did not complete',finished_at=?,updated_at=? WHERE scan_id=? AND status IN ('pending','running')",taskStatus,code,now,now,j.ScanID).Error;e!=nil{return e}
 var tasks []models.ScanTask
 if e:=tx.Where("scan_id=?",j.ScanID).Find(&tasks).Error;e!=nil{return e}
 done,partial:=0,0;for _,t:=range tasks{if t.Status=="completed"{done++};if t.Status=="partial"{partial++}}
 status:="failed";if done==len(kinds){status="completed"}else if done+partial>0{status="partial"};if cancelled{status="cancelled"}
 var errCode *string;if code!=""{errCode=&code}
 if e:=tx.Exec("UPDATE phase5_jobs SET status=?,lease_id=NULL,lease_until=NULL,error_code=?,updated_at=? WHERE scan_id=?",status,errCode,now,j.ScanID).Error;e!=nil{return e}
 if e:=tx.Exec("UPDATE scans SET status=?,completed_at=?,updated_at=? WHERE id=? AND execution_mode='isolated'",status,now,now,j.ScanID).Error;e!=nil{return e}
 if cancelled{return nil}
 return orchestrator.FinalizeIsolatedRisk(tx,j.ScanID)
}
func(s *Store)Cancel(ctx context.Context,owner,id string)(Job,error){
 if !validation.UUID(owner)||!validation.UUID(id){return Job{},ErrInvalid}
 var j Job;e:=s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB)error{
  var e error;j,e=dbJob(tx,owner,id,true);if e!=nil{return e}
  if terminal(j.Status){if j.Status=="cancelled"{return nil};return ErrConflict}
  if e=tx.Exec("UPDATE phase5_jobs SET cancel_requested_at=COALESCE(cancel_requested_at,now()),updated_at=now() WHERE scan_id=?",id).Error;e!=nil{return e}
  if j.Status=="queued"{if e=finishJob(tx,j,"CANCELLED",true);e!=nil{return e}}
  j,e=dbJob(tx,owner,id,false);return e
 });return j,e
}
// Reap expired leases instead of retrying a possibly still-running sandbox.
// A retry creates a new scan ID; stale workers cannot commit old results.
func(s *Store)Reap(ctx context.Context)error{
 return s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB)error{
  var jobs []Job
  if e:=tx.Raw("SELECT * FROM phase5_jobs WHERE (status='running' AND lease_until<=now()) OR (source_kind='zip' AND status='queued' AND created_at<now()-interval '1 hour') ORDER BY created_at LIMIT 32 FOR UPDATE SKIP LOCKED").Scan(&jobs).Error;e!=nil{return e}
  for _,j:=range jobs{code:="WORKER_INTERRUPTED";if j.Status=="queued"{code="ZIP_EXPIRED"};if e:=finishJob(tx,j,code,j.CancelRequestedAt!=nil);e!=nil{return e}}
  return nil
 })
}
func(s *Store)Claim(ctx context.Context)(Job,error){
 var j Job
 e:=s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB)error{
  q:=tx.Raw("SELECT * FROM phase5_jobs WHERE status='queued' ORDER BY created_at,scan_id LIMIT 1 FOR UPDATE SKIP LOCKED").Scan(&j)
  if q.Error!=nil{return q.Error};if q.RowsAffected==0{return ErrNotFound}
  if e:=tx.Exec("UPDATE phase5_jobs SET status='running',lease_id=gen_random_uuid(),lease_until=now()+(? * interval '1 second'),updated_at=now() WHERE scan_id=?",leaseSeconds,j.ScanID).Error;e!=nil{return e}
  if e:=tx.Exec("UPDATE scans SET status='running',started_at=now(),updated_at=now() WHERE id=? AND execution_mode='isolated'",j.ScanID).Error;e!=nil{return e}
  return tx.Raw("SELECT * FROM phase5_jobs WHERE scan_id=?",j.ScanID).Scan(&j).Error
 });return j,e
}
func leased(tx *gorm.DB,j Job)(Job,error){
 if j.LeaseID==nil{return Job{},ErrLease}
 var cur Job
 q:=tx.Raw("SELECT * FROM phase5_jobs WHERE scan_id=? AND status='running' AND lease_id=? AND lease_until>now() FOR UPDATE",j.ScanID,*j.LeaseID).Scan(&cur)
 if q.Error!=nil{return cur,q.Error};if q.RowsAffected!=1{return cur,ErrLease};return cur,nil
}
func(s *Store)Pulse(ctx context.Context,j Job)error{
 return s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB)error{
  cur,e:=leased(tx,j);if e!=nil{return e};if cur.CancelRequestedAt!=nil{return ErrCancelled}
  return tx.Exec("UPDATE phase5_jobs SET lease_until=now()+(? * interval '1 second'),updated_at=now() WHERE scan_id=?",leaseSeconds,j.ScanID).Error
 })
}
func(s *Store)Pin(ctx context.Context,j Job,commit string)error{
 if len(commit)!=40||sourceprep.Validate(sourceprep.Request{Repository:j.RepositoryURL,Commit:commit,Authorized:true})!=nil{return ErrInvalid}
 return s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB)error{
  cur,e:=leased(tx,j);if e!=nil{return e};if cur.CancelRequestedAt!=nil{return ErrCancelled}
  if cur.ResolvedCommit!=nil&&*cur.ResolvedCommit!=commit{return ErrConflict}
  if cur.RequestedCommit!=nil&&*cur.RequestedCommit!=commit{return ErrConflict}
  if e=tx.Exec("UPDATE phase5_jobs SET resolved_commit=?,updated_at=now() WHERE scan_id=?",commit,j.ScanID).Error;e!=nil{return e}
  return tx.Exec("UPDATE scans SET commit_sha=?,updated_at=now() WHERE id=?",commit,j.ScanID).Error
 })
}
func(s *Store)BeginTask(ctx context.Context,j Job,kind string)error{
 return s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB)error{
  cur,e:=leased(tx,j);if e!=nil{return e};if cur.CancelRequestedAt!=nil{return ErrCancelled};if (cur.SourceKind=="zip"&&!cur.ArchiveVerified)||(cur.SourceKind!="zip"&&cur.ResolvedCommit==nil){return ErrConflict}
  q:=tx.Exec("UPDATE scan_tasks SET status='running',attempt=attempt+1,started_at=now(),updated_at=now() WHERE scan_id=? AND scanner_type=? AND status='pending'",j.ScanID,kind)
  if q.Error!=nil{return q.Error};if q.RowsAffected!=1{return ErrConflict};return nil
 })
}
func(s *Store)FinishTask(ctx context.Context,j Job,kind string,r *scannercontract.Result,code,artifacts string)error{return s.finishTaskWithMetadata(ctx,j,kind,r,code,artifacts,-1)}
func(s *Store)finishTaskWithMetadata(ctx context.Context,j Job,kind string,r *scannercontract.Result,code,artifacts string,elapsed int64)error{
 return s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB)error{
  cur,e:=leased(tx,j);if e!=nil{return e};if cur.CancelRequestedAt!=nil{return ErrCancelled}
  var task models.ScanTask
  if e=tx.Where("scan_id=? AND scanner_type=? AND status='running'",j.ScanID,kind).First(&task).Error;e!=nil{return e}
  status:="failed"
  if r!=nil{
   if r.ScanID!=j.ScanID||string(r.ScannerType)!=kind||r.Validate()!=nil||(r.Status!=scannercontract.Completed&&r.Status!=scannercontract.Partial){return ErrInvalid}
   if e=orchestrator.PersistIsolated(tx,task,*r,artifacts);e!=nil{return e}
   status=string(r.Status)
  }
  if len(code)>80||strings.ContainsAny(code," \r\n"){return fmt.Errorf("invalid task code")}
  var errorCode *string;var msg *string
  if code!=""{errorCode=&code;m:="Scanner coverage incomplete; review scan task status";msg=&m}
  execution,reason:="failed","Scanner failed before valid results"
  if status=="completed"{execution="finished";reason="Scanner completed within declared coverage"}else if status=="partial"{execution="partial";reason="Some evidence or coverage is incomplete"}
  if r!=nil&&r.ContainerAnalysis!=nil&&r.ContainerAnalysis.ImageStatus=="not-provided"{reason="Static checks ran; image CVEs not scanned: no approved image archive"}
  var duration *int64;if elapsed>=0{duration=&elapsed}
  return tx.Exec("UPDATE scan_tasks SET status=?,error_code=?,error_message=?,execution_status=?,status_reason=?,duration_ms=?,finished_at=now(),updated_at=now() WHERE id=?",status,errorCode,msg,execution,reason,duration,task.ID).Error
 })
}
func(s *Store)Finish(ctx context.Context,j Job,code string)error{
 return s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB)error{
  cur,e:=leased(tx,j);if e!=nil{return e}
  if code==""{var n int64;if e=tx.Raw("SELECT count(*) FROM scan_tasks WHERE scan_id=? AND status IN ('running','pending')",j.ScanID).Scan(&n).Error;e!=nil{return e};if n>0&&cur.CancelRequestedAt==nil{return ErrConflict}}
  return finishJob(tx,cur,code,cur.CancelRequestedAt!=nil)
 })
}
