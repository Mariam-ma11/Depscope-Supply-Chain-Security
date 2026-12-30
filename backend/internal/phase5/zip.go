package phase5

import (
 "context"
 "crypto/sha256"
 "fmt"
 "errors"
 "io"
 "net/http"
 "strings"

 "github.com/gin-gonic/gin"
 "gorm.io/gorm"
 "gorm.io/gorm/logger"
 "scanova/backend/internal/api"
 "scanova/backend/internal/models"
 "scanova/backend/internal/sourceprep"
 "scanova/backend/internal/validation"
)

type ZIPSubmission struct {
 Submission
 Project models.Project `json:"project"`
}
var uploadSlots=make(chan struct{},2)
func(s *Store)uploadZIP(c *gin.Context){
 if c.Query("authorized")!="yes"||!validation.UUID(c.Query("request_id"))||strings.ToLower(strings.TrimSpace(c.GetHeader("Content-Type")))!="application/zip"{respond(c,ErrInvalid);return}
 if c.Request.ContentLength>sourceprep.MaxUpload{api.Failure(c,413,"ZIP_TOO_LARGE","ZIP exceeds 8 MiB");return}
 select{case uploadSlots<-struct{}{}:defer func(){<-uploadSlots}();default:respond(c,ErrCapacity);return}
 c.Request.Body=http.MaxBytesReader(c.Writer,c.Request.Body,sourceprep.MaxUpload)
 raw,e:=io.ReadAll(c.Request.Body)
 if e!=nil{var tooLarge *http.MaxBytesError;if errors.As(e,&tooLarge){api.Failure(c,413,"ZIP_TOO_LARGE","ZIP exceeds 8 MiB");return};respond(c,ErrInvalid);return}
 out,e:=s.SubmitZIP(c.Request.Context(),identity(c).UserID,c.Query("request_id"),raw)
 if e!=nil{var invalid *sourceprep.UploadError;if errors.As(e,&invalid){status:=400;if invalid.Code=="ZIP_TOO_LARGE"||invalid.Code=="ZIP_EXPANDED_LIMIT"||invalid.Code=="ZIP_FILE_LIMIT"||invalid.Code=="ZIP_ENTRY_LIMIT"{status=413};api.Failure(c,status,invalid.Code,invalid.Message);return};respond(c,e);return};c.JSON(202,out)
}
func(s *Store)SubmitZIP(ctx context.Context,owner,request string,raw []byte)(ZIPSubmission,error){
 var out ZIPSubmission
 if !validation.UUID(owner)||!validation.UUID(request){return out,ErrInvalid}
 if err:=sourceprep.ValidateUploadContext(ctx,raw);err!=nil{return out,fmt.Errorf("%w: %w",ErrInvalid,err)}
 if len(s.zipKey)!=32{return out,ErrZIPKey};digest:=fmt.Sprintf("%x",sha256.Sum256(raw));repo:="zip://sha256/"+digest
 e:=s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB)error{
  if e:=tx.Exec("SELECT pg_advisory_xact_lock(?)",queueLock).Error;e!=nil{return e}
  var old Job
  q:=tx.Raw("SELECT * FROM phase5_jobs WHERE owner_id=? AND request_id=?",owner,request).Scan(&old)
  if q.Error!=nil{return q.Error}
  if q.RowsAffected==1{
   if old.SourceKind!="zip"||old.ArchiveSHA256==nil||*old.ArchiveSHA256!=digest{return ErrConflict}
   if e:=tx.Where("id=?",old.ScanID).First(&out.Scan).Error;e!=nil{return e}
   if e:=tx.Where("id=? AND owner_id=?",out.Scan.ProjectID,owner).First(&out.Project).Error;e!=nil{return e}
   out.Job=old;out.Reused=true;return nil
  }
  var global,owned int64
  if e:=tx.Raw("SELECT count(*) FROM phase5_jobs WHERE status IN ('queued','running')").Scan(&global).Error;e!=nil{return e}
  if e:=tx.Raw("SELECT count(*) FROM phase5_jobs WHERE owner_id=? AND status IN ('queued','running')",owner).Scan(&owned).Error;e!=nil{return e}
  if global>=32||owned>=3{return ErrCapacity}
  q=tx.Where("owner_id=? AND repository_url=? AND default_branch=? AND NOT legacy_duplicate",owner,repo,"zip").First(&out.Project)
  if errors.Is(q.Error,gorm.ErrRecordNotFound){
   out.Project=models.Project{OwnerID:owner,Name:"ZIP project "+digest[:12],RepositoryURL:repo,DefaultBranch:"zip"}
   if e:=tx.Create(&out.Project).Error;e!=nil{return e}
  }else if q.Error!=nil{return q.Error}
  out.Scan=models.Scan{ProjectID:out.Project.ID,Status:"pending",ExecutionMode:"isolated"}
  if e:=tx.Create(&out.Scan).Error;e!=nil{return e}
  for _,kind:=range kinds{if e:=tx.Create(&models.ScanTask{ScanID:out.Scan.ID,ScannerType:kind,Status:"pending"}).Error;e!=nil{return e}}
  out.Job=Job{ScanID:out.Scan.ID,OwnerID:owner,RequestID:request,RepositoryURL:repo,Branch:"zip",Status:"queued",SourceKind:"zip",ArchiveSHA256:&digest}
  if e:=tx.Table("phase5_jobs").Create(&out.Job).Error;e!=nil{return e}
  sealed,e:=sealZIP(s.zipKey,out.Scan.ID,owner,digest,raw);if e!=nil{return e};return tx.Session(&gorm.Session{Logger:logger.Default.LogMode(logger.Silent)}).Exec("INSERT INTO phase5_zip_inputs (scan_id,ciphertext) VALUES (?,?)",out.Scan.ID,sealed).Error
 });return out,e
}
func(s *Store)ReadZIP(ctx context.Context,j Job)([]byte,error){
 var row struct{Ciphertext []byte};var raw []byte
 e:=s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB)error{
  cur,e:=leased(tx,j);if e!=nil{return e}
  if cur.CancelRequestedAt!=nil{return ErrCancelled}
  if cur.SourceKind!="zip"||cur.ArchiveSHA256==nil||cur.ArchiveVerified{return ErrConflict}
  q:=tx.Raw("SELECT ciphertext FROM phase5_zip_inputs WHERE scan_id=?",j.ScanID).Scan(&row)
  if q.Error!=nil{return q.Error}
  if q.RowsAffected!=1{return ErrConflict};raw,e=openZIP(s.zipKey,j.ScanID,cur.OwnerID,*cur.ArchiveSHA256,row.Ciphertext);if e!=nil{return e};if len(raw)==0||len(raw)>sourceprep.MaxUpload||fmt.Sprintf("%x",sha256.Sum256(raw))!=*cur.ArchiveSHA256{return ErrConflict}
  return nil
 });if e!=nil{return nil,e};return raw,nil
}
func(s *Store)VerifyZIP(ctx context.Context,j Job,digest string)error{
 return s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB)error{
  cur,e:=leased(tx,j);if e!=nil{return e}
  if cur.CancelRequestedAt!=nil{return ErrCancelled}
  if cur.SourceKind!="zip"||cur.ArchiveSHA256==nil||*cur.ArchiveSHA256!=digest||cur.ArchiveVerified{return ErrConflict}
  q:=tx.Exec("DELETE FROM phase5_zip_inputs WHERE scan_id=?",j.ScanID)
  if q.Error!=nil{return q.Error};if q.RowsAffected!=1{return ErrConflict}
  return tx.Exec("UPDATE phase5_jobs SET archive_verified=true,updated_at=now() WHERE scan_id=?",j.ScanID).Error
 })
}
