package phase5

import (
 "context"
 "os"
 "path/filepath"
 "time"
 "gorm.io/gorm"
 "scanova/backend/internal/validation"
)
// Retention is opt-in. Preserve monitored scans, retry ancestors and all live jobs.
func(s *Store)RetentionOnce(ctx context.Context,days int,root string)error{
 if days<30||days>365||!filepath.IsAbs(root)||root=="/"{return ErrInvalid}
 canonical,e:=filepath.EvalSymlinks(root);if e!=nil||canonical!=filepath.Clean(root){return ErrInvalid}
 cutoff:=time.Now().UTC().AddDate(0,0,-days)
 var ids []string
 e=s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB)error{
 if e:=tx.Exec("SELECT pg_advisory_xact_lock(?)",queueLock).Error;e!=nil{return e}
 if e:=tx.Exec("SELECT pg_advisory_xact_lock(75801636)").Error;e!=nil{return e}
 if e:=tx.Raw("SELECT j.scan_id FROM phase5_jobs j JOIN scans s ON s.id=j.scan_id WHERE j.status IN ('completed','partial','failed','cancelled') AND s.status IN ('completed','partial','failed','cancelled') AND j.updated_at<? AND NOT EXISTS(SELECT 1 FROM phase5_monitors m WHERE m.scan_id=j.scan_id AND m.enabled) AND NOT EXISTS(SELECT 1 FROM phase5_jobs r WHERE r.retry_of=j.scan_id) ORDER BY j.updated_at LIMIT 20 FOR UPDATE OF j",cutoff).Scan(&ids).Error;e!=nil{return e}
 for _,id:=range ids{if !validation.UUID(id){return ErrInvalid};if e:=tx.Exec("DELETE FROM scans WHERE id=?",id).Error;e!=nil{return e}}
 // Bound completed outbox metadata even on monitored scans.
 return tx.Exec("DELETE FROM phase5_email_outbox WHERE state IN ('sent','failed','cancelled') AND created_at<?",cutoff).Error
 });if e!=nil{return e}
 for _,id:=range ids{if e=os.RemoveAll(filepath.Join(root,id));e!=nil{return e}}
 // Recover from a crash between DB deletion and filesystem removal. Only
 // UUID directories older than cutoff with no scan row can be removed.
 entries,e:=os.ReadDir(root);if e!=nil{return e};removed:=0
 for _,entry:=range entries{if removed>=20{break};if !entry.IsDir()||!validation.UUID(entry.Name()){continue};info,e:=entry.Info();if e!=nil{return e};if !info.ModTime().Before(cutoff){continue}
 var count int64;if e=s.DB.WithContext(ctx).Raw("SELECT count(*) FROM scans WHERE id=?",entry.Name()).Scan(&count).Error;e!=nil{return e};if count==0{if e=os.RemoveAll(filepath.Join(root,entry.Name()));e!=nil{return e};removed++}
 }
 return nil
}
