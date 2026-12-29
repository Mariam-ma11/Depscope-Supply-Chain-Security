package orchestrator

import (
 "errors"
 "encoding/json"
 "scanova/backend/internal/m6phase5"
 "gorm.io/gorm"
 "scanova/backend/internal/m1risk"
 "scanova/backend/internal/models"
 "scanova/backend/pkg/scannercontract"
)

// PersistIsolated reuses the original result writer within the lease-fenced job
// transaction. Only validated results from the isolated worker reach this path.
func PersistIsolated(tx *gorm.DB,task models.ScanTask,r scannercontract.Result,artifacts string)error{
 if task.Status!="running"||r.ScanID!=task.ScanID||string(r.ScannerType)!=task.ScannerType||r.Validate()!=nil{return errors.New("invalid isolated result")}
 var mode string
 if e:=tx.Raw("SELECT execution_mode FROM scans WHERE id=?",task.ScanID).Scan(&mode).Error;e!=nil{return e}
 if mode!="isolated"{return errors.New("isolated scan required")}
 if e:=(&PostgresStore{artifactsDir:artifacts}).saveResult(tx,task,r);e!=nil{return e}
 if r.SecretAnalysis!=nil{b,e:=json.Marshal(r.SecretAnalysis);if e!=nil||len(b)>4<<20{return errors.New("secret report limit")};if e=tx.Exec("INSERT INTO secret_analysis_reports (scan_id,payload) VALUES (?,CAST(? AS JSONB)) ON CONFLICT (scan_id) DO NOTHING",task.ScanID,string(b)).Error;e!=nil{return e}}
 if r.ContainerAnalysis!=nil{b,e:=json.Marshal(r.ContainerAnalysis);if e!=nil||len(b)>4<<20{return errors.New("container report limit")};if e=tx.Exec("INSERT INTO container_analysis_reports (scan_id,payload) VALUES (?,CAST(? AS JSONB)) ON CONFLICT (scan_id) DO NOTHING",task.ScanID,string(b)).Error;e!=nil{return e}}
 if len(r.PackageReview)>0{var report m6phase5.Report;if json.Unmarshal(r.PackageReview,&report)!=nil||report.Validate()!=nil{return errors.New("invalid package review")}
 if e:=tx.Exec("INSERT INTO malicious_package_reports (scan_id,payload) VALUES (?,CAST(? AS JSONB)) ON CONFLICT (scan_id) DO NOTHING",task.ScanID,string(r.PackageReview)).Error;e!=nil{return e}}
 return persistIsolatedGraph(tx,task,r,artifacts)
}
func FinalizeIsolatedRisk(tx *gorm.DB,id string)error{return m1risk.Upsert(tx,id)}
