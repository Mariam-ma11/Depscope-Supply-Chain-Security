package orchestrator

import (
 "errors"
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
 return persistIsolatedGraph(tx,task,r,artifacts)
}
func FinalizeIsolatedRisk(tx *gorm.DB,id string)error{return m1risk.Upsert(tx,id)}
