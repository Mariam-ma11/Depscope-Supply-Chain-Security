package orchestrator
import(
 "errors"
 "io"
 "os"
 "path/filepath"
 "gorm.io/gorm"
 "scanova/backend/internal/m3graph"
 m3sbomcheck "scanova/backend/internal/m3sbomcheck"
 "scanova/backend/internal/models"
 "scanova/backend/pkg/scannercontract"
)
// The artifact's existing digest must match again inside the same transaction.
// An over-limit normalized graph does not silently become a clean graph.
func persistIsolatedGraph(tx *gorm.DB,task models.ScanTask,r scannercontract.Result,root string)error{
 if r.SBOM==nil{return nil}
 var doc models.SBOMDocument
 if e:=tx.Where("scan_id=? AND relative_path=?",task.ScanID,r.SBOM.RelativePath).First(&doc).Error;e!=nil{return e}
 if doc.SHA256==nil{return errors.New("SBOM digest missing")}
 full:=filepath.Join(root,r.SBOM.RelativePath)
 if canonical,e:=filepath.EvalSymlinks(full);e!=nil||canonical!=full{return errors.New("invalid graph artifact path")}
 f,e:=os.Open(full);if e!=nil{return e};defer f.Close()
 stat,e:=f.Stat();if e!=nil||!stat.Mode().IsRegular(){return errors.New("invalid graph artifact")}
 raw,e:=io.ReadAll(io.LimitReader(f,m3sbomcheck.MaxBytes+1));if e!=nil{return e}
 g,e:=m3graph.Build(raw,*doc.SHA256);if e!=nil{return e}
 b,e:=m3graph.Marshal(g);if e!=nil{return e}
 return tx.Exec("INSERT INTO sbom_graph_reports (scan_id,source_sha256,payload) VALUES (?,?,CAST(? AS JSONB)) ON CONFLICT (scan_id) DO NOTHING",task.ScanID,*doc.SHA256,string(b)).Error
}
