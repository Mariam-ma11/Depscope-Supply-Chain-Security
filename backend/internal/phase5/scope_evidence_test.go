package phase5
import (
 "testing"
 "scanova/backend/internal/vulnerabilityprocessing"
 "scanova/backend/pkg/scannercontract"
)
func TestScopeEvidence(t *testing.T){
 if scopeEvidence(nil,nil,scannercontract.SecretReport{},scannercontract.ContainerReport{}).OSV!=nil{t.Fatal("absent OSV should stay absent")}
 d:=&vulnerabilityprocessing.IsolatedCoverage{PackageCoordinates:2,CheckedCoordinates:[]vulnerabilityprocessing.CheckedCoordinate{{Name:"fixture",Version:"1.0",Ecosystem:"npm"}}}
 rows:=[]SupplyComponent{{Name:"fixture",Ecosystem:"npm",Version:"1.0"},{Name:"fixture",Ecosystem:"npm",Version:"2.0"},{Name:"fixture",Ecosystem:"go",Version:"1.0"}}
 s:=scannercontract.SecretReport{Schema:scannercontract.SecretSchema,HistoryStatus:"ancestry-interrupted",Snapshots:[]scannercontract.SecretSnapshot{{Status:"scanned"},{Status:"failed"}}}
 c:=scannercontract.ContainerReport{Schema:scannercontract.ContainerSchema,SourceStatus:"scanned",ImageStatus:"not-provided"}
 v:=scopeEvidence(d,rows,s,c)
 if !v.OSV.Truncated||v.OSV.Matched!=1||v.OSV.Missing!=2||v.Scanned!=1||v.Failed!=1||v.Image!="not-provided"{t.Fatalf("incorrect evidence: %+v",v)}
}
