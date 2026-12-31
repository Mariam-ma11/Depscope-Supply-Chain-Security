package scanners

import(
 "errors"
 "context"
 "encoding/json"
 "scanova/backend/internal/vulnerabilityprocessing"
 "scanova/backend/internal/m3sbomcheck"
 "scanova/backend/pkg/scannercontract"
)

// NormalizeIsolated uses the original parsers; stdout is never sent to clients.
// Container source inspection is not an image assessment, and offline advisory
// coverage is not comprehensive; explicitly mark those tasks partial.
func NormalizeIsolated(kind scannercontract.ScannerType,scanID,workspace,artifacts string,raw []byte)(scannercontract.Result,error){
 r:=scannercontract.Result{ContractVersion:scannercontract.ContractVersion,ScanID:scanID,ScannerType:kind,Status:scannercontract.Completed,Findings:[]scannercontract.Finding{},Errors:[]scannercontract.ScanError{}}
 if len(raw)>maxReportBytes{return r,errors.New("oversized scanner report")}
 var e error
 switch kind{
 case scannercontract.SBOM:
  raw,e=addWorkspaceGoModDependencyGraph(raw,workspace)
  if e==nil{_,_,e=sbomcheck.Inspect(raw,"")}
  if e==nil{r.Components,r.SBOM,e=parseAndSaveSBOM(raw,artifacts,scanID)}
 case scannercontract.Secret:
  r.Findings,e=parseGitleaksWorkspace(raw,"/source")
  // Repository-controlled filenames can themselves contain credentials.
  // Preserve rule and line but withhold arbitrary paths on the isolated service.
  for i:=range r.Findings{r.Findings[i].FilePath="[REDACTED]"}
 case scannercontract.Dependency:
  return NormalizeIsolatedDependency(context.Background(),scanID,workspace,raw,nil)

 case scannercontract.Container:
  r.Findings,e=parseTrivy(raw);r.Status=scannercontract.Partial
  r.Errors=append(r.Errors,scannercontract.ScanError{Code:"SOURCE_CONFIG_ONLY",Message:"Dockerfile and infrastructure configuration only; image not assessed"})
 default:return r,errors.New("unsupported scanner")
 }
 if e!=nil{return scannercontract.Result{},errors.New("scanner report normalization failed")}
 if r.Validate()!=nil{return scannercontract.Result{},errors.New("invalid normalized report")}
 return r,nil
}

func NormalizeIsolatedDependency(ctx context.Context,scanID,workspace string,raw []byte,provider vulnerabilityprocessing.Provider)(scannercontract.Result,error){
 report,findings,e:=vulnerabilityprocessing.ParseIsolated(ctx,raw,provider)
 if e!=nil{return scannercontract.Result{},e}
 vulnerabilityprocessing.EnrichIsolatedInventory(&report,workspace)
 data,e:=json.Marshal(report);if e!=nil||len(data)>4<<20{return scannercontract.Result{},errors.New("dependency analysis exceeds limit")}
 code,msg:="OFFLINE_ADVISORY_COVERAGE","Offline advisory snapshot; incomplete dependency resolution"
 if report.MetadataMode=="hybrid-offline-online"{code="HYBRID_DEPENDENCY_COVERAGE";msg="Offline and online exact-version evidence; unresolved dependency resolution or advisory limits remain"}
 r:=scannercontract.Result{ContractVersion:scannercontract.ContractVersion,ScanID:scanID,ScannerType:scannercontract.Dependency,Status:scannercontract.Partial,Findings:findings,DependencyAnalysis:data,Errors:[]scannercontract.ScanError{{Code:code,Message:msg}}}
 return r,r.Validate()
}
