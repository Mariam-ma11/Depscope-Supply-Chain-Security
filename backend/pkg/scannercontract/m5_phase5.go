package scannercontract
import("errors";"regexp")
const ContainerSchema="m5.5-v1"
var containerDigest=regexp.MustCompile("^[a-f0-9]{64}$")
var containerToken=regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._+:/~@,-]{0,199}$")
type ContainerObservation struct{
 ID string `json:"id"`
 Scope string `json:"scope"`
 Kind string `json:"kind"`
 Rule string `json:"rule"`
 Severity Severity `json:"severity"`
 Package string `json:"package,omitempty"`
 Installed string `json:"installed,omitempty"`
 Fixed string `json:"fixed,omitempty"`
 Line int `json:"line"`
 CVSSScore *float64 `json:"cvss_score,omitempty"`
}
type ContainerReport struct{
 Schema string `json:"schema"`
 SourceStatus string `json:"source_status"`
 ImageStatus string `json:"image_status"`
 ArchiveSHA256 string `json:"archive_sha256,omitempty"`
 Dropped int `json:"dropped"`
 Findings []ContainerObservation `json:"findings"`
}
func validateM5(r Result)error{
 p:=r.ContainerAnalysis;if p==nil{return nil};bad:=errors.New("invalid container report")
 if r.ScannerType!=Container||r.Status!=Partial||p.Schema!=ContainerSchema||p.SourceStatus!="scanned"||!validSet(p.ImageStatus,"not-provided","scanned","failed")||p.Dropped<0||len(p.Findings)>10000||len(p.Findings)!=len(r.Findings){return bad}
 if (p.ImageStatus=="scanned"&&!containerDigest.MatchString(p.ArchiveSHA256))||(p.ImageStatus!="scanned"&&p.ArchiveSHA256!=""){return bad}
 ids:=map[string]bool{}
 for i,x:=range p.Findings{
  f:=r.Findings[i]
  if !containerDigest.MatchString(x.ID)||ids[x.ID]||!validSet(x.Scope,"source","image")||(x.Scope=="image"&&p.ImageStatus!="scanned")||!x.Severity.Valid()||!containerToken.MatchString(x.Rule)||x.Line<0||x.Line>100000000||!validSet(x.Kind,"package-vulnerability","root-user","base-image","privilege","healthcheck","configuration")||f.ID!=x.ID||f.Severity!=x.Severity||f.VulnerabilityID!=x.Rule||f.LineNumber!=x.Line||f.PackageName!=x.Package||f.InstalledVersion!=x.Installed||f.FixedVersion!=x.Fixed||f.FilePath!=""||f.EvidenceRedacted!=""{return bad}
  if x.CVSSScore!=nil&&(x.Kind!="package-vulnerability"||!(*x.CVSSScore>=0&&*x.CVSSScore<=10)){return bad}
  if x.Kind=="package-vulnerability"{if x.Scope!="image"||!containerToken.MatchString(x.Package)||!containerToken.MatchString(x.Installed)||(x.Fixed!=""&&!containerToken.MatchString(x.Fixed))||f.Category!="container"||f.Title!="Container package vulnerability: "+x.Rule{return bad}}else if x.Package!=""||x.Installed!=""||x.Fixed!=""||f.Category!="container-misconfig"||f.Title!="Container configuration: "+x.Rule{return bad}
  ids[x.ID]=true
 }
 return nil
}
