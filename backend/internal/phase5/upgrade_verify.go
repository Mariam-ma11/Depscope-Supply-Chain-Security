package phase5
import (
 "github.com/gin-gonic/gin"
 "scanova/backend/internal/vulnerabilityprocessing"
)
type UpgradeObservation struct{
 Status string `json:"status"`
 NotReported int `json:"not_reported"`
 Remaining int `json:"remaining"`
 Unassessed int `json:"unassessed"`
 CandidatePackageFindings int `json:"candidate_package_findings"`
 Reason string `json:"reason"`
}
func compareUpgrade(a RemediationAction, d vulnerabilityprocessing.Report)UpgradeObservation{
 out:=UpgradeObservation{Status:"unassessed",Unassessed:len(a.Findings),Reason:"Requires a candidate scan with an exact checked target coordinate and untruncated dependency evidence. This does not establish safety or identical advisory data."}
 if a.FixedVersion==""||a.Ecosystem=="container-image"||d.Coverage==nil||d.Coverage.CoordinateListTruncated||d.Coverage.SourceMode!="isolated-offline-advisory-snapshot"{return out}
 target:=coord(a.Ecosystem,a.Package,a.FixedVersion)
 versions:=map[string]bool{};targetChecked:=false
 for _,r:=range d.Coverage.CheckedCoordinates{if coord(r.Ecosystem,r.Name,a.FixedVersion)!=target{continue};k:=coord(r.Ecosystem,r.Name,r.Version);versions[k]=true;if k==target{targetChecked=true}}
 if !targetChecked{return out}
 ids:=map[string]bool{}
 for _,r:=range d.Findings{if coord(r.Ecosystem,r.PackageName,a.FixedVersion)!=target{continue};out.CandidatePackageFindings++;for _,id:=range append(append([]string{},r.AdvisoryIDs...),r.PrimaryAdvisoryID){ids[id]=true}}
 for _,v:=range a.Findings{if v.Malicious||len(v.AdvisoryIDs)==0{continue};remaining:=false;for _,id:=range v.AdvisoryIDs{if ids[id]{remaining=true}}
  if remaining{out.Remaining++;out.Unassessed--;continue}
  // Refuse absence claims when the previous package remains or another
  // installed version is present. Only exact target-version observations count.
  if len(versions)!=1||versions[coord(a.Ecosystem,a.Package,v.InstalledVersion)]{continue}
  out.NotReported++;out.Unassessed--
 }
 if out.Remaining>0{out.Status="advisory_still_reported"}else if out.Unassessed==0&&out.NotReported>0{out.Status="not_reported_on_candidate"}
 return out
}
func(s *Store)verifyUpgradeEndpoint(c *gin.Context){
 ctx:=c.Request.Context();owner:=identity(c).UserID
 original,e:=s.Get(ctx,owner,c.Param("scan_id"));if e!=nil{respond(c,e);return}
 candidate,e:=s.Get(ctx,owner,c.Query("candidate_scan_id"));if e!=nil{respond(c,e);return}
 eligible:=func(j Job)bool{return j.Status=="completed"||j.Status=="partial"}
 if !eligible(original)||!eligible(candidate)||original.ScanID==candidate.ScanID||original.SourceKind!=candidate.SourceKind||original.SourceKind=="github"&&original.RepositoryURL!=candidate.RepositoryURL{respond(c,ErrConflict);return}
 if !intelSHA.MatchString(c.Param("action_id")){respond(c,ErrInvalid);return}
 tx:=s.DB.WithContext(ctx);var report SupplyReport
 if e=payload(tx,"SELECT payload::text FROM scan_supply_chain_reports WHERE scan_id=?",original.ScanID,&report);e!=nil{respond(c,e);return}
 if report.ScanID!=original.ScanID{respond(c,ErrConflict);return}
 for _,a:=range report.Actions{if a.ID!=c.Param("action_id"){continue}
  var d vulnerabilityprocessing.Report
  if e=payload(tx,"SELECT payload::text FROM dependency_analysis_reports WHERE scan_id=?",candidate.ScanID,&d);e!=nil{respond(c,e);return}
  v:=compareUpgrade(a,d)
  c.JSON(200,gin.H{"scan_id":original.ScanID,"candidate_scan_id":candidate.ScanID,"action_id":a.ID,"observation":v,"comparison_basis":"Separate authorized isolated scans; candidate source equivalence and advisory dataset equality are not established."});return
 }
 respond(c,ErrNotFound)
}
