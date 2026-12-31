package phase5
import ("testing";"scanova/backend/internal/vulnerabilityprocessing")
func TestUpgradeObservation(t *testing.T){
 a:=RemediationAction{Ecosystem:"npm",Package:"demo",FixedVersion:"2.0.0",Findings:[]IntelFinding{{InstalledVersion:"1.0.0",AdvisoryIDs:[]string{"CVE-2020-1234"}}}}
 d:=vulnerabilityprocessing.Report{Coverage:&vulnerabilityprocessing.IsolatedCoverage{SourceMode:"isolated-offline-advisory-snapshot",CheckedCoordinates:[]vulnerabilityprocessing.CheckedCoordinate{{Ecosystem:"npm",Name:"demo",Version:"2.0.0"}}}}
 if r:=compareUpgrade(a,d);r.Status!="not_reported_on_candidate"||r.NotReported!=1{t.Fatal(r)}
 d.Findings=[]vulnerabilityprocessing.ProcessedFinding{{Ecosystem:"npm",PackageName:"demo",InstalledVersion:"2.0.0",AdvisoryIDs:[]string{"CVE-2020-1234"}}}
 if r:=compareUpgrade(a,d);r.Remaining!=1{t.Fatal(r)}
 d.Findings=nil;d.Coverage.CheckedCoordinates=append(d.Coverage.CheckedCoordinates,vulnerabilityprocessing.CheckedCoordinate{Ecosystem:"npm",Name:"demo",Version:"1.0.0"})
 if r:=compareUpgrade(a,d);r.Unassessed!=1{t.Fatal(r)}
 d.Coverage.CoordinateListTruncated=true
 if r:=compareUpgrade(a,d);r.Status!="unassessed"{t.Fatal(r)}
}
