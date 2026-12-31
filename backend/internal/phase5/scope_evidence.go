package phase5
import (
 "scanova/backend/internal/vulnerabilityprocessing"
 "scanova/backend/pkg/scannercontract"
)

// Aggregate only. No secret values, filenames or archive locations are exposed.
type ScopeEvidence struct {
 OSV *InventoryEvidence `json:"osv,omitempty"`
 History string `json:"history,omitempty"`
 Scanned int `json:"snapshots_scanned"`
 Failed int `json:"snapshots_failed"`
 Static string `json:"static,omitempty"`
 Image string `json:"image,omitempty"`
 Dropped int `json:"container_dropped"`
}
type InventoryEvidence struct {
 Coordinates int `json:"reported_coordinates"`
 Matched int `json:"sbom_rows_matched"`
 Missing int `json:"sbom_rows_without_evidence"`
 Truncated bool `json:"list_truncated"`
 RefreshFailures int `json:"refresh_failures"`
 Mode string `json:"source_mode,omitempty"`
 OnlineChecked int `json:"online_checked"`
 OnlineAdded int `json:"online_added"`
 OnlineUnavailable int `json:"online_unavailable"`
}
func scopeEvidence(d *vulnerabilityprocessing.IsolatedCoverage, rows []SupplyComponent, s scannercontract.SecretReport, c scannercontract.ContainerReport)*ScopeEvidence{
 out:=&ScopeEvidence{}
 if d!=nil {
  seen:=make(map[string]bool)
  for _,x:=range d.CheckedCoordinates{
   if x.Name!=""&&x.Ecosystem!=""&&x.Version!="" {seen[coord(x.Ecosystem,x.Name,x.Version)]=true}
  }
  v:=&InventoryEvidence{Coordinates:d.PackageCoordinates,Truncated:d.CoordinateListTruncated||len(d.CheckedCoordinates)<d.PackageCoordinates,RefreshFailures:d.AdvisoryRefreshFailures,Mode:d.SourceMode,OnlineChecked:d.OnlineCoordinatesChecked,OnlineAdded:d.OnlineAdvisoriesAdded,OnlineUnavailable:d.OnlineUnavailable}
  for i,r:=range rows{
   matched:=seen[coord(r.Ecosystem,r.Name,r.Version)]
   rows[i].OSVObserved=&matched
   if matched{v.Matched++}else{v.Missing++}
  }
  out.OSV=v
 }
 if s.Schema==scannercontract.SecretSchema {
  out.History=s.HistoryStatus
  for _,v:=range s.Snapshots{if v.Status=="scanned"{out.Scanned++}else{out.Failed++}}
 }
 if c.Schema==scannercontract.ContainerSchema{
  out.Static=c.SourceStatus
  out.Image=c.ImageStatus
  out.Dropped=int(c.Dropped)
 }
 return out
}
