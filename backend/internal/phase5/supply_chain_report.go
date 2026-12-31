package phase5
import (
 "context"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "database/sql"
 "sort"
 "strings"
 "time"
 "strconv"
 "regexp"
 "net/url"
 "github.com/gin-gonic/gin"
 "gorm.io/gorm"
 "scanova/backend/internal/m3graph"
 "scanova/backend/internal/remediation"
 "scanova/backend/internal/m6phase5"
 "scanova/backend/internal/models"
 "scanova/backend/internal/vulnerabilityprocessing"
 "scanova/backend/pkg/scannercontract"
)
const supplyReportLimit=32<<20
type ThreatDate struct{Source string `json:"source"`;DataDate string `json:"data_date"`;Version string `json:"version"`;SyncedAt time.Time `json:"synced_at"`;Fresh bool `json:"fresh"`}
type IntelFinding struct {
 ID string `json:"id"`
 RemediationActionID string `json:"remediation_action_id"`
 AdvisoryIDs []string `json:"advisory_ids"`
 InstalledVersion string `json:"installed_version"`
 Severity string `json:"severity"`
 NormalizedSeverity string `json:"normalized_severity"`
 CVSS *float64 `json:"cvss_score"`
 IsKEV *bool `json:"is_cisa_kev"`
 EPSS *float64 `json:"epss_score"`
 Percentile *float64 `json:"epss_percentile"`
 EPSSCVE string `json:"epss_cve,omitempty"`
 Malicious bool `json:"confirmed_malicious"`
 DependencyPath
 IsDirect *bool `json:"is_direct"`
 IsDevOnly *bool `json:"is_dev_only"`
}
type RemediationAction struct {
 ID string `json:"id"`
 Ecosystem string `json:"ecosystem"`
 Package string `json:"package_name"`
 FixedVersion string `json:"fixed_version,omitempty"`
 Priority string `json:"priority_tier"`
 Reason string `json:"priority_reason"`
 Impact string `json:"impact_summary"`
 Command string `json:"fix_command,omitempty"`
 Guidance *FixGuidance `json:"fix_guidance,omitempty"`
 Count int `json:"findings_count"`
 Findings []IntelFinding `json:"technical_details"`
 ReasonAR string `json:"priority_reason_ar"`
 ImpactAR string `json:"impact_summary_ar"`
 RootParents []string `json:"root_parent_hint"`
 Blast remediation.BlastRadius `json:"upgrade_blast_radius"`
 DevOnly *bool `json:"dev_only"`
 score int
 rank int
}
type SupplyComponent struct {
 OSVObserved *bool `json:"osv_coordinate_observed,omitempty"`
 ID string `json:"id"`
 Name string `json:"name"`
 Version string `json:"version"`
 Ecosystem string `json:"ecosystem"`
 DependencyPath
 FindingsCount int `json:"findings_count"`
 IsDirect *bool `json:"is_direct"`
 IsDevOnly *bool `json:"is_dev_only"`
}
type ExecutionRow struct{
 ToolName string `json:"tool_name"`
 ToolVersion *string `json:"tool_version"`
 Duration *int64 `json:"duration_ms"`
 Status string `json:"status"`
 Reason string `json:"status_reason"`
}
type SupplySummary struct{
 CoverageEvidence *ScopeEvidence `json:"coverage_evidence,omitempty"`
 TrivyUpdated string `json:"trivy_db_updated_at,omitempty"`
 FeedCreated string `json:"scanner_feed_created_at,omitempty"`
 Severity map[string]int `json:"severity_breakdown"`
 TotalComponents int `json:"total_components"`
 TotalActions int `json:"total_actions"`
 DevFindings int `json:"dev_only_findings"`
 EnrichedSeverity map[string]int `json:"enriched_advisory_severity"`
 AdvisoryCount int `json:"advisory_record_count"`
 ThreatDates []ThreatDate `json:"threat_intel"`
 Tasks []ExecutionRow `json:"scanner_execution"`
 Status string `json:"scan_status"`
 Coverage string `json:"coverage_notice"`
}
type SupplyReport struct{ ScanID string `json:"scan_id"`; Actions []RemediationAction `json:"actions"`; Components []SupplyComponent `json:"components"`; Summary SupplySummary `json:"summary"`}
type intelJoin struct{kev map[string]bool;epss map[string][]float64;dates []ThreatDate}
func loadJoin(tx *gorm.DB)(intelJoin,error){
 v:=intelJoin{dates:[]ThreatDate{}}
 type row struct{Source,DataDate,Version,Payload string;SyncedAt time.Time}
 var rows []row
 if e:=tx.Raw("SELECT source,data_date::text,version,synced_at,payload::text FROM threat_intel_metadata ORDER BY source").Scan(&rows).Error;e!=nil{return v,e}
 for _,r:=range rows{
  day,e:=time.Parse("2006-01-02",r.DataDate);if e!=nil||len(r.Payload)>intelMax{continue}
  now:=time.Now().UTC();fresh:=!day.After(now)&&now.Sub(r.SyncedAt)<=7*24*time.Hour
  if r.Source=="epss"{fresh=fresh&&now.Sub(day)<=4*24*time.Hour}
  v.dates=append(v.dates,ThreatDate{r.Source,r.DataDate,r.Version,r.SyncedAt,fresh})
  if !fresh{continue}
  switch r.Source{case "kev":if json.Unmarshal([]byte(r.Payload),&v.kev)!=nil{return v,ErrInvalid};case "epss":if json.Unmarshal([]byte(r.Payload),&v.epss)!=nil{return v,ErrInvalid}}
 }
 return v,nil
}
func(v intelJoin)enrich(f *IntelFinding){
 for _,id:=range f.AdvisoryIDs{
  if !intelCVE.MatchString(id){continue}
  if v.kev!=nil {if f.IsKEV==nil{b:=false;f.IsKEV=&b};if v.kev[id]{b:=true;f.IsKEV=&b}}
  if n:=v.epss[id];len(n)==2&&(f.EPSS==nil||n[0]>*f.EPSS){p,q:=n[0],n[1];f.EPSS=&p;f.Percentile=&q;f.EPSSCVE=id}
 }
}
func severityRank2(s string)int{switch s{case "critical":return 4;case "high":return 3;case "medium":return 2;case "low":return 1;case "none":return 0};return -1}
func evidence(f IntelFinding,fix bool) remediation.Evidence{return remediation.Evidence{Malicious:f.Malicious,KEV:f.IsKEV!=nil&&*f.IsKEV,Critical:f.Severity=="critical",HighEPSS:f.EPSS!=nil&&*f.EPSS>=.1,HighSeverity:f.Severity=="high"||f.Severity=="unknown",Dev:f.Dev,Fix:fix}}
func fixPriority(f IntelFinding)(int,string){p:=remediation.Prioritize(evidence(f,false));return p.Rank,p.Reason}
func actionID(s string)string{h:=sha256.Sum256([]byte(s));return hex.EncodeToString(h[:])}
var advisoryToken=regexp.MustCompile(`^(CVE|GHSA|GO|OSV|RUSTSEC|PYSEC|MAL|GMS|DSA|DLA|ALAS|SNYK|USN|RHSA|OSVDB|BIT|GSD|GITLAB)-[A-Za-z0-9.-]{1,100}$`)
func verifiedIDs(ids []string)[]string{out:=[]string{};seen:=map[string]bool{};for _,x:=range ids{if advisoryToken.MatchString(x)&&!seen[x]{seen[x]=true;out=append(out,x)}};sort.Strings(out);return out}
func supplyPtr(s *string)string{if s==nil{return ""};return *s}
func ecoName(s string)string{switch strings.ToLower(s){case "golang","go":return "go";case "python","pypi":return "pypi";case "rubygems","gem":return "gem";case "crates.io","cargo":return "cargo";case "packagist","composer":return "composer";default:return strings.ToLower(s)}}
func componentEco(c models.Component)string{
 eco:=ecoName(supplyPtr(c.Ecosystem));if v:=supplyPtr(c.PURL);strings.HasPrefix(v,"pkg:"){if kind,_,ok:=strings.Cut(strings.TrimPrefix(v,"pkg:"),"/");ok{switch kind{case "npm","golang","maven","pypi","cargo","nuget","gem","composer":return ecoName(kind)}}};return eco
}
func componentName(c models.Component)string{
 if componentEco(c)!="maven"{return c.Name};p:=supplyPtr(c.PURL);if !strings.HasPrefix(p,"pkg:maven/"){return c.Name}
 p=strings.SplitN(strings.SplitN(strings.TrimPrefix(p,"pkg:maven/"),"?",2)[0],"#",2)[0]
 i:=strings.LastIndex(p,"@");if i<1{return c.Name};n,e:=url.PathUnescape(p[:i]);if e!=nil{return c.Name};v,e:=url.PathUnescape(p[i+1:]);if e!=nil||v!=c.Version{return c.Name}
 g,a,ok:=strings.Cut(n,"/");if ok&&safeCoord(g)&&safeCoord(a)&&!strings.Contains(a,"/")&&(c.Name==a||c.Name==g+":"+a||c.Name==n){return g+":"+a};return c.Name
}
func directFlag(p DependencyPath)*bool{if p.Relationship!="direct"&&p.Relationship!="transitive"{return nil};b:=p.Relationship=="direct";return &b}
func pathFor(p map[string]DependencyPath,key string)DependencyPath{if v,ok:=p[key];ok{return v};return DependencyPath{Path:[]string{},Relationship:"unresolved",Evidence:"No verified root path"}}
func payload(tx *gorm.DB,query,id string,dst any)error{
 var raw string
 e:=tx.Raw(query,id).Row().Scan(&raw);if errors.Is(e,sql.ErrNoRows){return nil};if e!=nil{return e}
 if len(raw)>supplyReportLimit||json.Unmarshal([]byte(raw),dst)!=nil{return ErrInvalid};return nil
}
func addAction(actions map[string]*RemediationAction,scan,eco,name,fix string,f IntelFinding){
 // No fixed endpoint: separate installed releases; no false combined upgrade.
 key:=coord(eco,name,fix);if fix==""{key+="\x00"+f.InstalledVersion}
 a:=actions[key];if a==nil{a=&RemediationAction{ID:actionID(scan+"\x00"+key),Ecosystem:eco,Package:name,FixedVersion:fix,rank:100,Findings:[]IntelFinding{}};actions[key]=a}
 // Already normalized advisory IDs from the stored report. Deduplicate overlapping
 // aliases within the same installed version (not unrelated package versions).
 for i:=0;i<len(a.Findings);{x:=a.Findings[i];if coord(eco,name,x.InstalledVersion)!=coord(eco,name,f.InstalledVersion)||x.Malicious!=f.Malicious{i++;continue}
  match:=false;for _,id:=range x.AdvisoryIDs{for _,other:=range f.AdvisoryIDs{if id==other{match=true}}}
  if match{f.AdvisoryIDs=verifiedIDs(append(f.AdvisoryIDs,x.AdvisoryIDs...));if severityRank2(x.Severity)>severityRank2(f.Severity){f.Severity=x.Severity};if x.CVSS!=nil&&(f.CVSS==nil||*x.CVSS>*f.CVSS){f.CVSS=x.CVSS};if x.IsKEV!=nil&&*x.IsKEV{f.IsKEV=x.IsKEV};if x.EPSS!=nil&&(f.EPSS==nil||*x.EPSS>*f.EPSS){f.EPSS=x.EPSS;f.Percentile=x.Percentile;f.EPSSCVE=x.EPSSCVE};if len(x.Path)>0&&len(f.Path)>0{f.DependencyPath=mergePath(x.DependencyPath,f.DependencyPath)}else{f.Dev=nil};a.Findings=append(a.Findings[:i],a.Findings[i+1:]...);i=0;continue}
  i++
 }
 f.RemediationActionID=a.ID;a.Findings=append(a.Findings,f)
}
var commandName=regexp.MustCompile(`^[A-Za-z0-9@][A-Za-z0-9@._/-]{0,199}$`)
var commandVersion=regexp.MustCompile(`^[vV]?[0-9][A-Za-z0-9.+_-]{0,99}$`)
func finishAction(a *RemediationAction){
 direct:=true;mal:=false;goDirect:=true;versions:=[]string{};parents:=map[string]bool{};allDev,allProd:=true,true;anyProd:=false;pipDirect:=true;a.RootParents=[]string{};a.score=0;a.Reason="";a.Command=""
 for i:=range a.Findings{f:=a.Findings[i];a.Findings[i].NormalizedSeverity=f.Severity;a.Findings[i].IsDirect=directFlag(f.DependencyPath);a.Findings[i].IsDevOnly=f.Dev;p:=remediation.Prioritize(evidence(f,a.FixedVersion!=""));if p.Score>a.score||a.Reason==""{a.rank=p.Rank;a.score=p.Score;a.Reason=p.Reason;a.ReasonAR=p.Arabic};versions=append(versions,f.InstalledVersion);if f.Relationship=="transitive"&&len(f.Path)>2{parents[f.Path[1]]=true};allDev=allDev&&f.Dev!=nil&&*f.Dev;allProd=allProd&&f.Dev!=nil&&!*f.Dev;anyProd=anyProd||f.Dev!=nil&&!*f.Dev;pipDirect=pipDirect&&f.Evidence=="pinned requirements declaration";direct=direct&&f.Relationship=="direct"&&f.Evidence=="npm lockfile resolved path";mal=mal||f.Malicious;goDirect=goDirect&&f.Relationship=="direct"&&f.Evidence=="go.mod direct requirement"}
 a.Priority="P3 / Backlog";if a.rank<=2{a.Priority="P1 / Today"}else if a.rank<=4{a.Priority="P2 / This week"}
 sort.Slice(a.Findings,func(i,j int)bool{return a.Findings[i].ID<a.Findings[j].ID});a.Count=len(a.Findings)
 for parent:=range parents{a.RootParents=append(a.RootParents,parent)};sort.Strings(a.RootParents);if allDev||anyProd{b:=allDev;a.DevOnly=&b};a.Blast=remediation.Estimate(a.Ecosystem,a.FixedVersion,versions,a.Count)
 a.ImpactAR="راجع الإصدارات المتأثرة والأدلة؛ قابلية الوصول غير مثبتة."
 a.Impact="Review the affected installed versions and advisory evidence; reachability is not established."
 if mal{a.Impact="Remove or replace the advisory-matched package, investigate exposure and rotate credentials if execution occurred. No automatic install.";a.ImpactAR="أزل الحزمة أو استبدلها وراجع التعرض وغيّر بيانات الاعتماد إذا تم تنفيذها.";return}
 if a.FixedVersion==""{a.Impact+=" No single reported fixed version; select a supported replacement or mitigation.";a.ImpactAR+=" لا يوجد إصدار إصلاح محدد؛ اختر بديلًا مدعومًا أو إجراءً تخفيفيًا.";return}
 a.Impact+=" The reported fixed endpoint is a candidate, not a verified safe upgrade. Test and rescan.";a.ImpactAR+=" إصدار الإصلاح مقترح وليس ضمانًا؛ اختبره وأعد الفحص."
 devOnly:=allDev;prod:=allProd
 if direct&&(devOnly||prod)&&a.Ecosystem=="npm"&&commandName.MatchString(a.Package)&&!strings.Contains(a.Package,"..")&&commandVersion.MatchString(a.FixedVersion){a.Command="npm install --ignore-scripts --save-exact ";if devOnly{a.Command+="--save-dev "};a.Command+=a.Package+"@"+a.FixedVersion}
 if goDirect&&a.Ecosystem=="go"&&commandName.MatchString(a.Package)&&!strings.Contains(a.Package,"..")&&commandVersion.MatchString(a.FixedVersion){a.Command="go get "+a.Package+"@"+a.FixedVersion}
 if pipDirect&&a.Ecosystem=="pypi"&&regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$").MatchString(a.Package)&&commandVersion.MatchString(a.FixedVersion){a.Command="python -m pip install --only-binary=:all: --no-deps "+a.Package+"=="+a.FixedVersion}
}
func taskName(kind string)string{switch kind{case "dependency":return "OSV-Scanner";case "sbom":return "Syft";case "secret":return "Gitleaks";case "container":return "Trivy"};return kind}
func buildSupplyReport(tx *gorm.DB,j Job)(SupplyReport,error){
 out:=SupplyReport{ScanID:j.ScanID,Actions:[]RemediationAction{},Components:[]SupplyComponent{},Summary:SupplySummary{Severity:map[string]int{},EnrichedSeverity:map[string]int{},Tasks:[]ExecutionRow{},Status:j.Status,Coverage:"Only stored scanner evidence. Missing paths, severity or threat scores are unassessed; missing results do not indicate safety."}}
 intel,e:=loadJoin(tx);if e!=nil{return out,e};out.Summary.ThreatDates=intel.dates
 var secrets scannercontract.SecretReport;var d vulnerabilityprocessing.Report;var g m3graph.Graph;var mal m6phase5.Report;var container scannercontract.ContainerReport
 paths:=map[string]DependencyPath{}
 for _,q:=range []struct{sql string;dst any}{
  {"SELECT payload::text FROM secret_analysis_reports WHERE scan_id=?",&secrets},
  {"SELECT payload::text FROM dependency_analysis_reports WHERE scan_id=?",&d},
  {"SELECT payload::text FROM sbom_graph_reports WHERE scan_id=?",&g},
  {"SELECT payload::text FROM malicious_package_reports WHERE scan_id=?",&mal},
  {"SELECT payload::text FROM container_analysis_reports WHERE scan_id=?",&container},
  {"SELECT payload::text FROM scan_dependency_paths WHERE scan_id=?",&paths},
 }{if e=payload(tx,q.sql,j.ScanID,q.dst);e!=nil{return out,e}}
 graph:=graphPaths(g)
 var cs []models.Component
 if e=tx.Where("scan_id=?",j.ScanID).Order("id").Limit(30001).Find(&cs).Error;e!=nil{return out,e};if len(cs)>30000{return out,ErrInvalid}
 by:=map[string]DependencyPath{};counts:=map[string]int{}
 for _,c:=range cs{eco:=componentEco(c);k:=coord(eco,componentName(c),c.Version);v:=pathFor(paths,k)
  if len(v.Path)==0{v=pathFor(graph,strings.SplitN(strings.SplitN(supplyPtr(c.PURL),"?",2)[0],"#",2)[0])}
  if old,ok:=by[k];ok&&len(old.Path)>0&&len(v.Path)>0{v=mergePath(old,v)}
  by[k]=v
 }
 actions:=map[string]*RemediationAction{}
 for _,r:=range d.Findings{if tx.Statement.Context.Err()!=nil{return out,tx.Statement.Context.Err()}
  eco:=ecoName(r.Ecosystem);if !safeCoord(r.PackageName)||!safeCoord(r.InstalledVersion){if !strings.Contains(out.Summary.Coverage,"unsupported package"){out.Summary.Coverage+=" Some unsupported package coordinates were omitted."};continue}
  ids:=verifiedIDs(append(append([]string{},r.AdvisoryIDs...),r.PrimaryAdvisoryID));if len(ids)==0{continue}
  key:=coord(eco,r.PackageName,r.InstalledVersion);p:=pathFor(by,key);if len(p.Path)==0{p=pathFor(paths,key)}
  f:=IntelFinding{ID:r.ID,AdvisoryIDs:ids,InstalledVersion:r.InstalledVersion,Severity:strings.ToLower(string(r.Severity)),DependencyPath:p}
  for _,vector:=range r.CVSSVectors{if n:=vulnerabilityprocessing.CVSSBase(vector);n!=nil&&(f.CVSS==nil||*n>*f.CVSS){f.CVSS=n}}
  if f.CVSS!=nil{f.Severity=vulnerabilityprocessing.CVSSSeverity(*f.CVSS)}
  for _,id:=range ids{if strings.HasPrefix(id,"MAL-"){f.Malicious=true;break}};intel.enrich(&f);fix:=r.FixedVersion;if f.Malicious{fix=""};if !safeCoord(fix){fix=""}
  addAction(actions,j.ScanID,eco,r.PackageName,fix,f)
 }
 // Container CVEs use separate ecosystem namespace: never merge OS package
 // findings with a language package of the same name.
 var image []models.Finding
 if e=tx.Where("scan_id=? AND scanner_type='container' AND vulnerability_id LIKE 'CVE-%'",j.ScanID).Limit(10001).Find(&image).Error;e!=nil{return out,e};if len(image)>10000{return out,ErrInvalid}
 for _,r:=range image{if !intelCVE.MatchString(supplyPtr(r.VulnerabilityID))||!safeCoord(supplyPtr(r.PackageName)){continue}
  f:=IntelFinding{ID:r.ID,AdvisoryIDs:[]string{supplyPtr(r.VulnerabilityID)},InstalledVersion:supplyPtr(r.InstalledVersion),Severity:strings.ToLower(r.Severity),DependencyPath:pathFor(nil,"")}
  for _,obs:=range container.Findings{if obs.Scope=="image"&&obs.Rule==supplyPtr(r.VulnerabilityID)&&obs.Package==supplyPtr(r.PackageName)&&obs.Installed==supplyPtr(r.InstalledVersion)&&obs.CVSSScore!=nil&&(f.CVSS==nil||*obs.CVSSScore>*f.CVSS){f.CVSS=obs.CVSSScore}}
  if severityRank2(f.Severity)<0&&f.CVSS!=nil{f.Severity=vulnerabilityprocessing.CVSSSeverity(*f.CVSS)}
  intel.enrich(&f)
  addAction(actions,j.ScanID,"container-image",supplyPtr(r.PackageName),supplyPtr(r.FixedVersion),f)
 }
 // Exact MAL advisory evidence only; heuristics stay in malicious review.
 if mal.Validate()==nil {if intelSHA.MatchString(mal.CatalogDigest){var date ThreatDate;if e:=tx.Raw("SELECT source,version_date::text AS data_date,version,synced_at FROM threat_intel_snapshots WHERE source='mal' AND version=?",mal.CatalogDigest).Scan(&date).Error;e!=nil{return out,e};if date.Source!=""{date.Fresh=mal.CatalogStatus=="exact-versions"&&time.Since(date.SyncedAt)<=7*24*time.Hour;out.Summary.ThreatDates=append(out.Summary.ThreatDates,date)}};for _,r:=range mal.Rows{
  ids:=[]string{};for _,sig:=range r.Signals{if sig.Rule=="published-mal-advisory"{ids=append(ids,sig.Reference)}}
  if len(ids)==0{continue};k:=coord(ecoName(r.Ecosystem),r.Name,r.Version)
  for _,id:=range verifiedIDs(ids){f:=IntelFinding{ID:actionID(k+"\x00"+id),AdvisoryIDs:[]string{id},InstalledVersion:r.Version,Severity:"unknown",Malicious:true,DependencyPath:pathFor(by,k)};addAction(actions,j.ScanID,ecoName(r.Ecosystem),r.Name,"",f)}
 }}
 for _,a:=range actions{finishAction(a);out.Actions=append(out.Actions,*a)
  for _,f:=range a.Findings{out.Summary.AdvisoryCount++;out.Summary.EnrichedSeverity[f.Severity]++;if a.Ecosystem!="container-image"{counts[coord(a.Ecosystem,a.Package,f.InstalledVersion)]++};if f.Dev!=nil&&*f.Dev{out.Summary.DevFindings++}}
 }
 sort.Slice(out.Actions,func(i,k int)bool{a,b:=out.Actions[i],out.Actions[k];if a.score!=b.score{return a.score>b.score};return a.ID<b.ID})
 for _,c:=range cs{eco:=componentEco(c);key:=coord(eco,componentName(c),c.Version);out.Components=append(out.Components,SupplyComponent{ID:c.ID,Name:c.Name,Version:c.Version,Ecosystem:eco,DependencyPath:pathFor(by,key),FindingsCount:counts[key],IsDirect:directFlag(pathFor(by,key)),IsDevOnly:pathFor(by,key).Dev})}
 out.Summary.CoverageEvidence=scopeEvidence(d.Coverage,out.Components,secrets,container)
 out.Summary.TotalComponents=len(cs);out.Summary.TotalActions=len(out.Actions)
 // Severity breakdown is raw persisted scanner findings, not action counts.
 type sevRow struct{Severity string;Count int}
 var totals []sevRow
 if e=tx.Raw("SELECT lower(severity) severity,count(*) count FROM findings WHERE scan_id=? GROUP BY lower(severity)",j.ScanID).Scan(&totals).Error;e!=nil{return out,e}
 for _,r:=range totals{out.Summary.Severity[r.Severity]=r.Count}
 var ts []struct{ScannerType,Status string; ToolName,ToolVersion,ExecutionStatus,StatusReason *string;DurationMS *int64 `gorm:"column:duration_ms"`}
 if e=tx.Raw("SELECT scanner_type,status,tool_name,tool_version,execution_status,status_reason,duration_ms FROM scan_tasks WHERE scan_id=? ORDER BY scanner_type",j.ScanID).Scan(&ts).Error;e!=nil{return out,e}
 for _,t:=range ts{name:=supplyPtr(t.ToolName);if name==""{name=taskName(t.ScannerType)};status:=supplyPtr(t.ExecutionStatus);reason:=supplyPtr(t.StatusReason)
  if status==""{switch t.Status{case "completed":status="finished";case "partial":status="partial";case "failed":status="failed";default:status="not_run"};reason="Historical execution metadata not recorded"}
  if t.ScannerType=="container"&&status=="partial"&&container.SourceStatus=="scanned"{
   switch container.ImageStatus{
   case "scanned":reason="Configuration and approved image packages checked offline. Runtime excluded."
   case "not-provided":reason="Configuration checked. No approved image archive provided."
   case "failed":reason="Configuration checked. Image package scan failed."
   }
   if container.Dropped>0{reason+=" Some records were omitted."}
  }
  out.Summary.Tasks=append(out.Summary.Tasks,ExecutionRow{name,t.ToolVersion,t.DurationMS,status,reason})
 }
 return out,nil
}
func(s *Store) saveSupplyReport(ctx context.Context,j Job)error{return s.saveSupplyReportWithFeed(ctx,j,"","")}
func(s *Store) saveSupplyReportWithFeed(ctx context.Context,j Job,created,trivyUpdated string)error{
 return s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB)error{
  actual,e:=dbJob(tx,j.OwnerID,j.ScanID,false);if e!=nil{return e};if !terminal(actual.Status){return ErrConflict}
  p,e:=buildSupplyReport(tx,actual);if e!=nil{return e};p.Summary.FeedCreated=created;p.Summary.TrivyUpdated=trivyUpdated;b,e:=json.Marshal(p);if e!=nil||len(b)>supplyReportLimit{return ErrInvalid}
  return tx.Exec("INSERT INTO scan_supply_chain_reports(scan_id,payload) VALUES (?,CAST(? AS jsonb)) ON CONFLICT(scan_id) DO NOTHING",j.ScanID,string(b)).Error
 })
}
func(s *Store) supplyEndpoint(c *gin.Context,kind string){
 ctx:=c.Request.Context();j,e:=s.Get(ctx,identity(c).UserID,c.Param("scan_id"));if e!=nil{respond(c,e);return}
 if !terminal(j.Status){respond(c,ErrConflict);return}
 var p SupplyReport
 if e=payload(s.DB.WithContext(ctx),"SELECT payload::text FROM scan_supply_chain_reports WHERE scan_id=?",j.ScanID,&p);e!=nil{respond(c,e);return}
 historical:=p.ScanID==""
 if historical{p,e=buildSupplyReport(s.DB.WithContext(ctx),j);if e!=nil{respond(c,e);return}}
 out:=gin.H{"scan_id":j.ScanID,"historical_projection":historical,"intelligence_basis":"report-time"};if !historical{out["intelligence_basis"]="scan-finalization"}
 if kind=="summary"{out["summary"]=p.Summary;c.JSON(200,out);return}
 page:=1;limit:=50
 if raw:=c.Query("page");raw!=""{page,e=strconv.Atoi(raw);if e!=nil||page<1||page>10000{respond(c,ErrInvalid);return}}
 if raw:=c.Query("limit");raw!=""{limit,e=strconv.Atoi(raw);if e!=nil||limit<1||limit>100{respond(c,ErrInvalid);return}}
 start:=(page-1)*limit
 scope:=c.Query("scope");if scope!=""&&scope!="all"&&scope!="production"&&scope!="dev"&&scope!="unknown"{respond(c,ErrInvalid);return};matchScope:=func(dev *bool)bool{return scope==""||scope=="all"||scope=="dev"&&dev!=nil&&*dev||scope=="production"&&dev!=nil&&!*dev||scope=="unknown"&&dev==nil}
 if kind=="actions"{filtered:=[]RemediationAction{};for _,a:=range p.Actions{if a.Blast.ChangeRisk==""{a.rank=100;finishAction(&a)};a.Guidance=fixGuidance(a);if matchScope(a.DevOnly){filtered=append(filtered,a)}};p.Actions=filtered;n:=len(p.Actions);if start>n{start=n};end:=start+limit;if end>n{end=n};out["actions"]=p.Actions[start:end];out["total"]=n}else{
  rows:=p.Components;switch c.Query("with_findings"){case "true":filtered:=[]SupplyComponent{};for _,x:=range rows{if x.FindingsCount>0{filtered=append(filtered,x)}};rows=filtered;case "","false":default:respond(c,ErrInvalid);return}
  filtered:=[]SupplyComponent{};for _,x:=range rows{if matchScope(x.Dev){filtered=append(filtered,x)}};rows=filtered
  n:=len(rows);if start>n{start=n};end:=start+limit;if end>n{end=n};out["components"]=rows[start:end];out["total"]=n
 }
 out["page"]=page;out["limit"]=limit;c.JSON(200,out)
}
