package phase5

import(
 "encoding/json"
 "errors"
 "gorm.io/gorm"
 "github.com/gin-gonic/gin"
 "scanova/backend/internal/m6phase5"
 "scanova/backend/internal/models"
)
type Gate struct {
 Policy string `json:"policy"`
 ScanID string `json:"scan_id"`
 Commit string `json:"commit"`
 Decision string `json:"decision"`
 Reason string `json:"reason"`
 Critical int64 `json:"critical"`
 High int64 `json:"high"`
 Unknown int64 `json:"unknown"`
 KnownMalicious int `json:"known_malicious"`
 CompletedTasks int `json:"completed_tasks"`
}
func evaluateGate(j Job,commit string,tasks []models.ScanTask,critical,high,unknown int64,m *m6phase5.Report)Gate{
 g:=Gate{Policy:"m7-strict-v1",ScanID:j.ScanID,Commit:commit,Decision:"blocked",Reason:"incomplete_evidence",Critical:critical,High:high,Unknown:unknown}
 if !terminal(j.Status){g.Decision="pending";g.Reason="scan_not_terminal";return g}
 if j.ResolvedCommit==nil||*j.ResolvedCommit!=commit{g.Reason="commit_not_verified";return g}
 seen:=map[string]bool{}
 for _,t:=range tasks{
  if t.ScanID!=j.ScanID||seen[t.ScannerType]{return g}
  switch t.ScannerType{case "sbom","secret","dependency","container":default:return g}
  seen[t.ScannerType]=true;if t.Status=="completed"{g.CompletedTasks++}
 }
 if m!=nil{for _,r:=range m.Rows{for _,s:=range r.Signals{if s.Rule=="published-mal-advisory"{g.KnownMalicious++;break}}}}
 if critical+high>0||g.KnownMalicious>0{g.Reason="policy_findings";return g}
 if j.Status!="completed"||len(seen)!=4||g.CompletedTasks!=4||unknown>0||m==nil||m.Incomplete||m.CatalogStatus!="exact-versions"{return g}
 g.Decision="passed";g.Reason="configured_policy_satisfied";return g
}
func(s *Store)securityGate(c *gin.Context){
 ctx:=c.Request.Context();j,e:=s.Get(ctx,identity(c).UserID,c.Param("scan_id"));if e!=nil{respond(c,e);return}
 commit:=c.Query("commit");if len(commit)!=40||!commitSHAValid(commit){respond(c,ErrInvalid);return}
 if j.RequestedCommit!=nil&&*j.RequestedCommit!=commit||j.ResolvedCommit!=nil&&*j.ResolvedCommit!=commit{respond(c,ErrConflict);return}
 if !terminal(j.Status){c.JSON(200,evaluateGate(j,commit,nil,0,0,0,nil));return}
 tx:=s.DB.WithContext(ctx)
 var tasks []models.ScanTask
 if e=tx.Where("scan_id=?",j.ScanID).Find(&tasks).Error;e!=nil{respond(c,e);return}
 var counts struct{Critical,High,Unknown int64}
 e=tx.Raw("SELECT count(*) FILTER (WHERE upper(severity)='CRITICAL') AS critical,count(*) FILTER (WHERE upper(severity)='HIGH') AS high,count(*) FILTER (WHERE upper(severity) NOT IN ('CRITICAL','HIGH','MEDIUM','LOW','INFO')) AS unknown FROM findings WHERE scan_id=?",j.ScanID).Scan(&counts).Error
 if e!=nil{respond(c,e);return}
 var raw string
 e=tx.Raw("SELECT payload::text FROM malicious_package_reports WHERE scan_id=?",j.ScanID).Scan(&raw).Error
 if e!=nil&&!errors.Is(e,gorm.ErrRecordNotFound){respond(c,e);return}
 var m *m6phase5.Report
 if len(raw)>0&&len(raw)<=4<<20{var v m6phase5.Report;if json.Unmarshal([]byte(raw),&v)==nil&&v.Validate()==nil{m=&v}}
 c.JSON(200,evaluateGate(j,commit,tasks,counts.Critical,counts.High,counts.Unknown,m))
}
func commitSHAValid(v string)bool{
 if len(v)!=40{return false};nonzero:=false
 for _,r:=range v{if !(r>='0'&&r<='9'||r>='a'&&r<='f'){return false};if r!='0'{nonzero=true}}
 return nonzero
}
