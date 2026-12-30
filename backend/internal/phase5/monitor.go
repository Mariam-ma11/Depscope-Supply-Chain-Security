package phase5

import (
 "bytes"
 "context"
 "encoding/json"
 "errors"
 "io"
 "net/http"
 "net/url"
 "regexp"
 "strings"
 "time"

 "github.com/gin-gonic/gin"
 "gorm.io/gorm"
 "scanova/backend/internal/validation"
)

const monitorLimit=5000
const monitorMatchLimit=2000
const monitorAlertLimit=100
var monitorID=regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{2,127}$`)
var monitorPURL=regexp.MustCompile(`^pkg:(npm|golang|pypi|maven|nuget|cargo|gem|composer|hex|pub|swift)/[A-Za-z0-9._~%/+:-]+@[A-Za-z0-9._~%+:-]+$`)
type MonitorMatch struct{ PURL string `json:"purl"`; Advisory string `json:"advisory"` }
type MonitorAlert struct{ MonitorMatch; FirstSeen time.Time `json:"first_seen"` }
type Monitor struct{
 ScanID string `json:"scan_id"`
 OwnerID string `json:"-"`
 Generation string `json:"-"`
 Enabled bool `json:"enabled"`
 EmailEnabled bool `json:"email_enabled"`
 State string `json:"state"`
 NextCheck time.Time `json:"next_check"`
 LastAttempt *time.Time `json:"last_attempt"`
 LastSuccess *time.Time `json:"last_success"`
 Checked int `json:"checked"`
 Skipped int `json:"skipped"`
}
type MonitorView struct{Monitor; EmailDelivery string `json:"email_delivery"`; Matches []MonitorMatch `json:"matches"`; Alerts []MonitorAlert `json:"alerts"`}
type MonitorProvider interface{ Query(context.Context,[]string)([]MonitorMatch,error) }
type OSVMonitor struct{ Client *http.Client; Endpoint string }
func NewOSVMonitor()*OSVMonitor{return &OSVMonitor{Client:&http.Client{Timeout:15*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}},Endpoint:"https://api.osv.dev/v1/querybatch"}}
func validMonitorPURL(p string)bool{
 if len(p)>300||!monitorPURL.MatchString(p){return false}
 decoded,e:=url.PathUnescape(p);if e!=nil||strings.ContainsAny(decoded,"?&#\\")||strings.Contains(decoded,"://"){return false}
 for _,r:=range decoded{if r<32||r==127{return false}};return true
}
func(o *OSVMonitor)Query(ctx context.Context,coords []string)([]MonitorMatch,error){
 if len(coords)<1||len(coords)>monitorLimit||o==nil||o.Client==nil{return nil,ErrInvalid}
 type item struct{Package struct{PURL string `json:"purl"`} `json:"package"`; PageToken string `json:"page_token,omitempty"`}
 type result struct{Vulns []struct{ID string `json:"id"`} `json:"vulns"`; Next string `json:"next_page_token"`}
 out:=[]MonitorMatch{};seen:=map[MonitorMatch]bool{}
 for start:=0;start<len(coords);start+=100{
  end:=start+100;if end>len(coords){end=len(coords)};pending:=[]item{}
  for _,p:=range coords[start:end]{if !validMonitorPURL(p){return nil,ErrInvalid};var v item;v.Package.PURL=p;pending=append(pending,v)}
  for page:=0;len(pending)>0;page++{
   if page>=5{return nil,errors.New("OSV pagination limit exceeded")}
   body,e:=json.Marshal(map[string]any{"queries":pending});if e!=nil{return nil,e}
   req,e:=http.NewRequestWithContext(ctx,"POST",o.Endpoint,bytes.NewReader(body));if e!=nil{return nil,e}
   req.Header.Set("Content-Type","application/json");req.Header.Set("Accept","application/json")
   res,e:=o.Client.Do(req);if e!=nil{return nil,errors.New("OSV query unavailable")}
   raw,e:=io.ReadAll(io.LimitReader(res.Body,4<<20+1));res.Body.Close()
   if e!=nil||res.StatusCode!=200||len(raw)>4<<20{return nil,errors.New("OSV query unavailable")}
   var data struct{Results []result `json:"results"`}
   if json.Unmarshal(raw,&data)!=nil||len(data.Results)!=len(pending){return nil,errors.New("OSV response mismatch")}
   next:=[]item{}
   for idx,r:=range data.Results{
    p:=pending[idx]
    for _,v:=range r.Vulns{if !monitorID.MatchString(v.ID){return nil,errors.New("invalid advisory identifier")};m:=MonitorMatch{p.Package.PURL,v.ID};if !seen[m]{seen[m]=true;out=append(out,m);if len(out)>monitorMatchLimit{return nil,errors.New("OSV match limit exceeded")}}}
    if r.Next!=""{if len(r.Next)>4096||r.Next==p.PageToken{return nil,errors.New("invalid OSV pagination")};p.PageToken=r.Next;next=append(next,p)}
   }
   pending=next
  }
 }
 return out,nil
}
func(s *Store)monitorScope(tx *gorm.DB,owner,id string)error{
 if !validation.UUID(owner)||!validation.UUID(id){return ErrInvalid}
 var n int64
 if e:=tx.Raw("SELECT count(*) FROM scans s JOIN projects p ON p.id=s.project_id JOIN phase5_jobs j ON j.scan_id=s.id WHERE s.id=? AND p.owner_id=? AND j.owner_id=?",id,owner,owner).Scan(&n).Error;e!=nil{return e};if n!=1{return ErrNotFound};return nil
}
func(s *Store)MonitorGet(ctx context.Context,owner,id string)(MonitorView,error){
 v:=MonitorView{Monitor:Monitor{ScanID:id,State:"disabled"},EmailDelivery:"disabled",Matches:[]MonitorMatch{},Alerts:[]MonitorAlert{}}
 tx:=s.DB.WithContext(ctx);if e:=s.monitorScope(tx,owner,id);e!=nil{return v,e}
 var row struct{Monitor; MatchesJSON string; AlertsJSON string}
 q:=tx.Raw("SELECT m.*,matches::text AS matches_json,alerts::text AS alerts_json FROM phase5_monitors m WHERE scan_id=? AND owner_id=?",id,owner).Scan(&row)
 if q.Error!=nil{return v,q.Error};if q.RowsAffected==0{return v,nil}
 v.Monitor=row.Monitor;if json.Unmarshal([]byte(row.MatchesJSON),&v.Matches)!=nil||json.Unmarshal([]byte(row.AlertsJSON),&v.Alerts)!=nil{return v,ErrConflict}
 if v.EmailEnabled{
 v.EmailDelivery="not_yet_queued"
 var latest struct{State string}
 q=tx.Raw("SELECT o.state FROM phase5_email_outbox o JOIN phase5_monitors m ON m.scan_id=o.scan_id WHERE o.scan_id=? AND m.owner_id=? ORDER BY o.created_at DESC,o.id DESC LIMIT 1",id,owner).Scan(&latest);if q.Error!=nil{return v,q.Error};if q.RowsAffected==1{v.EmailDelivery=latest.State}
 };return v,nil
}
func(s *Store)MonitorSet(ctx context.Context,owner,id string,enabled bool)error{
 return s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB)error{
  if e:=tx.Exec("SELECT pg_advisory_xact_lock(?)",75801636).Error;e!=nil{return e}
  if e:=s.monitorScope(tx,owner,id);e!=nil{return e}
  if !enabled{
 if e:=tx.Exec("UPDATE phase5_monitors SET enabled=false,email_enabled=false,state='disabled',generation=gen_random_uuid(),updated_at=now() WHERE scan_id=? AND owner_id=?",id,owner).Error;e!=nil{return e};return cancelEmails(tx,id)
 }
  var n int64
  if e:=tx.Raw("SELECT count(*) FROM scans s JOIN scan_tasks t ON t.scan_id=s.id WHERE s.id=? AND s.status IN ('completed','partial') AND t.scanner_type='sbom' AND t.status='completed'",id).Scan(&n).Error;e!=nil{return e};if n!=1{return ErrConflict}
  var existing Monitor;q:=tx.Raw("SELECT * FROM phase5_monitors WHERE scan_id=? AND owner_id=?",id,owner).Scan(&existing);if q.Error!=nil{return q.Error};if q.RowsAffected==1&&existing.Enabled{return nil}
  var global,owned int64
  if e:=tx.Raw("SELECT count(*) FROM phase5_monitors WHERE enabled").Scan(&global).Error;e!=nil{return e}
  if e:=tx.Raw("SELECT count(*) FROM phase5_monitors WHERE enabled AND owner_id=?",owner).Scan(&owned).Error;e!=nil{return e}
  if global>=64||owned>=10{return ErrCapacity}
  return tx.Exec("INSERT INTO phase5_monitors(scan_id,owner_id) VALUES (?,?) ON CONFLICT (scan_id) DO UPDATE SET enabled=true,state='pending',generation=gen_random_uuid(),next_check=now(),updated_at=now() WHERE phase5_monitors.owner_id=EXCLUDED.owner_id",id,owner).Error
 })
}
// One due snapshot at a time, fenced against opt-out and worker restart.
func(s *Store)MonitorOnce(ctx context.Context,provider MonitorProvider)error{
 var m Monitor
 e:=s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB)error{
  q:=tx.Raw("SELECT m.* FROM phase5_monitors m JOIN scans s ON s.id=m.scan_id JOIN projects p ON p.id=s.project_id WHERE m.enabled AND m.owner_id=p.owner_id AND m.next_check<=now() ORDER BY m.next_check LIMIT 1 FOR UPDATE OF m SKIP LOCKED").Scan(&m)
  if q.Error!=nil{return q.Error};if q.RowsAffected==0{return ErrNotFound}
  return tx.Raw("UPDATE phase5_monitors SET state='checking',generation=gen_random_uuid(),last_attempt=now(),next_check=now()+interval '15 minutes',updated_at=now() WHERE scan_id=? RETURNING *",m.ScanID).Scan(&m).Error
 })
 if errors.Is(e,ErrNotFound){return nil};if e!=nil{return e}
 c,cancel:=context.WithTimeout(ctx,3*time.Minute);defer cancel()
 var rows []struct{PURL *string `gorm:"column:purl"`}
 e=s.DB.WithContext(c).Raw("SELECT purl FROM components WHERE scan_id=? ORDER BY purl NULLS LAST,id LIMIT ?",m.ScanID,monitorLimit+1).Scan(&rows).Error
 if e!=nil{return s.monitorFailure(ctx,m)}
 coords:=[]string{};skipped:=0
 for _,r:=range rows{if r.PURL==nil||!validMonitorPURL(*r.PURL)||len(coords)>=monitorLimit{skipped++;continue};coords=append(coords,*r.PURL)}
 if len(rows)>monitorLimit{skipped++}
 if len(coords)==0{return s.monitorFailure(ctx,m)}
 // Recheck consent just before the outbound request; an in-flight request
 // cannot be recalled. The fenced result cannot commit after opt-out.
 var active int64
 if e=s.DB.WithContext(c).Raw("SELECT count(*) FROM phase5_monitors WHERE scan_id=? AND owner_id=? AND generation=? AND enabled AND state='checking'",m.ScanID,m.OwnerID,m.Generation).Scan(&active).Error;e!=nil{return e};if active!=1{return nil}
 found,e:=provider.Query(c,coords);if e!=nil{return s.monitorFailure(ctx,m)}
 allowed:=map[string]bool{};for _,p:=range coords{allowed[p]=true};seen:=map[MonitorMatch]bool{}
 if len(found)>monitorMatchLimit{return s.monitorFailure(ctx,m)}
 // Bound the stored representation by bytes as well as match count.
 for _,r:=range found{if !allowed[r.PURL]||!monitorID.MatchString(r.Advisory)||seen[r]{return s.monitorFailure(ctx,m)};seen[r]=true}
 if found==nil{found=[]MonitorMatch{}}
 raw,e:=json.Marshal(found);if e!=nil||len(raw)>900000{return s.monitorFailure(ctx,m)}
 return s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB)error{
  var old struct{Monitor; MatchesJSON string; AlertsJSON string}
  q:=tx.Raw("SELECT m.*,matches::text AS matches_json,alerts::text AS alerts_json FROM phase5_monitors m WHERE scan_id=? AND owner_id=? AND enabled AND generation=? AND state='checking' FOR UPDATE",m.ScanID,m.OwnerID,m.Generation).Scan(&old)
  if q.Error!=nil{return q.Error};if q.RowsAffected!=1{return nil}
  var prev []MonitorMatch;var alerts []MonitorAlert
  if json.Unmarshal([]byte(old.MatchesJSON),&prev)!=nil||json.Unmarshal([]byte(old.AlertsJSON),&alerts)!=nil{return ErrConflict}
  before:=map[MonitorMatch]bool{};for _,r:=range prev{before[r]=true}
  now:=time.Now().UTC();newCount:=0;if old.LastSuccess!=nil{for _,r:=range found{if !before[r]{newCount++;alerts=append(alerts,MonitorAlert{r,now})}}}
  if len(alerts)>monitorAlertLimit{alerts=alerts[len(alerts)-monitorAlertLimit:]}
  if alerts==nil{alerts=[]MonitorAlert{}}
  a,e:=json.Marshal(alerts);if e!=nil{return e}
  state:="complete";if skipped>0{state="partial"}
  if e:=tx.Exec("UPDATE phase5_monitors SET state=?,checked=?,skipped=?,matches=?::jsonb,alerts=?::jsonb,last_success=now(),next_check=now()+interval '12 hours',updated_at=now() WHERE scan_id=? AND generation=?",state,len(coords),skipped,string(raw),string(a),m.ScanID,m.Generation).Error;e!=nil{return e}
 if old.EmailEnabled&&newCount>0{return tx.Exec("INSERT INTO phase5_email_outbox(scan_id,generation,new_count) VALUES (?,?,?) ON CONFLICT DO NOTHING",m.ScanID,m.Generation,newCount).Error};return nil
 })
}
func(s *Store)monitorFailure(ctx context.Context,m Monitor)error{
 return s.DB.WithContext(ctx).Exec("UPDATE phase5_monitors SET state='unavailable',next_check=now()+interval '1 hour',updated_at=now() WHERE scan_id=? AND owner_id=? AND enabled AND generation=?",m.ScanID,m.OwnerID,m.Generation).Error
}
func(s *Store)monitorRoutes(p *gin.RouterGroup){
 p.POST("/scans/:scan_id/monitor/email",func(c *gin.Context){
 var b struct{Enabled *bool `json:"enabled"`; Consent bool `json:"consent"`}
 if request(c,&b)!=nil||b.Enabled==nil||(*b.Enabled&&!b.Consent){respond(c,ErrInvalid);return}
 if e:=s.EmailSet(c.Request.Context(),identity(c).UserID,c.Param("scan_id"),*b.Enabled);e!=nil{respond(c,e);return};c.Status(204)
 })
 p.GET("/scans/:scan_id/monitor",func(c *gin.Context){v,e:=s.MonitorGet(c.Request.Context(),identity(c).UserID,c.Param("scan_id"));if e!=nil{respond(c,e);return};c.JSON(200,v)})
 p.POST("/scans/:scan_id/monitor",func(c *gin.Context){
  var b struct{Enabled *bool `json:"enabled"`; Consent bool `json:"consent"`}
  if request(c,&b)!=nil||b.Enabled==nil||(*b.Enabled&&!b.Consent){respond(c,ErrInvalid);return}
  if e:=s.MonitorSet(c.Request.Context(),identity(c).UserID,c.Param("scan_id"),*b.Enabled);e!=nil{respond(c,e);return};c.Status(204)
 })
}
func(s *Store)RunMonitor(ctx context.Context,provider MonitorProvider,report func(string)){
 for{if ctx.Err()!=nil{return};if e:=s.MonitorOnce(ctx,provider);e!=nil&&report!=nil{report("monitor_cycle_unavailable")};t:=time.NewTimer(time.Minute);select{case <-ctx.Done():t.Stop();return;case <-t.C:}}
}

