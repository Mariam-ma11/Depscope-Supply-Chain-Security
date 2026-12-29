package phase5

import (
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "io"
 "math"
 "os"
 "regexp"
 "time"

 "github.com/gin-gonic/gin"
)
const intelMax = 64 << 20
var intelCVE=regexp.MustCompile("^CVE-[0-9]{4}-[0-9]{4,19}$")
var intelSHA=regexp.MustCompile("^[a-f0-9]{64}$")
type intelCatalog struct {
 Schema string `json:"schema"`
 Retrieved string `json:"retrieved"`
 KEVDate string `json:"kev_date"`
 EPSSDate string `json:"epss_date"`
 KEV []string `json:"kev"`
 EPSS map[string][]float64 `json:"epss"`
 digest string
 known map[string]bool
}
func (v *intelCatalog) fresh(now time.Time)bool {
 day:=now.UTC().Truncate(24*time.Hour)
 r,e:=time.Parse("2006-01-02",v.Retrieved)
 k,e2:=time.Parse("2006-01-02",v.KEVDate)
 p,e3:=time.Parse("2006-01-02",v.EPSSDate)
 return e==nil&&e2==nil&&e3==nil&&!r.After(day)&&!k.After(r)&&!p.After(r)&&day.Sub(r)<=7*24*time.Hour&&day.Sub(p)<=3*24*time.Hour
}
func loadIntel(path,digest string,now time.Time)(*intelCatalog,error){
 bad:=errors.New("invalid or stale threat intelligence snapshot")
 if !intelSHA.MatchString(digest){return nil,bad}
 f,e:=os.Open(path);if e!=nil{return nil,bad};defer f.Close()
 fi,e:=f.Stat();if e!=nil||!fi.Mode().IsRegular()||fi.Mode().Perm()&0022!=0||fi.Size()>intelMax{return nil,bad}
 b,e:=io.ReadAll(io.LimitReader(f,intelMax+1));if e!=nil||len(b)>intelMax{return nil,bad}
 h:=sha256.Sum256(b);if hex.EncodeToString(h[:])!=digest{return nil,bad}
 var v intelCatalog
 if json.Unmarshal(b,&v)!=nil||v.Schema!="depscope-intel-v1"||!v.fresh(now)||len(v.KEV)<100||len(v.KEV)>10000||len(v.EPSS)<100000||len(v.EPSS)>1000000{return nil,bad}
 v.digest=digest;v.known=map[string]bool{}
 for _,c:=range v.KEV{if !intelCVE.MatchString(c)||v.known[c]{return nil,bad};v.known[c]=true}
 for c,p:=range v.EPSS{if !intelCVE.MatchString(c)||len(p)!=2{return nil,bad};for _,n:=range p{if math.IsNaN(n)||math.IsInf(n,0)||n<0||n>1{return nil,bad}}}
 return &v,nil
}
type intelRow struct {
 CVE string `json:"cve"`
 KEV string `json:"kev"`
 EPSS *float64 `json:"epss"`
 Percentile *float64 `json:"percentile"`
}
func (v *intelCatalog) lookup(c string)intelRow{
 r:=intelRow{CVE:c,KEV:"not-listed"};if v.known[c]{r.KEV="listed"}
 if p,ok:=v.EPSS[c];ok{r.EPSS=&p[0];r.Percentile=&p[1]}
 return r
}
func(s *Store)threatIntel(c *gin.Context,v *intelCatalog){
 ctx:=c.Request.Context();j,e:=s.Get(ctx,identity(c).UserID,c.Param("scan_id"));if e!=nil{respond(c,e);return}
 out:=gin.H{"scan_id":j.ScanID,"status":"unavailable","rows":[]intelRow{},"notice":"Exact CVE only. No CVE or missing score means unassessed; KEV absence is not proof of safety. EPSS estimates exploitation probability, not impact. Snapshot at report time, not scan time."}
 if !terminal(j.Status)||v==nil||!v.fresh(time.Now()){c.JSON(200,out);return}
 var ids []string
 e=s.DB.WithContext(ctx).Raw("SELECT DISTINCT vulnerability_id FROM findings WHERE scan_id=? AND scanner_type IN ('dependency','container') AND vulnerability_id ~ '^CVE-[0-9]{4}-[0-9]{4,19}$' ORDER BY vulnerability_id LIMIT 10001",j.ScanID).Scan(&ids).Error
 if e!=nil{respond(c,e);return}
 if len(ids)>10000{out["status"]="limit";c.JSON(200,out);return}
 rows:=make([]intelRow,0,len(ids));for _,id:=range ids{if intelCVE.MatchString(id){rows=append(rows,v.lookup(id))}}
 out["status"]="available";out["rows"]=rows;out["retrieved"]=v.Retrieved;out["kev_date"]=v.KEVDate;out["epss_date"]=v.EPSSDate;out["sha256"]=v.digest
 c.JSON(200,out)
}
