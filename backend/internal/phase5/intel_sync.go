package phase5
import(
 "context"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "time"
 "os"
 "net/http"
 "io"
 "bytes"
 "compress/gzip"
 "encoding/csv"
 "regexp"
 "strconv"
 "math"
 "strings"
 "gorm.io/gorm"
 "scanova/backend/internal/m6phase5"
)
func(s *Store) storeIntel(ctx context.Context,source,date,version string,data any,synced time.Time)error{
 raw,e:=json.Marshal(data);if e!=nil||len(raw)>intelMax{return ErrInvalid}
 h:=sha256.Sum256(raw);version+=":"+date+":"+hex.EncodeToString(h[:])
 count:=0;switch v:=data.(type){case map[string]bool:count=len(v);case map[string][]float64:count=len(v);default:return ErrInvalid}
 return s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB)error{if e:=tx.Exec(`INSERT INTO threat_intel_metadata(source,data_date,version,payload,synced_at)
 VALUES (?,CAST(? AS date),?,CAST(? AS jsonb),?)
 ON CONFLICT(source) DO UPDATE SET data_date=EXCLUDED.data_date,version=EXCLUDED.version,payload=EXCLUDED.payload,synced_at=EXCLUDED.synced_at
 WHERE threat_intel_metadata.data_date<=EXCLUDED.data_date AND threat_intel_metadata.synced_at<EXCLUDED.synced_at`,source,date,version,string(raw),synced).Error;e!=nil{return e}
 return tx.Exec("INSERT INTO threat_intel_snapshots(source,version,version_date,synced_at,record_count) VALUES (?,?,CAST(? AS date),?,?) ON CONFLICT(source,version) DO UPDATE SET synced_at=GREATEST(threat_intel_snapshots.synced_at,EXCLUDED.synced_at)",source,version,date,synced,count).Error})
}
func (s *Store) seedIntelligence(ctx context.Context, feed *feedIntel) error {
 v:=feed.get()
 if v==nil||!v.fresh(time.Now()){return errors.New("verified intelligence unavailable")}
 retrieved,e:=time.Parse("2006-01-02",v.Retrieved);if e!=nil{return e}
 if e=s.storeIntel(ctx,"kev",v.KEVDate,"verified-feed",v.known,retrieved);e!=nil{return e}
 return s.storeIntel(ctx,"epss",v.EPSSDate,"verified-feed",v.EPSS,retrieved)
}
var scoreDate=regexp.MustCompile(`score_date:([0-9]{4}-[0-9]{2}-[0-9]{2})`)
var modelVersion=regexp.MustCompile(`model_version:([A-Za-z0-9._-]{1,60})`)
func parseKEV(raw []byte,now time.Time)(string,string,map[string]bool,error){
 var v struct{DateReleased string `json:"dateReleased"`;CatalogVersion string `json:"catalogVersion"`;Count int `json:"count"`;Vulnerabilities []struct{CVE string `json:"cveID"`} `json:"vulnerabilities"`}
 if json.Unmarshal(raw,&v)!=nil||len(v.DateReleased)<10||v.Count!=len(v.Vulnerabilities)||v.Count<100||v.Count>10000{return "","",nil,ErrInvalid}
 date:=v.DateReleased[:10];when,e:=time.Parse("2006-01-02",date);if e!=nil||when.After(now){return "","",nil,ErrInvalid}
 known:=map[string]bool{};for _,x:=range v.Vulnerabilities{if !intelCVE.MatchString(x.CVE)||known[x.CVE]{return "","",nil,ErrInvalid};known[x.CVE]=true}
 version:="catalog";if regexp.MustCompile(`^[A-Za-z0-9._-]{1,60}$`).MatchString(v.CatalogVersion){version=v.CatalogVersion}
 return date,version,known,nil
}
func parseEPSS(raw []byte,now time.Time)(string,string,map[string][]float64,error){
 z,e:=gzip.NewReader(bytes.NewReader(raw));if e!=nil{return "","",nil,e};defer z.Close()
 b,e:=io.ReadAll(io.LimitReader(z,intelMax+1));if e!=nil||len(b)>intelMax{return "","",nil,ErrInvalid}
 header,body,ok:=strings.Cut(string(b),"\n");m:=scoreDate.FindStringSubmatch(header);model:=modelVersion.FindStringSubmatch(header)
 if !ok||len(m)!=2||len(model)!=2{return "","",nil,ErrInvalid}
 day,e:=time.Parse("2006-01-02",m[1]);if e!=nil||day.After(now)||now.UTC().Truncate(24*time.Hour).Sub(day)>3*24*time.Hour{return "","",nil,ErrInvalid}
 reader:=csv.NewReader(strings.NewReader(body));reader.FieldsPerRecord=3
 cols,e:=reader.Read();if e!=nil||strings.Join(cols,",")!="cve,epss,percentile"{return "","",nil,ErrInvalid}
 rows:=map[string][]float64{}
 for{r,e:=reader.Read();if e==io.EOF{break};if e!=nil||len(rows)>=1000000||!intelCVE.MatchString(r[0])||rows[r[0]]!=nil{return "","",nil,ErrInvalid}
  p,e:=strconv.ParseFloat(r[1],64);q,e2:=strconv.ParseFloat(r[2],64)
  if e!=nil||e2!=nil||math.IsNaN(p)||math.IsNaN(q)||p<0||p>1||q<0||q>1{return "","",nil,ErrInvalid};rows[r[0]]=[]float64{p,q}
 };if len(rows)<100000{return "","",nil,ErrInvalid}
 return m[1],model[1],rows,nil
}
func publicIntelClient()*http.Client{
 tr:=http.DefaultTransport.(*http.Transport).Clone();tr.Proxy=nil
 return &http.Client{Transport:tr,Timeout:120*time.Second,CheckRedirect:func(req *http.Request,via []*http.Request)error{
  if len(via)>=5||req.URL.Scheme!="https"||req.URL.User!=nil||req.URL.Port()!=""{return ErrInvalid}
  switch req.URL.Hostname(){case "epss.empiricalsecurity.com","github.com","release-assets.githubusercontent.com","objects.githubusercontent.com","raw.githubusercontent.com","epss.cyentia.com":return nil};return ErrInvalid
 }}
}
func downloadIntel(ctx context.Context,c *http.Client,url string,max int)([]byte,error){
 req,e:=http.NewRequestWithContext(ctx,"GET",url,nil);if e!=nil{return nil,e}
 res,e:=c.Do(req);if e!=nil{return nil,e};defer res.Body.Close()
 if res.StatusCode!=200||res.ContentLength>int64(max){return nil,ErrInvalid}
 raw,e:=io.ReadAll(io.LimitReader(res.Body,int64(max)+1));if e!=nil||len(raw)>max{return nil,ErrInvalid};return raw,nil
}
func(s *Store) fetchIntelligence(ctx context.Context,c *http.Client,warn func(string)){
 // Only these operator-defined public URLs. No scan inputs or credentials.
 now:=time.Now().UTC()
 if raw,e:=downloadIntel(ctx,c,"https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",20<<20);e==nil{
  d,v,p,e:=parseKEV(raw,now);if e!=nil||s.storeIntel(ctx,"kev",d,v,p,now)!=nil{warn("kev_sync_unavailable")}
 }else{warn("kev_sync_unavailable")}
 if raw,e:=downloadIntel(ctx,c,"https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",intelMax);e==nil{
  d,v,p,e:=parseEPSS(raw,now);if e!=nil||s.storeIntel(ctx,"epss",d,v,p,now)!=nil{warn("epss_sync_unavailable")}
 }else{warn("epss_sync_unavailable")}
}
func(s *Store) RunIntelligence(ctx context.Context,warn func(string)){
 v,_:=loadIntel(os.Getenv("DEPSCOPE_INTEL_PATH"),os.Getenv("DEPSCOPE_INTEL_SHA256"),time.Now())
 f:=&feedIntel{path:os.Getenv("DEPSCOPE_FEED_MANIFEST"),current:v}
 c:=publicIntelClient();defer c.CloseIdleConnections()
 timer:=time.NewTicker(12*time.Hour);defer timer.Stop()
 for{
  seed,stop:=context.WithTimeout(ctx,90*time.Second);if e:=s.seedIntelligence(seed,f);e!=nil{warn("verified_intel_seed_unavailable")};stop()
  if e:=s.recordMALGeneration(ctx);e!=nil{warn("mal_snapshot_unavailable")}
  s.fetchIntelligence(ctx,c,warn)
  select{case <-ctx.Done():return;case <-timer.C:}
 }
}

func(s *Store) recordMALGeneration(ctx context.Context)error{
 m,e:=ReadFeedManifest(os.Getenv("DEPSCOPE_FEED_MANIFEST"));if e!=nil{return e}
 cat,e:=m6phase5.LoadCatalog(m.CatalogPath,m.CatalogSHA);if e!=nil{return e}
 when,e:=time.Parse(time.RFC3339,m.Created);if e!=nil{return e}
 return s.DB.WithContext(ctx).Exec("INSERT INTO threat_intel_snapshots(source,version,version_date,synced_at,record_count) VALUES ('mal',?,CAST(? AS date),?,?) ON CONFLICT(source,version) DO NOTHING",cat.Digest,when.UTC().Format("2006-01-02"),when,cat.Count).Error
}
