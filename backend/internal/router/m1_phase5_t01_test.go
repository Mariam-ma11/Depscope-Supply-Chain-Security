package router

import(
 "archive/zip"
 "bytes"
 "crypto/sha256"
 "encoding/json"
 "io"
 "log/slog"
 "net/http"
 "net/http/httptest"
 "testing"
 "time"
 "scanova/backend/internal/config"
)
func TestM1P5SourcePreviewAuthorizationAndZIP(t *testing.T){
 var b bytes.Buffer;z:=zip.NewWriter(&b);w,e:=z.Create("go.mod");if e!=nil{t.Fatal(e)};w.Write([]byte("module test"));if e=z.Close();e!=nil{t.Fatal(e)}
 logger:=slog.New(slog.NewTextHandler(io.Discard,nil))
 repo:=&p4Repo{}
 cfg:=config.Config{Environment:"test",DevUserID:p4Owner,DemoAPIToken:p4Token,RateLimitPerMinute:1000}
 do:=func(r interface{ServeHTTP(http.ResponseWriter,*http.Request)},token,consent string)*httptest.ResponseRecorder{
  q:=httptest.NewRequest("POST","/api/v1/source-preview/zip",bytes.NewReader(b.Bytes()))
  q.Header.Set("Content-Type","application/zip");q.Header.Set("X-DEPSCOPE-Authorized",consent)
  if token!=""{q.Header.Set("Authorization","Bearer "+token)}
  rec:=httptest.NewRecorder();r.ServeHTTP(rec,q);return rec
 }
 t.Setenv("DEPSCOPE_SOURCE_PREVIEW_ENABLED","false")
 if rec:=do(NewWithRepository(cfg,logger,nil,repo),p4Token,"yes");rec.Code!=404{t.Fatal("disabled route exposed",rec.Code)}
 t.Setenv("DEPSCOPE_SOURCE_PREVIEW_ENABLED","true")
 r:=NewWithRepository(cfg,logger,nil,repo)
 if rec:=do(r,"","yes");rec.Code!=401{t.Fatal("unauthenticated preview",rec.Code)}
 if rec:=do(r,p4Token,"no");rec.Code!=400{t.Fatal("consent bypass",rec.Code)}
 rec:=do(r,p4Token,"yes")
 if rec.Code!=200{t.Fatal("valid ZIP preview",rec.Code,rec.Body.String())}
 var out struct{Source struct{Files int; Ecosystems []string}; ScanQueued bool `json:"scan_queued"`}
 if json.Unmarshal(rec.Body.Bytes(),&out)!=nil||out.Source.Files!=1||len(out.Source.Ecosystems)!=1||out.ScanQueued||repo.calls!=0{t.Fatal("unexpected response or persistence")}
 hash:=sha256.Sum256([]byte(p4Token))
 prod:=config.Config{Environment:"production",Reader:&config.Reader{OwnerID:p4Owner,Digest:hash[:],Expires:time.Now().Add(time.Hour)}}
 if rec:=do(NewWithRepository(prod,logger,nil,repo),p4Token,"yes");rec.Code!=404{t.Fatal("production preview exposed",rec.Code)}
}
