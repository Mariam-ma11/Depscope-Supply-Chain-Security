package phase5_test

import(
 "bytes"
 "context"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "log/slog"
 "net/http"
 "net/http/httptest"
 "os"
 "strings"
 "sync"
 "sync/atomic"
 "testing"
 "time"

 "gorm.io/driver/postgres"
 "gorm.io/gorm"
 "gorm.io/gorm/logger"
 "scanova/backend/internal/config"
 "scanova/backend/internal/phase5"
 "scanova/backend/internal/router"
 "scanova/backend/internal/store"
 "scanova/backend/pkg/scannercontract"
)
func TestPostgresQueueAuthLifecycle(t *testing.T){
 dsn:=os.Getenv("DEPSCOPE_PHASE5_TEST_DB");if dsn==""{t.Skip("dedicated migrated PostgreSQL required")}
 db,e:=gorm.Open(postgres.Open(dsn),&gorm.Config{Logger:logger.Default.LogMode(logger.Silent)});if e!=nil{t.Fatal("database unavailable")}
 sqlDB,_:=db.DB();defer sqlDB.Close()
 s:=phase5.New(db);ctx:=context.Background()
 if e=s.CheckSchema(ctx);e!=nil{t.Fatal(e)}
 tokenA,a,e:=s.Issue(ctx,"phase5-a@example.invalid",time.Hour);if e!=nil{t.Fatal(e)}
 tokenB,b,e:=s.Issue(ctx,"phase5-b@example.invalid",time.Hour);if e!=nil{t.Fatal(e)}
 if tokenA==tokenB||a==b{t.Fatal("identities collide")}
 var plaintext int64
 if e=db.Raw("SELECT count(*) FROM phase5_credentials WHERE encode(digest,'hex')=?",strings.TrimPrefix(tokenA,"dsp5_")).Scan(&plaintext).Error;e!=nil||plaintext!=0{t.Fatal("credential stored raw")}
 repo:=store.NewPostgres(db)
 cfg:=config.Config{Environment:"test",Phase5Enabled:true,RateLimitPerMinute:500}
 api:=httptest.NewServer(router.NewWithPhase5(cfg,slog.New(slog.NewTextHandler(io.Discard,nil)),nil,repo,nil,nil,s));defer api.Close()
 request:=func(token,method,path string,body any,want int)map[string]any{
  t.Helper();var buf bytes.Buffer;if body!=nil{_ = json.NewEncoder(&buf).Encode(body)}
  req,e:=http.NewRequest(method,api.URL+"/api/v1"+path,&buf);if e!=nil{t.Fatal(e)}
  req.Header.Set("Authorization","Bearer "+token);if body!=nil{req.Header.Set("Content-Type","application/json")}
  resp,e:=api.Client().Do(req);if e!=nil{t.Fatal(e)};defer resp.Body.Close()
  if resp.StatusCode!=want{t.Fatalf("%s %s status=%d want=%d",method,path,resp.StatusCode,want)}
  var out map[string]any;if resp.StatusCode!=204{if e=json.NewDecoder(resp.Body).Decode(&out);e!=nil{t.Fatal(e)}}
  return out
 }
 request("wrong","GET","/projects",nil,401)
 request(tokenA,"POST","/projects",map[string]any{"name":"Phase5 fixture","repository_url":"https://github.com/octocat/Hello-World","default_branch":"master"},201)
 list:=request(tokenA,"GET","/projects",nil,200)["projects"].([]any)
 p:=list[0].(map[string]any)["id"].(string)
 request(tokenB,"GET","/projects/"+p,nil,404)
 request(tokenB,"POST","/projects/"+p+"/isolated-scans",map[string]any{"authorized":true,"request_id":"11111111-2222-3333-4444-555555555551"},404)
 request(tokenA,"POST","/projects/"+p+"/isolated-scans",map[string]any{"authorized":false,"request_id":"11111111-2222-3333-4444-555555555552"},400)
 body:=map[string]any{"authorized":true,"request_id":"11111111-2222-3333-4444-555555555553"}
 out:=request(tokenA,"POST","/projects/"+p+"/isolated-scans",body,202)
 id:=out["scan"].(map[string]any)["id"].(string)
 again:=request(tokenA,"POST","/projects/"+p+"/isolated-scans",body,202)
 if again["reused"]!=true||again["scan"].(map[string]any)["id"]!=id{t.Fatal("idempotency failed")}
 for _,endpoint:=range []string{"","/job","/tasks","/findings","/sbom","/risk-summary","/package-risks","/unified-risk","/dependency-analysis"}{request(tokenB,"GET","/scans/"+id+endpoint,nil,404)}
 request(tokenB,"POST","/scans/"+id+"/cancel",map[string]any{},404)
 request(tokenA,"POST","/scans/"+id+"/execute-real",nil,404)
 request(tokenA,"POST","/scans/"+id+"/cancel",map[string]any{},202)
 v:=request(tokenA,"GET","/scans/"+id,nil,200);if v["scan"].(map[string]any)["status"]!="cancelled"{t.Fatal("queued cancellation failed")}
 retry:=request(tokenA,"POST","/scans/"+id+"/retry",map[string]any{"authorized":true,"request_id":"11111111-2222-3333-4444-555555555554"},202)
 fresh:=retry["scan"].(map[string]any)["id"].(string);if fresh==id{t.Fatal("retry overwrote history")}
 var claimed atomic.Int32;var j phase5.Job;var m sync.Mutex;var wg sync.WaitGroup
 for i:=0;i<12;i++{wg.Add(1);go func(){defer wg.Done();x,e:=s.Claim(ctx);if e==nil{claimed.Add(1);m.Lock();j=x;m.Unlock()}else if !errors.Is(e,phase5.ErrNotFound){t.Error(e)}}()}
 wg.Wait();if claimed.Load()!=1||j.ScanID!=fresh{t.Fatal("duplicate or missing lease")}
 commit:=strings.Repeat("a",40);if e=s.Pin(ctx,j,commit);e!=nil{t.Fatal(e)}
 if e=s.BeginTask(ctx,j,"secret");e!=nil{t.Fatal(e)}
 result:=scannercontract.Result{ContractVersion:scannercontract.ContractVersion,ScanID:j.ScanID,ScannerType:scannercontract.Secret,Status:scannercontract.Completed,Findings:[]scannercontract.Finding{{ID:"fixture",Title:"Potential secret: generic-api-key",Severity:scannercontract.High,Category:"secret",EvidenceRedacted:"[REDACTED]",FilePath:"[REDACTED]"}},Errors:[]scannercontract.ScanError{}}
 if e=s.FinishTask(ctx,j,"secret",&result,"",t.TempDir());e!=nil{t.Fatal(e)}
 if e=db.Exec("UPDATE phase5_jobs SET lease_until=now()-interval '1 second' WHERE scan_id=?",fresh).Error;e!=nil{t.Fatal(e)}
 if e=s.Reap(ctx);e!=nil{t.Fatal(e)}
 if e=s.Pulse(ctx,j);!errors.Is(e,phase5.ErrLease){t.Fatal("stale worker not fenced",e)}
 recovered,e:=s.Get(ctx,a,fresh);if e!=nil||recovered.Status!="partial"{t.Fatal("recovery lost completed task")}
 findings:=request(tokenA,"GET","/scans/"+fresh+"/findings",nil,200)["findings"].([]any)
 if len(findings)!=1||findings[0].(map[string]any)["evidence_redacted"]!="[REDACTED]"{t.Fatal("original persistence or redaction failed")}
 // Running cancellation is cooperative, no result accepted after cancellation.
 x,e:=s.Submit(ctx,a,p,"11111111-2222-3333-4444-555555555555",nil);if e!=nil{t.Fatal(e)}
 job,e:=s.Claim(ctx);if e!=nil||job.ScanID!=x.Scan.ID{t.Fatal("claim",e)}
 if _,e=s.Cancel(ctx,a,job.ScanID);e!=nil{t.Fatal(e)}
 if e=s.Pulse(ctx,job);!errors.Is(e,phase5.ErrCancelled){t.Fatal("cancel not observed",e)}
 if e=s.Finish(ctx,job,"CANCELLED");e!=nil{t.Fatal(e)}
 // Concurrent admission cap per user, then cancel all admitted jobs.
 var admitted atomic.Int32;ids:=[]string{}
 for i:=0;i<12;i++{wg.Add(1);go func(i int){defer wg.Done();x,e:=s.Submit(ctx,a,p,fmt.Sprintf("22222222-3333-4444-5555-%012d",i),nil);if e==nil{admitted.Add(1);m.Lock();ids=append(ids,x.Scan.ID);m.Unlock()}else if !errors.Is(e,phase5.ErrCapacity){t.Error(e)}}(i)}
 wg.Wait();if admitted.Load()!=3{t.Fatalf("expected 3 admitted got %d",admitted.Load())}
 for _,id:=range ids{if _,e=s.Cancel(ctx,a,id);e!=nil{t.Fatal(e)}}
 request(tokenA,"POST","/phase5/logout",nil,204)
 request(tokenA,"GET","/projects",nil,401)
 if e=db.Exec("UPDATE phase5_credentials SET expires_at=created_at+interval '1 second' WHERE user_id=?",b).Error;e!=nil{t.Fatal(e)}
 time.Sleep(1100*time.Millisecond);request(tokenB,"GET","/projects",nil,401)
 t.Log("PASS owner isolation, real PostgreSQL admission/idempotency, cancellation/retry, lease fencing, normalized persistence, credential expiry/revocation")
}
