package phase5_test

import (
 "archive/zip"
 "bytes"
 "context"
 "encoding/json"
 "fmt"
 "io"
 "log/slog"
 "net/http"
 "net/http/httptest"
 "os"
 "testing"
 "time"
 "sync"
 "gorm.io/driver/postgres"
 "gorm.io/gorm"
 "gorm.io/gorm/logger"
 "scanova/backend/internal/config"
 "scanova/backend/internal/phase5"
 "scanova/backend/internal/router"
 "scanova/backend/internal/store"
)

func TestPostgresUXValidation(t *testing.T){
 dsn:=os.Getenv("DEPSCOPE_PHASE5_TEST_DB");if dsn==""{t.Skip("dedicated migrated PostgreSQL required")}
 db,e:=gorm.Open(postgres.Open(dsn),&gorm.Config{Logger:logger.Default.LogMode(logger.Silent)});if e!=nil{t.Fatal(e)}
 sqlDB,_:=db.DB();defer sqlDB.Close()
 svc:=phase5.New(db);ctx:=context.Background()
 suffix:=time.Now().UnixNano()
 tokenA,a,e:=svc.Issue(ctx,fmt.Sprintf("ux-a-%d@example.invalid",suffix),time.Hour);if e!=nil{t.Fatal(e)}
 tokenB,_,e:=svc.Issue(ctx,fmt.Sprintf("ux-b-%d@example.invalid",suffix),time.Hour);if e!=nil{t.Fatal(e)}
 repo:=store.NewPostgres(db)
 api:=httptest.NewServer(router.NewWithPhase5(config.Config{Environment:"test",Phase5Enabled:true,RateLimitPerMinute:500},slog.New(slog.NewTextHandler(io.Discard,nil)),nil,repo,nil,nil,svc));defer api.Close()
 type result struct{status int; code string; project string; err error}
 call:=func(token,method,path,contentType string,body []byte)result{
  req,e:=http.NewRequest(method,api.URL+"/api/v1"+path,bytes.NewReader(body));if e!=nil{return result{err:e}}
  req.Header.Set("Authorization","Bearer "+token);req.Header.Set("Content-Type",contentType)
  r,e:=api.Client().Do(req);if e!=nil{return result{err:e}};defer r.Body.Close()
  var v struct{Error struct{Code string};Project struct{ID string}}
  e=json.NewDecoder(r.Body).Decode(&v)
  return result{status:r.StatusCode,code:v.Error.Code,project:v.Project.ID,err:e}
 }
 body:=func(url,branch string)[]byte{b,_:=json.Marshal(map[string]string{"name":"UX fixture","repository_url":url,"default_branch":branch});return b}
 create:=func(token,url,branch string)result{return call(token,"POST","/projects","application/json",body(url,branch))}
 check:=func(r result,status int,code string){t.Helper();if r.err!=nil||r.status!=status||r.code!=code{t.Fatalf("unexpected response: HTTP %d code %s error %v",r.status,r.code,r.err)}}
 url:="https://github.com/octocat/Hello-World"
 x:=create(tokenA,url,"master");check(x,201,"")
 check(create(tokenA,url,"master"),409,"DUPLICATE_PROJECT")
 check(create(tokenA,"https://github.com/OCTOCAT/hello-world.git","master"),409,"DUPLICATE_PROJECT")
 check(create(tokenB,url,"master"),201,"")
 y:=create(tokenA,url,"main");check(y,201,"")
 check(call(tokenA,"PATCH","/projects/"+y.project,"application/json",[]byte(`{"default_branch":"master"}`)),409,"DUPLICATE_PROJECT")
 // A database unique index, not a check-then-insert race, arbitrates two concurrent requests.
 out:=make(chan result,2);var wg sync.WaitGroup
 for i:=0;i<2;i++{wg.Add(1);go func(){defer wg.Done();out<-create(tokenA,url,"race") }()};wg.Wait();close(out)
 successes,conflicts:=0,0
 for r:=range out{if r.err!=nil{t.Fatal(r.err)};if r.status==201{successes++}else if r.status==409&&r.code=="DUPLICATE_PROJECT"{conflicts++}else{t.Fatalf("unexpected race response %d %s",r.status,r.code)}}
 if successes!=1||conflicts!=1{t.Fatal("race invariant failed")}
 // A rejected source archive must not add projects or queue jobs.
 var b bytes.Buffer;w:=zip.NewWriter(&b);f,e:=w.Create("../outside");if e!=nil{t.Fatal(e)};_,_=f.Write([]byte("fixture"));if e=w.Close();e!=nil{t.Fatal(e)}
 check(call(tokenA,"POST","/phase5/zip-scans?authorized=yes&request_id=99999999-1111-2222-3333-444444444444","application/zip",b.Bytes()),400,"ZIP_UNSAFE_PATH")
 var count int64;if e=db.Raw("SELECT count(*) FROM projects WHERE owner_id=? AND repository_url LIKE 'zip://%'",a).Scan(&count).Error;e!=nil||count!=0{t.Fatal("rejected archive created project",e)}
 if e=db.Raw("SELECT count(*) FROM phase5_jobs WHERE owner_id=?",a).Scan(&count).Error;e!=nil||count!=0{t.Fatal("rejected archive created job",e)}
 // New report routes must remain tenant-scoped, even in historical fallback.
 sub,e:=svc.Submit(ctx,a,x.project,"88888888-1111-2222-3333-444444444444",nil);if e!=nil{t.Fatal(e)}
 for _,endpoint:=range []string{"actions","components?with_findings=true","report-summary"}{
  path:="/scans/"+sub.Scan.ID+"/"+endpoint;check(call(tokenA,"GET",path,"application/json",nil),409,"CONFLICT");check(call(tokenB,"GET",path,"application/json",nil),404,"NOT_FOUND")
 }
 if e=db.Exec("UPDATE phase5_jobs SET status='failed' WHERE scan_id=?",sub.Scan.ID).Error;e!=nil{t.Fatal(e)}
 if e=db.Exec("UPDATE scans SET status='failed' WHERE id=?",sub.Scan.ID).Error;e!=nil{t.Fatal(e)}
 for _,endpoint:=range []string{"actions","components?with_findings=true","report-summary"}{path:="/scans/"+sub.Scan.ID+"/"+endpoint;check(call(tokenA,"GET",path,"application/json",nil),200,"");check(call(tokenB,"GET",path,"application/json",nil),404,"NOT_FOUND")}
 // Verify migration behavior against a temporary table with duplicate historical IDs.
 tx:=db.Begin();if tx.Error!=nil{t.Fatal(tx.Error)};defer tx.Rollback()
 if e=tx.Exec("CREATE TEMP TABLE projects (id uuid PRIMARY KEY, owner_id uuid NOT NULL, repository_url text NOT NULL, default_branch text NOT NULL, created_at timestamptz NOT NULL) ON COMMIT DROP").Error;e!=nil{t.Fatal(e)}
 if e=tx.Exec("INSERT INTO projects VALUES (gen_random_uuid(),? ,?, 'master', now()-interval '1 day'),(gen_random_uuid(),?,?,'master',now())",a,url,a,"https://github.com/OCTOCAT/hello-world.git").Error;e!=nil{t.Fatal(e)}
 migration,e:=os.ReadFile("../../migrations/000013_project_repository_identity.up.sql");if e!=nil{t.Fatal(e)}
 if e=tx.Exec(string(migration)).Error;e!=nil{t.Fatal(e)}
 if e=tx.Raw("SELECT count(*) FROM projects").Scan(&count).Error;e!=nil||count!=2{t.Fatal("historical records lost",e)}
 if e=tx.Raw("SELECT count(*) FROM projects WHERE legacy_duplicate").Scan(&count).Error;e!=nil||count!=1{t.Fatal("legacy duplicate migration failed",e)}
}
