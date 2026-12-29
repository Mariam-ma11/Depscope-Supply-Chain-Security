package phase5

import(
 "bytes"
 "context"
 "crypto/hmac"
 "crypto/sha256"
 "fmt"
 "net/http/httptest"
 "strings"
 "testing"

 "scanova/backend/internal/m6phase5"
 "scanova/backend/internal/models"
)
func TestM7Webhook(t *testing.T){
 h:=HookConfig{Owner:"11111111-1111-1111-1111-111111111111",Project:"22222222-2222-2222-2222-222222222222",Repository:"https://github.com/example/test",RepositoryID:123,Branch:"old-version",Secret:strings.Repeat("s",32)}
 sha:=strings.Repeat("a",40);n:=0;keys:=map[string]bool{}
 handler:=newHook(h,func(_ context.Context,o,p,k string,s Selection)(Submission,error){
  if o!=h.Owner||p!=h.Project||s.Commit!=sha||s.ExpectedRepository!=h.Repository||s.ExpectedBranch!=h.Branch{t.Fatal("scope lost")}
  n++;reused:=keys[k];keys[k]=true;return Submission{Job:Job{ScanID:"fixture"},Reused:reused},nil
 })
 push:=fmt.Sprintf(`{"repository":{"id":123,"full_name":"example/test"},"ref":"refs/heads/old-version","after":"%s"}`,sha)
 pr:=fmt.Sprintf(`{"repository":{"id":123,"full_name":"example/test"},"action":"opened","pull_request":{"head":{"sha":"%s","repo":{"id":123}},"base":{"ref":"old-version","repo":{"id":123}}}}`,sha)
 call:=func(body,kind,secret,delivery string,want int){
  t.Helper();mac:=hmac.New(sha256.New,[]byte(secret));mac.Write([]byte(body))
  r:=httptest.NewRequest("POST","/github/webhook",bytes.NewBufferString(body));r.Header.Set("Content-Type","application/json");r.Header.Set("X-Hub-Signature-256",fmt.Sprintf("sha256=%x",mac.Sum(nil)));r.Header.Set("X-GitHub-Event",kind);r.Header.Set("X-GitHub-Delivery",delivery)
  w:=httptest.NewRecorder();handler.ServeHTTP(w,r);if w.Code!=want{t.Fatalf("got %d want %d",w.Code,want)}
 }
 d:="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
 call(push,"push","wrong",d,401)
 call(strings.Replace(push,"123","124",1),"push",h.Secret,d,403)
 call(strings.Replace(push,"old-version","main",1),"push",h.Secret,d,204)
 call(strings.Replace(pr,`"head":{"sha":"`+sha+`","repo":{"id":123}}`,`"head":{"sha":"`+sha+`","repo":{"id":999}}`,1),"pull_request",h.Secret,d,204)
 call(push,"push",h.Secret,d,202)
 call(push,"push",h.Secret,"bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee",202)
 call(pr,"pull_request",h.Secret,d,202)
 if n!=3||len(keys)!=1{t.Fatal("commit idempotency/scope failed")}
}
func TestM7StrictGate(t *testing.T){
 sha:=strings.Repeat("a",40);j:=Job{ScanID:"fixture",Status:"completed",ResolvedCommit:&sha}
 tasks:=[]models.ScanTask{};for _,k:=range kinds{tasks=append(tasks,models.ScanTask{ScanID:j.ScanID,ScannerType:k,Status:"completed"})}
 m:=&m6phase5.Report{CatalogStatus:"exact-versions"}
 if g:=evaluateGate(j,sha,tasks,0,0,0,m);g.Decision!="passed"{t.Fatal(g)}
 for _,n:=range []int64{1,100}{if g:=evaluateGate(j,sha,tasks,n,0,0,m);g.Decision!="blocked"||g.Reason!="policy_findings"{t.Fatal(g)}}
 if evaluateGate(j,sha,tasks,0,1,0,m).Decision!="blocked"||evaluateGate(j,sha,tasks,0,0,1,m).Decision!="blocked"||evaluateGate(j,sha,tasks,0,0,0,nil).Decision!="blocked"{t.Fatal("unsafe gate")}
 if evaluateGate(j,strings.Repeat("b",40),tasks,0,0,0,m).Decision!="blocked"{t.Fatal("wrong commit")}
 if evaluateGate(j,sha,tasks[:3],0,0,0,m).Decision!="blocked"{t.Fatal("missing task")}
 j.Status="partial";if evaluateGate(j,sha,tasks,0,0,0,m).Decision!="blocked"{t.Fatal("partial passed")}
 j.Status="running";if evaluateGate(j,sha,tasks,0,0,0,m).Decision!="pending"{t.Fatal("running passed")}
 j.Status="completed";m.Rows=[]m6phase5.Row{{Signals:[]m6phase5.Signal{{Rule:"published-mal-advisory"}}}}
 if evaluateGate(j,sha,tasks,0,0,0,m).KnownMalicious!=1||evaluateGate(j,sha,tasks,0,0,0,m).Decision!="blocked"{t.Fatal("malicious passed")}
}
