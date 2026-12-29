package phase5

import (
 "context"
 "crypto/hmac"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "fmt"
 "io"
 "mime"
 "net/http"
 "os"
 "strconv"
 "strings"

 "github.com/gin-gonic/gin"
 "scanova/backend/internal/middleware"
 "scanova/backend/internal/sourceprep"
 "scanova/backend/internal/validation"
)

type HookConfig struct { Owner, Project, Repository, Branch, Secret string; RepositoryID int64 }
type hookPayload struct {
 Ref string `json:"ref"`
 After string `json:"after"`
 Deleted bool `json:"deleted"`
 Action string `json:"action"`
 Repository struct { ID int64 `json:"id"`; Name string `json:"full_name"` } `json:"repository"`
 PullRequest struct {
  Head struct { SHA string `json:"sha"`; Repo struct { ID int64 `json:"id"` } `json:"repo"` } `json:"head"`
  Base struct { Ref string `json:"ref"`; Repo struct { ID int64 `json:"id"` } `json:"repo"` } `json:"base"`
 } `json:"pull_request"`
}
func (h HookConfig) valid() bool {
 return validation.UUID(h.Owner)&&validation.UUID(h.Project)&&h.RepositoryID>0&&h.Branch!=""&&len(h.Secret)>=32&&len(h.Secret)<=512&&strings.TrimSpace(h.Secret)==h.Secret&&!strings.ContainsAny(h.Secret,"\r\n")&&strings.HasPrefix(h.Repository,"https://github.com/")&&sourceprep.Validate(sourceprep.Request{Repository:h.Repository,Branch:h.Branch,Authorized:true})==nil
}
// Same repository/project/commit always gets the same request UUID, even after
// restart, redelivery, or a replay with a different unsigned delivery header.
func hookRequest(h HookConfig, commit string) string {
 b:=sha256.Sum256([]byte("depscope-m7-v1\x00"+h.Owner+"\x00"+h.Project+"\x00"+h.Repository+"\x00"+h.Branch+"\x00"+commit))
 b[6]=(b[6]&15)|0x80;b[8]=(b[8]&63)|0x80
 return fmt.Sprintf("%x-%x-%x-%x-%x",b[:4],b[4:6],b[6:8],b[8:10],b[10:16])
}
type hookSubmit func(context.Context,string,string,string,Selection)(Submission,error)
func newHook(h HookConfig,submit hookSubmit) http.Handler {
 return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  w.Header().Set("Cache-Control","no-store")
  if !h.valid()||submit==nil{http.Error(w,"integration unavailable",503);return}
  if r.Method!="POST"{http.Error(w,"method not allowed",405);return}
  for _,k:=range []string{"Content-Type","X-Hub-Signature-256","X-GitHub-Event","X-GitHub-Delivery"}{if len(r.Header.Values(k))!=1{http.Error(w,"invalid webhook headers",400);return}}
  ct,_,e:=mime.ParseMediaType(r.Header.Get("Content-Type"));if e!=nil||ct!="application/json"{http.Error(w,"invalid content type",415);return}
  raw,e:=io.ReadAll(http.MaxBytesReader(w,r.Body,2<<20));if e!=nil{http.Error(w,"payload rejected",413);return}
  sig:=r.Header.Get("X-Hub-Signature-256")
  got,e:=hex.DecodeString(strings.TrimPrefix(sig,"sha256="));mac:=hmac.New(sha256.New,[]byte(h.Secret));mac.Write(raw)
  if !strings.HasPrefix(sig,"sha256=")||e!=nil||!hmac.Equal(got,mac.Sum(nil)){http.Error(w,"signature rejected",401);return}
  if !validation.UUID(r.Header.Get("X-GitHub-Delivery")){http.Error(w,"invalid delivery",400);return}
  var p hookPayload
  if json.Unmarshal(raw,&p)!=nil{http.Error(w,"invalid payload",400);return}
  if p.Repository.ID!=h.RepositoryID||!strings.EqualFold("https://github.com/"+p.Repository.Name,h.Repository){http.Error(w,"repository not authorized",403);return}
  var sha string
  switch r.Header.Get("X-GitHub-Event"){
  case "push":
   if p.Deleted||p.Ref!="refs/heads/"+h.Branch{w.WriteHeader(204);return};sha=p.After
  case "pull_request":
   if (p.Action!="opened"&&p.Action!="reopened"&&p.Action!="synchronize")||p.PullRequest.Base.Ref!=h.Branch||p.PullRequest.Head.Repo.ID!=h.RepositoryID||p.PullRequest.Base.Repo.ID!=h.RepositoryID{w.WriteHeader(204);return};sha=p.PullRequest.Head.SHA
  default:w.WriteHeader(204);return
  }
  sha=strings.ToLower(sha)
  if len(sha)!=40||sha==strings.Repeat("0",40)||sourceprep.Validate(sourceprep.Request{Repository:h.Repository,Commit:sha,Authorized:true})!=nil{http.Error(w,"invalid commit",400);return}
  out,e:=submit(r.Context(),h.Owner,h.Project,hookRequest(h,sha),Selection{Commit:sha,Branch:h.Branch,ExpectedRepository:h.Repository,ExpectedBranch:h.Branch})
  if e!=nil{w.Header().Set("Retry-After","30");http.Error(w,"queue unavailable; redeliver",503);return}
  w.Header().Set("Content-Type","application/json")
  w.WriteHeader(202);_ = json.NewEncoder(w).Encode(map[string]any{"scan_id":out.Job.ScanID,"commit":sha,"reused":out.Reused})
 })
}
func registerGitHubWebhook(v1 *gin.RouterGroup,s *Store){
 secret:=os.Getenv("DEPSCOPE_M7_WEBHOOK_SECRET")
 if secret==""{return} // not exposed by default
 id,_:=strconv.ParseInt(os.Getenv("DEPSCOPE_M7_REPOSITORY_ID"),10,64)
 h:=HookConfig{Owner:os.Getenv("DEPSCOPE_M7_OWNER"),Project:os.Getenv("DEPSCOPE_M7_PROJECT"),Repository:os.Getenv("DEPSCOPE_M7_REPOSITORY"),Branch:os.Getenv("DEPSCOPE_M7_BRANCH"),Secret:secret,RepositoryID:id}
 v1.POST("/github/webhook",middleware.RateLimit(60),gin.WrapH(newHook(h,s.SubmitSelected)))
}
