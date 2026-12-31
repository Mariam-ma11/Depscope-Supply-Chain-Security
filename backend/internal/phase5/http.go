package phase5

import(
 "bytes"
 "context"
 "encoding/json"
 "errors"
 "io"
 "net/http"
 "os"
 "time"
 "strings"

 "github.com/gin-gonic/gin"
 "scanova/backend/internal/api"
 "scanova/backend/internal/handlers"
 "scanova/backend/internal/middleware"
 "scanova/backend/internal/store"
 "scanova/backend/internal/validation"
)
func(s *Store)CheckSchema(ctx context.Context)error{
 var n int64
 if e:=s.DB.WithContext(ctx).Raw("SELECT count(tool_version) FROM scan_tasks WHERE false").Scan(&n).Error;e!=nil{return e}
 if e:=s.DB.WithContext(ctx).Raw("SELECT count(*) FROM scan_supply_chain_reports WHERE false").Scan(&n).Error;e!=nil{return e}
 if e:=s.DB.WithContext(ctx).Raw("SELECT count(legacy_duplicate) FROM projects WHERE false").Scan(&n).Error;e!=nil{return e}
 var indexReady bool
 if e:=s.DB.WithContext(ctx).Raw("SELECT EXISTS (SELECT 1 FROM pg_index WHERE indexrelid=to_regclass('uq_projects_active_repository_branch') AND indisvalid AND indisunique)").Scan(&indexReady).Error;e!=nil{return e};if !indexReady{return errors.New("project repository identity migration required")}
 if e:=s.DB.WithContext(ctx).Raw("SELECT count(email_enabled) FROM phase5_monitors WHERE false").Scan(&n).Error;e!=nil{return e}
 if e:=s.DB.WithContext(ctx).Raw("SELECT count(ciphertext) FROM phase5_zip_inputs WHERE false").Scan(&n).Error;e!=nil{return e}
 if e:=s.DB.WithContext(ctx).Raw("SELECT count(*) FROM phase5_email_outbox WHERE false").Scan(&n).Error;e!=nil{return e}
 if e:=s.DB.WithContext(ctx).Raw("SELECT count(*) FROM phase5_jobs WHERE false").Scan(&n).Error;e!=nil{return e}
 if e:=s.DB.WithContext(ctx).Raw("SELECT count(*) FROM phase5_credentials WHERE false").Scan(&n).Error;e!=nil{return e}
 if e:=s.DB.WithContext(ctx).Raw("SELECT count(*) FROM sbom_graph_reports WHERE false").Scan(&n).Error;e!=nil{return e}
 if e:=s.DB.WithContext(ctx).Raw("SELECT count(*) FROM secret_analysis_reports WHERE false").Scan(&n).Error;e!=nil{return e}
 if e:=s.DB.WithContext(ctx).Raw("SELECT count(*) FROM container_analysis_reports WHERE false").Scan(&n).Error;e!=nil{return e}
 return s.DB.WithContext(ctx).Raw("SELECT count(*) FROM malicious_package_reports WHERE false").Scan(&n).Error
}
func respond(c *gin.Context,e error){
 switch{
 case errors.Is(e,ErrUnauthorized):c.Header("WWW-Authenticate",`Bearer realm="depscope"`);api.Failure(c,401,"UNAUTHORIZED","Valid unexpired personal access token required")
 case errors.Is(e,ErrNotFound):api.Failure(c,404,"NOT_FOUND","Resource not found")
 case errors.Is(e,ErrInvalid):api.Failure(c,400,"INVALID_REQUEST","Invalid or unsupported source or request")
 case errors.Is(e,ErrConflict):api.Failure(c,409,"CONFLICT","Scan state or idempotency key conflict")
 case errors.Is(e,ErrZIPKey):api.Failure(c,503,"ZIP_ENCRYPTION_UNAVAILABLE","ZIP uploads require operator encryption configuration")
 case errors.Is(e,ErrCapacity):c.Header("Retry-After","30");api.Failure(c,429,"QUEUE_FULL","Scan queue is busy; retry later with the same request ID")
 default:api.Failure(c,503,"SERVICE_UNAVAILABLE","Database or queue unavailable")
 }
}
func identity(c *gin.Context)Identity{v,_:=c.Get("phase5_identity");id,_:=v.(Identity);return id}
func auth(s *Store)gin.HandlerFunc{return func(c *gin.Context){
 c.Header("Cache-Control","no-store")
 values:=c.Request.Header.Values("Authorization");token,ok:=strings.CutPrefix(c.GetHeader("Authorization"),"Bearer ")
 if len(values)!=1||!ok{respond(c,ErrUnauthorized);return}
 id,e:=s.Authenticate(c.Request.Context(),token);if e!=nil{respond(c,e);return};c.Set("phase5_identity",id);c.Next()
}}
func request(c *gin.Context,dst any)error{
 if strings.ToLower(strings.TrimSpace(strings.Split(c.GetHeader("Content-Type"),";")[0]))!="application/json"{return ErrInvalid}
 c.Request.Body=http.MaxBytesReader(c.Writer,c.Request.Body,4096)
 d:=json.NewDecoder(c.Request.Body);var raw json.RawMessage
 if d.Decode(&raw)!=nil{return ErrInvalid};raw=bytes.TrimSpace(raw);if len(raw)==0||raw[0]!='{'{return ErrInvalid}
 var trailing any;if d.Decode(&trailing)!=io.EOF{return ErrInvalid}
 d=json.NewDecoder(bytes.NewReader(raw));d.DisallowUnknownFields();if d.Decode(dst)!=nil{return ErrInvalid};return nil
}
type submitBody struct{Authorized bool `json:"authorized"`;RequestID string `json:"request_id"`;Branch string `json:"branch,omitempty"`;Commit string `json:"commit,omitempty"`}
func jobAdvice(j Job)gin.H{
 code:="";if j.ErrorCode!=nil{code=*j.ErrorCode}
 if j.SourceKind=="zip"{switch code{case "SOURCE_ACQUISITION_FAILED","ZIP_EXPIRED":return gin.H{"cause":"ZIP expired, was invalid or could not be extracted safely.","action":"Create a new ZIP without .git or generated files and upload again."};default:if j.Status=="partial"{return gin.H{"cause":"ZIP contains only the uploaded snapshot; Git history and built image are not available.","action":"Review task coverage; upload a revised ZIP or scan an authorized GitHub repository."}}}}
 switch code{
 case "SOURCE_ACQUISITION_FAILED":return gin.H{"cause":"Repository or selected branch could not be downloaded, or archive exceeded safe limits.","action":"Verify access, URL and branch; retry after the issue is resolved."}
 case "WORKER_INTERRUPTED","RESULT_PERSISTENCE_FAILED":return gin.H{"cause":"Worker or storage interrupted before all results were saved.","action":"Check service availability and retry as a new scan."}
 case "CANCELLED":return gin.H{"cause":"Scan terminated by request.","action":"Retry if you still want to inspect this repository."}
 default:if j.Status=="partial"{return gin.H{"cause":"Some scanner evidence or coverage is incomplete.","action":"Inspect task status; update advisory data or provide approved image evidence."}};return gin.H{}
 }
}
func Register(v1 *gin.RouterGroup,s *Store,repo store.Repository,rate int){
 intel,_:=loadIntel(os.Getenv("DEPSCOPE_INTEL_PATH"),os.Getenv("DEPSCOPE_INTEL_SHA256"),time.Now());feed:=&feedIntel{path:os.Getenv("DEPSCOPE_FEED_MANIFEST"),current:intel}
 registerGitHubWebhook(v1,s)
 p:=v1.Group("");p.Use(middleware.RateLimit(rate),auth(s));s.monitorRoutes(p);p.GET("/accuracy",s.accuracyEndpoint)
 bind:=func(fn func(*handlers.Handler,*gin.Context))gin.HandlerFunc{return func(c *gin.Context){fn(handlers.New(repo,identity(c).UserID),c)}}
 p.GET("/phase5/me",func(c *gin.Context){c.JSON(200,gin.H{"user":identity(c),"mode":"isolated","access":"invited","coverage":"source-only; dependency advisory and container image coverage may be partial"})})
 p.GET("/phase5/operations",func(c *gin.Context){s.operations(c)})
 p.POST("/phase5/logout",func(c *gin.Context){if e:=s.Revoke(c.Request.Context(),identity(c));e!=nil{respond(c,e);return};c.Status(204)})
 p.GET("/projects",bind((*handlers.Handler).ListProjects))
 p.POST("/projects",bind((*handlers.Handler).CreateProject))
 p.GET("/projects/:project_id",bind((*handlers.Handler).GetProject))
 p.PATCH("/projects/:project_id",bind((*handlers.Handler).UpdateProject))
 p.GET("/projects/:project_id/branch-coverage",s.branchCoverage)
 p.GET("/projects/:project_id/scans",bind((*handlers.Handler).ListScans))
 p.GET("/scans/:scan_id",bind((*handlers.Handler).GetScan))
 p.GET("/scans/:scan_id/tasks",bind((*handlers.Handler).ListScanTasks))
 p.GET("/scans/:scan_id/findings",bind((*handlers.Handler).ListFindings))
 p.GET("/scans/:scan_id/package-risks",bind((*handlers.Handler).ListPackageRisks))
 p.GET("/scans/:scan_id/unified-risk",bind((*handlers.Handler).UnifiedRisk))
 p.GET("/scans/:scan_id/dependency-analysis",bind((*handlers.Handler).GetDependencyAnalysis))
 p.GET("/scans/:scan_id/sbom",bind((*handlers.Handler).ListSBOM))
 p.GET("/scans/:scan_id/malicious-package-review",func(c *gin.Context){s.maliciousReview(c)})
 p.GET("/scans/:scan_id/container-analysis",func(c *gin.Context){s.containerAnalysis(c)})
 p.GET("/scans/:scan_id/secret-analysis",func(c *gin.Context){s.secretAnalysis(c)})
 p.GET("/scans/:scan_id/sbom-graph",func(c *gin.Context){s.graph(c)})
 p.GET("/scans/:scan_id/risk-summary",bind((*handlers.Handler).GetRisk))
 p.POST("/phase5/zip-scans",s.uploadZIP)
 p.POST("/projects/:project_id/isolated-scans",func(c *gin.Context){
  var b submitBody;if request(c,&b)!=nil||!b.Authorized||!validation.UUID(b.RequestID){respond(c,ErrInvalid);return}
  if b.Branch!=""&&b.Commit!=""{respond(c,ErrInvalid);return}
  out,e:=s.SubmitSelected(c.Request.Context(),identity(c).UserID,c.Param("project_id"),b.RequestID,Selection{Branch:b.Branch,Commit:b.Commit});if e!=nil{respond(c,e);return};c.JSON(202,out)
 })
 p.GET("/scans/:scan_id/actions",func(c *gin.Context){s.supplyEndpoint(c,"actions")})
 p.GET("/scans/:scan_id/actions/:action_id/verify",s.verifyUpgradeEndpoint)
 p.GET("/scans/:scan_id/components",func(c *gin.Context){s.supplyEndpoint(c,"components")})
 p.GET("/scans/:scan_id/report-summary",func(c *gin.Context){s.supplyEndpoint(c,"summary")})
 p.GET("/scans/:scan_id/threat-intel",func(c *gin.Context){s.threatIntel(c,feed.get())})
 p.GET("/scans/:scan_id/security-gate",func(c *gin.Context){s.securityGate(c)})
 p.GET("/scans/:scan_id/job",func(c *gin.Context){j,e:=s.Get(c.Request.Context(),identity(c).UserID,c.Param("scan_id"));if e!=nil{respond(c,e);return};c.JSON(200,gin.H{"job":j,"advice":jobAdvice(j)})})
 p.POST("/scans/:scan_id/cancel",func(c *gin.Context){j,e:=s.Cancel(c.Request.Context(),identity(c).UserID,c.Param("scan_id"));if e!=nil{respond(c,e);return};c.JSON(202,gin.H{"job":j,"advice":jobAdvice(j)})})
 p.POST("/scans/:scan_id/retry",func(c *gin.Context){
  var b submitBody;if request(c,&b)!=nil||!b.Authorized||!validation.UUID(b.RequestID){respond(c,ErrInvalid);return}
  if b.Branch!=""||b.Commit!=""{respond(c,ErrInvalid);return}
  owner,id:=identity(c).UserID,c.Param("scan_id")
  if _,e:=s.Get(c.Request.Context(),owner,id);e!=nil{respond(c,e);return}
  scan,e:=repo.GetScan(c.Request.Context(),owner,id);if e!=nil{respond(c,ErrNotFound);return}
  out,e:=s.Submit(c.Request.Context(),owner,scan.ProjectID,b.RequestID,&id);if e!=nil{respond(c,e);return};c.JSON(202,out)
 })
}
