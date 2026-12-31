// Separate dedicated worker process; do not mount Docker socket into API service.
package main
import(
 "context";"errors";"fmt";"log/slog";"os";"os/signal";"path/filepath";"strings";"syscall";"time"
 "scanova/backend/internal/vulnerabilityprocessing";"scanova/backend/internal/config";"scanova/backend/internal/database";"scanova/backend/internal/phase5";"scanova/backend/internal/sandbox";"scanova/backend/internal/sourceprep";"scanova/backend/pkg/scannercontract";"scanova/backend/internal/validation";"scanova/backend/internal/m6phase5";"regexp";"strconv"
)
func privateRoot(path string)(string,error){
 if !filepath.IsAbs(path)||path=="/"{return "",errors.New("private absolute worker path required")}
 if e:=os.MkdirAll(path,0700);e!=nil{return "",e}
 abs,e:=filepath.EvalSymlinks(path);if e!=nil||abs!=filepath.Clean(path){return "",errors.New("symlinked path rejected")}
 i,e:=os.Stat(abs);if e!=nil||!i.IsDir()||i.Mode().Perm()!=0700{return "",errors.New("worker directory must be private (0700)")}
 return abs,nil
}
func run(ctx context.Context,logger *slog.Logger)error{
 cfg,e:=config.Load();if e!=nil||!cfg.Phase5Enabled||os.Getenv("DEPSCOPE_DEDICATED_WORKER")!="yes"{return errors.New("explicit Phase 5 dedicated worker configuration required")}
 db,e:=database.Open(ctx,cfg);if e!=nil{return e};defer db.Close()
 s:=phase5.New(db.DB);if e=s.CheckSchema(ctx);e!=nil{return errors.New("phase 5 migration required")}
 // Only one worker owns this database's dedicated runtime. No concurrent startup janitor.
 conn,e:=db.SQL.Conn(ctx);if e!=nil{return e};defer conn.Close()
 var locked bool;if e=conn.QueryRowContext(ctx,"SELECT pg_try_advisory_lock(75801635)").Scan(&locked);e!=nil||!locked{return errors.New("worker already active or lock unavailable")}
 defer conn.ExecContext(context.Background(),"SELECT pg_advisory_unlock(75801635)")
 work,e:=privateRoot(os.Getenv("DEPSCOPE_PHASE5_WORK_ROOT"));if e!=nil{return e}
 artifacts,e:=privateRoot(os.Getenv("DEPSCOPE_PHASE5_ARTIFACT_DIR"));if e!=nil{return e}
 if artifacts==work||strings.HasPrefix(artifacts,work+string(filepath.Separator))||strings.HasPrefix(work,artifacts+string(filepath.Separator)){return errors.New("worker and artifact roots must be distinct")}
 socket:=os.Getenv("DEPSCOPE_DOCKER_SOCKET");if socket==""{socket="/var/run/docker.sock"}
 var provider vulnerabilityprocessing.Provider
 var hybrid *vulnerabilityprocessing.HybridOSV
 hybridOwner,hybridRepo:=os.Getenv("DEPSCOPE_HYBRID_OWNER"),os.Getenv("DEPSCOPE_HYBRID_REPOSITORY")
 switch os.Getenv("DEPSCOPE_PHASE5_ADVISORY_MODE"){
 case "","offline":
 case "online":provider=vulnerabilityprocessing.NewCachedOSV(vulnerabilityprocessing.NewOSVClient())
 case "hybrid":
  if !validation.UUID(hybridOwner)||sourceprep.Validate(sourceprep.Request{Repository:hybridRepo,Authorized:true})!=nil{return errors.New("hybrid mode requires a single operator-approved owner and repository")}
  hybrid=vulnerabilityprocessing.NewHybridOSV(vulnerabilityprocessing.NewOSVClient())
 default:return errors.New("invalid advisory mode")
 }
 jobs:=2
 if raw:=os.Getenv("DEPSCOPE_PHASE5_CONCURRENT_JOBS");raw!=""{jobs,e=strconv.Atoi(raw);if e!=nil||jobs<1||jobs>4{return errors.New("concurrent jobs must be 1 to 4")}}
 image:=os.Getenv("DEPSCOPE_ISOLATED_IMAGE")
 feedPath:=os.Getenv("DEPSCOPE_FEED_MANIFEST");var feed phase5.FeedManifest
 if feedPath!=""{feed,e=phase5.ReadFeedManifest(feedPath);if e!=nil{return e};image=feed.Image}
 runner,e:=sandbox.New(sandbox.Config{Image:image,Socket:socket,Timeout:3*time.Minute,AdvisoryProvider:provider});if e!=nil{return e}
 var hybridRunner *sandbox.Runner
 if hybrid!=nil{hybridRunner,e=sandbox.New(sandbox.Config{Image:image,Socket:socket,Timeout:3*time.Minute,AdvisoryProvider:hybrid});if e!=nil{return e}}
 clean,stop:=context.WithTimeout(ctx,30*time.Second);e=runner.CleanupOrphans(clean);stop();if e!=nil{return e}
 temp:=filepath.Join(work,"runtime-tmp");if e=os.RemoveAll(temp);e!=nil{return e};if e=os.Mkdir(temp,0700);e!=nil{return e}
 if e=os.Setenv("TMPDIR",temp);e!=nil{return e};defer os.RemoveAll(temp)
 // Shared credentials are never tried on arbitrary repositories. An operator
 // may supply a CI/public-read credential scoped to exactly one approved repo.
 acquirer:=sourceprep.New()
 acquire:=func(c context.Context,j phase5.Job,r sourceprep.Request)(*sourceprep.Workspace,error){
  token:="";if j.OwnerID==os.Getenv("DEPSCOPE_SOURCE_TOKEN_OWNER")&&r.Repository==os.Getenv("DEPSCOPE_SOURCE_TOKEN_REPOSITORY"){token=os.Getenv("DEPSCOPE_SOURCE_GITHUB_TOKEN")}
  return acquirer.GitHub(c,r,token)
 }
 history:=func(c context.Context,j phase5.Job,r sourceprep.Request,limit int)([]string,bool,error){
  token:="";if j.OwnerID==os.Getenv("DEPSCOPE_SOURCE_TOKEN_OWNER")&&r.Repository==os.Getenv("DEPSCOPE_SOURCE_TOKEN_REPOSITORY"){token=os.Getenv("DEPSCOPE_SOURCE_GITHUB_TOKEN")}
  return acquirer.Ancestry(c,r,token,limit)
 }
 historySnapshots:=func(c context.Context,j phase5.Job,r sourceprep.Request,limit int)([]string,bool,func(context.Context,string)(*sourceprep.Workspace,error),func()error,error){
  if j.OwnerID==os.Getenv("DEPSCOPE_SOURCE_TOKEN_OWNER")&&r.Repository==os.Getenv("DEPSCOPE_SOURCE_TOKEN_REPOSITORY")&&os.Getenv("DEPSCOPE_SOURCE_GITHUB_TOKEN")!=""{return nil,false,nil,nil,errors.New("token-scoped archive acquisition")}
  pack,commits,complete,err:=sourceprep.OpenHistoryPack(c,r,limit)
  if err!=nil{return nil,false,nil,nil,err}
  return commits,complete,func(c context.Context,sha string)(*sourceprep.Workspace,error){
   src,err:=pack.Snapshot(c,sha)
   if err!=nil{request:=r;request.Commit=sha;return acquire(c,j,request)}
   return src,nil
  },pack.Close,nil
 }
 archive,sha,owner,repository,commit:=os.Getenv("DEPSCOPE_PHASE5_IMAGE_ARCHIVE"),os.Getenv("DEPSCOPE_PHASE5_IMAGE_SHA256"),os.Getenv("DEPSCOPE_PHASE5_IMAGE_OWNER"),os.Getenv("DEPSCOPE_PHASE5_IMAGE_REPOSITORY"),os.Getenv("DEPSCOPE_PHASE5_IMAGE_COMMIT")
 var scanImage func(context.Context,phase5.Job,string,*scannercontract.Result)
 if archive!=""||sha!=""||owner!=""||repository!=""||commit!=""{
  if !filepath.IsAbs(archive)||!validation.UUID(owner)||!strings.HasPrefix(repository,"https://github.com/")||!regexp.MustCompile("^[a-f0-9]{64}$").MatchString(sha)||!regexp.MustCompile("^[a-f0-9]{40}$").MatchString(commit){return errors.New("complete owner/repository/commit/digest image approval required")}
  scanImage=func(c context.Context,j phase5.Job,pinned string,r *scannercontract.Result){
   if j.OwnerID!=owner||j.RepositoryURL!=repository||pinned!=commit{return}
   if runner.ScanApprovedImage(c,archive,sha,r)!=nil{r.ContainerAnalysis.ImageStatus="failed"}
  }
 }
 // Operator-managed approvals are independent of uploaded/scanned content.
 if dir:=os.Getenv("DEPSCOPE_APPROVED_IMAGE_DIR");dir!=""{
  trusted,err:=privateRoot(dir);if err!=nil{return err}
  if trusted==work||trusted==artifacts||strings.HasPrefix(trusted,work+"/")||strings.HasPrefix(trusted,artifacts+"/"){return errors.New("image approvals require a separate private directory")}
  single:=scanImage
  scanImage=func(c context.Context,j phase5.Job,pinned string,r *scannercontract.Result){
   if single!=nil&&j.OwnerID==owner&&j.RepositoryURL==repository&&pinned==commit{single(c,j,pinned,r);return}
   path,digest,err:=approvedImage(trusted,j.OwnerID,j.RepositoryURL,pinned)
   if err!=nil{r.ContainerAnalysis.ImageStatus="failed";logger.Warn("image_approval_invalid");return}
   if path!=""&&runner.ScanApprovedImage(c,path,digest,r)!=nil{r.ContainerAnalysis.ImageStatus="failed"}
  }
 }
 var catalog *m6phase5.Catalog
 catPath,catSHA:=os.Getenv("DEPSCOPE_M6_CATALOG_PATH"),os.Getenv("DEPSCOPE_M6_CATALOG_SHA256")
 if feedPath!=""{catPath,catSHA=feed.CatalogPath,feed.CatalogSHA}
 if catPath!=""||catSHA!=""{catalog,e=m6phase5.LoadCatalog(catPath,catSHA);if e!=nil{return e}}
 policyOwner,policyRepo:=os.Getenv("DEPSCOPE_M6_POLICY_OWNER"),os.Getenv("DEPSCOPE_M6_POLICY_REPOSITORY")
 split:=func(v string)[]string{if v==""{return nil};return strings.Split(v,",")}
 policy:=m6phase5.Policy{InternalNPM:split(os.Getenv("DEPSCOPE_M6_INTERNAL_NPM")),ApprovedHosts:split(os.Getenv("DEPSCOPE_M6_APPROVED_NPM_HOSTS"))}
 if !policy.Valid()||(len(policy.InternalNPM)>0&&(!validation.UUID(policyOwner)||!strings.HasPrefix(policyRepo,"https://github.com/"))){return errors.New("invalid scoped M6 policy")}
 packageReview:=func(c context.Context,j phase5.Job,src *sourceprep.Workspace,cs []scannercontract.Component)(m6phase5.Report,error){
  p:=m6phase5.Policy{};if j.OwnerID==policyOwner&&j.RepositoryURL==policyRepo{p=policy}
  root,e:=src.OwnedRoot();if e!=nil{return m6phase5.Report{},e};return m6phase5.Analyze(c,root,cs,catalog,p)
 }
 w:=phase5.Worker{ConcurrentJobs:jobs,HistorySnapshots:historySnapshots,ScannerForJob:func(j phase5.Job)phase5.Scanner{if hybridRunner!=nil&&j.SourceKind!="zip"&&j.OwnerID==hybridOwner&&j.RepositoryURL==hybridRepo{return hybridRunner};return runner},IncludeMergeParents:true,FeedCreated:feed.Created,TrivyUpdated:feed.TrivyUpdated,PackageReview:packageReview,ImageScan:scanImage,History:history,Store:s,Scanner:runner,Artifacts:artifacts,Acquire:acquire,Logger:logger,Health:func(c context.Context)error{var one int;return conn.QueryRowContext(c,"SELECT 1").Scan(&one)}}
 if feedPath!=""{
  next:=time.Time{}
  w.Refresh=func(c context.Context)error{
   if time.Now().Before(next){return nil};next=time.Now().Add(time.Minute)
   m,e:=phase5.ReadFeedManifest(feedPath);if e!=nil{return e};if m==feed{return nil}
   nr,e:=sandbox.New(sandbox.Config{Image:m.Image,Socket:socket,Timeout:3*time.Minute,AdvisoryProvider:provider});if e!=nil{return e}
   nc,e:=m6phase5.LoadCatalog(m.CatalogPath,m.CatalogSHA);if e!=nil{return e}
   var nh *sandbox.Runner
   if hybrid!=nil{nh,e=sandbox.New(sandbox.Config{Image:m.Image,Socket:socket,Timeout:3*time.Minute,AdvisoryProvider:hybrid});if e!=nil{return e}}
   // Generation swaps occur only after the entire concurrent batch joins.
   runner=nr;hybridRunner=nh;catalog=nc;w.Scanner=nr;w.FeedCreated=m.Created;w.TrivyUpdated=m.TrivyUpdated;feed=m;logger.Info("advisory_generation_activated","created",m.Created);return nil
  }
 }
 monitorCtx,stopMonitor:=context.WithCancel(ctx);done:=make(chan struct{});go func(){defer close(done);s.RunMonitor(monitorCtx,phase5.NewOSVMonitor(),func(code string){logger.Warn(code)})}();defer func(){stopMonitor();<-done}()
 intelDone:=make(chan struct{});go func(){defer close(intelDone);s.RunIntelligence(monitorCtx,func(code string){logger.Warn(code)})}();defer func(){stopMonitor();<-intelDone}()
 smtpSender,e:=phase5.SMTPFromEnv();if e!=nil{return e}
 if smtpSender!=nil{emailDone:=make(chan struct{});go func(){defer close(emailDone);s.RunNotifier(monitorCtx,smtpSender,func(code string){logger.Warn(code)})}();defer func(){stopMonitor();<-emailDone}()}
 retention:=0;if raw:=os.Getenv("DEPSCOPE_RETENTION_DAYS");raw!=""{retention,e=strconv.Atoi(raw);if e!=nil||retention<30||retention>365{return errors.New("retention must be 30 to 365 days")}}
 previousRefresh:=w.Refresh;nextMaintenance:=time.Time{}
 // Private acknowledgement: cleanup is allowed only around a recently active
 // worker and never deletes the generation the worker is actually using.
 ack:=func(){if feedPath==""{return};tmp:=filepath.Join(work,"feed-active.tmp");if os.WriteFile(tmp,[]byte(feed.Image+"\n"+filepath.Base(filepath.Dir(feed.CatalogPath))+"\n"),0600)==nil{_ = os.Rename(tmp,filepath.Join(work,"feed-active"))}}
 defer os.Remove(filepath.Join(work,"feed-active"))
 ack()
 w.Refresh=func(c context.Context)error{
 if previousRefresh!=nil{if e:=previousRefresh(c);e!=nil{return e}}
 if time.Now().Before(nextMaintenance){return nil};nextMaintenance=time.Now().Add(time.Hour);ack()
 var disk syscall.Statfs_t;if syscall.Statfs(artifacts,&disk)==nil&&disk.Blocks>0{used:=100-100*float64(disk.Bavail)/float64(disk.Blocks);logger.Info("artifact_disk_usage","percent",used);if used>=85{logger.Warn("artifact_disk_capacity_warning")}}
 if retention>0{if e:=s.RetentionOnce(c,retention,artifacts);e!=nil{logger.Warn("retention_cycle_failed")}}
 return nil
 }
 return w.Run(ctx)
}
func main(){ctx,stop:=signal.NotifyContext(context.Background(),os.Interrupt,syscall.SIGTERM);defer stop();logger:=slog.New(slog.NewJSONHandler(os.Stdout,nil));if e:=run(ctx,logger);e!=nil{fmt.Fprintln(os.Stderr,"Dedicated Phase 5 worker stopped; check configuration and database");os.Exit(1)}}
