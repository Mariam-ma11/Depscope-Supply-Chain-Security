package phase5_test
import("archive/zip";"bytes";"context";"errors";"fmt";"os";"testing";"time";"gorm.io/driver/postgres";"gorm.io/gorm";"gorm.io/gorm/logger";"scanova/backend/internal/phase5";"scanova/backend/internal/sourceprep")
func TestPostgresZIPAdmissionCleanup(t *testing.T){
 dsn:=os.Getenv("DEPSCOPE_PHASE5_TEST_DB");if dsn==""{t.Skip("dedicated migrated PostgreSQL required")}
 db,e:=gorm.Open(postgres.Open(dsn),&gorm.Config{Logger:logger.Default.LogMode(logger.Silent)});if e!=nil{t.Fatal(e)}
 sqlDB,_:=db.DB();defer sqlDB.Close();s:=phase5.New(db);ctx:=context.Background()
 _,a,e:=s.Issue(ctx,"zip-owner@example.invalid",time.Hour);if e!=nil{t.Fatal(e)}
 _,b,e:=s.Issue(ctx,"zip-other@example.invalid",time.Hour);if e!=nil{t.Fatal(e)}
 mk:=func(name string)[]byte{var buf bytes.Buffer;w:=zip.NewWriter(&buf);f,e:=w.Create(name);if e!=nil{t.Fatal(e)};_,_=f.Write([]byte("fixture"));if e=w.Close();e!=nil{t.Fatal(e)};return buf.Bytes()}
 raw:=mk("package.json");req:=func(i int)string{return fmt.Sprintf("33333333-4444-5555-6666-%012d",i)}
 if _,e=s.SubmitZIP(ctx,a,req(0),mk("../bad"));!errors.Is(e,phase5.ErrInvalid){t.Fatal("unsafe ZIP admitted")}
 x,e:=s.SubmitZIP(ctx,a,req(1),raw);if e!=nil{t.Fatal(e)}
 if x.Job.SourceKind!="zip"||x.Job.ArchiveSHA256==nil||x.Scan.CommitSHA!=nil{t.Fatal("wrong source identity")}
 replay,e:=s.SubmitZIP(ctx,a,req(1),raw);if e!=nil||!replay.Reused||replay.Scan.ID!=x.Scan.ID{t.Fatal("idempotency",e)}
 if _,e=s.SubmitZIP(ctx,a,req(1),mk("different"));!errors.Is(e,phase5.ErrConflict){t.Fatal("wrong bytes accepted",e)}
 if _,e=s.Get(ctx,b,x.Scan.ID);!errors.Is(e,phase5.ErrNotFound){t.Fatal("cross-owner read",e)}
 j,e:=s.Claim(ctx);if e!=nil||j.ScanID!=x.Scan.ID{t.Fatal("claim",e)}
 if e=s.BeginTask(ctx,j,"sbom");!errors.Is(e,phase5.ErrConflict){t.Fatal("unverified archive scan",e)}
 got,e:=s.ReadZIP(ctx,j);if e!=nil||!bytes.Equal(raw,got){t.Fatal("read archive",e)}
 src,e:=sourceprep.ZIP(ctx,bytes.NewReader(got),true);if e!=nil{t.Fatal(e)};defer src.Close()
 if e=s.VerifyZIP(ctx,j,src.Summary.ArchiveSHA256);e!=nil{t.Fatal(e)}
 count:=func(id string)int64{var n int64;if e:=db.Raw("SELECT count(*) FROM phase5_zip_inputs WHERE scan_id=?",id).Scan(&n).Error;e!=nil{t.Fatal(e)};return n}
 if count(j.ScanID)!=0{t.Fatal("raw archive retained after verification")}
 if e=s.BeginTask(ctx,j,"sbom");e!=nil{t.Fatal(e)}
 if e=s.Finish(ctx,j,"TEST_FAILURE");e!=nil{t.Fatal(e)}
 x,e=s.SubmitZIP(ctx,a,req(2),raw);if e!=nil{t.Fatal(e)}
 if _,e=s.Cancel(ctx,a,x.Scan.ID);e!=nil||count(x.Scan.ID)!=0{t.Fatal("queued cancellation cleanup",e)}
 if _,e=s.Submit(ctx,a,x.Project.ID,req(3),&x.Scan.ID);!errors.Is(e,phase5.ErrConflict){t.Fatal("ZIP retry without new upload",e)}
 x,e=s.SubmitZIP(ctx,a,req(4),raw);if e!=nil{t.Fatal(e)}
 if e=db.Exec("UPDATE phase5_jobs SET created_at=now()-interval '2 hours' WHERE scan_id=?",x.Scan.ID).Error;e!=nil{t.Fatal(e)}
 if e=s.Reap(ctx);e!=nil||count(x.Scan.ID)!=0{t.Fatal("expired queued ZIP cleanup",e)}
}
