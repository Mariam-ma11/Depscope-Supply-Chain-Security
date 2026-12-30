package phase5_test
import("archive/zip";"bytes";"context";"errors";"os";"path/filepath";"testing";"time";"gorm.io/driver/postgres";"gorm.io/gorm";"gorm.io/gorm/logger";"scanova/backend/internal/phase5")
type monitorFixture struct{rows []phase5.MonitorMatch;err error}
func(m monitorFixture)Query(_ context.Context,p []string)([]phase5.MonitorMatch,error){if len(p)!=1||p[0]!="pkg:npm/lodash@4.17.20"{return nil,errors.New("unexpected scope")};return m.rows,m.err}
type testSender struct{ n int };func(t *testSender)Send(_ context.Context,n phase5.EmailNotice)error{if n.Email!="monitor-a@example.invalid"||n.NewCount!=1{return errors.New("unexpected notice")};t.n++;return nil}
func TestPostgresMonitorLifecycle(t *testing.T){
 dsn:=os.Getenv("DEPSCOPE_PHASE5_TEST_DB");if dsn==""{t.Skip("dedicated migrated PostgreSQL required")}
 db,e:=gorm.Open(postgres.Open(dsn),&gorm.Config{Logger:logger.Default.LogMode(logger.Silent)});if e!=nil{t.Fatal(e)};sqlDB,_:=db.DB();defer sqlDB.Close();s:=phase5.New(db);ctx:=context.Background()
 _,a,e:=s.Issue(ctx,"monitor-a@example.invalid",time.Hour);if e!=nil{t.Fatal(e)}
 _,b,e:=s.Issue(ctx,"monitor-b@example.invalid",time.Hour);if e!=nil{t.Fatal(e)}
 var buf bytes.Buffer;w:=zip.NewWriter(&buf);f,e:=w.Create("package.json");if e!=nil{t.Fatal(e)};_,_=f.Write([]byte("{}"));if e=w.Close();e!=nil{t.Fatal(e)}
 x,e:=s.SubmitZIP(ctx,a,"aaaa1111-2222-3333-4444-555555555555",buf.Bytes());if e!=nil{t.Fatal(e)}
 id:=x.Scan.ID
 var sealed []byte;if e=db.Raw("SELECT ciphertext FROM phase5_zip_inputs WHERE scan_id=?",id).Row().Scan(&sealed);e!=nil||bytes.Contains(sealed,buf.Bytes())||len(sealed)!=buf.Len()+28{t.Fatal("ZIP ciphertext not persisted",e)}
 defer db.Exec("DELETE FROM scans WHERE id=?",id)
 if e=s.MonitorSet(ctx,a,id,true);!errors.Is(e,phase5.ErrConflict){t.Fatal("enabled unverified inventory",e)}
 if e=db.Exec("UPDATE scans SET status='partial',started_at=now(),completed_at=now() WHERE id=?",id).Error;e!=nil{t.Fatal(e)}
 if e=db.Exec("UPDATE scan_tasks SET status='completed',started_at=now(),finished_at=now() WHERE scan_id=? AND scanner_type='sbom'",id).Error;e!=nil{t.Fatal(e)}
 if e=db.Exec("UPDATE phase5_jobs SET status='partial' WHERE scan_id=?",id).Error;e!=nil{t.Fatal(e)}
 if e=db.Exec("DELETE FROM phase5_zip_inputs WHERE scan_id=?",id).Error;e!=nil{t.Fatal(e)}
 if e=db.Exec("INSERT INTO components(scan_id,name,version,purl) VALUES (?,'lodash','4.17.20','pkg:npm/lodash@4.17.20'),(?,'unsupported','1','pkg:generic/unknown@1')",id,id).Error;e!=nil{t.Fatal(e)}
 if e=s.MonitorSet(ctx,b,id,true);!errors.Is(e,phase5.ErrNotFound){t.Fatal("cross-owner enable",e)}
 if e=s.MonitorSet(ctx,a,id,true);e!=nil{t.Fatal(e)}
 if _,e=s.MonitorGet(ctx,b,id);!errors.Is(e,phase5.ErrNotFound){t.Fatal("cross-owner read",e)}
 if e=s.EmailSet(ctx,b,id,true);!errors.Is(e,phase5.ErrNotFound){t.Fatal("cross-owner email enable",e)}
 if e=s.EmailSet(ctx,a,id,true);e!=nil{t.Fatal(e)}
 sender:=&testSender{}
 match:=phase5.MonitorMatch{PURL:"pkg:npm/lodash@4.17.20",Advisory:"CVE-2021-23337"}
 next:=func(){t.Helper();if e:=db.Exec("UPDATE phase5_monitors SET next_check=now()-interval '1 minute' WHERE scan_id=?",id).Error;e!=nil{t.Fatal(e)}}
 get:=func()phase5.MonitorView{t.Helper();v,e:=s.MonitorGet(ctx,a,id);if e!=nil{t.Fatal(e)};return v}
 if e=s.MonitorOnce(ctx,monitorFixture{});e!=nil{t.Fatal(e)};v:=get();if v.LastSuccess==nil||v.State!="partial"||v.Checked!=1||v.Skipped!=1||len(v.Alerts)!=0{t.Fatal("baseline unavailable",v)}
 if e=s.NotifyOnce(ctx,sender);e!=nil||sender.n!=0{t.Fatal("baseline email",e)}
 next();if e=s.MonitorOnce(ctx,monitorFixture{rows:[]phase5.MonitorMatch{match}});e!=nil{t.Fatal(e)};if e=s.NotifyOnce(ctx,sender);e!=nil||sender.n!=1{t.Fatal("new match email",e)};v=get();if v.EmailDelivery!="sent"{t.Fatal("email delivery status missing",v.EmailDelivery)};if len(v.Matches)!=1||len(v.Alerts)!=1||v.Alerts[0].Advisory!=match.Advisory{t.Fatal("new advisory not detected",v)}
 next();if e=s.MonitorOnce(ctx,monitorFixture{err:errors.New("network")});e!=nil{t.Fatal(e)};v=get();if v.State!="unavailable"||len(v.Matches)!=1||len(v.Alerts)!=1{t.Fatal("failure erased evidence",v)}
 next();if e=s.MonitorOnce(ctx,monitorFixture{rows:[]phase5.MonitorMatch{match}});e!=nil{t.Fatal(e)};if len(get().Alerts)!=1{t.Fatal("duplicate alert")};if e=s.NotifyOnce(ctx,sender);e!=nil||sender.n!=1{t.Fatal("duplicate email",e)}
 if e=s.MonitorSet(ctx,a,id,false);e!=nil{t.Fatal(e)};next();if e=s.MonitorOnce(ctx,monitorFixture{});e!=nil{t.Fatal(e)};if v=get();v.Enabled||v.State!="disabled"||len(v.Matches)!=1{t.Fatal("disabled monitoring mutated",v)}
 root:=t.TempDir();artifact:=filepath.Join(root,id);if e=os.Mkdir(artifact,0700);e!=nil{t.Fatal(e)}
 if e=db.Exec("UPDATE phase5_jobs SET updated_at=now()-interval '40 days' WHERE scan_id=?",id).Error;e!=nil{t.Fatal(e)}
 if e=s.MonitorSet(ctx,a,id,true);e!=nil{t.Fatal(e)};if e=s.RetentionOnce(ctx,30,root);e!=nil{t.Fatal(e)}
 if _,e=os.Stat(artifact);e!=nil{t.Fatal("active monitoring artifact removed",e)}
 if e=s.MonitorSet(ctx,a,id,false);e!=nil{t.Fatal(e)};if e=s.RetentionOnce(ctx,30,root);e!=nil{t.Fatal(e)}
 if _,e=os.Stat(artifact);!os.IsNotExist(e){t.Fatal("expired artifact retained",e)}
 if _,e=s.Get(ctx,a,id);!errors.Is(e,phase5.ErrNotFound){t.Fatal("expired scan retained",e)}
}

