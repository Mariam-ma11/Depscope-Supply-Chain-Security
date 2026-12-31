//go:build linux

package sourceprep
import(
 "context"
 "os"
 "os/exec"
 "path/filepath"
 "strings"
 "testing"
 "time"
)
func TestHistoryPackSnapshotUsesSelectedObjects(t *testing.T){
 git,e:=exec.LookPath("git");if e!=nil{t.Skip("git unavailable")}
 limit,e:=exec.LookPath("prlimit");if e!=nil{t.Skip("prlimit unavailable")}
 root:=t.TempDir()
 run:=func(args ...string)string{t.Helper();cmd:=exec.Command(git,args...);cmd.Dir=root;out,e:=cmd.CombinedOutput();if e!=nil{t.Fatalf("git fixture: %v %s",e,out)};return strings.TrimSpace(string(out))}
 run("init","--quiet","--template=")
 run("config","user.email","fixture@example.invalid");run("config","user.name","fixture")
 if e=os.WriteFile(filepath.Join(root,"README.md"),[]byte("old content"),0600);e!=nil{t.Fatal(e)}
 run("add","README.md");run("commit","-qm","first")
 sha:=run("rev-parse","HEAD")
 if e=os.WriteFile(filepath.Join(root,"README.md"),[]byte("new content"),0600);e!=nil{t.Fatal(e)}
 run("commit","-qam","second")
 packDir:=filepath.Join(t.TempDir(),"bare")
 run("clone","--quiet","--bare","--",root,packDir)
 p:=&HistoryPack{dir:packDir,git:git,limitTool:limit,repository:"https://github.com/owner/repo",allowed:map[string]bool{sha:true}}
 ctx,cancel:=context.WithTimeout(context.Background(),15*time.Second);defer cancel()
 src,e:=p.Snapshot(ctx,sha);if e!=nil{t.Fatal(e)};defer src.Close()
 b,e:=os.ReadFile(filepath.Join(src.Root,"README.md"));if e!=nil||string(b)!="old content"{t.Fatal("incorrect historical content")}
 if _,e=p.Snapshot(ctx,run("rev-parse","HEAD"));e==nil{t.Fatal("unselected commit accepted")}
}
func TestLiveHistoryPack(t *testing.T){
 if os.Getenv("DEPSCOPE_M2_LIVE_ONLINE")!="yes"{t.Skip("explicit live gate")}
 ctx,cancel:=context.WithTimeout(context.Background(),100*time.Second);defer cancel()
 req:=Request{Repository:"https://github.com/octocat/Hello-World",Branch:"master",Authorized:true}
 src,e:=New().GitHub(ctx,req,"");if e!=nil{t.Fatal(e)};defer src.Close()
 req.Branch="";req.Commit=src.Summary.Commit
 p,commits,_,e:=OpenHistoryPack(ctx,req,8);if e!=nil{t.Fatal(e)};defer p.Close()
 if len(commits)==0{t.Fatal("history pack yielded no parents")}
 w,e:=p.Snapshot(ctx,commits[0]);if e!=nil{t.Fatal(e)};defer w.Close()
 if w.Summary.Commit!=commits[0]{t.Fatal("incorrect pinned snapshot")}
}
