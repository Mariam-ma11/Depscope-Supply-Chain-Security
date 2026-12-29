// Local authorized source acquisition preview. Never executes source code.
package main
import(
 "context"
 "encoding/json"
 "flag"
 "fmt"
 "os"
 "time"
 "scanova/backend/internal/sourceprep"
)
func main(){
 repo:=flag.String("repo","","HTTPS GitHub repository")
 branch:=flag.String("branch","","branch (default: GitHub default branch)")
 commit:=flag.String("commit","","full commit SHA")
 archive:=flag.String("zip","","local ZIP path")
 confirm:=flag.Bool("authorized",false,"confirm you may inspect the source")
 flag.Parse()
 if (*repo=="")==(*archive=="")||!*confirm||(*archive!=""&&(*branch!=""||*commit!="")){fmt.Fprintln(os.Stderr,"Choose exactly one source and confirm authorization");os.Exit(2)}
 ctx,cancel:=context.WithTimeout(context.Background(),3*time.Minute);defer cancel()
 var w *sourceprep.Workspace;var err error
 if *archive!=""{
  f,e:=os.Open(*archive);if e!=nil{fmt.Fprintln(os.Stderr,"Cannot open ZIP");os.Exit(1)};defer f.Close()
  w,err=sourceprep.ZIP(ctx,f,*confirm)
 }else{
  w,err=sourceprep.New().GitHub(ctx,sourceprep.Request{Repository:*repo,Branch:*branch,Commit:*commit,Authorized:*confirm},os.Getenv("DEPSCOPE_SOURCE_GITHUB_TOKEN"))
 }
 if err!=nil{fmt.Fprintln(os.Stderr,"Source preparation failed:",err);os.Exit(1)}
 summary:=w.Summary
 if err=w.Close();err!=nil{fmt.Fprintln(os.Stderr,"Source workspace cleanup failed");os.Exit(1)}
 if json.NewEncoder(os.Stdout).Encode(summary)!=nil{os.Exit(1)}
}
