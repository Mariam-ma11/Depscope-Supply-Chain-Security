// Local operator verification; no HTTP endpoint or returned raw scanner output.
package main
import(
 "context"
 "encoding/json"
 "flag"
 "fmt"
 "os"
 "time"
 "scanova/backend/internal/sandbox"
 "scanova/backend/internal/sourceprep"
)
func run()error{
 repo:=flag.String("repo","","authorized HTTPS GitHub repository")
 zip:=flag.String("zip","","authorized local ZIP")
 branch:=flag.String("branch","","GitHub branch")
 commit:=flag.String("commit","","GitHub pinned commit")
 authorized:=flag.Bool("authorized",false,"confirm permission")
 flag.Parse()
 if (*repo=="")==(*zip=="")||!*authorized||(*zip!=""&&(*branch!=""||*commit!="")){return fmt.Errorf("choose exactly one authorized source")}
 socket:=os.Getenv("DEPSCOPE_DOCKER_SOCKET");if socket==""{socket="/var/run/docker.sock"}
 runner,err:=sandbox.New(sandbox.Config{Image:os.Getenv("DEPSCOPE_ISOLATED_IMAGE"),Socket:socket,Timeout:3*time.Minute});if err!=nil{return err}
 ctx,cancel:=context.WithTimeout(context.Background(),8*time.Minute);defer cancel()
 var w *sourceprep.Workspace
 if *zip!=""{f,e:=os.Open(*zip);if e!=nil{return fmt.Errorf("ZIP unavailable")};defer f.Close();w,err=sourceprep.ZIP(ctx,f,true)}else{w,err=sourceprep.New().GitHub(ctx,sourceprep.Request{Repository:*repo,Branch:*branch,Commit:*commit,Authorized:true},os.Getenv("DEPSCOPE_SOURCE_GITHUB_TOKEN"))}
 if err!=nil{return err}
 results:=[]sandbox.Result{}
 for _,kind:=range []string{"sbom","secret"}{r,e:=runner.Scan(ctx,w,kind);if e!=nil{if w.Close()!=nil{return fmt.Errorf("source cleanup failed")};return fmt.Errorf("%s: %w",kind,e)};results=append(results,r)}
 if w.Close()!=nil{return fmt.Errorf("source cleanup failed")}
 return json.NewEncoder(os.Stdout).Encode(map[string]any{"execution_mode":"isolated_real","results":results,"unsupported_scanners":[]string{"dependency","container"}})
}
func main(){if e:=run();e!=nil{fmt.Fprintln(os.Stderr,e);os.Exit(1)}}
