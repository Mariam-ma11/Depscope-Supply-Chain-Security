// Test-only executable: never included in the approved scanner image.
package main
import("fmt";"os";"strings";"time")
func must(b bool){if !b{os.Exit(7)}}
func main(){
 if len(os.Args)>1&&os.Args[1]=="sleep"{time.Sleep(time.Minute);return}
 b,e:=os.ReadFile("/source/package.json");must(e==nil&&len(b)>0)
 must(os.WriteFile("/source/changed",[]byte("no"),0644)!=nil)
 must(os.WriteFile("/changed",[]byte("no"),0644)!=nil)
 must(os.WriteFile("/tmp/allowed",[]byte("yes"),0600)==nil)
 must(os.Getuid()==65532&&os.Getgid()==65532)
 _,e=os.Stat("/var/run/docker.sock");must(os.IsNotExist(e))
 status,e:=os.ReadFile("/proc/self/status");must(e==nil)
 must(strings.Contains(string(status),"CapEff:\t0000000000000000"))
 must(strings.Contains(string(status),"NoNewPrivs:\t1"))
 must(strings.Contains(string(status),"Seccomp:\t2"))
 routes,e:=os.ReadFile("/proc/net/route");must(e==nil&&len(strings.Split(strings.TrimSpace(string(routes)),"\n"))==1)
 must(os.Getenv("DEPSCOPE_SOURCE_GITHUB_TOKEN")==""&&os.Getenv("DATABASE_URL")=="")
 fmt.Print("PASS")
}
