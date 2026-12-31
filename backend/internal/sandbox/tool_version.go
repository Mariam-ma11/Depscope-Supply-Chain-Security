package sandbox
import("context";"os";"regexp";"strings";"time")
var versionLine=regexp.MustCompile(`(?im)^(?:(?:osv-scanner|syft|gitleaks|trivy)[ \t]+)?(?:version[ \t]*:[ \t]*|version[ \t]+)?v?([0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?)[ \t\r]*$`)
// Probe the actual binary in the very same immutable scanner image, with the
// same restrictions and an empty snapshot. No project content is mounted.
func(r *Runner)ToolVersion(ctx context.Context,kind string)string{
 r.versionMu.Lock();v:=r.versions[kind];r.versionMu.Unlock()
 if v!=""{return v}
 entry,_,e:=scannerPlan(kind);if e!=nil{return ""}
 args:=[]string{"--version"};if kind=="sbom"||kind=="secret"{args=[]string{"version"}}
 c,cancel:=context.WithTimeout(ctx,20*time.Second);defer cancel()
 raw,e:=r.runPrepared(c,entry,args,func(_ context.Context,dst string)error{return os.Mkdir(dst,0755)})
 if e!=nil||len(raw)>8192{return ""}
 m:=versionLine.FindStringSubmatch(strings.TrimSpace(string(raw)));if len(m)!=2||len(m[1])>80{return ""}
 r.versionMu.Lock();defer r.versionMu.Unlock()
 if r.versions==nil{r.versions=map[string]string{}};r.versions[kind]=m[1];return m[1]
}
