package sandbox
import("context";"crypto/sha256";"encoding/hex";"errors";"io";"os";"path/filepath";"regexp";"scanova/backend/internal/m5container";"scanova/backend/pkg/scannercontract")
const maxImageArchive = 200<<20
var archiveHash=regexp.MustCompile("^[a-f0-9]{64}$")
// Only a preapproved regular archive is read; never pull, load, build or run it.
// Input is copied and verified before the isolated Trivy container opens it.
func copyImage(ctx context.Context,src,expected,dst string)error{
 bad:=errors.New("approved image archive invalid, oversized or digest mismatch")
 if !filepath.IsAbs(src)||!archiveHash.MatchString(expected){return bad}
 canonical,e:=filepath.EvalSymlinks(src);if e!=nil||canonical!=filepath.Clean(src){return bad}
 info,e:=os.Lstat(src);if e!=nil||!info.Mode().IsRegular()||info.Mode().Perm()&0022!=0||info.Size()<1||info.Size()>maxImageArchive{return bad}
 in,e:=os.Open(src);if e!=nil{return bad};defer in.Close();opened,e:=in.Stat();if e!=nil||!os.SameFile(info,opened){return bad}
 if e=os.Mkdir(dst,0755);e!=nil{return bad};if e=os.Chmod(dst,0755);e!=nil{return bad}
 out,e:=os.OpenFile(filepath.Join(dst,"image.tar"),os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600);if e!=nil{return bad}
 h:=sha256.New();n,e:=io.Copy(io.MultiWriter(out,h),io.LimitReader(&contextRead{ctx:ctx,r:in},maxImageArchive+1));closeErr:=out.Close()
 if e!=nil||closeErr!=nil||n!=info.Size()||hex.EncodeToString(h.Sum(nil))!=expected{return bad}
 return os.Chmod(filepath.Join(dst,"image.tar"),0444)
}
type contextRead struct{ctx context.Context;r io.Reader}
func(c *contextRead)Read(b []byte)(int,error){if e:=c.ctx.Err();e!=nil{return 0,e};return c.r.Read(b)}
func(r *Runner)ScanApprovedImage(ctx context.Context,path,expected string,result *scannercontract.Result)error{
 if result.ContainerAnalysis==nil||result.Validate()!=nil{return errors.New("validated source result required")}
 args:=[]string{"--config","/rules/trivy.yaml","image","--input","/source/image.tar","--scanners","vuln,misconfig","--image-config-scanners","misconfig","--cache-dir","/trivy-db","--cache-backend","memory","--skip-db-update","--skip-java-db-update","--offline-scan","--skip-check-update","--ignorefile","/rules/ignore","--format","json","--quiet","--exit-code","0"}
 raw,e:=r.runPrepared(ctx,"/usr/local/bin/trivy",args,func(c context.Context,dst string)error{return copyImage(c,path,expected,dst)});if e!=nil{return e}
 // Avoid modifying the validated source result if normalization fails.
 next:=*result;p:=*result.ContainerAnalysis;p.Findings=append([]scannercontract.ContainerObservation{},p.Findings...);next.ContainerAnalysis=&p;next.Findings=append([]scannercontract.Finding{},result.Findings...)
 if e=m5container.Image(&next,raw,expected);e!=nil{return e};*result=next;return nil
}
