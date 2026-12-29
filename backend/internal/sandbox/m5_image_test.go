package sandbox
import("context";"crypto/sha256";"fmt";"os";"path/filepath";"strings";"testing";"time";"scanova/backend/internal/m5container")
func TestM5ArchiveDigest(t *testing.T){root:=t.TempDir();path:=filepath.Join(root,"fixture.tar");data:=[]byte("inert fixture");if e:=os.WriteFile(path,data,0600);e!=nil{t.Fatal(e)};sha:=fmt.Sprintf("%x",sha256.Sum256(data));if e:=copyImage(context.Background(),path,strings.Repeat("f",64),filepath.Join(root,"wrong"));e==nil{t.Fatal("wrong digest accepted")};if e:=copyImage(context.Background(),path,sha,filepath.Join(root,"right"));e!=nil{t.Fatal(e)};link:=filepath.Join(root,"link");if e:=os.Symlink(path,link);e!=nil{t.Fatal(e)};if e:=copyImage(context.Background(),link,sha,filepath.Join(root,"symlink"));e==nil{t.Fatal("symlink accepted")}}
func TestDockerPhase5M5Image(t *testing.T){
 archive,sha,image:=os.Getenv("DEPSCOPE_PHASE5_IMAGE_ARCHIVE"),os.Getenv("DEPSCOPE_PHASE5_IMAGE_SHA256"),os.Getenv("DEPSCOPE_PHASE5_ALL_IMAGE");if image==""||archive==""{t.Skip("actual approved image archive required")}
 r,e:=New(Config{Image:image,Socket:"/var/run/docker.sock",Timeout:3*time.Minute});if e!=nil{t.Fatal(e)}
 v,e:=m5container.Source("scan",[]byte(`{"SchemaVersion":2,"Results":[]}`));if e!=nil{t.Fatal(e)}
 if e=r.ScanApprovedImage(context.Background(),archive,sha,&v);e!=nil{t.Fatal(e)}
 vulns,configs:=0,0;for _,f:=range v.ContainerAnalysis.Findings{if f.Kind=="package-vulnerability"{vulns++}else{configs++}}
 if vulns==0||configs==0{t.Fatalf("expected actual image vulnerabilities and configuration issues; got %d and %d",vulns,configs)}
 t.Logf("PASS actual isolated image: %d vulnerability findings, %d configuration findings; SHA-256 verified; image never run",vulns,configs);noContainers(t)
}
