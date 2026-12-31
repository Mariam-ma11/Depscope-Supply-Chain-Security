package main
import("testing";"os";"path/filepath";"fmt";"crypto/sha256";"strings")
func TestImageApprovalScope(t *testing.T){
 d:=t.TempDir();if os.Chmod(d,0700)!=nil{t.Fatal("chmod")}
 owner,repo,commit,digest:="7b3861aa-e894-4a7e-91ab-d29834d8d333","https://github.com/example/fixture",strings.Repeat("a",40),strings.Repeat("c",64)
 p:=filepath.Join(d,fmt.Sprintf("%x.json",sha256.Sum256([]byte(owner+"\x00"+repo+"\x00"+commit))))
 b:=[]byte(fmt.Sprintf(`{"owner":"%s","repository":"%s","commit":"%s","sha256":"%s"}`,owner,repo,commit,digest))
 if os.WriteFile(p,b,0600)!=nil{t.Fatal("write")}
 path,h,err:=approvedImage(d,owner,repo,commit)
 if err!=nil||h!=digest||path!=filepath.Join(d,digest+".tar"){t.Fatal("valid approval")}
 for _,k:=range [][3]string{{owner,repo+"2",commit},{owner,repo,strings.Repeat("b",40)},{"5a6c73ae-d9bd-4374-a1cd-00ad12345678",repo,commit}}{
  if path,_,err=approvedImage(d,k[0],k[1],k[2]);err!=nil||path!=""{t.Fatal("approval crossed scope")}
 }
 if os.Chmod(p,0644)!=nil{t.Fatal("mode")}
 if _,_,err=approvedImage(d,owner,repo,commit);err==nil{t.Fatal("public approval accepted")}
}
