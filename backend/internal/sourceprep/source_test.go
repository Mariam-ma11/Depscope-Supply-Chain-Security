package sourceprep
import(
 "archive/zip"
 "bytes"
 "context"
 "io"
 "net/http"
 "os"
 "path/filepath"
 "strings"
 "testing"
)
type entry struct{name,body string;mode os.FileMode}
func fixture(t *testing.T,es ...entry)[]byte{
 t.Helper();var b bytes.Buffer;z:=zip.NewWriter(&b)
 for _,e:=range es{h:=&zip.FileHeader{Name:e.name,Method:zip.Deflate};if e.mode!=0{h.SetMode(e.mode)}
 w,x:=z.CreateHeader(h);if x!=nil{t.Fatal(x)};if _,x=w.Write([]byte(e.body));x!=nil{t.Fatal(x)}}
 if e:=z.Close();e!=nil{t.Fatal(e)};return b.Bytes()
}
func TestZIPInventoryAndCleanup(t *testing.T){
 payload:=fixture(t,entry{"go.mod","module demo",0},entry{"main.go","package main",0},entry{"packages/package.json","{}",0},entry{"packages/index.ts","",0},entry{"python/requirements.txt","",0},entry{"service/pom.xml","",0},entry{"Cargo.toml","",0},entry{"Dockerfile","FROM scratch",0})
 w,e:=ZIP(context.Background(),bytes.NewReader(payload),true);if e!=nil{t.Fatal(e)}
 root:=w.Root
 if w.Summary.Files!=8||w.Summary.ManifestCount!=5||len(w.Summary.Ecosystems)!=5||w.Summary.ContainerFiles!=1||len(w.Summary.ArchiveSHA256)!=64{t.Fatalf("wrong inventory %+v",w.Summary)}
 info,e:=os.Stat(filepath.Join(root,"main.go"));if e!=nil||info.Mode().Perm()!=0600{t.Fatal("unsafe permissions")}
 if e=w.Close();e!=nil{t.Fatal(e)};if _,e=os.Stat(root);!os.IsNotExist(e){t.Fatal("workspace not removed")}
}
func TestZIPRejectsUnsafeEntries(t *testing.T){
 cases:=[][]entry{
  {{"../outside","bad",0}},{{"/absolute","bad",0}},{{"a/../../outside","bad",0}},{{"a\\b","bad",0}},{{"C:/bad","bad",0}},
  {{"link","/etc/passwd",os.ModeSymlink|0777}},{{".git/config","bad",0}},{{"CON.txt","bad",0}},
  {{"README","a",0},{"readme","b",0}},{{"a","x",0},{"a/b","x",0}},{{"a","x",0},{"a","y",0}},
  {{"a/","",os.ModeDir|0700}},{{"huge",strings.Repeat("a",int(maxFile+1)),0}},
 }
 for i,es:=range cases{if w,e:=ZIP(context.Background(),bytes.NewReader(fixture(t,es...)),true);e==nil{w.Close();t.Fatalf("accepted bad case %d",i)}}
 if w,e:=ZIP(context.Background(),strings.NewReader("not zip"),true);e==nil{w.Close();t.Fatal("bad ZIP")}
 if w,e:=ZIP(context.Background(),bytes.NewReader(fixture(t,entry{"a","b",0})),false);e==nil{w.Close();t.Fatal("no consent")}
}
func TestRepositoryValidation(t *testing.T){
 for _,r:=range []Request{
  {Repository:"https://github.com/a/b",Authorized:false},{Repository:"http://github.com/a/b",Authorized:true},
  {Repository:"https://github.com.evil.test/a/b",Authorized:true},{Repository:"https://github.com:443/a/b",Authorized:true},
  {Repository:"https://github.com/a/b?x=y",Authorized:true},{Repository:"https://github.com/a/b%2f",Authorized:true},
  {Repository:"https://github.com/a/b",Branch:"../main",Authorized:true},{Repository:"https://github.com/a/b",Commit:"deadbeef",Authorized:true},
  {Repository:"https://github.com/a/b",Branch:"main",Commit:strings.Repeat("a",40),Authorized:true},
 }{if _,_,e:=validate(r);e==nil{t.Fatalf("accepted invalid %+v",r)}}
 if _,_,e:=validate(Request{Repository:"https://github.com/owner/repo.git",Branch:"feature/test",Authorized:true});e!=nil{t.Fatal(e)}
}
type transportFunc func(*http.Request)(*http.Response,error)
func(f transportFunc)RoundTrip(r *http.Request)(*http.Response,error){return f(r)}
func response(r *http.Request,status int,body []byte,redirect string)*http.Response{
 h:=make(http.Header);if redirect!=""{h.Set("Location",redirect)}
 return &http.Response{Request:r,StatusCode:status,Header:h,Body:io.NopCloser(bytes.NewReader(body)),ContentLength:int64(len(body))}
}
func TestGitHubPinnedCommitAndCredentialBoundary(t *testing.T){
 sha:=strings.Repeat("a",40);payload:=fixture(t,entry{"owner-repo-a/go.mod","module test",0});calls:=0
 a:=&Acquirer{transport:transportFunc(func(r *http.Request)(*http.Response,error){
  calls++
  switch r.URL.Host{
  case "api.github.com":
   if r.Header.Get("Authorization")!="Bearer fake-read-only"{t.Fatal("credential missing")}
   switch calls{
   case 1: return response(r,200,[]byte(`{"default_branch":"main"}`),""),nil
   case 2: if !strings.HasSuffix(r.URL.Path,"/branches/main"){t.Fatal("wrong branch")};return response(r,200,[]byte(`{"commit":{"sha":"`+sha+`"}}`),""),nil
   case 3: if !strings.HasSuffix(r.URL.Path,"/zipball/"+sha){t.Fatal("archive not pinned")};return response(r,302,nil,"https://codeload.github.com/owner/repo/legacy.zip/"+sha+"?token=opaque"),nil
   }
  case "codeload.github.com":if r.Header.Get("Authorization")!=""{t.Fatal("credential forwarded")};return response(r,200,payload,""),nil
  }
  t.Fatal("unexpected request");return nil,nil
 })}
 w,e:=a.GitHub(context.Background(),Request{Repository:"https://github.com/owner/repo",Authorized:true},"fake-read-only")
 if e!=nil{t.Fatal(e)};defer w.Close()
 if calls!=4||w.Summary.Commit!=sha||w.Summary.Branch!="main"||w.Summary.Files!=1{t.Fatalf("incorrect provenance %+v",w.Summary)}
}
func TestGitHubRejectsRedirectAndCommitMismatch(t *testing.T){
 sha:=strings.Repeat("a",40)
 for _,target:=range []string{"https://evil.test/archive","http://codeload.github.com/owner/repo/legacy.zip/"+sha,"https://codeload.github.com/other/repo/legacy.zip/"+sha,"https://codeload.github.com/owner/repo/legacy.zip/"+strings.Repeat("b",40)}{
  n:=0;a:=&Acquirer{transport:transportFunc(func(r *http.Request)(*http.Response,error){n++;if n==1{return response(r,200,[]byte(`{"sha":"`+sha+`"}`),""),nil};if n==2{return response(r,302,nil,target),nil};t.Fatal("unsafe redirect followed");return nil,nil})}
  if w,e:=a.GitHub(context.Background(),Request{Repository:"https://github.com/owner/repo",Commit:sha,Authorized:true},"");e==nil{w.Close();t.Fatal("unsafe redirect accepted")}
 }
 a:=&Acquirer{transport:transportFunc(func(r *http.Request)(*http.Response,error){return response(r,200,[]byte(`{"sha":"`+strings.Repeat("b",40)+`"}`),""),nil})}
 if w,e:=a.GitHub(context.Background(),Request{Repository:"https://github.com/owner/repo",Commit:sha,Authorized:true},"");e==nil{w.Close();t.Fatal("commit substitution accepted")}
}
func TestCancelledAndCompressedLimit(t *testing.T){
 ctx,cancel:=context.WithCancel(context.Background());cancel()
 if w,e:=ZIP(ctx,bytes.NewReader(fixture(t,entry{"a","b",0})),true);e==nil{w.Close();t.Fatal("cancel ignored")}
 // Stream beyond the compressed limit without allocating a giant byte slice.
 if w,e:=ZIP(context.Background(),io.LimitReader(zeroReader{},maxArchive+1),true);e==nil{w.Close();t.Fatal("archive limit ignored")}
}
type zeroReader struct{}
func(zeroReader)Read(p []byte)(int,error){clear(p);return len(p),nil}
