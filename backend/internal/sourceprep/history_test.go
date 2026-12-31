package sourceprep
import("context";"fmt";"io";"net/http";"strings";"testing")
type historyTransport func(*http.Request)(*http.Response,error)
func(f historyTransport)RoundTrip(r *http.Request)(*http.Response,error){return f(r)}
func TestFirstParentHistory(t *testing.T){
 a,b,c,d:=strings.Repeat("a",40),strings.Repeat("b",40),strings.Repeat("c",40),strings.Repeat("d",40)
 parents:=map[string]string{a:b,b:c,c:d,d:""}
 calls:=0;ac:=&Acquirer{transport:historyTransport(func(r *http.Request)(*http.Response,error){
  calls++;if r.URL.Host!="api.github.com"||r.Header.Get("Authorization")!="Bearer fixture"{t.Fatal("unexpected credential destination")}
  sha:=r.URL.Path[strings.LastIndex(r.URL.Path,"/")+1:];p,ok:=parents[sha];if !ok{t.Fatal("unexpected SHA")}
  children:="[]";if p!=""{children=fmt.Sprintf(`[{"sha":"%s"},{"sha":"%s"}]`,p,strings.Repeat("e",40))}
  return &http.Response{StatusCode:200,Body:io.NopCloser(strings.NewReader(fmt.Sprintf(`{"sha":"%s","parents":%s}`,sha,children)))},nil
 })}
 req:=Request{Repository:"https://github.com/example/project",Commit:a,Authorized:true}
 v,done,e:=ac.FirstParentHistory(context.Background(),req,"fixture",2);if e!=nil||done||len(v)!=2||v[1]!=c||calls!=3{t.Fatal("bounded history mismatch")}
 v,done,e=ac.FirstParentHistory(context.Background(),req,"fixture",3);if e!=nil||!done||len(v)!=3||v[2]!=d{t.Fatal("first-parent root mismatch")}
}

func TestPinnedAncestry(t *testing.T) {
 a,b,c,d:=strings.Repeat("a",40),strings.Repeat("b",40),strings.Repeat("c",40),strings.Repeat("d",40)
 parents:=map[string][]string{a:{b,c},b:{d},c:{d},d:{}}
 calls:=0
 ac:=&Acquirer{transport:historyTransport(func(r *http.Request)(*http.Response,error){
  calls++
  if r.URL.Host!="api.github.com"||r.Header.Get("Authorization")!="Bearer fixture"{t.Fatal("unexpected destination")}
  sha:=r.URL.Path[strings.LastIndex(r.URL.Path,"/")+1:]
  var rows []string
  for _,p:=range parents[sha]{rows=append(rows,fmt.Sprintf(`{"sha":"%s"}`,p))}
  body:=fmt.Sprintf(`{"sha":"%s","parents":[%s]}`,sha,strings.Join(rows,","))
  return &http.Response{StatusCode:200,Body:io.NopCloser(strings.NewReader(body))},nil
 })}
 req:=Request{Repository:"https://github.com/example/project",Commit:a,Authorized:true}
 got,done,err:=ac.Ancestry(context.Background(),req,"fixture",3)
 if err!=nil||!done||len(got)!=3||got[1]!=c||calls!=4{t.Fatal("merge coverage")}
 got,done,err=ac.Ancestry(context.Background(),req,"fixture",2)
 if err!=nil||done||len(got)!=2{t.Fatal("bounded history")}
 parents[d]=[]string{b}
 if _,done,err=ac.Ancestry(context.Background(),req,"fixture",3);err==nil||done{t.Fatal("cycle accepted")}
 if _,_,err=ac.Ancestry(context.Background(),req,"fixture",33);err==nil{t.Fatal("budget exceeded")}
}
