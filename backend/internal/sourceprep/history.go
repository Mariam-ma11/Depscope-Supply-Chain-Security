package sourceprep
import("context";"errors";"strings")
// FirstParentHistory follows only the pinned first-parent chain; no git checkout
// or repository-provided executable is used. At most eight ancestors.
func(a *Acquirer)FirstParentHistory(ctx context.Context,r Request,token string,limit int)([]string,bool,error){
 owner,repo,e:=validate(r);if e!=nil||r.Commit==""||limit<1||limit>8||len(token)>4096||strings.ContainsAny(token,"\r\n"){return nil,false,errors.New("invalid history request")}
 base:="https://api.github.com/repos/"+owner+"/"+repo+"/commits/"
 sha:=strings.ToLower(r.Commit);seen:=map[string]bool{sha:true};out:=[]string{}
 for i:=0;i<=limit;i++{
  var c struct{SHA string `json:"sha"`;Parents []struct{SHA string `json:"sha"`} `json:"parents"`}
  if e=a.getJSON(ctx,base+sha,token,&c);e!=nil||!strings.EqualFold(c.SHA,sha)||c.Parents==nil{return out,false,errors.New("history metadata unavailable")}
  if len(c.Parents)==0{return out,true,nil}
  if i==limit{return out,false,nil}
  sha=strings.ToLower(c.Parents[0].SHA);if !shaRE.MatchString(sha)||seen[sha]{return out,false,errors.New("invalid history metadata")}
  seen[sha]=true;out=append(out,sha)
 }
 return out,false,nil
}
