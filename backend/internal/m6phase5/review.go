package m6phase5
import("context";"encoding/json";"errors";"io";"net/url";"os";"path/filepath";"regexp";"sort";"strings";"scanova/backend/internal/m6review";"scanova/backend/internal/maliciouspackage";"scanova/backend/pkg/scannercontract")
const Schema="m6.5-v1"
const maxRows=5000
type Signal struct{Rule string `json:"rule"`;Weight int `json:"weight"`;Reference string `json:"reference,omitempty"`}
type Row struct{Ecosystem string `json:"ecosystem"`;Name string `json:"name"`;Version string `json:"version"`;Origin string `json:"origin"`;Score *int `json:"score"`;Signals []Signal `json:"signals"`}
type Report struct{Schema string `json:"schema"`;CatalogStatus string `json:"catalog_status"`;CatalogDigest string `json:"catalog_digest,omitempty"`;CatalogEntries int `json:"catalog_entries"`;PolicyStatus string `json:"policy_status"`;InventoryCount int `json:"inventory_count"`;Excluded int `json:"excluded"`;SourceFiles int `json:"source_files"`;Incomplete bool `json:"incomplete"`;Rows []Row `json:"rows"`}
type Policy struct{InternalNPM []string;ApprovedHosts []string}
var hostRE=regexp.MustCompile("^[a-z0-9][a-z0-9.-]{0,199}$")
func (p Policy)Valid()bool{
 if len(p.InternalNPM)>100||len(p.ApprovedHosts)>20||(len(p.InternalNPM)>0&&len(p.ApprovedHosts)==0){return false}
 for _,x:=range p.InternalNPM{if !nameRE.MatchString(x)||strings.Contains(x,":"){return false}}
 for _,x:=range p.ApprovedHosts{if !hostRE.MatchString(x)||strings.Contains(x,".."){return false}}
 return true
}
var referenceNames=map[string][]string{"npm":{"react","react-dom","lodash","express","axios","typescript","webpack","eslint","vite","next","dotenv","moment","chalk","prettier","zod"},"pypi":{"requests","urllib3","numpy","pandas","django","flask","fastapi","pillow","pytest","cryptography","setuptools","beautifulsoup4"},"go":{"github.com/gin-gonic/gin","github.com/jackc/pgx/v5","golang.org/x/net","gorm.io/gorm"}}
func weight(rule string)int{switch rule{case "published-mal-advisory":return 80;case "typosquatting":return 25;case "declared-registry-mismatch":return 45;case "remote-install-shell":return 35;case "declared-install-hook":return 5};return 0}
func add(row *Row,rule,ref string){
 for _,s:=range row.Signals{if s.Rule==rule&&s.Reference==ref{return}}
 if len(row.Signals)>=24{return};row.Signals=append(row.Signals,Signal{rule,weight(rule),ref})
}
func score(r *Row){sort.Slice(r.Signals,func(i,j int)bool{a,b:=r.Signals[i],r.Signals[j];if a.Rule!=b.Rule{return a.Rule<b.Rule};return a.Reference<b.Reference});r.Score=nil;if len(r.Signals)==0{return};n:=0;seen:=map[string]bool{};for _,s:=range r.Signals{if !seen[s.Rule]{n+=s.Weight;seen[s.Rule]=true}};if n>100{n=100};r.Score=&n}
func Analyze(ctx context.Context,root string,components []scannercontract.Component,cat *Catalog,p Policy)(Report,error){
 out:=Report{Schema:Schema,CatalogStatus:"not-configured",PolicyStatus:"not-configured",Rows:[]Row{}}
 if !p.Valid(){return out,errors.New("invalid M6 operator policy")}
 if len(p.InternalNPM)>0{out.PolicyStatus="configured"}
 if cat!=nil{out.CatalogStatus="exact-versions";if cat.Truncated{out.CatalogStatus="truncated";out.Incomplete=true};out.CatalogDigest=cat.Digest;out.CatalogEntries=cat.Count}
 cs:=make([]m6review.Component,0,len(components));for _,c:=range components{cs=append(cs,m6review.Component{Name:c.Name,Version:c.Version,PURL:c.PURL})}
 packages,excluded:=m6review.Inventory(cs);out.Excluded=excluded;out.InventoryCount=len(packages)
 by:=map[string]*Row{};inv:=[]maliciouspackage.Package{}
 for _,v:=range packages{
  if len(by)>=maxRows||!nameRE.MatchString(v.Name)||!versionRE.MatchString(v.Version){out.Incomplete=true;out.Excluded++;continue}
  k:=key(v.Ecosystem,v.Name,v.Version);if by[k]!=nil{continue}
  row:=&Row{Ecosystem:v.Ecosystem,Name:v.Name,Version:v.Version,Origin:"sbom",Signals:[]Signal{}}
  if cat!=nil{for _,id:=range cat.entries[k]{add(row,"published-mal-advisory",id)}}
  by[k]=row;inv=append(inv,maliciouspackage.Package{Ecosystem:v.Ecosystem,Name:v.Name,Version:v.Version})
 }
 hits,e:=maliciouspackage.Detect(inv,maliciouspackage.Policy{TrustedPackages:referenceNames});if e!=nil{return out,e}
 for _,h:=range hits{
  if ctx.Err()!=nil{return out,ctx.Err()}
  // Exact reference names are not spelling candidates even if close to another reference.
  exact:=false;for _,n:=range referenceNames[h.Ecosystem]{if canonical(h.Ecosystem,n)==canonical(h.Ecosystem,h.PackageName){exact=true}}
  if !exact{if r:=by[key(h.Ecosystem,h.PackageName,h.Version)];r!=nil{add(r,"typosquatting",h.MatchedName)}}
 }
 inspectSource(ctx,root,p,by,&out)
 if ctx.Err()!=nil{return out,ctx.Err()}
 for _,r:=range by{score(r);out.Rows=append(out.Rows,*r)}
 sort.Slice(out.Rows,func(i,j int)bool{a,b:=out.Rows[i],out.Rows[j];x,y:=-1,-1;if a.Score!=nil{x=*a.Score};if b.Score!=nil{y=*b.Score};if x!=y{return x>y};return key(a.Ecosystem,a.Name,a.Version)<key(b.Ecosystem,b.Name,b.Version)})
 return out,out.Validate()
}
var remoteShell=regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^\r\n|]{0,512}https?://[^\s|]{1,512}\s*\|\s*(?:/bin/)?(?:sh|bash)\b`)
func inspectSource(ctx context.Context,root string,p Policy,by map[string]*Row,out *Report){
 if !filepath.IsAbs(root){out.Incomplete=true;return}
 internal:=map[string]bool{};hosts:=map[string]bool{};for _,x:=range p.InternalNPM{internal[canonical("npm",x)]=true};for _,x:=range p.ApprovedHosts{hosts[x]=true}
 var total int64;visited:=0
 err:=filepath.WalkDir(root,func(path string,d os.DirEntry,e error)error{
  if e!=nil{return e};if ctx.Err()!=nil{return ctx.Err()};visited++;if visited>40000{return errors.New("entry limit")}
  if d.IsDir(){if path!=root&&(d.Name()==".git"||d.Name()=="node_modules"||d.Name()=="vendor"){return filepath.SkipDir};return nil}
  if d.Name()!="package.json"&&d.Name()!="package-lock.json"&&d.Name()!="npm-shrinkwrap.json"{return nil}
  if out.SourceFiles>=200{return errors.New("manifest limit")}
  i,e:=d.Info();if e!=nil||!i.Mode().IsRegular()||i.Size()>2<<20||total+i.Size()>16<<20{out.Incomplete=true;return nil}
  f,e:=os.Open(path);if e!=nil{out.Incomplete=true;return nil};o,e:=f.Stat();if e!=nil||!os.SameFile(i,o){f.Close();out.Incomplete=true;return nil}
  raw,e:=io.ReadAll(io.LimitReader(f,2<<20+1));f.Close();if e!=nil||len(raw)>2<<20{out.Incomplete=true;return nil}
  total+=int64(len(raw));out.SourceFiles++
  if d.Name()=="package.json"{
   var m struct{Name,Version string;Scripts map[string]string}
   if json.Unmarshal(raw,&m)!=nil{out.Incomplete=true;return nil}
   if !nameRE.MatchString(m.Name)||!versionRE.MatchString(m.Version){return nil}
   var r *Row
   for _,hook:=range []string{"preinstall","install","postinstall","prepare"}{
    body:=m.Scripts[hook];if body==""{continue}
    if r==nil{k:=key("npm",m.Name,m.Version);r=by[k];if r==nil{if len(by)>=maxRows{out.Incomplete=true;return nil};r=&Row{Ecosystem:"npm",Name:m.Name,Version:m.Version,Origin:"source-manifest",Signals:[]Signal{}};by[k]=r}}
    if len(body)>4096{out.Incomplete=true;continue}
    if remoteShell.MatchString(body){add(r,"remote-install-shell","")}else{add(r,"declared-install-hook","")}
   }
   return nil
  }
  var lock struct{LockfileVersion int;Packages map[string]struct{Name,Version,Resolved string;HasInstallScript bool}}
  if json.Unmarshal(raw,&lock)!=nil||lock.LockfileVersion<2||lock.Packages==nil{out.Incomplete=true;return nil}
  if len(lock.Packages)>20000{out.Incomplete=true;return nil}
  for location,v:=range lock.Packages{
   if location==""{continue}
   n:=v.Name;if n==""{idx:=strings.LastIndex(location,"node_modules/");if idx<0{continue};n=location[idx+len("node_modules/"):]}
   r:=by[key("npm",n,v.Version)];if r==nil{continue}
   if v.HasInstallScript{add(r,"declared-install-hook","")}
   if internal[canonical("npm",n)]&&v.Resolved!=""{
    // Declared lock metadata, not proven provenance. Never fetch, store or display URL.
    u,e:=url.Parse(v.Resolved);if e==nil&&u.Scheme=="https"&&u.Host!=""&&u.User==nil&&u.RawQuery==""&&u.Fragment==""&&!hosts[strings.ToLower(u.Host)]{add(r,"declared-registry-mismatch","")}
   }
  }
  return nil
 });if err!=nil{out.Incomplete=true}
}
func(r Report)Validate()error{
 bad:=errors.New("invalid bounded M6 report")
 if r.Schema!=Schema||len(r.Rows)>maxRows||r.InventoryCount<0||r.Excluded<0||r.SourceFiles<0||r.SourceFiles>200||r.CatalogEntries<0||r.CatalogEntries>100000{return bad}
 if r.CatalogStatus=="not-configured"{if r.CatalogDigest!=""||r.CatalogEntries!=0{return bad}}else if (r.CatalogStatus!="exact-versions"&&r.CatalogStatus!="truncated")||!hex64.MatchString(r.CatalogDigest)||r.CatalogEntries==0{return bad}
 if r.PolicyStatus!="configured"&&r.PolicyStatus!="not-configured"{return bad}
 rows:=map[string]bool{}
 for _,x:=range r.Rows{
  if !nameRE.MatchString(x.Name)||!versionRE.MatchString(x.Version)||(x.Origin!="sbom"&&x.Origin!="source-manifest")||len(x.Signals)>24{return bad}
  switch x.Ecosystem{case "npm","pypi","go","maven","nuget","cargo","gem","composer":default:return bad}
  k:=key(x.Ecosystem,x.Name,x.Version);if rows[k]{return bad};rows[k]=true
  signals:=map[string]bool{};rules:=map[string]bool{};n:=0
  for _,s:=range x.Signals{
   if weight(s.Rule)==0||s.Weight!=weight(s.Rule)||signals[s.Rule+"\x00"+s.Reference]{return bad}
   if s.Rule=="published-mal-advisory"{if r.CatalogStatus=="not-configured"||!malID.MatchString(s.Reference)||x.Origin!="sbom"{return bad}}else if s.Rule=="typosquatting"{if !nameRE.MatchString(s.Reference)||x.Origin!="sbom"{return bad}}else if s.Reference!=""{return bad}
   if s.Rule=="declared-registry-mismatch"&&(r.PolicyStatus!="configured"||x.Ecosystem!="npm"){return bad}
   signals[s.Rule+"\x00"+s.Reference]=true;if !rules[s.Rule]{rules[s.Rule]=true;n+=s.Weight}
  }
  if n>100{n=100};if (n==0&&x.Score!=nil)||(n>0&&(x.Score==nil||*x.Score!=n)){return bad}
 }
 return nil
}
