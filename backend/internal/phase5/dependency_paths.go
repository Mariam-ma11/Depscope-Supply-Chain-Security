package phase5
import(
 "context"
 "encoding/json"
 "encoding/xml"
 "io"
 "os"
 "path"
 "path/filepath"
 "strings"
 "regexp"
 "scanova/backend/internal/m3graph"
)
type DependencyPath struct{
 Path []string `json:"dependency_path"`
 Relationship string `json:"relationship"`
 Dev *bool `json:"dev_only"`
 Evidence string `json:"path_evidence"`
}
var coordToken=regexp.MustCompile(`^[A-Za-z0-9@_./:+~-]{1,250}$`)
func safeCoord(s string)bool{return coordToken.MatchString(s)&&!strings.HasPrefix(s,"-")&&!strings.Contains(s,"..")}
var pypiSeparator=regexp.MustCompile("[-_.]+")
func coord(eco,name,version string)string{eco=ecoName(eco);if eco=="pypi"{name=pypiSeparator.ReplaceAllString(strings.ToLower(name),"-")};if eco=="go"{version=strings.TrimPrefix(version,"v")};if eco=="npm"||eco=="nuget"||eco=="composer"{name=strings.ToLower(name)};// JSON tuple is unambiguous and contains no literal NUL, unlike the legacy delimiter.
 encoded,_:=json.Marshal([3]string{eco,name,version});return string(encoded)}
func shortest(roots []string,edges map[string][]string)map[string]string{return m3graph.ShortestPaths(roots,edges)}
func chain(prev map[string]string,k string,labels map[string]string)[]string{
 if _,ok:=prev[k];!ok{return nil};p:=[]string{}
 for k!=""{if len(p)>=64{return nil};p=append(p,labels[k]);k=prev[k]}
 for i,j:=0,len(p)-1;i<j;i,j=i+1,j-1{p[i],p[j]=p[j],p[i]};return p
}
func graphPaths(g m3graph.Graph)map[string]DependencyPath{
 labels:=map[string]string{};edges:=map[string][]string{}
 for _,n:=range g.Nodes{labels[n.ID]="Unlabeled component";if n.Root{labels[n.ID]="SBOM root"}else if safeCoord(n.Name)&&safeCoord(n.Version){labels[n.ID]=n.Name+"@"+n.Version}}
 for _,e:=range g.Edges{edges[e.From]=append(edges[e.From],e.To)}
 prev:=shortest(append([]string{},g.Roots...),edges);out:=map[string]DependencyPath{}
 for _,n:=range g.Nodes{if n.Root||n.PURL==""{continue};p:=chain(prev,n.ID,labels);if len(p)<2{continue}
  // SBOM reported edges can be flat or incomplete: label the evidence.
  rel:="transitive";if len(p)==2{rel="direct"};k:=n.PURL
  if old,ok:=out[k];!ok||len(p)<len(old.Path){out[k]=DependencyPath{p,rel,nil,"reported CycloneDX edges"}}
 }
 return out
}
type npmEntry struct{
 Name string `json:"name"`;Version string `json:"version"`
 Dev bool `json:"dev"`;Link bool `json:"link"`;Peers map[string]string `json:"peerDependencies"`
 Dependencies map[string]string `json:"dependencies"`
 Optional map[string]string `json:"optionalDependencies"`
 DevDependencies map[string]string `json:"devDependencies"`
}
func npmPaths(raw []byte,manifest string)map[string]DependencyPath{
 out:=map[string]DependencyPath{}
 var doc struct{LockfileVersion int;Packages map[string]npmEntry}
 if json.Unmarshal(raw,&doc)!=nil||doc.LockfileVersion<2||len(doc.Packages)>20000{return out}
 if _,ok:=doc.Packages[""];!ok{return out}
 labels:=map[string]string{"":manifest};edges:=map[string][]string{};prod:=map[string][]string{}
 for k,v:=range doc.Packages{if k==""||v.Link||path.Clean(k)!=k||strings.HasPrefix(k,"/")||strings.HasPrefix(k,"../"){continue}
  n:=v.Name;if n==""{i:=strings.LastIndex(k,"node_modules/");if i<0{continue};n=k[i+13:]}
  if safeCoord(n)&&safeCoord(v.Version){labels[k]=n+"@"+v.Version}
 }
 // Resolve Node's nearest node_modules ancestor. No registry or code execution.
 resolve:=func(loc,n string)string{if !safeCoord(n){return ""};for i:=0;i<64;i++{
   candidate:=path.Join(loc,"node_modules",n);if _,ok:=labels[candidate];ok{return candidate}
   if loc==""||loc=="."{break};loc=path.Dir(loc);if loc=="."{loc=""}
  };return ""}
 // Use a non-empty synthetic root internally (empty is the BFS sentinel).
 const root="#root";labels[root]=manifest;complete:=true
 for k,v:=range doc.Packages{if _,ok:=labels[k];!ok{complete=false;continue};from:=k;if k==""{from=root}
  for _,ds:=range []map[string]string{v.Dependencies,v.Optional,v.Peers}{for n:=range ds{if t:=resolve(k,n);t!=""{edges[from]=append(edges[from],t);prod[from]=append(prod[from],t)}else{complete=false}}}
  if k==""{for n:=range v.DevDependencies{if t:=resolve(k,n);t!=""{edges[from]=append(edges[from],t)}else{complete=false}}}
 }
 prev:=shortest([]string{root},edges);runtime:=shortest([]string{root},prod)
 for k,v:=range doc.Packages{if k==""{continue};p:=chain(prev,k,labels);if len(p)<2{continue}
  n:=strings.TrimSuffix(labels[k],"@"+v.Version);key:=coord("npm",n,v.Version)
  _,runtimeReachable:=runtime[k];var dev *bool
  if runtimeReachable{b:=false;dev=&b}else if complete&&v.Dev{b:=true;dev=&b}
  rel:="transitive";if len(p)==2{rel="direct"}
  next:=DependencyPath{p,rel,dev,"npm lockfile resolved path"}
  if old,ok:=out[key];ok{next=mergePath(old,next)}
  out[key]=next
 }
 return out
}
func mergePath(a,b DependencyPath)DependencyPath{
 out:=a;if len(b.Path)<len(a.Path)||(len(b.Path)==len(a.Path)&&strings.Join(b.Path,"\x00")<strings.Join(a.Path,"\x00")){out=b}
 // Any proved production path wins; unknown cannot certify dev-only.
 if a.Dev!=nil&&!*a.Dev||b.Dev!=nil&&!*b.Dev{v:=false;out.Dev=&v}else if a.Dev==nil||b.Dev==nil{out.Dev=nil}
 return out
}
func goManifestPaths(raw []byte)map[string]DependencyPath{
 out:=map[string]DependencyPath{};block:=false
 for _,line:=range strings.Split(string(raw),"\n"){
  trimmed:=strings.TrimSpace(line);if trimmed=="require ("{block=true;continue};if trimmed==")"{block=false;continue}
  if !block&&!strings.HasPrefix(trimmed,"require "){continue}
  if !block{trimmed=strings.TrimSpace(strings.TrimPrefix(trimmed,"require "))}
  body,comment,_:=strings.Cut(trimmed,"//");if strings.TrimSpace(comment)=="indirect"{continue}
  words:=strings.Fields(body);if len(words)!=2||!safeCoord(words[0])||!safeCoord(words[1]){continue}
  out[coord("go",words[0],words[1])]=DependencyPath{[]string{"go.mod",words[0]+"@"+words[1]},"direct",nil,"go.mod direct requirement"}
 }
 return out
}
func mavenManifestPaths(raw []byte)map[string]DependencyPath{
 out:=map[string]DependencyPath{}
 var m struct{XMLName xml.Name `xml:"project"`;Dependencies []struct{Group string `xml:"groupId"`;Artifact string `xml:"artifactId"`;Version string `xml:"version"`} `xml:"dependencies>dependency"`}
 if xml.Unmarshal(raw,&m)!=nil||len(m.Dependencies)>10000{return out}
 for _,d:=range m.Dependencies{n:=strings.TrimSpace(d.Group)+":"+strings.TrimSpace(d.Artifact);v:=strings.TrimSpace(d.Version);if !safeCoord(n)||!safeCoord(v){continue};out[coord("maven",n,v)]=DependencyPath{[]string{"pom.xml",n+"@"+v},"direct",nil,"pom.xml explicit direct requirement"}}
 return out
}
func collectPaths(ctx context.Context,root string)map[string]DependencyPath{
 out:=map[string]DependencyPath{};visited,files:=0,0;var total int64;incomplete:=false
 err:=filepath.WalkDir(root,func(p string,d os.DirEntry,e error)error{
  if e!=nil{return e};visited++;if ctx.Err()!=nil||visited>40000||files>=100{return ErrInvalid}
  if d.IsDir(){if d.Name()=="node_modules"||d.Name()==".git"||d.Name()=="vendor"{return filepath.SkipDir};return nil}
  if d.Name()!="package-lock.json"&&d.Name()!="npm-shrinkwrap.json"&&d.Name()!="go.mod"&&d.Name()!="pom.xml"&&d.Name()!="pnpm-lock.yaml"&&d.Name()!="requirements.txt"&&d.Name()!="go-mod-graph.txt"&&d.Name()!="maven-dependency-tree.json"&&d.Name()!="pip-inspect.json"{return nil}
  info,e:=d.Info();if e!=nil||!info.Mode().IsRegular()||info.Size()>8<<20||total+info.Size()>32<<20{incomplete=true;return nil}
  f,e:=os.Open(p);if e!=nil{incomplete=true;return nil};defer f.Close()
  st,e:=f.Stat();if e!=nil||!os.SameFile(info,st){incomplete=true;return nil}
  raw,e:=io.ReadAll(io.LimitReader(f,8<<20+1));if e!=nil||len(raw)>8<<20{incomplete=true;return nil}
  total+=int64(len(raw));files++
  // Use only basename, not user-controlled filesystem paths.
  var parsed map[string]DependencyPath;switch d.Name(){case "go.mod":parsed=goManifestPaths(raw);case "go-mod-graph.txt":parsed=goExportPaths(raw,filepath.Join(filepath.Dir(p),"go.mod"));case "maven-dependency-tree.json":parsed=mavenExportPaths(raw);case "pip-inspect.json":parsed=pipExportPaths(raw);case "pom.xml":parsed=mavenManifestPaths(raw);case "pnpm-lock.yaml":parsed=pnpmPaths(raw);case "requirements.txt":parsed=requirementsPaths(raw);default:parsed=npmPaths(raw,d.Name());if len(parsed)==0{if m,e:=npmLegacyManifest(filepath.Join(filepath.Dir(p),"package.json"),(32<<20)-total);e==nil{total+=int64(len(m));parsed=npmV1Paths(raw,m,d.Name())}}}
  if len(parsed)==0{incomplete=true};if d.Name()=="go-mod-graph.txt"||d.Name()=="maven-dependency-tree.json"||d.Name()=="pip-inspect.json"{incomplete=true}
  for k,v:=range parsed{if old,ok:=out[k];ok{v=mergePath(old,v)};out[k]=v}
  if len(out)>30000{return ErrInvalid};return nil
 })
 if err!=nil||incomplete{for k,p:=range out{if p.Dev!=nil&&*p.Dev{p.Dev=nil;out[k]=p}}}
 return out
}
