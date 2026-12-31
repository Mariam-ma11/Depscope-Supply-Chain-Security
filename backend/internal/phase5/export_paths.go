package phase5

import (
 "encoding/json"
 "io"
 "os"
 "strconv"
 "strings"
)

// These are supplied resolution exports: the worker never runs a package manager.
// Export evidence is not proof of provenance or runtime reachability.
func exportPaths(eco,manifest,evidence string,labels map[string]string,edges map[string][]string)map[string]DependencyPath{
 out:=map[string]DependencyPath{}
 prev:=shortest([]string{"#root"},edges)
 for k,label:=range labels{
  if k=="#root"{continue}
  name,version,ok:=strings.Cut(label,"@")
  // Scoped npm names are not used here; Go/Python/Maven names cannot contain @.
  if !ok||!safeCoord(name)||!safeCoord(version){continue}
  p:=chain(prev,k,labels);if len(p)<2{continue}
  rel:="transitive";if len(p)==2{rel="direct"}
  key:=coord(eco,name,version);next:=DependencyPath{p,rel,nil,evidence}
  if old,ok:=out[key];ok{next=mergePath(old,next)}
  out[key]=next
 }
 return out
}
func goExportPaths(raw []byte,manifest string)map[string]DependencyPath{
 info,e:=os.Lstat(manifest);if e!=nil||!info.Mode().IsRegular()||info.Size()>8<<20{return nil}
 f,e:=os.Open(manifest);if e!=nil{return nil};defer f.Close()
 st,e:=f.Stat();if e!=nil||!os.SameFile(info,st){return nil}
 m,e:=io.ReadAll(io.LimitReader(f,8<<20+1));if e!=nil||len(m)>8<<20{return nil}
 return goResolvedPaths(raw,m)
}
func goResolvedPaths(raw,manifest []byte)map[string]DependencyPath{
 root:="";for _,l:=range strings.Split(string(manifest),"\n"){w:=strings.Fields(l);if len(w)==2&&w[0]=="module"&&safeCoord(w[1]){root=w[1];break}}
 if root==""{return nil}
 direct:=goManifestPaths(manifest)
 labels:=map[string]string{"#root":"go.mod"};edges:=map[string][]string{}
 parse:=func(x string)(string,bool){n,v,ok:=strings.Cut(x,"@");if !ok||!safeCoord(n)||!safeCoord(v)||n=="go"||n=="toolchain"{return "",false};labels[x]=x;return coord("go",n,v),true}
 lines:=strings.Split(string(raw),"\n");if len(lines)>100000{return nil}
 for _,l:=range lines{w:=strings.Fields(l);if len(w)!=2{continue};k,ok:=parse(w[1]);if !ok{continue};if w[0]==root{if _,ok:=direct[k];ok{edges["#root"]=append(edges["#root"],w[1])};continue};if _,ok:=parse(w[0]);ok{edges[w[0]]=append(edges[w[0]],w[1])}}
 return exportPaths("go","go.mod","supplied go mod graph; exact module versions",labels,edges)
}
type mavenNode struct{
 GroupID string `json:"groupId"`
 ArtifactID string `json:"artifactId"`
 Version string `json:"version"`
 Scope string `json:"scope"`
 Children []mavenNode `json:"children"`
}
func mavenExportPaths(raw []byte)map[string]DependencyPath{
 var d mavenNode;if json.Unmarshal(raw,&d)!=nil||!safeCoord(d.GroupID)||!safeCoord(d.ArtifactID){return nil}
 labels:=map[string]string{"#root":"pom.xml"};edges:=map[string][]string{}
 type item struct{n mavenNode;parent string;depth int}
 todo:=[]item{};for _,n:=range d.Children{todo=append(todo,item{n,"#root",1})}
 for i:=0;i<len(todo);i++{if len(todo)>20000{return nil};x:=todo[i];n:=x.n;if x.depth>63||!safeCoord(n.GroupID)||!safeCoord(n.ArtifactID)||!safeCoord(n.Version){continue}
  label:=n.GroupID+":"+n.ArtifactID+"@"+n.Version
  // Keep occurrences separate; don't splice unrelated branches.
  key:=strconv.Itoa(i);labels[key]=label;edges[x.parent]=append(edges[x.parent],key)
  for _,child:=range n.Children{todo=append(todo,item{child,key,x.depth+1})}
 }
 return exportPaths("maven","pom.xml","supplied Maven JSON dependency tree",labels,edges)
}
func pipExportPaths(raw []byte)map[string]DependencyPath{
 var d struct{Installed []struct{
  Requested bool `json:"requested"`
  Metadata struct{Name string; Version string; RequiresDist []string `json:"requires_dist"`} `json:"metadata"`
 } `json:"installed"`}
 if json.Unmarshal(raw,&d)!=nil||len(d.Installed)>20000{return nil}
 labels:=map[string]string{"#root":"pip inspect (requested)"};edges:=map[string][]string{};by:=map[string]string{};ambiguous:=map[string]bool{}
 norm:=func(n string)string{return pypiSeparator.ReplaceAllString(strings.ToLower(n),"-")}
 for _,v:=range d.Installed{m:=v.Metadata;if !safeCoord(m.Name)||!safeCoord(m.Version){continue};n:=norm(m.Name);k:=coord("pypi",n,m.Version);if by[n]!=""&&by[n]!=k{ambiguous[n]=true};by[n]=k;labels[k]=n+"@"+m.Version;}
 for _,v:=range d.Installed{n:=norm(v.Metadata.Name);if v.Requested&&!ambiguous[n]&&by[n]!=""{edges["#root"]=append(edges["#root"],by[n])}}
 count:=0
 for _,v:=range d.Installed{m:=v.Metadata;name:=norm(m.Name);if ambiguous[name]||!safeCoord(m.Name)||!safeCoord(m.Version){continue};k:=by[name];if k==""{continue}
  for _,r:=range m.RequiresDist{count++;if count>100000{return nil};r=strings.TrimSpace(r);n:=r;version:=""
   // Only unconditional bare requirements or exact pins can be linked safely.
   if p:=pythonPin.FindStringSubmatch(r);len(p)==3{n,version=p[1],p[2]}
   if !safeCoord(n)||strings.ContainsAny(n,"/+:@~"){continue};n=norm(n);if ambiguous[n]{continue};target:=by[n];if target==""||version!=""&&target!=coord("pypi",n,version){continue};edges[k]=append(edges[k],target)
  }
 }
 for _,v:=range d.Installed{if ambiguous[norm(v.Metadata.Name)]{delete(labels,coord("pypi",v.Metadata.Name,v.Metadata.Version))}}
 return exportPaths("pypi","pip inspect","supplied pip inspect; unconditional resolved requirements",labels,edges)
}
