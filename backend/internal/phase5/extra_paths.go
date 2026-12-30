package phase5
import("strings";"regexp";"gopkg.in/yaml.v3")

var pythonPin=regexp.MustCompile("^([A-Za-z0-9][A-Za-z0-9._-]*)[ \t]*==[ \t]*([A-Za-z0-9][A-Za-z0-9._+!-]*)$")
func requirementsPaths(raw []byte)map[string]DependencyPath{
 out:=map[string]DependencyPath{}
 for _,line:=range strings.Split(string(raw),"\n"){m:=pythonPin.FindStringSubmatch(strings.TrimSpace(line));if len(m)==3&&safeCoord(m[1])&&safeCoord(m[2]){out[coord("pypi",m[1],m[2])]=DependencyPath{[]string{"requirements.txt",m[1]+"@"+m[2]},"declared",nil,"pinned requirements declaration"}}}
 return out
}
// Bound the YAML AST and reject aliases/duplicate keys before typed decoding.
func safeYAML(n *yaml.Node,depth int,count *int)bool{
 *count += 1;if depth>40||*count>200000||n.Kind==yaml.AliasNode||n.Anchor!=""{return false}
 if n.Kind==yaml.MappingNode{seen:=map[string]bool{};for i:=0;i<len(n.Content);i+=2{k:=n.Content[i];if k.Kind!=yaml.ScalarNode||seen[k.Value]||k.Value=="<<"{return false};seen[k.Value]=true}}
 for _,c:=range n.Content{if !safeYAML(c,depth+1,count){return false}};return true
}
type pnpmRef struct{Version string}
type pnpmImporter struct{Dependencies map[string]pnpmRef;Optional map[string]pnpmRef `yaml:"optionalDependencies"`;Dev map[string]pnpmRef `yaml:"devDependencies"`}
type pnpmSnapshot struct{Dependencies map[string]string;Optional map[string]string `yaml:"optionalDependencies"`}
func pnpmPaths(raw []byte)map[string]DependencyPath{
 out:=map[string]DependencyPath{};var ast yaml.Node;count:=0
 if yaml.Unmarshal(raw,&ast)!=nil||!safeYAML(&ast,0,&count){return out}
 var d struct {Version string `yaml:"lockfileVersion"`;Importers map[string]pnpmImporter;Snapshots map[string]pnpmSnapshot}
 if ast.Decode(&d)!=nil||!strings.HasPrefix(d.Version,"9.")||len(d.Snapshots)>20000||len(d.Importers)>1000{return out}
 labels:=map[string]string{"#root":"pnpm-lock.yaml"};names:=map[string]string{};versions:=map[string]string{};edges:=map[string][]string{};prod:=map[string][]string{};complete:=true
 for k:=range d.Snapshots{if len(k)<2{complete=false;continue};idx:=strings.Index(k[1:],"@");if idx<0{complete=false;continue};idx++;n,v:=k[:idx],strings.SplitN(k[idx+1:],"(",2)[0];if !safeCoord(n)||!safeCoord(v){complete=false;continue};labels[k]=n+"@"+v;names[k]=n;versions[k]=v}
 add:=func(from,n,v string,runtime bool){key:=n+"@"+v;if _,ok:=labels[key];!ok{complete=false;return};edges[from]=append(edges[from],key);if runtime{prod[from]=append(prod[from],key)}}
 for _,i:=range d.Importers{for _,m:=range []map[string]pnpmRef{i.Dependencies,i.Optional}{for n,r:=range m{add("#root",n,r.Version,true)}};for n,r:=range i.Dev{add("#root",n,r.Version,false)}}
 for k,s:=range d.Snapshots{if _,ok:=labels[k];!ok{continue};for _,m:=range []map[string]string{s.Dependencies,s.Optional}{for n,v:=range m{add(k,n,v,true)}};if strings.Contains(k,"("){complete=false}}
 prev,runtime:=shortest([]string{"#root"},edges),shortest([]string{"#root"},prod)
 for k,n:=range names{p:=chain(prev,k,labels);if len(p)<2{continue};rel:="transitive";if len(p)==2{rel="direct"};var dev *bool;if _,ok:=runtime[k];ok{b:=false;dev=&b}else if complete{b:=true;dev=&b};key:=coord("npm",n,versions[k]);v:=DependencyPath{p,rel,dev,"pnpm v9 lockfile resolved path"};if old,ok:=out[key];ok{v=mergePath(old,v)};out[key]=v}
 return out
}
