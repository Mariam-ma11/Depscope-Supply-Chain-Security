package phase5

import (
 "encoding/json"
 "io"
 "os"
 "path"
 "strings"
)

type npmV1Node struct {
 Version string `json:"version"`
 Dev bool `json:"dev"`
 Requires map[string]string `json:"requires"`
 Dependencies map[string]npmV1Node `json:"dependencies"`
}

// npmV1Paths resolves hoisted legacy lockfiles using explicit root declarations,
// not the top-level lockfile list (which can contain transitive dependencies).
func npmV1Paths(raw,manifestRaw []byte,manifest string) map[string]DependencyPath {
 var lock struct { Name,Version string; LockfileVersion int; Dependencies map[string]npmV1Node }
 var root struct { Name,Version string; Dependencies,OptionalDependencies,DevDependencies map[string]string }
 if json.Unmarshal(raw,&lock)!=nil || lock.LockfileVersion!=1 || json.Unmarshal(manifestRaw,&root)!=nil || root.Name=="" || root.Name!=lock.Name || root.Version=="" || root.Version!=lock.Version {return nil}
 packages:=map[string]npmEntry{"":{Dependencies:root.Dependencies,Optional:root.OptionalDependencies,DevDependencies:root.DevDependencies}}
 // Bounded tree, no package scripts, registries, or archive execution.
 var flatten func(string,map[string]npmV1Node,int) bool
 flatten=func(parent string,nodes map[string]npmV1Node,depth int)bool{
  if depth>32{return false}
  for name,n:=range nodes{
   if len(packages)>=20000 || len(name)>214 || !npmGuidanceName.MatchString(name) || strings.Contains(name,"..") || len(n.Version)>100 || !npmGuidanceVersion.MatchString(n.Version){return false}
   loc:=path.Join(parent,"node_modules",name)
   packages[loc]=npmEntry{Name:name,Version:n.Version,Dev:n.Dev,Dependencies:n.Requires}
   if len(n.Dependencies)>0&&!flatten(loc,n.Dependencies,depth+1){return false}
  }
  return true
 }
 if !flatten("",lock.Dependencies,0){return nil}
 for _,ds:=range []map[string]string{root.Dependencies,root.OptionalDependencies,root.DevDependencies}{for name:=range ds{if _,ok:=packages[path.Join("node_modules",name)];!ok{return nil}}}
 normalized,err:=json.Marshal(struct{LockfileVersion int;Packages map[string]npmEntry}{2,packages});if err!=nil||len(normalized)>16<<20{return nil}
 out:=npmPaths(normalized,manifest)
 // A v1 lockfile omits peer/scope evidence; never certify dev-only from it.
 for k,p:=range out{p.Evidence="npm v1 lockfile resolved path";if p.Dev!=nil&&*p.Dev{p.Dev=nil};out[k]=p}
 return out
}

func npmLegacyManifest(file string, budget int64) ([]byte,error) {
 info,e:=os.Lstat(file);if e!=nil{return nil,e}
 if !info.Mode().IsRegular()||info.Size()>8<<20||info.Size()>budget{return nil,ErrInvalid}
 f,e:=os.Open(file);if e!=nil{return nil,e};defer f.Close()
 st,e:=f.Stat();if e!=nil||!os.SameFile(info,st){return nil,ErrInvalid}
 raw,e:=io.ReadAll(io.LimitReader(f,info.Size()+1));if e!=nil||int64(len(raw))!=info.Size(){return nil,ErrInvalid};return raw,nil
}
