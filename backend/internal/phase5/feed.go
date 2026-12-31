package phase5
import("encoding/json";"errors";"io";"os";"path/filepath";"regexp";"sync";"time")
type FeedManifest struct{
 Created string `json:"created"`
 TrivyUpdated string `json:"trivy_db_updated_at,omitempty"`
 Image string `json:"image"`
 CatalogPath string `json:"catalog_path"`
 CatalogSHA string `json:"catalog_sha256"`
 IntelPath string `json:"intel_path"`
 IntelSHA string `json:"intel_sha256"`
}
var feedImage=regexp.MustCompile("^sha256:[a-f0-9]{64}$")
func ReadFeedManifest(path string)(FeedManifest,error){
 var out FeedManifest;bad:=errors.New("invalid trusted advisory manifest")
 if !filepath.IsAbs(path)||filepath.Clean(path)!=path{return out,bad}
 actual,e:=filepath.EvalSymlinks(path);if e!=nil||actual!=path{return out,bad}
 i,e:=os.Lstat(path);if e!=nil||!i.Mode().IsRegular()||i.Mode().Perm()&0022!=0||i.Size()>4096{return out,bad}
 f,e:=os.Open(path);if e!=nil{return out,bad};defer f.Close();j,e:=f.Stat();if e!=nil||!os.SameFile(i,j){return out,bad}
 raw,e:=io.ReadAll(io.LimitReader(f,4097));if e!=nil||len(raw)>4096||json.Unmarshal(raw,&out)!=nil{return out,bad}
 when,e:=time.Parse(time.RFC3339,out.Created);if e!=nil||time.Since(when)>7*24*time.Hour||when.After(time.Now().Add(time.Minute)){return out,bad}
 if out.TrivyUpdated!=""{
  updated,e:=time.Parse(time.RFC3339,out.TrivyUpdated)
  if e!=nil||updated.After(when.Add(time.Minute))||when.Sub(updated)>7*24*time.Hour{return out,bad}
 }
 if !feedImage.MatchString(out.Image)||!intelSHA.MatchString(out.CatalogSHA)||!intelSHA.MatchString(out.IntelSHA){return out,bad}
 // Manifest is operator-owned; its entries may only reference sibling
 // immutable generations in the same operator-managed feed directory.
 for _,p:=range []string{out.CatalogPath,out.IntelPath}{rel,e:=filepath.Rel(filepath.Dir(path),p);if e!=nil||!filepath.IsAbs(p)||rel=="."||rel==".."||len(rel)<3||rel[:3]=="../"{return out,bad};v,e:=filepath.EvalSymlinks(p);if e!=nil||v!=p{return out,bad}}
 return out,nil
}
type feedIntel struct{mu sync.Mutex; path string; current *intelCatalog; digest string; next time.Time}
func(f *feedIntel)get()*intelCatalog{
 f.mu.Lock();defer f.mu.Unlock()
 now:=time.Now();if f.path==""||now.Before(f.next){return f.current};f.next=now.Add(time.Minute)
 m,e:=ReadFeedManifest(f.path);if e!=nil||m.IntelSHA==f.digest{return f.current}
 if v,e:=loadIntel(m.IntelPath,m.IntelSHA,now);e==nil{f.current=v;f.digest=m.IntelSHA}
 return f.current
}
