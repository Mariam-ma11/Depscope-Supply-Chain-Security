// M6 Phase 5: offline, explicit version matching and static evidence only.
package m6phase5
import("crypto/sha256";"encoding/hex";"encoding/json";"errors";"io";"os";"path/filepath";"regexp";"strings")
var hex64=regexp.MustCompile("^[a-f0-9]{64}$")
var malID=regexp.MustCompile("^MAL-[0-9]{4}-[0-9]{1,12}$")
var nameRE=regexp.MustCompile("^[A-Za-z0-9@][A-Za-z0-9._@/+~:-]{0,199}$")
var versionRE=regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._+~!:-]{0,99}$")
type CatalogEntry struct{Ecosystem string `json:"ecosystem"`;Name string `json:"name"`;Version string `json:"version"`;Advisory string `json:"advisory"`}
type catalogFile struct{Schema string `json:"schema"`;Truncated bool `json:"truncated"`;Entries []CatalogEntry `json:"entries"`}
type Catalog struct{Digest string;Truncated bool;Count int;entries map[string][]string}
var pypiNormalize=regexp.MustCompile("[-_.]+")
func canonical(ec,name string)string{
 if ec=="npm"||ec=="pypi"||ec=="nuget"||ec=="composer"{name=strings.ToLower(name)}
 if ec=="pypi"{name=pypiNormalize.ReplaceAllString(name,"-")}
 return name
}
func key(ec,name,version string)string{if ec=="go"{version=strings.TrimPrefix(version,"v")};return ec+"\x00"+canonical(ec,name)+"\x00"+version}
func LoadCatalog(path,sha string)(*Catalog,error){
 bad:=errors.New("invalid approved malware advisory catalog")
 if !filepath.IsAbs(path)||!hex64.MatchString(sha){return nil,bad}
 c,e:=filepath.EvalSymlinks(path);if e!=nil||c!=filepath.Clean(path){return nil,bad}
 i,e:=os.Lstat(path);if e!=nil||!i.Mode().IsRegular()||i.Mode().Perm()&0022!=0||i.Size()>32<<20{return nil,bad}
 f,e:=os.Open(path);if e!=nil{return nil,bad};defer f.Close();o,e:=f.Stat();if e!=nil||!os.SameFile(i,o){return nil,bad}
 b,e:=io.ReadAll(io.LimitReader(f,32<<20+1));if e!=nil||len(b)>32<<20{return nil,bad}
 sum:=sha256.Sum256(b);if hex.EncodeToString(sum[:])!=sha{return nil,bad}
 var doc catalogFile;if json.Unmarshal(b,&doc)!=nil||doc.Schema!="m6-osv-mal-exact-v1"||len(doc.Entries)>100000||len(doc.Entries)==0{return nil,bad}
 cat:=&Catalog{Digest:sha,Truncated:doc.Truncated,Count:len(doc.Entries),entries:map[string][]string{}}
 seen:=map[CatalogEntry]bool{}
 for _,v:=range doc.Entries{if !supportedCatalogEco(v.Ecosystem)||!nameRE.MatchString(v.Name)||!versionRE.MatchString(v.Version)||!malID.MatchString(v.Advisory)||seen[v]{return nil,bad};seen[v]=true;k:=key(v.Ecosystem,v.Name,v.Version);if len(cat.entries[k])>=20{return nil,bad};cat.entries[k]=append(cat.entries[k],v.Advisory)}
 return cat,nil
}

func supportedCatalogEco(ec string)bool{switch ec{case "npm","pypi","go","maven","nuget","gem","cargo","composer":return true};return false}
