package phase5
import("encoding/json";"os";"path/filepath";"strings";"testing";"time")
func TestAdvisoryFeedManifest(t *testing.T){
 root:=t.TempDir();p:=filepath.Join(root,"manifest.json")
 cat:=filepath.Join(root,"catalog.json");intel:=filepath.Join(root,"intel.json")
 for _,f:=range []string{cat,intel}{if e:=os.WriteFile(f,[]byte("{}"),0600);e!=nil{t.Fatal(e)}}
 dig:=strings.Repeat("a",64)
 m:=FeedManifest{Created:time.Now().UTC().Format(time.RFC3339),Image:"sha256:"+dig,CatalogPath:cat,CatalogSHA:dig,IntelPath:intel,IntelSHA:dig}
 write:=func(v FeedManifest){t.Helper();b,_:=json.Marshal(v);if e:=os.WriteFile(p,b,0600);e!=nil{t.Fatal(e)}}
 write(m);got,e:=ReadFeedManifest(p);if e!=nil||got!=m{t.Fatal("valid manifest rejected",e)}
 m.TrivyUpdated="not a date";write(m);if _,e:=ReadFeedManifest(p);e==nil{t.Fatal("bad DB time accepted")}
 m.TrivyUpdated=time.Now().Add(-8*24*time.Hour).UTC().Format(time.RFC3339);write(m);if _,e:=ReadFeedManifest(p);e==nil{t.Fatal("stale DB accepted")}
 m.TrivyUpdated=m.Created;write(m);if v,e:=ReadFeedManifest(p);e!=nil||v.TrivyUpdated!=m.Created{t.Fatal("DB date missing")}
 m.Image="mutable:latest";write(m);if _,e=ReadFeedManifest(p);e==nil{t.Fatal("mutable image accepted")}
 m.Image="sha256:"+dig;m.Created=time.Now().Add(-8*24*time.Hour).UTC().Format(time.RFC3339);write(m);if _,e=ReadFeedManifest(p);e==nil{t.Fatal("stale manifest accepted")}
 m.Created=time.Now().UTC().Format(time.RFC3339);m.CatalogPath="/etc/passwd";write(m);if _,e=ReadFeedManifest(p);e==nil{t.Fatal("outside generation accepted")}
 m.CatalogPath=cat;write(m);if e=os.Chmod(p,0666);e!=nil{t.Fatal(e)};if _,e=ReadFeedManifest(p);e==nil{t.Fatal("writable manifest accepted")}
}
