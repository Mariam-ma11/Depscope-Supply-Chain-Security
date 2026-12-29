package m3graph
import(
 "encoding/json"
 "fmt"
 "strings"
 "testing"
)
const fixture=`{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"bom-ref":"/PRIVATE/path","name":"/PRIVATE/path","type":"application"}},"components":[{"bom-ref":"a","type":"library","name":"lodash","version":"4.17.20","purl":"pkg:npm/lodash@4.17.20?private=NEVER_EXPOSE","licenses":[{"license":{"id":"MIT","url":"https://PRIVATE"}},{"expression":"MIT OR Apache-2.0"}],"properties":[{"name":"secret","value":"NEVER_EXPOSE"}]},{"bom-ref":"b","name":"lodash","version":"4.17.20","purl":"pkg:npm/lodash@4.17.20"},{"name":"unlinked"}],"dependencies":[{"ref":"/PRIVATE/path","dependsOn":["a","a"]},{"ref":"a","dependsOn":["b"]},{"ref":"b","dependsOn":["a"]}]}`
func TestProjection(t *testing.T){
 raw:=[]byte(fixture);g,e:=Build(raw,digest(raw));if e!=nil{t.Fatal(e)}
 if len(g.Nodes)!=4||len(g.Edges)!=3||len(g.Roots)!=1||g.Nodes[1].ID==g.Nodes[2].ID||len(g.Nodes[1].Licenses)!=2{t.Fatalf("incorrect projection: %+v",g)}
 b,e:=Marshal(g);if e!=nil||strings.Contains(string(b),"PRIVATE")||strings.Contains(string(b),"NEVER_EXPOSE"){t.Fatal("private attributes exposed")}
 if g.Nodes[1].PURL!="pkg:npm/lodash@4.17.20"{t.Fatal("coordinate not preserved")}
 if _,e=Build(raw,strings.Repeat("0",64));e==nil{t.Fatal("digest mismatch accepted")}
 for _,bad:=range []string{`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"bom-ref":"a"}],"dependencies":[{"ref":"a","dependsOn":["b"]}]}`,`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"bom-ref":"a"},{"bom-ref":"a"}]}`}{if _,e=Build([]byte(bad),digest([]byte(bad)));e==nil{t.Fatal("invalid edges/refs accepted")}}
}
func TestLargeProjection(t *testing.T){
 components:=make([]map[string]string,10000);deps:=make([]map[string]any,9999)
 for i:=range components{ref:=fmt.Sprintf("r%d",i);components[i]=map[string]string{"bom-ref":ref,"name":ref,"type":"library","version":"1"};if i<len(deps){deps[i]=map[string]any{"ref":ref,"dependsOn":[]string{fmt.Sprintf("r%d",i+1)}}}}
 raw,_:=json.Marshal(map[string]any{"bomFormat":"CycloneDX","specVersion":"1.6","components":components,"dependencies":deps})
 g,e:=Build(raw,digest(raw));if e!=nil||len(g.Nodes)!=10000||len(g.Edges)!=9999{t.Fatalf("large projection: %v",e)}
 if _,e=Marshal(g);e!=nil{t.Fatal(e)}
 t.Log("PASS 10000-node / 9999-edge bounded graph")
}
