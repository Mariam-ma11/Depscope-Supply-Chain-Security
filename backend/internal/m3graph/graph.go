// Package m3graph makes a bounded, redacted projection of the persisted
// CycloneDX artifact. It never guesses an edge or sends the original document.
package m3graph
import(
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "sort"
 "strings"
 "unicode"
 m3sbomcheck "scanova/backend/internal/m3sbomcheck"
)
const MaxNodes=30001
const MaxEdges=100000
const MaxProjection=8<<20
type Node struct{
 ID string `json:"id"`
 Name string `json:"name"`
 Version string `json:"version,omitempty"`
 PURL string `json:"purl,omitempty"`
 Type string `json:"type"`
 Licenses []string `json:"licenses"`
 Root bool `json:"root,omitempty"`
}
type Edge struct{From string `json:"from"`;To string `json:"to"`}
type Graph struct{
 Schema string `json:"schema"`
 SourceSHA256 string `json:"source_sha256"`
 SourceSpec string `json:"source_spec"`
 Nodes []Node `json:"nodes"`
 Edges []Edge `json:"edges"`
 Roots []string `json:"roots"`
 Notice string `json:"notice"`
}
type component struct{
 Ref string `json:"bom-ref"`
 Name string `json:"name"`
 Version string `json:"version"`
 PURL string `json:"purl"`
 Type string `json:"type"`
 Licenses []struct{
  License *struct{ID string `json:"id"`;Name string `json:"name"`} `json:"license"`
  Expression string `json:"expression"`
 } `json:"licenses"`
}
func text(s string,n int)string{if len(s)>n||strings.ContainsFunc(s,unicode.IsControl){return ""};return strings.TrimSpace(s)}
func hash(s string)string{h:=sha256.Sum256([]byte(s));return hex.EncodeToString(h[:])}
func digest(raw []byte)string{h:=sha256.Sum256(raw);return hex.EncodeToString(h[:])}
func safeType(s string)string{
 switch s{case "application","framework","library","container","platform","operating-system","device","firmware","file","machine-learning-model","data","cryptographic-asset":return s}
 return "unknown"
}
// Remove query qualifiers/subpaths from display. They may contain private
// locations. The graph retains distinct opaque IDs for every BOM ref.
func safePURL(s string)string{
 s=text(s,1000);s=strings.SplitN(s,"?",2)[0];s=strings.SplitN(s,"#",2)[0]
 if !strings.HasPrefix(s,"pkg:")||strings.ContainsAny(s," \\<>"){return ""}
 return s
}
func Build(raw []byte,expectedDigest string)(Graph,error){
 g:=Graph{Schema:"depscope-sbom-graph-v1",SourceSHA256:expectedDigest,Nodes:[]Node{},Edges:[]Edge{},Roots:[]string{},Notice:"Normalized graph; reported relationships only. Missing links, licenses or vulnerability matches do not establish safety. PURL qualifiers and source paths are omitted."}
 if len(raw)>m3sbomcheck.MaxBytes||digest(raw)!=expectedDigest{return g,errors.New("SBOM size or digest mismatch")}
 _,summary,e:=m3sbomcheck.Inspect(raw,"");if e!=nil{return g,e}
 if summary.Components+1>MaxNodes||summary.Edges>MaxEdges{return g,errors.New("graph exceeds limits")}
 var doc struct{ Spec string `json:"specVersion"`; Metadata struct{Component component `json:"component"`} `json:"metadata"`; Components []component `json:"components"`; Dependencies []m3sbomcheck.Dependency `json:"dependencies"` }
 if e=json.Unmarshal(raw,&doc);e!=nil{return g,errors.New("invalid SBOM projection")}
 g.SourceSpec=text(doc.Spec,20);if g.SourceSpec==""{return g,errors.New("invalid SBOM version")}
 refs:=map[string]string{}
 add:=func(c component,metadata bool,index int){
  id:=hash("ref\x00"+c.Ref);if c.Ref==""{id=hash(fmt.Sprintf("unlinked\x00%d",index))}
  if c.Ref!=""{refs[c.Ref]=id}
  n:=Node{ID:id,Name:text(c.Name,500),Version:text(c.Version,200),PURL:safePURL(c.PURL),Type:safeType(c.Type),Licenses:[]string{},Root:metadata||strings.HasPrefix(c.Ref,"depscope:go-root:")}
  if metadata{n.Name="Scanned source"};if n.Name==""{n.Name="Unnamed component"}
  seen:=map[string]bool{}
  for _,l:=range c.Licenses{
   label:=text(l.Expression,300)
   if l.License!=nil{label=text(l.License.ID,300);if label==""{label=text(l.License.Name,300)}}
   if label!=""&&!seen[label]&&len(n.Licenses)<32{seen[label]=true;n.Licenses=append(n.Licenses,label)}
  }
  sort.Strings(n.Licenses);g.Nodes=append(g.Nodes,n);if n.Root{g.Roots=append(g.Roots,id)}
 }
 if doc.Metadata.Component.Ref!=""{add(doc.Metadata.Component,true,-1)}
 for i,c:=range doc.Components{add(c,false,i)}
 seen:=map[Edge]bool{}
 for _,d:=range doc.Dependencies{for _,target:=range d.DependsOn{
  a,b:=refs[d.Ref],refs[target];if a==""||b==""{return g,errors.New("unknown dependency ref")}
  edge:=Edge{a,b};if !seen[edge]{seen[edge]=true;g.Edges=append(g.Edges,edge)}
 }}
 sort.Slice(g.Edges,func(i,j int)bool{if g.Edges[i].From!=g.Edges[j].From{return g.Edges[i].From<g.Edges[j].From};return g.Edges[i].To<g.Edges[j].To})
 return g,nil
}
func Marshal(g Graph)([]byte,error){b,e:=json.Marshal(g);if e!=nil||len(b)>MaxProjection{return nil,errors.New("graph projection exceeds response limit")};return b,nil}
