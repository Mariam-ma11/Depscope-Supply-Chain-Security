package phase5
import("testing";"encoding/json";"strings")
func TestFixGuidance(t *testing.T){
 prod:=false
 a:=RemediationAction{Ecosystem:"npm",Package:"proxy-addr",FixedVersion:"2.0.8",Findings:[]IntelFinding{{DependencyPath:DependencyPath{Path:[]string{"package-lock.json","express@4.0.0","proxy-addr@2.0.7"},Relationship:"transitive",Dev:&prod,Evidence:"npm lockfile resolved path"},InstalledVersion:"2.0.7"}}}
 g:=fixGuidance(a);if g==nil||g.Kind!="override"{t.Fatalf("expected override: %+v",g)}
 var snippet map[string]map[string]string;if json.Unmarshal([]byte(g.Value),&snippet)!=nil||snippet["overrides"]["proxy-addr"]!="2.0.8"{t.Fatal("invalid candidate")}
 a.Findings[0].Relationship="direct";a.Findings[0].Path=[]string{"package-lock.json","proxy-addr@2.0.7"};g=fixGuidance(a);if g==nil||g.Kind!="command"||g.Value!="npm install --ignore-scripts --save-exact proxy-addr@2.0.8"{t.Fatalf("expected exact candidate: %+v",g)}
 a.Findings[0].Evidence="reported CycloneDX edges";g=fixGuidance(a);if g==nil||g.Kind!="investigate"||!strings.HasPrefix(g.Value,"npm explain "){t.Fatal("unverified path must not recommend direct update")}
 a.Findings[0].Malicious=true;if fixGuidance(a)!=nil{t.Fatal("malware must not offer install or override")}
 a.Findings[0].Malicious=false;a.Package="example;whoami";if fixGuidance(a)!=nil{t.Fatal("unsafe package token")}
}
