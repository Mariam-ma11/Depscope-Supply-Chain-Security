package m6phase5
import ("testing";"context";"strings";"scanova/backend/pkg/scannercontract")
func TestMultiEcosystemCatalogKeys(t *testing.T){
 for _,e:=range []string{"npm","pypi","go","maven","nuget","gem","cargo","composer"}{if !supportedCatalogEco(e){t.Fatal(e)}}
 if key("go","example.org/A","v1.2.3")!=key("go","example.org/A","1.2.3"){t.Fatal("Go version mismatch")}
 if key("nuget","Example","1")!=key("nuget","example","1"){t.Fatal("NuGet name mismatch")}
 if key("maven","A:b","1")==key("maven","a:b","1"){t.Fatal("Maven case must remain distinct")}
}

func TestMavenMALExactMatch(t *testing.T){
 cat:=&Catalog{Digest:strings.Repeat("a",64),Count:1,entries:map[string][]string{key("maven","org.example:fixture","1.0"):{"MAL-2024-123"}}}
 c:=scannercontract.Component{Name:"fixture",Version:"1.0",PURL:"pkg:maven/org.example/fixture@1.0"}
 r,e:=Analyze(context.Background(),t.TempDir(),[]scannercontract.Component{c},cat,Policy{})
 if e!=nil||len(r.Rows)!=1||len(r.Rows[0].Signals)!=1||r.Rows[0].Signals[0].Rule!="published-mal-advisory"{t.Fatalf("exact Maven match: %+v %v",r,e)}
}
