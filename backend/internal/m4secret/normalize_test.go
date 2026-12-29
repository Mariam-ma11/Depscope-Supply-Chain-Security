package m4secret
import("encoding/json";"strings";"testing";"scanova/backend/pkg/scannercontract")
func TestRedactionAndHistory(t *testing.T){
 a,b:=strings.Repeat("a",40),strings.Repeat("b",40)
 current,e:=Normalize("scan",a,[]byte("[]"));if e!=nil{t.Fatal(e)}
 old,e:=Normalize("scan",b,[]byte(`[{"RuleID":"aws-access-token","File":"NEVER_RETURN.env","StartLine":2,"Secret":"NEVER_RETURN_VALUE","Match":"NEVER_RETURN_MATCH","Line":"NEVER_RETURN_LINE"},{"RuleID":"aws-access-token","File":"NEVER_RETURN.env","StartLine":2},{"RuleID":"NEVER_RETURN_RULE","File":"NEVER_RETURN.go","StartLine":4}]`));if e!=nil{t.Fatal(e)}
 if len(old.Findings)!=2||old.SecretAnalysis.Findings[0].Kind!="aws-credential"{t.Fatal("classification/dedup")}
 if !Append(&current,b,&old){t.Fatal("append")}
 current.SecretAnalysis.HistoryStatus="bounded";current.Status=scannercontract.Partial
 if e=current.Validate();e!=nil{t.Fatal(e)}
 out,_:=json.Marshal(current);if strings.Contains(string(out),"NEVER_RETURN"){t.Fatal("data leak")}
 if current.SecretAnalysis.Snapshots[0].Count!=0||current.SecretAnalysis.Findings[0].Scope!="ancestor"{t.Fatal("history attribution")}
 current.SecretAnalysis.Findings[0].FileAlias="unsafe";if current.Validate()==nil{t.Fatal("unsafe alias accepted")}
}
func TestMalformed(t *testing.T){for _,v:=range []string{"{}",`[{"RuleID":"test","File":"x","StartLine":0}]`,"broken"}{if _,e:=Normalize("scan","",[]byte(v));e==nil{t.Fatal("bad input accepted")}}}
