package remediation
import "testing"
func TestOrdering(t *testing.T){dev,prod:=true,false
 es:=[]Evidence{{Malicious:true,Dev:&dev},{KEV:true,Dev:&dev},{HighEPSS:true,Dev:&dev},{Dev:&prod,Fix:true},{Dev:&dev,HighSeverity:true},{Dev:&dev}}
 last:=1000;for _,e:=range es{p:=Prioritize(e);if p.Score>=last||p.Arabic==""{t.Fatal(p)};last=p.Score}
}
func TestEstimate(t *testing.T){for _,x:=range []struct{eco,fix,old,want string}{{"npm","2.0.0","1.9.0","major"},{"go","v1.2.4","v1.2.3","patch"},{"npm","1.3.0","1.2.0","minor"},{"npm","0.3.0","0.2.0","major"},{"npm","1.2.3","1.3.0","unassessed"},{"pypi","2.0.0","1.0.0","unassessed"}}{b:=Estimate(x.eco,x.fix,[]string{x.old},2);if b.ChangeRisk!=x.want||b.Verified||b.CandidateFindings!=2{t.Fatal(b)}}}
