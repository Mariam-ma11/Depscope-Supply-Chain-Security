package phase5
import("testing";"time")
func TestIntelFreshnessAndLookup(t *testing.T){
 now:=time.Date(2026,12,30,12,0,0,0,time.UTC)
 v:=intelCatalog{Retrieved:"2026-12-30",KEVDate:"2026-12-18",EPSSDate:"2026-12-29",known:map[string]bool{"CVE-2021-44228":true},EPSS:map[string][]float64{"CVE-2021-44228":{0.94,0.99},"CVE-2020-12345":{0,0}}}
 if !v.fresh(now)||v.fresh(now.Add(4*24*time.Hour)){t.Fatal("freshness")}
 a:=v.lookup("CVE-2021-44228");if a.KEV!="listed"||a.EPSS==nil||*a.EPSS!=0.94{t.Fatal("known evidence")}
 b:=v.lookup("CVE-2020-12345");if b.KEV!="not-listed"||b.EPSS==nil||*b.EPSS!=0{t.Fatal("zero differs from missing")}
 c:=v.lookup("CVE-2020-99999");if c.EPSS!=nil||c.Percentile!=nil{t.Fatal("missing score")}
}
