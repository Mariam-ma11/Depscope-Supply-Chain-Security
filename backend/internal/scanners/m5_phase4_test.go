package scanners

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestM5Phase4DuplicateCVE(t *testing.T) {
	v := `{"VulnerabilityID":"CVE-2026-99999","PkgName":"fixture","InstalledVersion":"1","FixedVersion":"2","Severity":"HIGH"}`
	raw := []byte(`{"Results":[{"Target":"fixture","Vulnerabilities":[` + v + `,` + v + `]}]}`)
	f, e := parseTrivy(raw)
	if e != nil || len(f) != 1 {
		t.Fatalf("expected one finding: %v %d", e, len(f))
	}
	if f[0].FixedVersion != "2" || f[0].PackageName != "fixture" || string(f[0].Severity) != "HIGH" {
		t.Fatal("metadata mismatch")
	}
}
func TestM5Phase4InvalidEnvelope(t *testing.T) {
	for _, s := range []string{`null`, `{"message":"Results"}`, `{"Results":{}}`, `{"Results":true}`, `{"Results":[`} {
		if _, e := parseTrivy([]byte(s)); e == nil {
			t.Fatalf("accepted %s", s)
		}
	}
}
func TestM5Phase4PrivateEvidence(t *testing.T) {
	f, e := parseTrivy([]byte(`{"Results":[{"Target":"fixture","Misconfigurations":[{"ID":"DS-1","Severity":"HIGH","Title":"Rule","Description":"PRIVATE_CANARY","CauseMetadata":{"Code":{"Lines":[{"Content":"PRIVATE_CANARY"}]}}}]}]}`))
	if e != nil || len(f) != 1 {
		t.Fatal(e)
	}
	b, _ := json.Marshal(f)
	if strings.Contains(string(b), "PRIVATE_CANARY") {
		t.Fatal("raw evidence leaked")
	}
}
func BenchmarkM5Phase4(b *testing.B) {
	for _, n := range []int{100, 1000, 10000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			var rows []string
			for i := 0; i < n; i++ {
				rows = append(rows, fmt.Sprintf(`{"VulnerabilityID":"CVE-2026-%05d","PkgName":"fixture","InstalledVersion":"1","Severity":"HIGH"}`, i))
			}
			raw := []byte(`{"Results":[{"Target":"fixture","Vulnerabilities":[` + strings.Join(rows, ",") + `]}]}`)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				f, e := parseTrivy(raw)
				if e != nil || len(f) != n {
					b.Fatal(e)
				}
			}
		})
	}
}
