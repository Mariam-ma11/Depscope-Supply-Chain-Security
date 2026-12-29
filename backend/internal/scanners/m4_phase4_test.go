package scanners

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestM4Phase4AccuracyAndBoundaries(t *testing.T) {
	for _, tc := range []struct {
		raw     string
		count   int
		invalid bool
	}{
		{`[]`, 0, false},
		{`[{"RuleID":"generic-api-key","File":"a.env","StartLine":1},{"RuleID":"generic-api-key","File":"a.env","StartLine":1},{"RuleID":"generic-api-key","File":"a.env","StartLine":2}]`, 2, false},
		{`[null]`, 0, true}, {`{}`, 0, true}, {`[{"StartLine":-1}]`, 0, true},
		{`[` + strings.Repeat(`{},`, 10000) + `{}]`, 0, true},
		{strings.Repeat(" ", maxReportBytes+1), 0, true},
	} {
		got, err := parseGitleaksWorkspace([]byte(tc.raw), "/workspace")
		if (err != nil) != tc.invalid || len(got) != tc.count {
			t.Fatal("unexpected report outcome")
		}
	}
}
func TestM4Phase4MetadataRedaction(t *testing.T) {
	marker := "M4_SYNTHETIC_PRIVATE_9172"
	for _, path := range []string{"../outside", "/outside/a", "a\\b", "a\nb", marker + "/file"} {
		raw, _ := json.Marshal([]map[string]any{{"RuleID": marker, "File": path, "StartLine": 2, "Secret": marker, "Match": marker, "Description": marker, "Fingerprint": marker}})
		got, err := parseGitleaksWorkspace(raw, "/workspace")
		if err != nil || len(got) != 1 || got[0].FilePath != "[REDACTED]" {
			t.Fatal("unsafe path handling")
		}
		out, _ := json.Marshal(got)
		if strings.Contains(string(out), marker) {
			t.Fatal("marker escaped")
		}
	}
}
func BenchmarkM4Phase4Normalize(b *testing.B) {
	for _, n := range []int{100, 1000, 10000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			rows := make([]map[string]any, n)
			for i := range rows {
				rows[i] = map[string]any{"RuleID": "generic-api-key", "File": "fixture.env", "StartLine": i + 1}
			}
			raw, _ := json.Marshal(rows)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				got, err := parseGitleaksWorkspace(raw, "/workspace")
				if err != nil || len(got) != n {
					b.Fatal("normalization failed")
				}
			}
		})
	}
}
