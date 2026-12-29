package maliciouspackage

import (
	"fmt"
	"testing"
	"time"
)

func TestM6Phase4LabeledFixtures(t *testing.T) {
	cases := []struct {
		p    Package
		want bool
	}{
		{Package{Ecosystem: "npm", Name: "raect", Version: "1"}, true},
		{Package{Ecosystem: "pypi", Name: "requeests", Version: "1"}, true},
		{Package{Ecosystem: "npm", Name: "@acme/private-lib", Version: "1", RegistryURL: "https://registry.internal.example.evil.test/npm"}, true},
		{Package{Ecosystem: "npm", Name: "react", Version: "1"}, false},
		{Package{Ecosystem: "pypi", Name: "my_package", Version: "1"}, false},
		{Package{Ecosystem: "npm", Name: "@acme/private-lib", Version: "1", RegistryURL: "https://registry.internal.example/npm/team"}, false},
		{Package{Ecosystem: "npm", Name: "unrelated-library", Version: "1"}, false},
	}
	for _, c := range cases {
		t.Run(c.p.Name, func(t *testing.T) {
			f, e := Detect([]Package{c.p}, examplePolicy())
			if e != nil || (len(f) > 0) != c.want {
				t.Fatalf("candidate=%v want=%v error=%v", len(f) > 0, c.want, e)
			}
		})
	}
}
func TestM6Phase4MissingEvidence(t *testing.T) {
	p := []Package{{Ecosystem: "npm", Name: "react", Version: "1"}, {Ecosystem: "npm", Name: "raect", Version: "1"}}
	r, e := PrioritizePackages(p, nil, examplePolicy(), time.Unix(1700000000, 0))
	if e != nil || len(r) != 2 {
		t.Fatal(r, e)
	}
	for _, x := range r {
		if x.Assessment.Package.Name == "react" {
			if x.Assessment.Score != nil || x.Band != BandUnknown || x.Priority != PriorityP2 {
				t.Fatal(x)
			}
		} else if x.Assessment.Score == nil || *x.Assessment.Score != 25 || !x.Provisional || x.Priority != PriorityP2 {
			t.Fatal(x)
		}
	}
}
func BenchmarkM6Phase4(b *testing.B) {
	for _, n := range []int{100, 1000, 10000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			p := make([]Package, n)
			for i := range p {
				p[i] = Package{Ecosystem: "npm", Name: fmt.Sprintf("fixture-package-%d", i), Version: "1"}
			}
			now := time.Unix(1700000000, 0)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				r, e := PrioritizePackages(p, nil, examplePolicy(), now)
				if e != nil || len(r) != n {
					b.Fatal(e)
				}
			}
		})
	}
}
