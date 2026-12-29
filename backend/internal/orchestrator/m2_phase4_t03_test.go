package orchestrator

import (
	"testing"

	"scanova/backend/internal/vulnerabilityprocessing"
	"scanova/backend/pkg/scannercontract"
)

func TestM2P4T03ReportCorrespondence(t *testing.T) {
	f := vulnerabilityprocessing.ProcessedFinding{ID: "a", PackageName: "example/lib", InstalledVersion: "1.0", PrimaryAdvisoryID: "CVE-2099-0001", FixedVersion: "1.1", Severity: scannercontract.High}
	report := vulnerabilityprocessing.Report{Findings: []vulnerabilityprocessing.ProcessedFinding{f}}
	row := scannercontract.Finding{ID: f.ID, PackageName: f.PackageName, InstalledVersion: f.InstalledVersion, VulnerabilityID: f.PrimaryAdvisoryID, FixedVersion: f.FixedVersion, Severity: f.Severity, Category: "dependency"}
	if err := validateDependencyCorrespondence(report, []scannercontract.Finding{row}); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*scannercontract.Finding){
		"id":       func(x *scannercontract.Finding) { x.ID = "wrong" },
		"package":  func(x *scannercontract.Finding) { x.PackageName = "wrong" },
		"version":  func(x *scannercontract.Finding) { x.InstalledVersion = "wrong" },
		"advisory": func(x *scannercontract.Finding) { x.VulnerabilityID = "wrong" },
		"fix":      func(x *scannercontract.Finding) { x.FixedVersion = "wrong" },
		"severity": func(x *scannercontract.Finding) { x.Severity = scannercontract.Low },
		"category": func(x *scannercontract.Finding) { x.Category = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			r := row
			mutate(&r)
			if err := validateDependencyCorrespondence(report, []scannercontract.Finding{r}); err == nil {
				t.Fatal("contradictory field accepted")
			}
		})
	}
	report.Findings = append(report.Findings, f)
	if err := validateDependencyCorrespondence(report, []scannercontract.Finding{row, row}); err == nil {
		t.Fatal("duplicate identity accepted")
	}
}
