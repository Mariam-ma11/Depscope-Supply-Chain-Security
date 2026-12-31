package phase5

import (
 "encoding/json"
 "regexp"
 "strings"
)

// FixGuidance is a copyable candidate, never a verified upgrade or an executed command.
type FixGuidance struct {
 Kind string `json:"kind"`
 Value string `json:"value"`
 Note string `json:"note"`
}

var npmGuidanceName = regexp.MustCompile(`^(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$`)
var npmGuidanceVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)

func fixGuidance(a RemediationAction) *FixGuidance {
 if len(a.Findings)==0 { return nil }
 for _,f:=range a.Findings { if f.Malicious { return nil } }
 // Re-derive commands from typed evidence, never from a stored command string.
 a.Findings=append([]IntelFinding(nil),a.Findings...)
 a.rank=100
 finishAction(&a)
 if a.Command!="" && (a.Ecosystem!="npm" || (len(a.Package)<=214 && npmGuidanceName.MatchString(a.Package) && len(a.FixedVersion)<=100 && npmGuidanceVersion.MatchString(a.FixedVersion))) { return &FixGuidance{"command",a.Command,"Candidate update for a trusted development workspace. Review the change, test and rescan; do not run on the scanning server."} }
 if a.Ecosystem!="npm" || len(a.Package)>214 || !npmGuidanceName.MatchString(a.Package) || strings.Contains(a.Package,"..") { return nil }
 transitive:=true
 for _,f:=range a.Findings { transitive=transitive && f.Relationship=="transitive" && (f.Evidence=="npm lockfile resolved path" || f.Evidence=="npm v1 lockfile resolved path") && len(f.Path)>2 }
 if transitive && len(a.FixedVersion)<=100 && npmGuidanceVersion.MatchString(a.FixedVersion) {
  raw,e:=json.MarshalIndent(map[string]map[string]string{"overrides":{a.Package:a.FixedVersion}},"","  ")
  if e==nil { return &FixGuidance{"override",string(raw),"Transitive dependency: prefer updating the direct parent. This root package.json override is a candidate only; review compatibility and all affected paths, test and rescan."} }
 }
 return &FixGuidance{"investigate","npm explain "+a.Package,"Inspect the dependency in a trusted workspace with dependencies already installed. Confirm the direct parent and compatible upgrade before making changes."}
}
