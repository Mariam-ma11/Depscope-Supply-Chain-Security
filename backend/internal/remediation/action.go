// Package remediation computes advisory-based priorities and conservative upgrade estimates.
// It never executes package managers or evaluates an untrusted project.
package remediation

import ("regexp";"strconv";"strings")

type Evidence struct { Malicious, KEV, Critical, HighEPSS, HighSeverity bool; Dev *bool; Fix bool }
type Priority struct { Rank int; Score int; Reason, Arabic string }
func Prioritize(e Evidence) Priority {
 // Rank determines the tier. Score breaks ties within rank; unknown scope
 // is not treated as proven development-only.
 r:=Priority{5,0,"Review development-only advisory evidence","راجع الثغرات المرتبطة بالتطوير فقط"}
 switch {
 case e.Malicious:r=Priority{0,600,"Exact published OSV MAL advisory match","تطابق دقيق مع تحذير برمجيات خبيثة منشور في OSV"}
 case e.KEV:r=Priority{1,500,"CISA KEV: known exploitation","استغلال معروف بحسب CISA KEV"}
 case e.Critical||e.HighEPSS:r=Priority{2,400,"Critical severity or EPSS at least 10%","خطورة حرجة أو احتمال استغلال EPSS لا يقل عن ١٠٪"}
 case e.Dev==nil||!*e.Dev:
  r=Priority{3,300,"Runtime exposure is possible or not established","التأثير على بيئة التشغيل محتمل أو لم يُحسم"}
 case e.HighSeverity:r=Priority{4,200,"High severity with development-only evidence","خطورة عالية مع دليل على اعتماد خاص بالتطوير"}
 }
 if e.Dev!=nil&&!*e.Dev{r.Score+=20};if e.Fix{r.Score+=10};if e.HighSeverity{r.Score++}
 return r
}
type BlastRadius struct {
 CandidateFindings int `json:"candidate_findings"`
 ChangeRisk string `json:"change_risk"`
 Verified bool `json:"verified"`
}
var stable=regexp.MustCompile("^(0|[1-9][0-9]*)[.](0|[1-9][0-9]*)[.](0|[1-9][0-9]*)$")
func version(s string)([3]uint64,bool){
 var v [3]uint64
 s=strings.TrimPrefix(s,"v")
 if !stable.MatchString(s){return v,false}
 for i,n:=range strings.Split(s,"."){x,e:=strconv.ParseUint(n,10,64);if e!=nil{return v,false};v[i]=x}
 return v,true
}
func Estimate(eco,fix string,installed []string,count int) BlastRadius {
 b:=BlastRadius{ChangeRisk:"unassessed"}
 if fix==""{return b}
 b.CandidateFindings=count
 if eco!="npm"&&eco!="go"{return b}
 target,ok:=version(fix);if !ok||len(installed)==0{return b}
 highest:=0
 for _,s:=range installed{old,ok:=version(s);if !ok{return b};change:=0
  for i:=0;i<3;i++{if old[i]!=target[i]{if old[i]>target[i]{return b};change=3-i;break}}
  if old[0]==0&&change>=2{change=3}
  if change>highest{highest=change}
 }
 b.ChangeRisk=[]string{"same","patch","minor","major"}[highest];return b
}
