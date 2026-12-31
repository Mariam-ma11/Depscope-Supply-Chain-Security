package scannercontract

import("errors";"regexp")

const MaxSecretSnapshots = 33
const SecretSchema="m4.5-v1"
type SecretSnapshot struct {
 Commit string `json:"commit"`
 Scope string `json:"scope"`
 Status string `json:"status"`
 Count int `json:"count"`
}
type SecretObservation struct {
 ID string `json:"id"`
 Commit string `json:"commit"`
 Scope string `json:"scope"`
 Kind string `json:"kind"`
 FileAlias string `json:"file_alias"`
 FileType string `json:"file_type"`
 Line int `json:"line"`
 Severity Severity `json:"severity"`
}
type SecretReport struct {
 Schema string `json:"schema"`
 HistoryStatus string `json:"history_status"`
 Snapshots []SecretSnapshot `json:"snapshots"`
 Findings []SecretObservation `json:"findings"`
}
var secretSHA=regexp.MustCompile("^[a-f0-9]{40}$")
var secretID=regexp.MustCompile("^[a-f0-9]{64}$")
var secretAlias=regexp.MustCompile("^File [1-9][0-9]{0,4}$")
func validSet(v string, allowed ...string)bool{for _,a:=range allowed{if v==a{return true}};return false}
func validateM4(r Result)error{
 p:=r.SecretAnalysis;if p==nil{return nil}
 bad:=errors.New("invalid redacted secret report")
 if r.ScannerType!=Secret||p.Schema!=SecretSchema||!validSet(p.HistoryStatus,"not-requested","bounded","first-parent-complete","unavailable","ancestry-bounded","ancestry-complete","ancestry-interrupted")||len(p.Snapshots)<1||len(p.Snapshots)>MaxSecretSnapshots||len(p.Findings)>10000||len(p.Findings)!=len(r.Findings){return bad}
 if (p.HistoryStatus=="bounded"||p.HistoryStatus=="unavailable"||p.HistoryStatus=="ancestry-bounded"||p.HistoryStatus=="ancestry-interrupted")&&r.Status!=Partial{return bad}
 counts:=map[string]int{};snaps:=map[string]SecretSnapshot{}
 for i,s:=range p.Snapshots{
  if (i==0&&(s.Scope!="current"||s.Status!="scanned"))||(i>0&&(s.Scope!="ancestor"||!secretSHA.MatchString(s.Commit)))||(s.Commit!=""&&!secretSHA.MatchString(s.Commit))||!validSet(s.Status,"scanned","failed")||s.Count<0||s.Count>10000||(s.Status=="failed"&&s.Count!=0){return bad}
  if p.HistoryStatus=="ancestry-complete"&&(s.Status!="scanned"||s.Commit==""||r.Status!=Completed){return bad}
  if _,ok:=snaps[s.Commit];ok{return bad};snaps[s.Commit]=s
 }
 if p.HistoryStatus=="not-requested"&&len(p.Snapshots)!=1{return bad}
 ids:=map[string]bool{}
 for i,o:=range p.Findings{
  s,ok:=snaps[o.Commit];f:=r.Findings[i]
  if !ok||s.Status!="scanned"||s.Scope!=o.Scope||!secretID.MatchString(o.ID)||ids[o.ID]||!secretAlias.MatchString(o.FileAlias)||!validSet(o.Kind,"aws-credential","github-token","cloud-credential","private-key","database-credential","generic-credential","other-secret")||!validSet(o.FileType,"environment","config","key","source","other")||o.Line<1||o.Line>100000000||(o.Severity!=High&&o.Severity!=Unknown)||f.ID!=o.ID||f.LineNumber!=o.Line||f.Severity!=o.Severity||f.Title!="Potential secret: "+o.Kind||f.FilePath!="[REDACTED]"{return bad}
  ids[o.ID]=true;counts[o.Commit]++
 }
 for _,s:=range p.Snapshots{if counts[s.Commit]!=s.Count{return bad}}
 return nil
}
