// Only fixed categories, file aliases and line numbers leave this boundary.
package m4secret
import("bytes";"crypto/sha256";"encoding/json";"errors";"fmt";"path";"strings";"scanova/backend/pkg/scannercontract")
func classify(rule string)string{
 r:=strings.ToLower(rule)
 switch{
 case strings.Contains(r,"private-key"):return "private-key"
 case strings.HasPrefix(r,"aws"):return "aws-credential"
 case strings.HasPrefix(r,"github"):return "github-token"
 case strings.HasPrefix(r,"azure")||strings.HasPrefix(r,"gcp")||strings.HasPrefix(r,"google"):return "cloud-credential"
 case strings.Contains(r,"database")||strings.Contains(r,"postgres")||strings.Contains(r,"mongo"):return "database-credential"
 case strings.Contains(r,"generic")||strings.Contains(r,"password")||strings.Contains(r,"api-key"):return "generic-credential"
 default:return "other-secret"
 }
}
func fileType(f string)string{
 b:=strings.ToLower(path.Base(f));if b==".env"||strings.HasPrefix(b,".env."){return "environment"}
 switch path.Ext(b){case ".pem",".key",".p12":return "key";case ".json",".yaml",".yml",".toml",".ini",".xml",".properties":return "config";case ".go",".py",".js",".ts",".tsx",".java",".rb",".php",".cs",".sh",".rs",".c",".cpp":return "source"}
 if b==".npmrc"||b==".pypirc"{return "config"};return "other"
}
func Normalize(scan,commit string,raw []byte)(scannercontract.Result,error){
 var r scannercontract.Result
 bad:=errors.New("invalid bounded secret scanner output")
 b:=bytes.TrimSpace(raw);if len(b)==0||len(b)>16<<20||(b[0]!='['&&!bytes.Equal(b,[]byte("null"))){return r,bad}
 var rows []struct{RuleID string;File string;StartLine int}
 if json.Unmarshal(b,&rows)!=nil||len(rows)>10000{return r,bad}
 p:=&scannercontract.SecretReport{Schema:scannercontract.SecretSchema,HistoryStatus:"not-requested",Findings:[]scannercontract.SecretObservation{}}
 r=scannercontract.Result{ContractVersion:scannercontract.ContractVersion,ScanID:scan,ScannerType:scannercontract.Secret,Status:scannercontract.Completed,Findings:[]scannercontract.Finding{},Errors:[]scannercontract.ScanError{},SecretAnalysis:p}
 aliases:=map[string]string{};seen:=map[string]bool{}
 for _,v:=range rows{
  if v.File==""||v.RuleID==""||v.StartLine<1||v.StartLine>100000000{return scannercontract.Result{},bad}
  key:=fmt.Sprintf("%q:%q:%d",v.File,v.RuleID,v.StartLine);if seen[key]{continue};seen[key]=true
  alias:=aliases[v.File];if alias==""{alias=fmt.Sprintf("File %d",len(aliases)+1);aliases[v.File]=alias}
  k:=classify(v.RuleID);sev:=scannercontract.High;if k=="other-secret"{sev=scannercontract.Unknown}
  id:=fmt.Sprintf("%x",sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%d",scan,commit,len(p.Findings)))))
  p.Findings=append(p.Findings,scannercontract.SecretObservation{ID:id,Commit:commit,Scope:"current",Kind:k,FileAlias:alias,FileType:fileType(v.File),Line:v.StartLine,Severity:sev})
  r.Findings=append(r.Findings,scannercontract.Finding{ID:id,Title:"Potential secret: "+k,Severity:sev,Category:"secret",EvidenceRedacted:"[REDACTED]",FilePath:"[REDACTED]",LineNumber:v.StartLine})
 }
 p.Snapshots=[]scannercontract.SecretSnapshot{{Commit:commit,Scope:"current",Status:"scanned",Count:len(p.Findings)}}
 return r,r.Validate()
}
func Append(r *scannercontract.Result,commit string,ancestor *scannercontract.Result)bool{
 p:=r.SecretAnalysis
 if p==nil||len(p.Snapshots)>=scannercontract.MaxSecretSnapshots{return false}
 fail:=scannercontract.SecretSnapshot{Commit:commit,Scope:"ancestor",Status:"failed"}
 if ancestor==nil||ancestor.Status!=scannercontract.Completed||ancestor.Validate()!=nil||ancestor.SecretAnalysis==nil||len(ancestor.SecretAnalysis.Snapshots)!=1||ancestor.SecretAnalysis.Snapshots[0].Commit!=commit||ancestor.ScanID!=r.ScanID||len(p.Findings)+len(ancestor.Findings)>10000{p.Snapshots=append(p.Snapshots,fail);return false}
 s:=ancestor.SecretAnalysis.Snapshots[0];s.Scope="ancestor";p.Snapshots=append(p.Snapshots,s)
 for _,o:=range ancestor.SecretAnalysis.Findings{o.Scope="ancestor";p.Findings=append(p.Findings,o)}
 r.Findings=append(r.Findings,ancestor.Findings...);return true
}
