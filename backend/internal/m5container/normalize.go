// Normalize only explicit Trivy fields; never return raw configuration or paths.
package m5container
import("bytes";"crypto/sha256";"encoding/json";"errors";"fmt";"regexp";"strings";"scanova/backend/pkg/scannercontract")
var token=regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._+:/~@,-]{0,199}$")
var digest=regexp.MustCompile("^[a-f0-9]{64}$")
func classify(id,title string)string{
 t:=strings.ToLower(title+" "+id)
 switch{case strings.Contains(t,"non-root")||strings.Contains(t,"root user")||strings.Contains(t,"ds-0002")||strings.Contains(t,"ds002"):return "root-user"
 case strings.Contains(t,"base image")||strings.Contains(t,"latest tag")||strings.Contains(t,"image tag")||strings.Contains(t,"unpinned"):return "base-image"
 case strings.Contains(t,"privileged")||strings.Contains(t,"capabilities")||strings.Contains(t,"sudo"):return "privilege"
 case strings.Contains(t,"healthcheck")||strings.Contains(t,"health check"):return "healthcheck"}
 return "configuration"
}
func severity(s string)scannercontract.Severity{v:=scannercontract.Severity(strings.ToUpper(s));if v.Valid(){return v};return scannercontract.Unknown}
type row struct{ID,AVDID,Title,Severity string; CauseMetadata struct{StartLine int}}
type vuln struct{VulnerabilityID,PkgName,InstalledVersion,FixedVersion,Severity string;CVSS map[string]struct{V3Score *float64}}
func parse(raw []byte,scope string)([]scannercontract.ContainerObservation,int,error){
 bad:=errors.New("invalid bounded Trivy report")
 var envelope struct{SchemaVersion int;ArtifactType string;Results json.RawMessage}
 if len(raw)>16<<20||json.Unmarshal(raw,&envelope)!=nil||envelope.SchemaVersion!=2||len(envelope.Results)==0{return nil,0,bad}
 b:=bytes.TrimSpace(envelope.Results);if b[0]!='['&&!bytes.Equal(b,[]byte("null")){return nil,0,bad}
 if scope=="image"&&envelope.ArtifactType!="container_image"{return nil,0,bad}
 var sections []struct{Target string;Vulnerabilities []vuln;Misconfigurations []row}
 if json.Unmarshal(b,&sections)!=nil{return nil,0,bad}
 out:=[]scannercontract.ContainerObservation{};seen:=map[string]bool{};dropped:=0
 add:=func(x scannercontract.ContainerObservation,target string){
  if !token.MatchString(x.Rule)||x.Line<0||x.Line>100000000||len(out)>=10000{dropped++;return}
  // Target participates in in-memory deduplication only. Never persist it or hash it.
  key:=fmt.Sprintf("%q|%s|%s|%s|%d",target,x.Rule,x.Package,x.Installed,x.Line)
  if seen[key]{return};seen[key]=true
  x.ID=fmt.Sprintf("%x",sha256.Sum256([]byte(fmt.Sprintf("%s:%d:%s",scope,len(out),x.Rule))));x.Scope=scope;out=append(out,x)
 }
 for _,s:=range sections{
  for _,m:=range s.Misconfigurations{rule:=m.AVDID;if rule==""{rule=m.ID};add(scannercontract.ContainerObservation{Kind:classify(rule,m.Title),Rule:rule,Severity:severity(m.Severity),Line:m.CauseMetadata.StartLine},s.Target)}
  for _,v:=range s.Vulnerabilities{
   if scope!="image"||!token.MatchString(v.PkgName)||!token.MatchString(v.InstalledVersion){dropped++;continue}
   fixed:=v.FixedVersion;if !token.MatchString(fixed){fixed=""}
   var cvss *float64;for _,score:=range v.CVSS{if score.V3Score!=nil&&*score.V3Score>=0&&*score.V3Score<=10&&(cvss==nil||*score.V3Score>*cvss){cvss=score.V3Score}}
   sev:=severity(v.Severity);if sev==scannercontract.Unknown&&cvss!=nil{switch{case *cvss>=9:sev=scannercontract.Critical;case *cvss>=7:sev=scannercontract.High;case *cvss>=4:sev=scannercontract.Medium;case *cvss>0:sev=scannercontract.Low}}
   add(scannercontract.ContainerObservation{Kind:"package-vulnerability",Rule:v.VulnerabilityID,Severity:sev,Package:v.PkgName,Installed:v.InstalledVersion,Fixed:fixed,CVSSScore:cvss},s.Target)
  }
 }
 return out,dropped,nil
}
func finding(o scannercontract.ContainerObservation)scannercontract.Finding{
 f:=scannercontract.Finding{ID:o.ID,Severity:o.Severity,VulnerabilityID:o.Rule,Category:"container-misconfig",Title:"Container configuration: "+o.Rule,LineNumber:o.Line}
 if o.Kind=="package-vulnerability"{f.Category="container";f.Title="Container package vulnerability: "+o.Rule;f.PackageName=o.Package;f.InstalledVersion=o.Installed;f.FixedVersion=o.Fixed}
 return f
}
func Source(scan string,raw []byte)(scannercontract.Result,error){
 o,d,e:=parse(raw,"source");if e!=nil{return scannercontract.Result{},e}
 p:=&scannercontract.ContainerReport{Schema:scannercontract.ContainerSchema,SourceStatus:"scanned",ImageStatus:"not-provided",Dropped:d,Findings:o}
 r:=scannercontract.Result{ContractVersion:scannercontract.ContractVersion,ScanID:scan,ScannerType:scannercontract.Container,Status:scannercontract.Partial,ContainerAnalysis:p,Findings:[]scannercontract.Finding{},Errors:[]scannercontract.ScanError{{Code:"CONTAINER_COVERAGE_LIMITED",Message:"Offline static assessment only; runtime and unsupported packages not assessed"}}}
 for _,x:=range o{r.Findings=append(r.Findings,finding(x))}
 return r,r.Validate()
}
func Image(r *scannercontract.Result,raw []byte,sha string)error{
 if r.ContainerAnalysis==nil||r.ContainerAnalysis.ImageStatus!="not-provided"||!digest.MatchString(sha){return errors.New("invalid image analysis context")}
 o,d,e:=parse(raw,"image");if e!=nil{return e};p:=r.ContainerAnalysis
 if len(o)+len(p.Findings)>10000{return errors.New("image finding limit")}
 for i:=range r.Errors{
  if r.Errors[i].Code=="CONTAINER_COVERAGE_LIMITED"{
   r.Errors[i].Message="Static checks and approved image packages assessed offline. Runtime and unsupported packages not assessed"
  }
 }
 p.ImageStatus="scanned";p.ArchiveSHA256=sha;p.Dropped+=d;p.Findings=append(p.Findings,o...)
 for _,x:=range o{r.Findings=append(r.Findings,finding(x))}
 return r.Validate()
}
