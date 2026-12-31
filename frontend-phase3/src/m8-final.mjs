import {coverageLabel} from './coverage-label.mjs';
import {intelText} from './threat-intel.mjs';
import {safeFinding,UUID,terminal} from './contracts.mjs';
import {workbookSheets} from './dependency-report.mjs';
const sha=/^[a-f0-9]{40}$/;
const levels=['critical','high','unknown','medium','low','info'];
const scannerTypes=['dependency','secret','container','sbom'];
const number=n=>Number.isSafeInteger(n)&&n>=0;
const string=(v,n=1000)=>typeof v==='string'?v.slice(0,n):'';
export function sourceChoice(mode,value){
 const v=value.trim();
 if(mode==='default')return {};
 if(mode==='branch'&&/^[A-Za-z0-9_][A-Za-z0-9_./-]{0,199}$/.test(v)&&!v.includes('..')&&!v.includes('//')&&!v.endsWith('/')&&!v.endsWith('.')&&!v.split('/').some(s=>s.startsWith('.')||s.endsWith('.lock')))return {branch:v};
 if(mode==='commit'&&sha.test(v.toLowerCase())&&!/^0+$/.test(v))return {commit:v.toLowerCase()};
 throw Error(mode==='commit'?'Enter a full 40-character Git commit SHA.':'Enter a valid GitHub branch name.');
}
export function gateReport(g,id,commit){
 if(!g||g.scan_id!==id||g.commit!==commit||!sha.test(commit)||g.policy!=='m7-strict-v1'||!['pending','blocked','passed'].includes(g.decision)||!['scan_not_terminal','commit_not_verified','policy_findings','incomplete_evidence','configured_policy_satisfied'].includes(g.reason)||!['critical','high','unknown','known_malicious','completed_tasks'].every(k=>number(g[k]))||g.completed_tasks>4)throw Error('Invalid gate response');
 if(g.decision==='passed'&&(g.reason!=='configured_policy_satisfied'||g.critical||g.high||g.unknown||g.known_malicious||g.completed_tasks!==4))throw Error('Inconsistent gate response');
 return {decision:g.decision,reason:g.reason,policy:g.policy,scan_id:id,commit,critical:g.critical,high:g.high,unknown:g.unknown,known_malicious:g.known_malicious,completed_tasks:g.completed_tasks}
}
export function queueReport(data){
 const q=data?.queue,keys=['queued','running','expired_leases','failed_24h','partial_24h','oldest_queued_seconds'];
 if(data?.scope!=='owner'||!q||!keys.every(k=>number(q[k]))||q.expired_leases>q.running)throw Error('Queue status unavailable');
 return Object.fromEntries(keys.map(k=>[k,q[k]]))
}
export function prioritize(rows,analysis,intel){
 const intelMap=new Map((intel?.status==="available"?intel.rows:[]).map(r=>[r.cve,r]));
 const map=new Map();
 for(const f of analysis?.rows??[]){const k=JSON.stringify([f.package_name,f.installed_version,f.advisory]);map.set(k,map.has(k)?null:f)}
 return rows.map(safeFinding).map(f=>{
  const severity=f.severity.toLowerCase();
  const detail=f.scanner_type==='dependency'?map.get(JSON.stringify([f.resource,f.version,f.cve])):null;
  let cause='Scanner reported a finding; inspect its evidence in the relevant module.',action='Review the finding in the trusted source and rescan after applying the appropriate change.',verification='Compare the new scan with equivalent coverage; missing evidence is not proof of remediation.';
  if(f.scanner_type==='secret'){cause='A scanner reported a possible exposed credential. Its value and path are withheld.';action='Revoke or rotate the affected credential, audit its use, and remove the exposure using trusted source access.'}
  if(f.scanner_type==='dependency'){cause=detail?.explanation||'A dependency advisory was reported for this installed version.';action=detail?.action||(f.fix?'Review the reported fixed version '+f.fix+' against the advisory and compatibility requirements; update the manifest and lockfile.':'Review the advisory; choose an appropriate patched release, replacement or mitigation.');verification=detail?.verification||verification}
  if(f.scanner_type==='container'){cause='A container configuration or package vulnerability was reported; consult the container review for exact scope.';action='Review the relevant image package or configuration, use a compatible patched base or safer setting, rebuild in trusted CI and rescan the approved archive.'}
  const signal=['dependency','container'].includes(f.scanner_type)?intelMap.get(f.cve):null;
  const priority=signal?.kev==='listed'||severity==='critical'?'P0':severity==='high'?'P1':severity==='unknown'?'Review unknown':severity==='medium'?'P2':'P3';
  return {...f,priority,cause:string(cause),action:string(action),verification:string(verification),fixed_candidates:detail?.fixed_candidates||f.fix||'',threat_intelligence:intelText(signal),kev:signal?.kev??'unknown',epss:signal?.epss??null}
 }).sort((a,b)=>Number(b.kev==='listed')-Number(a.kev==='listed')||levels.indexOf(a.severity.toLowerCase())-levels.indexOf(b.severity.toLowerCase())||(b.epss??-1)-(a.epss??-1)||a.id.localeCompare(b.id))
}
function scoped(scan,project,rows,tasks){
 if(!UUID.test(scan?.id)||scan.project_id!==project||!terminal(scan.status)||!['real','isolated'].includes(scan.execution_mode)||!Array.isArray(rows)||!Array.isArray(tasks))throw Error('Select two real terminal scans in this project.');
 const ids=new Set(),kinds=new Set();
 for(const f of rows){if(f.scan_id!==scan.id||!f.id||ids.has(f.id))throw Error('Invalid findings attribution');ids.add(f.id)}
 for(const t of tasks){if(t.scan_id!==scan.id||!scannerTypes.includes(t.scanner_type)||kinds.has(t.scanner_type))throw Error('Invalid task attribution');kinds.add(t.scanner_type)}
 return new Map(tasks.map(t=>[t.scanner_type,t.status]))
}
function inventory(rows){
 const m=new Map();let unmatched=0;
 for(const raw of rows){const f=safeFinding(raw);
  if(f.scanner_type!=='dependency'||!f.resource||!f.version||!f.cve){unmatched++;continue}
  const k=JSON.stringify([f.resource,f.version,f.cve]);const old=m.get(k);m.set(k,{package:f.resource,version:f.version,advisory:f.cve,count:(old?.count??0)+1})
 }
 return {m,unmatched}
}
export function compareSecurity(project,current,previous){
 const a=scoped(current.scan,project,current.findings,current.tasks),b=scoped(previous.scan,project,previous.findings,previous.tasks);
 if(current.scan.id===previous.scan.id||!Number.isFinite(Date.parse(current.scan.created_at))||!Number.isFinite(Date.parse(previous.scan.created_at))||Date.parse(previous.scan.created_at)>Date.parse(current.scan.created_at))throw Error('Select an earlier scan.');
 const x=inventory(current.findings),y=inventory(previous.findings),added=[],missing=[];
 for(const k of new Set([...x.m.keys(),...y.m.keys()])){const c=x.m.get(k),p=y.m.get(k),d=(c?.count??0)-(p?.count??0);if(d>0)added.push({...c,count:d});if(d<0)missing.push({...p,count:-d})}
 const counts=scannerTypes.map(kind=>({kind,current:current.findings.filter(f=>f.scanner_type===kind).length,previous:previous.findings.filter(f=>f.scanner_type===kind).length,current_status:a.get(kind)??'unavailable',previous_status:b.get(kind)??'unavailable'}));
 return {project_id:project,current:current.scan.id,previous:previous.scan.id,current_commit:current.scan.commit_sha??null,previous_commit:previous.scan.commit_sha??null,counts,added,missing,unmatched_current:x.unmatched,unmatched_previous:y.unmatched,notice:'Observed differences only. Dependency coordinates use exact package, installed version and advisory; other findings lack stable comparison identity. Different source, scanners, advisory snapshots or incomplete coverage may change counts. Not proof of a fixed vulnerability.'}
}
const headers=['Priority','Severity','Scanner','Finding','Resource','Version','Advisory','Reported fixed endpoint','Why','Action','Verification','Threat intelligence'];
function checkSnapshot(s){
 if(!UUID.test(s?.scan?.id)||!terminal(s.scan.status)||!Array.isArray(s.findings)||!Array.isArray(s.tasks)||!Array.isArray(s.components)||!Array.isArray(s.package_reviews)||s.findings.some(f=>f.scan_id!==s.scan.id))throw Error('Invalid scan report snapshot');
 return s;
}
export function securityExcel(snapshot){
 const s=checkSnapshot(snapshot),rows=prioritize(s.findings,s.dependency_remediation,s.threat_intelligence);
 const coverage=[['Scan',s.scan.id],['Project',s.scan.project_id],['Commit',s.scan.commit_sha??'Unavailable'],['Source',s.scan.source_kind??'repository'],['Archive SHA-256',s.scan.archive_sha256??'Unavailable'],['Archive verified',s.scan.archive_verified===true?'Yes':'Not verified / not applicable'],['Scan status',coverageLabel(s.scan.status)],['Execution mode',s.scan.execution_mode],['Policy gate',s.security_gate?.decision??'Unavailable'],['Notice',s.notice],['Coverage','Missing scanner evidence does not indicate safety.'],['Threat intelligence',s.threat_intelligence?.status??'Unavailable'],['KEV snapshot',s.threat_intelligence?.kev_date??'Unassessed'],['EPSS snapshot',s.threat_intelligence?.epss_date??'Unassessed'],['Intelligence SHA256',s.threat_intelligence?.sha256??'Unassessed'],...s.tasks.map(t=>[t.scanner_type,coverageLabel(t.status)])];
 const sheets=[['Coverage',coverage],['Fix First',[headers,...rows.map(f=>[f.priority,f.severity,f.scanner_type,f.title,f.resource,f.version,f.cve,f.fixed_candidates,f.cause,f.action,f.verification,f.threat_intelligence])]],['SBOM inventory',[['Name','Version','PURL','Ecosystem'],...s.components.map(c=>[c.name,c.version,c.purl,c.ecosystem])]],['Package assessments',[['Package','Version','Ecosystem','Score','Band','Evidence'],...s.package_reviews.map(r=>[r.name,r.version,r.ecosystem,r.score??'Unassessed',r.band,r.evidence])]]];
 const scoped=r=>r?.scan_id===s.scan.id&&(r.project_id===undefined||r.project_id===s.scan.project_id);
 if(scoped(s.dependency_remediation))sheets.push(['Dependency review',[['Priority','Severity','Package','Version','Advisory','Cause','Fixed endpoints','Action','Verification'],...s.dependency_remediation.rows.map(r=>[r.priority,r.severity,r.package_name,r.installed_version,r.advisory,r.explanation,r.fixed_candidates,r.action,r.verification])]]);
 if(scoped(s.secret_review))sheets.push(['Secret review',[['Commit','Scope','Severity','Category','File alias','Line','Action'],...s.secret_review.findings.map(r=>[r.commit,r.scope,r.severity,r.kind,r.file_alias,r.line,r.action])]]);
 if(scoped(s.container_review))sheets.push(['Container review',[['Scope','Severity','Rule','Package','Installed','Fixed','Cause','Action'],...s.container_review.findings.map(r=>[r.scope,r.severity,r.rule,r.package,r.installed,r.fixed,r.cause,r.action])]]);
 if(scoped(s.malicious_package_review))sheets.push(['Malicious package review',[['Ecosystem','Package','Version','Score','Status','Rules','Action'],...s.malicious_package_review.rows.map(r=>[r.ecosystem,r.name,r.version,r.score??'Unassessed',r.status,r.signals.map(x=>x.rule).join('; '),r.signals.map(x=>x.action).join('; ')])]]);
 return workbookSheets(sheets)
}
export function securitySARIF(snapshot){
 const s=checkSnapshot(snapshot);
 if(s.findings.length>30000)throw Error('SARIF limit; use full JSON instead');
 const rules=new Map();
 const results=prioritize(s.findings,s.dependency_remediation,s.threat_intelligence).map(f=>{
  const id=/^[A-Za-z0-9._-]{1,128}$/.test(f.cve)?f.scanner_type+'-'+f.cve:f.scanner_type+'-reported-finding';
  if(!rules.has(id))rules.set(id,{id,shortDescription:{text:'Reported '+f.scanner_type+' finding'}});
  return {ruleId:id,level:['critical','high'].includes(f.severity.toLowerCase())?'error':f.severity.toLowerCase()==='medium'?'warning':'note',message:{text:f.title+' — '+f.action},properties:{severity:f.severity,resource:f.resource,installedVersion:f.version,reportedFixedEndpoint:f.fixed_candidates,priority:f.priority,kev:f.kev,epss:f.epss,threatIntelligence:f.threat_intelligence}}
 });
 return {version:'2.1.0',$schema:'https://json.schemastore.org/sarif-2.1.0.json',runs:[{tool:{driver:{name:'DEPSCOPE',version:'5',rules:[...rules.values()]}},results,properties:{scanId:s.scan.id,projectId:s.scan.project_id,commit:s.scan.commit_sha??'Unavailable',sourceKind:s.scan.source_kind??'repository',archiveSHA256:s.scan.archive_sha256??'Unavailable',archiveVerified:s.scan.archive_verified===true,status:s.scan.status,executionMode:s.scan.execution_mode,coverage:s.tasks,notice:'Redacted scanner evidence; no source locations exported; coverage gaps do not indicate safety.'}}]}
}
