export const DEMO_PROJECT='2fbb9555-769d-4ebf-991f-896e3d9b81c9';
export const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export const terminal = s => ['completed','partial','failed','cancelled','canceled'].includes(s);
export function list(v,key){if(!Array.isArray(v?.[key]))throw new Error(`Invalid ${key} response`);return v[key];}
export function safeFinding(f){const kind=String(f.scanner_type??'unknown');const secret=/secret|gitleaks|credential/i.test([kind,f.category,f.finding_type].join(' '));return {id:String(f.id??''),scan_id:String(f.scan_id??''),scanner_type:secret?'secret':kind,severity:/^(critical|high|medium|low|info|unknown)$/i.test(f.severity)?String(f.severity):'unknown',title:secret?'Redacted secret finding':String(f.title??f.finding_type??'Finding'),finding_type:secret?'secret':String(f.finding_type??''),resource:secret?'Hidden':String(f.package_name??f.component_name??f.affected_resource??f.resource??''),version:secret?'':String(f.package_version??f.installed_version??f.affected_version??f.version??''),cve:secret?'':String(f.cve_id??f.vulnerability_id??f.cve??''),fix:secret?'Rotate affected credential; review securely in source.':String(f.fixed_version??f.remediation??f.fix??'')};}
export function safeComponent(c){return {id:String(c.id??''),name:String(c.name??''),version:String(c.version??''),purl:String(c.purl??''),ecosystem:String(c.ecosystem??c.type??'')};}
export function safeReview(r){const score=r.score??null;if(score!==null&&(!Number.isInteger(score)||score<0||score>100))throw Error('Invalid package review score');return {id:String(r.assessment_id??r.id??''),scan_id:r.scan_id,rank:r.rank??r.priority_rank,name:String(r.package_name??r.name??''),version:String(r.package_version??r.version??''),ecosystem:String(r.ecosystem??''),score,band:String(r.risk_band??r.band??''),priority:String(r.review_priority??r.priority??''),evidence:String(r.evidence_status??r.evidence??''),provisional:r.provisional===true};}
export function pageCheck(data,id,key,offset,total,seen){if(data.scan_id!==id||!Number.isSafeInteger(data.total)||data.total<0||data.total>200000||(total!==null&&total!==data.total))throw new Error('Scan or pagination changed; refresh results');const rows=list(data,key);for(const r of rows){const k=key==='risks'?r.assessment_id:r.id;if(r.scan_id!==id||typeof k!=='string'||!k||seen.has(k))throw new Error('Cross-scan or duplicate row rejected');seen.add(k);}if(offset+rows.length>data.total||(!rows.length&&offset<data.total))throw new Error('Incomplete result page');return rows;}
export function exportSummary(scan,tasks,findings,components,reviews,risk){if (!terminal(scan.status) || !UUID.test(scan.id)) throw Error('Completed scan required');
for (const row of [...tasks,...findings,...components,...reviews]) {
  if (row.scan_id !== undefined && row.scan_id !== scan.id) throw Error('Cross-scan data rejected');
}
if (risk && risk.scan_id !== scan.id) throw Error('Cross-scan risk rejected');
return {scan:{id:scan.id,project_id:scan.project_id,status:scan.status,execution_mode:scan.execution_mode,completed_at:scan.completed_at},tasks:tasks.map(t=>({scanner_type:t.scanner_type,status:t.status})),findings:findings.map(f=>safeFinding(f)),components:components.map(c=>({name:c.name,version:c.version,purl:c.purl,ecosystem:c.ecosystem})),package_reviews:reviews.map(safeReview).map(r=>({name:r.name,version:r.version,ecosystem:r.ecosystem,score:r.score,band:r.band,priority:r.priority,evidence:r.evidence,provisional:r.provisional,rank:r.rank})),risk:{scanner_score:risk?.scanner_risk?.score??null,scanner_level:risk?.scanner_risk?.level??null,metadata_coverage:risk?.metadata_coverage??null,eligible_packages:risk?.eligible_packages??null,unassessed:risk?.package_review?.unassessed??null},notice:'Local authenticated snapshot. Missing evidence is not safety. No raw secret values or tokens.'};}

// Shared filter contract: works on safe display fields only. Never search hidden
// scanner evidence, and never modify the original report snapshot.
export function filterFindings(rows, {severity='all',scanner='all',query=''}={}) {
  const level=String(severity).toLowerCase(), kind=String(scanner).toLowerCase();
  const q=String(query).trim().toLowerCase();
  return rows.map(safeFinding).filter(f=>{
    return (level==='all'||level===''||f.severity.toLowerCase()===level)
      && (kind==='all'||kind===''||f.scanner_type.toLowerCase()===kind)
      && [f.severity,f.scanner_type,f.title,f.resource,f.version,f.cve,f.fix].some(v=>v.toLowerCase().includes(q));
  });
}
