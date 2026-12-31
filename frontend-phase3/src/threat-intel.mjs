const cve=/^CVE-[0-9]{4}-[0-9]{4,19}$/;
const date=/^\d{4}-\d{2}-\d{2}$/;
const prob=n=>typeof n==='number'&&Number.isFinite(n)&&n>=0&&n<=1;
export function intelReport(v,id){
 if(!v||v.scan_id!==id||!['available','unavailable','limit'].includes(v.status)||!Array.isArray(v.rows)||v.rows.length>10000)throw Error('Invalid threat intelligence response');
 if(v.status!=='available'){if(v.rows.length)throw Error('Invalid unavailable intelligence');return {scan_id:id,status:v.status,rows:[]}}
 if(![v.retrieved,v.kev_date,v.epss_date].every(x=>typeof x==='string'&&date.test(x)&&Number.isFinite(Date.parse(x)))||!/^[a-f0-9]{64}$/.test(v.sha256))throw Error('Invalid intelligence metadata');
 const seen=new Set();
 const rows=v.rows.map(r=>{if(!cve.test(r.cve)||seen.has(r.cve)||!['listed','not-listed'].includes(r.kev)||!((r.epss===null&&r.percentile===null)||(prob(r.epss)&&prob(r.percentile))))throw Error('Invalid intelligence row');seen.add(r.cve);return {cve:r.cve,kev:r.kev,epss:r.epss,percentile:r.percentile}});
 return {scan_id:id,status:v.status,rows,retrieved:v.retrieved,kev_date:v.kev_date,epss_date:v.epss_date,sha256:v.sha256};
}
export function intelText(r){
 if(!r)return 'Not assessed (no exact CVE or fresh KEV/EPSS snapshot)';
 return 'KEV: '+(r.kev==='listed'?'Known exploited':'Not listed; not proof of safety')+' · EPSS: '+(r.epss===null?'Unassessed':(r.epss*100).toFixed(2)+'% estimated 30-day probability');
}
export function coverageAdvice(tasks,secret,container){
 const advice={
 dependency:['Offline OSV advisory snapshot; supported package coordinates only.','Refresh advisory data, supply complete lockfiles, and review unresolved dependencies.'],
 secret:[secret?.history_status?.startsWith('ancestry-')?'Selected commit history, including merges: '+secret.snapshots.filter(s=>s.status==='scanned').length+' snapshots scanned. '+(secret.history_status==='ancestry-interrupted'?'At least one history step was interrupted.':'History budget reached.')+' Unmerged branches excluded.':secret?.history_status==='unavailable'?'Git history unavailable. Only snapshot evidence is available.':'First-parent history is bounded ('+(secret?.snapshots?.length??'unknown')+' snapshots); other history may be unassessed.','Rotate confirmed credentials, scan remaining history on trusted infrastructure.'],
 container:['Static source review'+(container?.image_status==='scanned'?' and approved image archive':'; no verified image archive')+'. Runtime and unsupported packages are not assessed.','Supply an independently built approved archive, refresh Trivy data, and assess runtime separately.'],
 sbom:['Inventory or graph evidence incomplete.','Provide supported manifests and lockfiles; review missing dependency relationships.']
 };
 return tasks.filter(t=>t.status==='partial'||t.status==='failed').map(t=>({scanner:t.scanner_type,status:t.status,cause:t.status==='failed'?'Scanner did not finish successfully; results may be absent.':advice[t.scanner_type]?.[0]??'Incomplete evidence.',action:advice[t.scanner_type]?.[1]??'Review scanner configuration and retry.'}));
}
