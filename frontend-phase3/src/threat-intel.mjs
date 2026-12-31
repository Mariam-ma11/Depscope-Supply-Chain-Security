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
export function coverageAdvice(tasks,secret,container,dependency){
 const history=secret?.history_status;
 const scanned=secret?.snapshots?.filter(s=>s.status==='scanned').length??0;
 const archives={
  scanned:['Static configuration and approved image packages were checked. Runtime and unsupported packages remain outside this assessment.','Review image findings and verify runtime controls separately.'],
  failed:['Image scan failed. Static findings cannot establish package safety.','Check archive approval, digest and database readiness before retrying.'],
  'not-provided':['Static configuration only. No approved image archive was supplied.','Ask the operator to approve an independently built image for this exact commit and rescan.']
 };
 const ancestry=history==='ancestry-complete'?'All ancestors of the selected commit were checked.':history==='ancestry-interrupted'?'History traversal was interrupted.':'History budget reached.';
 const advice={
 dependency:[dependency?.mode==='hybrid-offline-online'?'Offline and online OSV evidence covers supported extracted package versions only.':'Offline OSV advisory snapshot covers supported package coordinates only.','Check feed dates and unmatched components in Reports. Supply complete lockfiles and rescan after refresh.'],
 secret:[history?.startsWith('ancestry-')?scanned+' snapshots scanned. '+ancestry+' Separate branch tips require their own scans.':history==='unavailable'?'Git history unavailable. Only snapshot evidence is available.':'First-parent history ('+(secret?.snapshots?.length??'unknown')+' snapshots). Other history may be unassessed.','Review Branch coverage for other authorized branches. Rotate confirmed credentials.'],
 container:Object.hasOwn(archives,container?.image_status)?archives[container.image_status]:['No verified container evidence.','Check the task and reload the scan.'],
 sbom:['Inventory or graph evidence incomplete.','Provide supported manifests and lockfiles. Review missing dependency relationships.']
 };
 return tasks.filter(t=>t.status==='partial'||t.status==='failed').map(t=>({scanner:t.scanner_type,status:t.status,cause:t.status==='failed'?'Scanner did not finish successfully; results may be absent.':advice[t.scanner_type]?.[0]??'Incomplete evidence.',action:t.status==='failed'?'Review task diagnostics and retry after resolving the failure.':advice[t.scanner_type]?.[1]??'Review scanner configuration and retry.'}));
}
