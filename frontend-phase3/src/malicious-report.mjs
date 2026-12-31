import {workbookXLSX} from './dependency-report.mjs';
import {assemble} from './report.mjs';
const name=/^[A-Za-z0-9@][A-Za-z0-9._@/+~:-]{0,199}$/,version=/^[A-Za-z0-9][A-Za-z0-9._+~!:-]{0,99}$/,hex=/^[a-f0-9]{64}$/,mal=/^MAL-[0-9]{4}-[0-9]{1,12}$/;
const rules={
 'published-mal-advisory':[80,'Public OSV malicious-package advisory matched this exact version.','Verify the advisory and artifact provenance; remove or replace if confirmed, review exposure and rotate potentially exposed credentials.'],
 'typosquatting':[25,'Package name resembles a known reference name.','Verify exact spelling, publisher and intended package; do not assume maliciousness from similarity.'],
 'declared-registry-mismatch':[45,'Lockfile declares a registry outside the approved host list for an internal-only package.','Verify actual registry resolution; enforce scoped registries and correct the lockfile before installing.'],
 'remote-install-shell':[35,'Source manifest declares a remote download-to-shell lifecycle pattern.','Inspect the lifecycle hook privately without running it; replace unverified downloads with reviewed pinned artifacts.'],
 'declared-install-hook':[5,'An install lifecycle hook is declared. This can be legitimate.','Review the hook and provenance before allowing installation.']
};
const canonical=(ec,n)=>ec==='pypi'?n.toLowerCase().replace(/[-_.]+/g,'-'):ec==='npm'?n.toLowerCase():n;
export function maliciousReport(response,scan,project){
 if(!response)return null;const a=response.analysis,bad=()=>{throw Error('Invalid package review')};
 if(response.scan_id!==scan||response.project_id!==project||a?.schema!=='m6.5-v1'||!['not-configured','exact-versions','truncated'].includes(a.catalog_status)||!['not-configured','configured'].includes(a.policy_status)||!Array.isArray(a.rows)||a.rows.length>5000||!Number.isSafeInteger(a.catalog_entries)||a.catalog_entries<0||a.catalog_entries>100000||!Number.isSafeInteger(a.inventory_count)||a.inventory_count<0||!Number.isSafeInteger(a.excluded)||a.excluded<0||!Number.isSafeInteger(a.source_files)||a.source_files<0||a.source_files>200||typeof a.incomplete!=='boolean')bad();
 if(a.catalog_status==='not-configured'?(Boolean(a.catalog_digest)||a.catalog_entries!==0):(!hex.test(a.catalog_digest)||!a.catalog_entries))bad();
 const keys=new Set();const rows=a.rows.map(r=>{
  if(!r||!['npm','pypi','go','maven','nuget','cargo','gem','composer'].includes(r.ecosystem)||!name.test(r.name)||!version.test(r.version)||!['sbom','source-manifest'].includes(r.origin)||!Array.isArray(r.signals)||r.signals.length>24)bad();
  const key=[r.ecosystem,canonical(r.ecosystem,r.name),r.version].join('\0');if(keys.has(key))bad();keys.add(key);
  const seen=new Set(),points=new Map();const signals=r.signals.map(s=>{
   if(!s||!Object.hasOwn(rules,s.rule)||s.weight!==rules[s.rule][0])bad();
   const ref=s.reference||'';if(s.rule==='published-mal-advisory'?(a.catalog_status==='not-configured'||!mal.test(ref)||r.origin!=='sbom'):s.rule==='typosquatting'?(!name.test(ref)||r.origin!=='sbom'):ref!=='')bad();
   if(s.rule==='declared-registry-mismatch'&&(a.policy_status!=='configured'||r.ecosystem!=='npm'))bad();
   const k=s.rule+'\0'+ref;if(seen.has(k))bad();seen.add(k);points.set(s.rule,s.weight);
   return {rule:s.rule,weight:s.weight,reference:ref,cause:rules[s.rule][1],action:rules[s.rule][2]};
  });
  const score=Math.min(100,[...points.values()].reduce((n,v)=>n+v,0));if(score?r.score!==score:r.score!==null)bad();
  return {ecosystem:r.ecosystem,name:r.name,version:r.version,origin:r.origin,score:r.score,signals,status:signals.some(s=>s.rule==='published-mal-advisory')?'published-advisory-match':score?'review-needed':'unassessed'};
 });
 return {scan_id:scan,project_id:project,schema:a.schema,catalog_status:a.catalog_status,catalog_digest:a.catalog_digest||'',catalog_entries:a.catalog_entries,policy_status:a.policy_status,inventory_count:a.inventory_count,excluded:a.excluded,source_files:a.source_files,incomplete:a.incomplete,rows,notice:'Heuristic review, not malware verdict or probability. Only exact versions in the operator-approved offline OSV MAL catalog (ecosystem coverage depends on the catalog generation) are matched; no range inference, live publisher reputation or artifact behavior execution. Declared registry is not verified provenance. Missing evidence means unassessed, not safe.'};
}
export function filterMalicious(r,state,query){const q=query.trim().toLowerCase();return r.rows.filter(x=>(state==='all'||x.status===state)&&(!q||[x.ecosystem,x.name,x.version,...x.signals.map(s=>s.reference+' '+s.rule)].join(' ').toLowerCase().includes(q)))}
export function maliciousExcel(r){return workbookXLSX([['Scan',r.scan_id],['Catalog',r.catalog_status],['Catalog SHA256',r.catalog_digest],['Index entries',String(r.catalog_entries)],['Internal registry policy',r.policy_status],['Inventory',String(r.inventory_count)],['Excluded',String(r.excluded)],['Notice',r.notice]],[['Ecosystem','Name','Version','Origin','Review score','Status','Evidence','Cause','Action'],...r.rows.map(x=>[x.ecosystem,x.name,x.version,x.origin,x.score===null?'Unassessed':String(x.score),x.status,x.signals.map(s=>s.rule+' '+s.reference).join('; '),x.signals.map(s=>s.cause).join('; '),x.signals.map(s=>s.action).join('; ')])],'Package review')}
export function maliciousPDF(r){const lines=['DEPSCOPE / Malicious package review','Scan: '+r.scan_id,'Catalog: '+r.catalog_status+' / Policy: '+r.policy_status,'Catalog SHA256: '+r.catalog_digest,'Heuristic scores are not malware probabilities. Unassessed does not mean safe.','PDF: up to 60 rows with indicators; JSON and Excel contain all rows.'];for(const x of r.rows.filter(x=>x.score!==null).slice(0,60)){lines.push('',x.ecosystem+' / '+x.name+' '+x.version+' / '+x.score+'/100');for(const s of x.signals){lines.push(s.rule+' '+s.reference,s.cause,s.action)}}const wrap=lines.flatMap(s=>s.match(/.{1,92}/g)||['']),pages=[];for(let i=0;i<wrap.length;i+=44){let stream='';for(const [j,line] of wrap.slice(i,i+44).entries()){const safe=line.replace(/[^ -~]/g,'?').replace(/[()\\]/g,'\\$&');stream+='BT /F1 10 Tf 0.07 0.14 0.23 rg 36 '+(804-j*17)+' Td ('+safe+') Tj ET\n'}pages.push(stream)}return assemble(pages)}
