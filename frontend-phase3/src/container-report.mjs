import {workbookXLSX} from './dependency-report.mjs';
import {assemble} from './report.mjs';
const hex=/^[a-f0-9]{64}$/, token=/^[A-Za-z0-9][A-Za-z0-9._+:/~@,-]{0,199}$/;
const advice={
 'root-user':['Container may run with excessive root permissions.','Set a dedicated non-root USER and verify required file permissions.'],
 'base-image':['Base image selection may be mutable or outdated.','Use a maintained base image, pin an approved digest, rebuild and rescan.'],
 'privilege':['Configuration may grant excess privileges.','Remove privileged mode or unnecessary capabilities; apply least privilege.'],
 'healthcheck':['Container health monitoring may be missing or ineffective.','Define an appropriate health check and validate it in your environment.'],
 'configuration':['Trivy reported a configuration policy violation.','Review the rule ID in Trivy checks; correct the indicated configuration and rescan.']
};
export function containerReport(value,scan,project){
 if(!value)return null;const a=value.analysis,bad=()=>{throw Error('Invalid container analysis')};
 if(value.scan_id!==scan||value.project_id!==project||a?.schema!=='m5.5-v1'||a.source_status!=='scanned'||!['not-provided','scanned','failed'].includes(a.image_status)||!Number.isSafeInteger(a.dropped)||a.dropped<0||!Array.isArray(a.findings)||a.findings.length>10000)bad();
 if(a.image_status==='scanned'?!hex.test(a.archive_sha256):Boolean(a.archive_sha256))bad();
 const ids=new Set(),rows=a.findings.map(f=>{
  if(!f||!hex.test(f.id)||ids.has(f.id)||!['source','image'].includes(f.scope)||(f.scope==='image'&&a.image_status!=='scanned')||!token.test(f.rule)||!['CRITICAL','HIGH','MEDIUM','LOW','INFO','UNKNOWN'].includes(f.severity)||!Number.isSafeInteger(f.line)||f.line<0||f.line>100000000)bad();
  const pkg=f.kind==='package-vulnerability';if(pkg){if(f.scope!=='image'||!token.test(f.package)||!token.test(f.installed)||(f.fixed&&!token.test(f.fixed)))bad()}else if(!Object.hasOwn(advice,f.kind)||f.package||f.installed||f.fixed)bad();
  ids.add(f.id);const [cause,action]=pkg?['Trivy matched an installed package to a known advisory.',f.fixed?'Review the reported fixed version '+f.fixed+'; update the package/base image, rebuild and rescan.':'No fixed version reported. Check vendor advisories, replacement or mitigation; rebuild and rescan.']:advice[f.kind];
  return {id:f.id,scope:f.scope,kind:f.kind,rule:f.rule,severity:f.severity,line:f.line,package:f.package||'',installed:f.installed||'',fixed:f.fixed||'',cause,action};
 });
 return {scan_id:scan,project_id:project,schema:'m5.5-v1',source_status:a.source_status,image_status:a.image_status,archive_sha256:a.archive_sha256||'',dropped:a.dropped,findings:rows,notice:'Offline static checks only; an image is separately approved by owner, repository, commit and archive digest. Association is operator-supplied, not proof of build provenance. Advisory coverage may be stale or incomplete; runtime, unsupported formats and Java resolution are not guaranteed. No image executed.'};
}
export function filterContainer(r,scope,severity,query){const q=query.trim().toLowerCase();return r.findings.filter(f=>(scope==='all'||f.scope===scope)&&(severity==='all'||f.severity===severity)&&(!q||[f.rule,f.package,f.kind,f.installed,f.fixed].join(' ').toLowerCase().includes(q)))}
export function containerExcel(r){return workbookXLSX([['Scan',r.scan_id],['Source',r.source_status],['Image',r.image_status],['Archive SHA256',r.archive_sha256],['Dropped',String(r.dropped)],['Notice',r.notice]],[['Scope','Category','Severity','Rule','Package','Installed','Reported fix','Line','Cause','Action'],...r.findings.map(f=>[f.scope,f.kind,f.severity,f.rule,f.package,f.installed,f.fixed,String(f.line),f.cause,f.action])],'Container review')}
export function containerPDF(r){
 const rank=['CRITICAL','HIGH','MEDIUM','LOW','INFO','UNKNOWN'];
 const lines=['DEPSCOPE / Container review','Scan: '+r.scan_id,'Source: '+r.source_status+' / Image: '+r.image_status,'Archive SHA256: '+r.archive_sha256,'Offline static checks. No runtime assessment.','Operator association is not verified build provenance.','Advisory snapshot may be incomplete; missing findings do not indicate safety.','Dropped rows: '+r.dropped+' / Total findings: '+r.findings.length,'PDF up to 60 findings; JSON and Excel include all.'];
 for(const f of [...r.findings].sort((a,b)=>rank.indexOf(a.severity)-rank.indexOf(b.severity)).slice(0,60)){lines.push('',f.severity+' / '+f.scope+' / '+f.rule, f.package+' '+f.installed+' -> '+(f.fixed||'No reported fix'),f.cause,f.action)}
 const wrapped=lines.flatMap(s=>s.match(/.{1,92}/g)||['']);const pages=[];
 for(let i=0;i<wrapped.length;i+=44){let content='';for(const [j,l] of wrapped.slice(i,i+44).entries()){const safe=l.replace(/[^ -~]/g,'?').replace(/[()\\]/g,'\\$&');content+='BT /F1 10 Tf 0.07 0.14 0.23 rg 36 '+(804-j*17)+' Td ('+safe+') Tj ET\n'}pages.push(content)}
 return assemble(pages);
}
