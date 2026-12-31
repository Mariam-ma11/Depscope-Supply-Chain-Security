import {workbookXLSX} from './dependency-report.mjs';
import {assemble} from './report.mjs';
const kinds={
 'aws-credential':['Potential AWS credential in source.','Disable/rotate the key in IAM; review CloudTrail and permissions.'],
 'github-token':['Potential GitHub token in source.','Revoke the token in GitHub settings; review scopes and audit logs.'],
 'cloud-credential':['Potential cloud credential in source.','Revoke or rotate the credential in the provider console; audit access.'],
 'private-key':['Potential private key in source.','Replace the key pair and revoke affected certificates or access.'],
 'database-credential':['Potential database credential in source.','Rotate the database password; review access and application configuration.'],
 'generic-credential':['Potential embedded credential in source.','Rotate the credential at its issuer; store the replacement in a secret manager.'],
 'other-secret':['Pattern-based possible secret; type unconfirmed.','Review privately with the owner; rotate if genuine.']
};
const states=['not-requested','bounded','first-parent-complete','unavailable','ancestry-bounded','ancestry-complete','ancestry-interrupted'], hash=/^[a-f0-9]{40}$/, uuid=/^[a-f0-9-]{36}$/i;
const types=['source','environment','config','key','other'];
export function secretReport(value,scan,project){
 if(!value)return null;
 const a=value.analysis, bad=()=>{throw Error('Invalid secret report')};
 if(!uuid.test(scan)||!uuid.test(project)||value.scan_id!==scan||value.project_id!==project||a?.schema!=='m4.5-v1'||!states.includes(a.history_status)||!Array.isArray(a.snapshots)||a.snapshots.length<1||a.snapshots.length>33||!Array.isArray(a.findings)||a.findings.length>10000)bad();
 const by=new Map(), ids=new Set(),counts=new Map();
 const snapshots=a.snapshots.map((s,i)=>{
  if(!s||!((i===0&&s.scope==='current'&&s.status==='scanned')||(i>0&&s.scope==='ancestor'))||!(hash.test(s.commit)||(i===0&&s.commit===''))||!['scanned','failed'].includes(s.status)||!Number.isSafeInteger(s.count)||s.count<0||s.count>10000||(s.status==='failed'&&s.count!==0)||by.has(s.commit))bad();
  const x={commit:s.commit,scope:s.scope,status:s.status,count:s.count};by.set(s.commit,x);return x;
 });
 const findings=a.findings.map(f=>{
  const s=by.get(f?.commit);
  if(!s||s.status!=='scanned'||s.scope!==f.scope||typeof f.id!=='string'||!(/^[a-f0-9]{64}$/).test(f.id)||ids.has(f.id)||!Object.hasOwn(kinds,f.kind)||!types.includes(f.file_type)||typeof f.file_alias!=='string'||!(/^File [1-9][0-9]{0,4}$/).test(f.file_alias)||!Number.isSafeInteger(f.line)||f.line<1||f.line>100000000||!['HIGH','UNKNOWN'].includes(f.severity))bad();
  ids.add(f.id);counts.set(f.commit,(counts.get(f.commit)||0)+1);
  const [cause,action]=kinds[f.kind];
  return {id:f.id,commit:f.commit,scope:f.scope,kind:f.kind,file_alias:f.file_alias,file_type:f.file_type,line:f.line,severity:f.severity,cause,action};
 });
 if(a.history_status==="ancestry-complete"&&snapshots.some(s=>!s.commit||s.status!=="scanned"))bad();
 if(snapshots.some(s=>(counts.get(s.commit)||0)!==s.count))bad();
 return {scan_id:scan,project_id:project,schema:'m4.5-v1',history_status:a.history_status,snapshots,findings,notice:'Potential matches, not validated credentials. '+(a.history_status.startsWith('ancestry-')?'Selected commit ancestry including merge parents. Unmerged branches are excluded. Check snapshot status for gaps.':a.history_status==='unavailable'?'Historical evidence unavailable.':'First-parent snapshots only; other branches, merge parents and older commits may be unscanned.')+' File names and values withheld. Occurrences may repeat across commits.'};
}
export function secretExcel(r){
 return workbookXLSX([['Scan',r.scan_id],['History',r.history_status],['Notice',r.notice],['Commit','Scope','Status','Occurrences'],...r.snapshots.map(s=>[s.commit,s.scope,s.status,String(s.count)])],[['Commit','Scope','Category','Severity','File alias','File type','Line','Cause','Action'],...r.findings.map(f=>[f.commit,f.scope,f.kind,f.severity,f.file_alias,f.file_type,String(f.line),f.cause,f.action])],'Secret review');
}
export function secretPDF(r){
 const pages=[];let lines=['DEPSCOPE / Secret review','Scan: '+r.scan_id,'History: '+r.history_status,'Potential matches only. Values and paths withheld.',r.history_status.startsWith('ancestry-')?'Selected commit ancestry only. Unmerged branches excluded.':'Other branches and older commits may be missing.','Rotate/revoke genuine credentials; review access; remove from source; rescan.','PDF includes up to 60 occurrences. JSON and Excel include all.','Occurrences: '+r.findings.length,...r.snapshots.map(s=>s.scope+' '+s.status+' '+s.count+' '+s.commit)];
 for(const f of r.findings.slice(0,60)){lines.push('',f.severity+' / '+f.kind+' / '+f.scope+' / '+f.file_alias+' / line '+f.line,'Commit: '+f.commit,f.cause,f.action)}
 for(let i=0;i<lines.length;i+=44){let content='';for(const [j,line] of lines.slice(i,i+44).entries()){const safe=line.replace(/[^ -~]/g,'?').replace(/[()\\]/g,'\\$&');content+='BT /F1 10 Tf 0.07 0.14 0.23 rg 36 '+(804-j*17)+' Td ('+safe+') Tj ET\n'}pages.push(content)}
 return assemble(pages);
}
