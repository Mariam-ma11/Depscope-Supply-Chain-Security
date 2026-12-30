import React,{useEffect,useState} from 'react';
import {request,idPath,type Obj} from './api';
type Mode='actions'|'components'|'summary';
const display=(v:unknown)=>v==null?'Not assessed':String(v);
const percent=(v:unknown)=>typeof v==='number'&&v>=0&&v<=1?(100*v).toFixed(2)+'%':'Not assessed';
export default function SupplyChainPanel({token,scanId,mode}:{token:string;scanId:string;mode:Mode}){
 const [page,P]=useState(1),[only,O]=useState(false),[value,V]=useState<Obj|null>(null),[state,S]=useState('Loading evidence…'),[copy,C]=useState('');
 useEffect(()=>{const ctrl=new AbortController();V(null);S('Loading evidence…');const route=mode==='summary'?'report-summary':mode;
 request(token,'/api/v1/scans/'+idPath(scanId)+'/'+route+'?page='+page+'&limit=20'+(mode==='components'&&only?'&with_findings=true':''),'GET',undefined,ctrl.signal).then(d=>{
 if(ctrl.signal.aborted)return;if(d.scan_id!==scanId)throw Error('Scan mismatch');V(d);S('');
 }).catch(()=>{if(!ctrl.signal.aborted)S('Supply chain evidence is not available. Refresh or run a new isolated scan.');});return()=>ctrl.abort();
 },[token,scanId,mode,page,only]);
 const rows:Obj[]=Array.isArray(value?.[mode])?value![mode]:[];
 const summary=value?.summary;
 return <section className="panel"><h2>{mode==='actions'?'Prioritized remediation actions':mode==='components'?'Dependency paths and affected components':'Threat intelligence and scanner execution'}</h2>
 {mode==='components'&&<label><input type="checkbox" checked={only} onChange={e=>{O(e.target.checked);P(1)}}/> Only components with advisory findings</label>}
 {state&&<p role="status">{state}</p>}
 {value&&<p className="muted">{value.intelligence_basis==='scan-finalization'?'Intelligence recorded at scan finalization.':'Historical projection using available intelligence at report time.'} Missing evidence does not indicate safety.</p>}
 {mode==='summary'&&summary&&<><p>{display(summary.total_components)} components · {display(summary.total_actions)} remediation actions · {display(summary.dev_only_findings)} findings with dev-only evidence</p>
 <p>Raw scanner severity counts: {Object.entries(summary.severity_breakdown??{}).map(([k,v])=>k+': '+v).join(' · ')||'No stored findings'}</p>
 {['kev','epss'].map(source=>{const t=(summary.threat_intel??[]).find((x:Obj)=>x.source===source);return <p key={source}><strong>{source.toUpperCase()}</strong> {t?display(t.data_date)+' · '+(t.fresh?'Fresh at projection':'Stale at projection')+' · synced '+display(t.synced_at):'Not assessed (feed unavailable)'}</p>})}
 <div className="tablewrap"><table><thead><tr><th>Tool</th><th>Version</th><th>Duration</th><th>Execution</th><th>Reason</th></tr></thead><tbody>{(summary.scanner_execution??[]).map((t:Obj,i:number)=><tr key={i}><td>{display(t.tool_name)}</td><td>{display(t.tool_version)}</td><td>{typeof t.duration_ms==='number'?t.duration_ms+' ms':'Not recorded'}</td><td>{display(t.status)}</td><td>{display(t.status_reason)}</td></tr>)}</tbody></table></div><p className="notice">{summary.coverage_notice}</p></>}
 {mode==='actions'&&rows.map(a=><article className="panel" key={a.id}><h3>{a.technical_details?.some((x:Obj)=>x.confirmed_malicious)?'Confirmed malicious package · ':''}{a.package_name} <small>{a.ecosystem}</small></h3>
 <p><strong>{a.priority_tier}</strong> · {a.findings_count} distinct advisory records · {a.fixed_version?'Reported fix '+a.fixed_version:'No single fixed version'}</p><p>{a.priority_reason}</p><p>{a.impact_summary}</p>
 {a.fix_command&&<><code>{a.fix_command}</code> <button onClick={async()=>{try{await navigator.clipboard.writeText(a.fix_command);C(a.id)}catch{C('error')}}}>{copy===a.id?'Copied':'Copy candidate command'}</button>{copy==='error'&&<p>Clipboard unavailable; select the command manually.</p>}</>}
 <details><summary>Technical advisory evidence</summary>{(a.technical_details??[]).map((v:Obj,i:number)=><div className="task" key={i}><div><strong>{(v.advisory_ids??[]).join(', ')}</strong><p>{v.installed_version} · {v.severity==='unknown'?'Severity unassessed':v.severity} · CVSS {display(v.cvss_score)} · KEV {v.is_cisa_kev===true?'Listed':v.is_cisa_kev===false?'Not listed':'Not assessed'} · EPSS {percent(v.epss_score)} · percentile {percent(v.epss_percentile)}</p><p>{(v.dependency_path??[]).join(' → ')||'No verified root dependency path'} · {v.relationship} · {v.dev_only===true?'Dev-only evidence':v.dev_only===false?'Production path found':'Runtime scope unassessed'}</p></div></div>)}</details></article>)}
 {mode==='components'&&value&&<div className="tablewrap"><table><thead><tr><th>Component</th><th>Scope</th><th>Shortest evidenced path</th><th>Advisory records</th></tr></thead><tbody>{rows.map(r=><tr key={r.id}><td>{r.name}@{r.version}</td><td>{r.relationship} · {r.dev_only===true?'Dev only':r.dev_only===false?'Production path found':'Scope unassessed'}</td><td>{(r.dependency_path??[]).join(' → ')||'No verified root path'}<small> {r.path_evidence}</small></td><td>{r.findings_count}</td></tr>)}</tbody></table></div>}
 {mode!=='summary'&&value&&<><p>{value.total} records</p>{rows.length===0&&<p>No matching stored evidence. This does not establish safety.</p>}<button disabled={page<=1} onClick={()=>P(x=>x-1)}>Previous</button> <button disabled={page*20>=value.total} onClick={()=>P(x=>x+1)}>Next</button></>}
 </section>
}
