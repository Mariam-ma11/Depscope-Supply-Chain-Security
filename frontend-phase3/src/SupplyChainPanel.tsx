import React,{useEffect,useState} from 'react';
import {request,idPath,type Obj} from './api';
import {DependencyChain,UpgradeEvidence} from './DependencyEvidence';
type Mode='actions'|'components'|'summary';
const display=(v:unknown)=>v==null?'Not assessed':String(v);
const percent=(v:unknown)=>typeof v==='number'&&v>=0&&v<=1?(100*v).toFixed(2)+'%':'Not assessed';
export default function SupplyChainPanel({token,scanId,mode}:{token:string;scanId:string;mode:Mode}){
 const [scope,Q]=useState('all'),[arabic,A]=useState(false),[accuracy,B]=useState<Obj|null>(null);const [page,P]=useState(1),[only,O]=useState(false),[value,V]=useState<Obj|null>(null),[state,S]=useState('Loading evidence…'),[copy,C]=useState('');
 useEffect(()=>{const ctrl=new AbortController();V(null);S('Loading evidence…');const route=mode==='summary'?'report-summary':mode;
 request(token,'/api/v1/scans/'+idPath(scanId)+'/'+route+'?page='+page+'&limit=20&scope='+scope+(mode==='components'&&only?'&with_findings=true':''),'GET',undefined,ctrl.signal).then(d=>{
 if(ctrl.signal.aborted)return;if(d.scan_id!==scanId)throw Error('Scan mismatch');V(d);S('');
 }).catch(()=>{if(!ctrl.signal.aborted)S('Supply chain evidence is not available. Refresh or run a new isolated scan.');});return()=>ctrl.abort();
 },[token,scanId,mode,page,only,scope]);
 useEffect(()=>{if(mode!=='summary')return;const ctrl=new AbortController();B(null);request(token,'/api/v1/accuracy','GET',undefined,ctrl.signal).then(d=>{if(!ctrl.signal.aborted)B(d)}).catch(()=>{});return()=>ctrl.abort()},[token,mode]);
 const rows:Obj[]=Array.isArray(value?.[mode])?value![mode]:[];
 const summary=value?.summary;
 return <section className="panel"><h2>{mode==='actions'?'Fix First · Prioritized remediation actions':mode==='components'?'Dependency paths and affected components':'Threat intelligence and scanner execution'}</h2>
 {mode!=='summary'&&<label>Dependency scope <select value={scope} onChange={e=>{Q(e.target.value);P(1)}}><option value="all">All</option><option value="production">Production path found</option><option value="dev">Dev only</option><option value="unknown">Scope unassessed</option></select></label>}
 {mode==='actions'&&<label><input type="checkbox" checked={arabic} onChange={e=>A(e.target.checked)}/> Arabic explanations</label>}
 {mode==='components'&&<label><input type="checkbox" checked={only} onChange={e=>{O(e.target.checked);P(1)}}/> Only components with advisory findings</label>}
 {state&&<p role="status">{state}</p>}
 {value&&<p className="muted">{value.intelligence_basis==='scan-finalization'?'Intelligence recorded at scan finalization.':'Historical projection using available intelligence at report time.'} Missing evidence does not indicate safety.</p>}
 {mode==='summary'&&summary&&<><p>{display(summary.total_components)} components · {display(summary.total_actions)} remediation actions · {display(summary.dev_only_findings)} findings with dev-only evidence</p>
 <p>Raw scanner severity counts: {Object.entries(summary.severity_breakdown??{}).map(([k,v])=>k+': '+v).join(' · ')||'No stored findings'}</p>
 {['kev','epss','mal'].map(source=>{const t=(summary.threat_intel??[]).find((x:Obj)=>x.source===source);return <p key={source}><strong>{source.toUpperCase()}</strong> {t?display(t.data_date)+' · '+(t.fresh?'Fresh at projection':'Stale at projection')+' · synced '+display(t.synced_at):'Not assessed (feed unavailable)'}</p>})}
 <div className="tablewrap"><table><thead><tr><th>Tool</th><th>Version</th><th>Duration</th><th>Execution</th><th>Reason</th></tr></thead><tbody>{(summary.scanner_execution??[]).map((t:Obj,i:number)=><tr key={i}><td>{display(t.tool_name)}</td><td>{display(t.tool_version)}</td><td>{typeof t.duration_ms==='number'?t.duration_ms+' ms':'Not recorded'}</td><td>{display(t.status)}</td><td>{display(t.status_reason)}</td></tr>)}</tbody></table></div><p className="notice">{summary.coverage_notice}</p>
 <h3>Measured benchmark accuracy</h3>{accuracy?.status==='measured'?<><p>Precision {percent(accuracy.report?.precision)} · Recall {percent(accuracy.report?.recall)} · F1 {percent(accuracy.report?.f1)} · False positives {display(accuracy.report?.fp)}</p><p>{display(accuracy.report?.scope)} · {display(accuracy.report?.recorded_at)} · {accuracy.report?.acceptance_passed?'Acceptance passed':'Acceptance failed'}</p><details><summary>Dataset SHA-256 and run evidence</summary><code>{display(accuracy.report?.dataset_sha256)}</code>{(accuracy.report?.runs??[]).map((r:Obj,i:number)=><p key={i}>{r.fixture} · {r.terminal} · {r.wall_seconds} s</p>)}</details></>:<p>Benchmark result not available. No accuracy claim.</p>}</>}
 {mode==='actions'&&rows.map(a=><article className="panel" key={a.id}><h3>{a.technical_details?.some((x:Obj)=>x.confirmed_malicious)?'Confirmed malicious package · ':''}{a.package_name} <small>{a.ecosystem}</small></h3>
 <p><strong>{a.priority_tier}</strong> · {a.findings_count} distinct advisory records · {a.fixed_version?'Reported fix '+a.fixed_version:'No single fixed version'}</p><p>{arabic?(a.priority_reason_ar??a.priority_reason):a.priority_reason}</p><p>{arabic?(a.impact_summary_ar??a.impact_summary):a.impact_summary}</p>
 {a.root_parent_hint?.length>0&&<p>Review direct parent: {a.root_parent_hint.join(', ')}</p>}
 {a.upgrade_blast_radius&&<p>What-if: {a.upgrade_blast_radius.candidate_findings} candidate advisory records · {a.upgrade_blast_radius.change_risk} version change. Estimated, not verified by an upgrade scan.</p>}
 <UpgradeEvidence key={scanId+":"+a.id} token={token} scanId={scanId} action={a}/>
 {a.fix_command&&<><code>{a.fix_command}</code> <button onClick={async()=>{try{await navigator.clipboard.writeText(a.fix_command);C(a.id)}catch{C('error')}}}>{copy===a.id?'Copied':'Copy candidate command'}</button>{copy==='error'&&<p>Clipboard unavailable; select the command manually.</p>}</>}
 <details><summary>Technical advisory evidence</summary>{(a.technical_details??[]).map((v:Obj,i:number)=><div className="task" key={i}><div><strong>{(v.advisory_ids??[]).join(', ')}</strong><p>{v.installed_version} · {v.severity==='unknown'?'Severity unassessed':v.severity} · CVSS {display(v.cvss_score)} · KEV {v.is_cisa_kev===true?'Listed':v.is_cisa_kev===false?'Not listed':'Not assessed'} · EPSS {percent(v.epss_score)} · percentile {percent(v.epss_percentile)}</p><details><summary>How it got here</summary><DependencyChain path={v.dependency_path} evidence={v.path_evidence}/></details><p>{v.relationship} · {v.dev_only===true?'Dev-only evidence':v.dev_only===false?'Production path found':'Runtime scope unassessed'}</p></div></div>)}</details></article>)}
 {mode==='components'&&value&&<div className="tablewrap"><table><thead><tr><th>Component</th><th>Scope</th><th>How it got here</th><th>Advisory records</th></tr></thead><tbody>{rows.map(r=><tr key={r.id}><td>{r.name}@{r.version}</td><td>{r.relationship} · {r.dev_only===true?'Dev only':r.dev_only===false?'Production path found':'Scope unassessed'}</td><td><DependencyChain path={r.dependency_path} evidence={r.path_evidence}/></td><td>{r.findings_count}</td></tr>)}</tbody></table></div>}
 {mode!=='summary'&&value&&<><p>{value.total} records</p>{rows.length===0&&<p>No matching stored evidence. This does not establish safety.</p>}<button disabled={page<=1} onClick={()=>P(x=>x-1)}>Previous</button> <button disabled={page*20>=value.total} onClick={()=>P(x=>x+1)}>Next</button></>}
 </section>
}
