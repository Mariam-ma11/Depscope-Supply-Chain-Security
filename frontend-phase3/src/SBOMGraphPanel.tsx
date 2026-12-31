import {coverageLabel} from './coverage-label.mjs';
import React,{useEffect,useMemo,useState} from 'react';
import {request,idPath,getScan} from './api';
import {terminal} from './contracts.mjs';
import {graphReport,graphIndex,dependencyPath,relationship,correlate,compareGraphs,cyclonedx,spdx,graphExcel} from './sbom-graph.mjs';
import './sbom-graph.css';
export function SBOMGraphPanel({graph,analysis,token,project,scans,completedAt}:{graph:any,analysis:any,token:string,project:string,scans:any[],completedAt?:string}){
 const [q,Q]=useState(''),[only,V]=useState(false),[page,P]=useState(0),[selected,SEL]=useState(''),[chosenRoot,R]=useState(''),[base,B]=useState(''),[comparison,C]=useState<any>(null),[message,M]=useState('');
 const root=chosenRoot||graph?.roots.find((id:string)=>graph.edges.some((e:any)=>e.from===id))||graph?.roots[0]||'';
 const by=useMemo(()=>new Map<string,any>((graph?.nodes??[]).map((n:any)=>[n.id,n])),[graph]);
 const idx=useMemo(()=>graph?graphIndex(graph,root):null,[graph,root]);
 const matches=useMemo(()=>graph?correlate(graph,analysis):new Map(),[graph,analysis]);
 useEffect(()=>{C(null);M('');if(!base||!graph)return;const c=new AbortController();M('Loading comparison…');(async()=>{try{
 const old=await getScan(token,base,project,c.signal);if(!terminal(old.scan.status))throw Error('Previous scan not finished');
 const p='/api/v1/scans/'+idPath(base);const [g,s]=await Promise.all([request(token,p+'/sbom-graph','GET',undefined,c.signal),request(token,p+'/sbom','GET',undefined,c.signal)]);
 const parsed=graphReport(g,base,project,s.documents);if(!parsed)throw Error('Verified graph unavailable for selected scan');
 if(!c.signal.aborted){C(compareGraphs(graph,parsed));M('')}
 }catch(e){if(!c.signal.aborted)M((e as Error).message)}})();return()=>c.abort()},[base,graph,token,project]);
 if(!graph||!idx)return <section className="panel"><h2>Dependency graph</h2><p>No verified graph for this scan. Run a new isolated scan to create one.</p></section>;
 const nodes=graph.nodes.filter((n:any)=>(!only||matches.has(n.id))&&[n.name,n.version,n.purl,...n.licenses].some(v=>v.toLowerCase().includes(q.toLowerCase())));
 const active=by.get(selected||root||nodes[0]?.id);
 const path=active?dependencyPath(idx,active.id):[];
 const outgoing=active?idx.outgoing.get(active.id)??[]:[],incoming=active?idx.incoming.get(active.id)??[]:[];
 function download(kind:string){
  try{
   const body=kind==='xlsx'?graphExcel(graph,analysis,root):JSON.stringify(kind==='cyclonedx'?cyclonedx(graph):kind==='spdx'?spdx(graph,completedAt):graph,null,2);
   const url=URL.createObjectURL(new Blob([body],{type:kind==='xlsx'?'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet':'application/json'}));const a=document.createElement('a');a.href=url;a.download='depscope-'+graph.scan_id+'-sbom-'+kind+(kind==='xlsx'?'.xlsx':'.json');a.click();setTimeout(()=>URL.revokeObjectURL(url),30000)
  }catch(e){M((e as Error).message)}
 }
 return <section className="panel m3-graph"><h2>Dependency graph</h2>
 <p className="notice">{graph.notice}</p><div className="metrics"><div><small>Graph nodes</small><strong>{graph.nodes.length}</strong></div><div><small>Reported edges</small><strong>{graph.edges.length}</strong></div><div><small>Correlated components</small><strong>{analysis?matches.size:'Unknown'}</strong></div></div>
 <p className="muted">Original CycloneDX {graph.source_spec} · SHA256 <code>{graph.source_sha256}</code></p>
 <div className="tools"><button onClick={()=>download('cyclonedx')}>Download CycloneDX JSON</button><button onClick={()=>download('spdx')}>Download SPDX JSON</button><button onClick={()=>download('xlsx')}>Download SBOM Excel</button><button onClick={()=>download('graph')}>Download graph JSON</button></div>
 <p className="muted">Exports are normalized projections, not the original signed document. Reported license labels are not legal conclusions.</p>
 <div className="tools"><label>Relationship root <select aria-label="Relationship root" value={root} onChange={e=>{R(e.target.value);SEL('')}}><option value="">No verified root</option>{[...new Set([...graph.roots,...(chosenRoot?[chosenRoot]:[])])].map(id=><option key={id as string} value={id as string}>{by.get(id as string)?.name??'Unknown root'}</option>)}</select></label></div>
 <div className="m3-graph-body"><div className="m3-list"><div className="tools"><input aria-label="Search graph components" placeholder="Search name, version, license" value={q} onChange={e=>{Q(e.target.value);P(0)}}/><label><input type="checkbox" checked={only} onChange={e=>{V(e.target.checked);P(0)}}/> Matched vulnerabilities only</label></div><p>{nodes.length} matching nodes</p>
 {nodes.slice(page*15,page*15+15).map((n:any)=><button className={'m3-node '+(active?.id===n.id?'m3-selected':'')} key={n.id} onClick={()=>SEL(n.id)}><span><strong>{n.name}</strong> {n.version||'—'}<small>{relationship(idx,n.id)} · {n.licenses.join(', ')||'License unknown'}</small></span><span>{matches.has(n.id)?matches.get(n.id).length+' matched':'—'}</span></button>)}
 <div className="tools"><button onClick={()=>P(page-1)} disabled={page===0}>Previous</button><button onClick={()=>P(page+1)} disabled={(page+1)*15>=nodes.length}>Next</button></div></div>
 <div className="m3-detail">{active?<><h3>{active.name} {active.version}</h3><p className="muted">{active.purl||'Package URL unavailable'}</p><p>License evidence: {active.licenses.join(', ')||'Unavailable'}</p><button onClick={()=>R(active.id)}>Use component as graph root</button>
 <h4>Reported dependency path</h4>{path.length?<div className="m3-path">{path.slice(0,30).map((id:string,i:number)=><React.Fragment key={id}>{i>0&&<span aria-hidden="true">↓</span>}<button onClick={()=>SEL(id)}>{by.get(id)?.name||'Unknown'}</button></React.Fragment>)}{path.length>30&&<p>Path longer than 30 nodes; full graph available in JSON.</p>}</div>:<p>No reported path from selected root.</p>}
 <h4>Direct outgoing links ({outgoing.length})</h4><div className="m3-neighbors">{outgoing.slice(0,30).map((id:string)=><button key={id} onClick={()=>SEL(id)}>{by.get(id)?.name}</button>)}</div><h4>Incoming links ({incoming.length})</h4><div className="m3-neighbors">{incoming.slice(0,30).map((id:string)=><button key={id} onClick={()=>SEL(id)}>{by.get(id)?.name}</button>)}</div><p className="muted">Neighbor display capped at 30 per direction.</p>
 <h4>Dependency vulnerability correlation</h4>{matches.has(active.id)?matches.get(active.id).map((f:any,i:number)=><p key={i}>{f.severity} · {f.advisory}</p>):<p>No verified coordinate match; not evidence of safety.</p>}</>:<p>No component selected.</p>}</div></div>
 <h3>Compare scan inventory</h3><select aria-label="Compare previous SBOM" value={base} onChange={e=>B(e.target.value)}><option value="">Select previous scan</option>{scans.filter(s=>s.id!==graph.scan_id&&terminal(s.status)).map(s=><option key={s.id} value={s.id}>{s.id.slice(0,8)} · {coverageLabel(s.status)}</option>)}</select>
 {message&&<p role="status">{message}</p>}{comparison&&<><p>{comparison.notice}</p><p>{comparison.added.length} added/increased coordinates · {comparison.removed.length} removed/decreased coordinates · Unknown identity rows: {comparison.previous_unknown} → {comparison.current_unknown}</p><div className="m3-compare"><div><h4>Added / increased</h4>{comparison.added.slice(0,100).map((n:any)=><p key={n.purl}>{n.purl} ×{n.count}</p>)}</div><div><h4>Removed / decreased</h4>{comparison.removed.slice(0,100).map((n:any)=><p key={n.purl}>{n.purl} ×{n.count}</p>)}</div></div><p className="muted">First 100 differences in each direction.</p></>}
 </section>
}
