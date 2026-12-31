import React,{useState} from 'react';
import {request,idPath,type Obj} from './api';
export function DependencyChain({path,evidence}:{path?:string[];evidence?:string}){
 const [selected,select]=useState(0);
 if(!Array.isArray(path)||!path.length)return <p>No verified root dependency path</p>;
 const nodes=path.slice(0,64),index=Math.min(selected,nodes.length-1);
 return <div aria-label="Dependency chain visualization">
 <div style={{display:'flex',flexWrap:'wrap',alignItems:'center',gap:6}}>{nodes.map((node,i)=><React.Fragment key={i}>{i>0&&<span aria-hidden="true">→</span>}<button type="button" aria-pressed={index===i} onClick={()=>select(i)} style={{overflowWrap:'anywhere',maxWidth:'100%',borderColor:index===i?'#67d7df':undefined}}>{node}</button></React.Fragment>)}</div>
 <p aria-live="polite"><strong>{nodes[index]}</strong> · {index===0?'Root evidence':index===1?'First dependency hop':index===nodes.length-1?'Selected component':'Intermediate dependency'} · {index+1}/{nodes.length}</p>
 {evidence&&<small>{evidence}</small>}</div>
}
export function UpgradeEvidence({token,scanId,action}:{token:string;scanId:string;action:Obj}){
 const [candidate,change]=useState(''),[result,R]=useState<Obj|null>(null),[state,S]=useState(''),[busy,B]=useState(false);
 if(!action.fixed_version||action.ecosystem==='container-image')return null;
 async function verify(){B(true);R(null);S('');try{
 const d=await request(token,'/api/v1/scans/'+idPath(scanId)+'/actions/'+encodeURIComponent(action.id)+'/verify?candidate_scan_id='+idPath(candidate.trim()));
 if(d.scan_id!==scanId||d.action_id!==action.id||d.candidate_scan_id!==candidate.trim())throw Error('Mismatch');
 R(d.observation);S('');
 }catch{S('Candidate evidence unavailable. Use a finished isolated scan with stored evidence you own, of the same repository or an upgraded ZIP.')}finally{B(false)}}
 return <details><summary>Compare with a real upgrade scan</summary><p>Prepare and review the upgraded lockfile on trusted infrastructure, then upload the updated ZIP or scan the updated repository. No package code is executed by DEPSCOPE.</p>
 <label>Candidate scan UUID <input value={candidate} disabled={busy} onChange={e=>{change(e.target.value);R(null);S('')}}/></label> <button type="button" disabled={busy||!candidate.trim()} onClick={verify}>{busy?'Checking…':'Compare scans'}</button>
 {state&&<p role="status">{state}</p>}{result&&<div role="status"><p><strong>{result.status==='not_reported_on_candidate'?'Advisories not reported on checked target':result.status==='advisory_still_reported'?'Advisory still reported':'Unassessed'}</strong></p><p>{result.not_reported} not reported · {result.remaining} still reported · {result.unassessed} unassessed · {result.candidate_package_findings} candidate package findings</p><p>{result.reason}</p><small>Compare only related source revisions; different advisory snapshots or source content may affect results.</small></div>}</details>
}
