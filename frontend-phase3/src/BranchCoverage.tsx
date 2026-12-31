import React,{useEffect,useState} from 'react';
import {request,type Obj} from './api';
import {UUID} from './contracts.mjs';
import {sourceChoice} from './m8-final.mjs';
import {coverageLabel} from './coverage-label.mjs';

type Props={project:string;token:string;primary?:string;refresh:string;disabled:boolean;
 open:(id:string)=>void;select:(branch:string)=>void};

export default function BranchCoverage({project,token,primary,refresh,disabled,open,select}:Props){
 const [expanded,setExpanded]=useState(false);
 const [names,setNames]=useState('');
 const [report,setReport]=useState<Obj|null>(null);
 const [error,setError]=useState(false);
 const [reload,setReload]=useState(0);
 useEffect(()=>{
  if(!expanded)return;
  const ctrl=new AbortController();
  setReport(null);setError(false);
  request(token,'/api/v1/projects/'+encodeURIComponent(project)+'/branch-coverage','GET',undefined,ctrl.signal)
   .then(r=>{
    if(r.project_id!==project||!Array.isArray(r.branches)||r.branches.length>200||
     r.branches.some((b:Obj)=>!UUID.test(b.scan_id)||!b.branch||typeof b.branch!=='string'||
     typeof b.status!=='string'||(b.resolved_commit&&!/^[0-9a-f]{40}$/.test(b.resolved_commit))))throw Error();
    if(!ctrl.signal.aborted)setReport(r);
   }).catch(()=>{if(!ctrl.signal.aborted)setError(true)});
  return ()=>ctrl.abort();
 },[expanded,project,token,refresh,reload]);
 const index=new Map<string,Obj>();
 for(const row of report?.branches??[])index.set(row.branch,row);
 const wanted=new Set<string>(primary?[primary]:[]);
 let invalid=false;
 for(const raw of names.split(/[,\n]/).map(n=>n.trim()).filter(Boolean)){
  try{sourceChoice('branch',raw);wanted.add(raw)}catch{invalid=true}
 }
 const branches=new Set([...wanted,...index.keys()]);
 return <details onToggle={e=>setExpanded(e.currentTarget.open)}>
  <summary>Branch coverage</summary>
  <p>Latest branch scans in this project, including unmerged work. Each result belongs to one commit. Branch tips may have changed. Pinned commits and ZIP uploads are separate.</p>
  <label>Additional branch names<input aria-label="Additional branch names" value={names} maxLength={2000}
   placeholder="release, feature/login" onChange={e=>setNames(e.target.value)}/></label>
  <p>Enter authorized branches separated by commas. Select a branch, confirm permission and queue its scan below. This does not merge code.</p>
  {invalid&&<p role="alert">Invalid branch names were excluded. Check their spelling.</p>}
  <button type="button" onClick={()=>setReload(v=>v+1)}>Reload branch history</button>
  {error?<p role="alert">Branch history unavailable. Retry or use Scan history.</p>:!report?<p>Loading branch history…</p>:<>
   {report.truncated&&<p>Only the latest 200 distinct branches are shown.</p>}
   <div className="tablewrap"><table><thead><tr><th>Branch</th><th>Commit</th><th>Last attempt</th><th>Actions</th></tr></thead>
    <tbody>{[...branches].map(name=>{
     const b=index.get(name);
     return <tr key={name}><td>{name}</td><td title={b?.resolved_commit}>{b?.resolved_commit?.slice(0,12)??'Unverified'}</td>
      <td>{b?coverageLabel(b.status):report.truncated?'Outside displayed history':'No saved scan'} {b?.created_at}</td>
      <td><button type="button" disabled={disabled} aria-label={'Select '+name} onClick={()=>select(name)}>Select branch</button>
       {b&&<button type="button" disabled={disabled} onClick={()=>open(b.scan_id)}>View attempt</button>}</td></tr>
    })}</tbody></table></div>
  </>}
 </details>
}
