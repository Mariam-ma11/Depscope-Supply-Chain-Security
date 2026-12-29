import {exportSummary} from '../src/contracts.mjs';
const id='81ed28a4-bec6-4065-9d56-b890f5d2ce32';
export function sample(){
  const scan={id,project_id:'7b3861aa-e894-4a7e-91ab-d29834d8d333',status:'partial',execution_mode:'mock',completed_at:'2026-12-29T00:00:00Z'};
  const tasks=['dependency','sbom','secret','container'].map(k=>({scan_id:id,scanner_type:k,status:k==='container'?'failed':'completed'}));
  const findings=[
    {scanner_type:'secret',severity:'CRITICAL',title:'PRIVATE_MARKER',package_name:'PRIVATE_MARKER',remediation:'PRIVATE_MARKER'},
    {scanner_type:'dependency',severity:'HIGH',title:'Sample library advisory (simulated)',package_name:'example-lib',installed_version:'1.0',fixed_version:'1.1'},
    {scanner_type:'dependency',severity:'MEDIUM',title:'Simulated outdated component',package_name:'example-utils',installed_version:'0.8'},
    {scanner_type:'sbom',severity:'INFO',title:'Demo inventory notice'}
  ].map((f,i)=>({...f,id:'sample-'+i,scan_id:id}));
  return exportSummary(scan,tasks,findings,[{name:'example-lib',version:'1.0'},{name:'example-utils',version:'0.8'}],[],{scan_id:id,eligible_packages:2,package_review:{unassessed:2}});
}
