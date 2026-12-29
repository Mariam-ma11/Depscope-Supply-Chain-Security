import {workbookXLSX} from './dependency-report.mjs';
const idRE=/^[a-f0-9]{64}$/;
const uuid=/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;
const txt=(v,n=500)=>typeof v==='string'?v.slice(0,n):'';
export function graphReport(response,scan,project,docs){
 if(response?.scan_id!==scan||response?.project_id!==project)return null;
 const g=response.graph;
 if(g?.schema!=='depscope-sbom-graph-v1'||!idRE.test(g.source_sha256??'')||!docs?.some(d=>d.sha256===g.source_sha256))return null;
 if(!Array.isArray(g.nodes)||!Array.isArray(g.edges)||!Array.isArray(g.roots)||g.nodes.length>30001||g.edges.length>100000)throw Error('Graph limit or format invalid');
 const seen=new Set();
 const nodes=g.nodes.map(n=>{if(!idRE.test(n.id)||seen.has(n.id)||!Array.isArray(n.licenses)||n.licenses.length>32)throw Error('Invalid graph node');seen.add(n.id);return {id:n.id,name:txt(n.name),version:txt(n.version,200),purl:txt(n.purl,1000),type:txt(n.type,40),licenses:n.licenses.map(l=>txt(l,300)),root:n.root===true}});
 const edges=[],links=new Set();
 for(const e of g.edges){const key=e.from+':'+e.to;if(!seen.has(e.from)||!seen.has(e.to)||links.has(key))throw Error('Invalid edge');links.add(key);edges.push({from:e.from,to:e.to})}
 const roots=[...new Set(g.roots)];if(roots.some(id=>!seen.has(id)))throw Error('Invalid roots');
 return {scan_id:scan,project_id:project,source_sha256:g.source_sha256,source_spec:txt(g.source_spec,20),nodes,edges,roots,notice:txt(g.notice,1000)};
}
// Package coordinates from PURL, never from a similar display name.
// Qualifiers/subpaths are intentionally omitted by server; exact base-coordinate
// correlation is a candidate, not a statement about reachability or artifact identity.
const types={npm:'npm',golang:'Go',pypi:'PyPI',maven:'Maven',nuget:'NuGet',gem:'RubyGems',cargo:'crates.io',composer:'Packagist'};
function coord(eco,name,version){
 if(!eco||!name||!version)return '';
 if(eco==='Go')version=version.replace(/^v/,'');
 if(eco==='PyPI')name=name.toLowerCase().replace(/[-_.]+/g,'-');
 if(eco==='NuGet')name=name.toLowerCase();
 return [eco,name,version].join('\0');
}
export function purlCoordinate(purl){
 try{
  const m=/^pkg:([a-z]+)\/([^?#]+)@([^/?#]+)$/.exec(purl);if(!m||!types[m[1]])return '';
  let name=decodeURIComponent(m[2]),version=decodeURIComponent(m[3]);
  if(m[1]==='maven'){const at=name.lastIndexOf('/');if(at<1)return '';name=name.slice(0,at)+':'+name.slice(at+1)}
  return coord(types[m[1]],name,version);
 }catch{return ''}
}
export function correlate(graph,analysis){
 const byCoordinate=new Map(),out=new Map();
 if(analysis?.scan_id!==graph.scan_id)return out;
 for(const r of analysis.rows??[]){const k=coord(r.ecosystem,r.package_name,r.installed_version);if(!k)continue;if(!byCoordinate.has(k))byCoordinate.set(k,[]);byCoordinate.get(k).push({advisory:r.advisory,severity:r.severity,priority:r.priority})}
 for(const n of graph.nodes){const k=purlCoordinate(n.purl);if(k&&byCoordinate.has(k))out.set(n.id,byCoordinate.get(k))}
 return out;
}
export function graphIndex(graph,root){
 const outgoing=new Map(),parents=new Map(),depth=new Map(), incoming=new Map();
 for(const e of graph.edges){if(!outgoing.has(e.from))outgoing.set(e.from,[]);outgoing.get(e.from).push(e.to);if(!incoming.has(e.to))incoming.set(e.to,[]);incoming.get(e.to).push(e.from)}
 if(!graph.nodes.some(n=>n.id===root))return {depth,parents,outgoing,incoming};
 const q=[root];depth.set(root,0);
 for(let i=0;i<q.length;i++)for(const next of outgoing.get(q[i])??[]){if(depth.has(next))continue;depth.set(next,depth.get(q[i])+1);parents.set(next,q[i]);q.push(next)}
 return {depth,parents,outgoing,incoming};
}
export function dependencyPath(index,id){
 if(!index.depth.has(id))return [];
 const result=[id];while(index.parents.has(id)){id=index.parents.get(id);result.push(id)}
 return result.reverse();
}
export function relationship(index,id){const d=index.depth.get(id);return d===0?'root':d===1?'direct':d>1?'transitive':'unknown'}
export function compareGraphs(current,previous){
 if(!current||!previous||current.project_id!==previous.project_id||current.scan_id===previous.scan_id)throw Error('Select another scan of this project');
 const count=g=>{const out=new Map();let unknown=0;for(const n of g.nodes){if(n.root)continue;if(!n.purl||!n.version){unknown++;continue}out.set(n.purl,(out.get(n.purl)??0)+1)}return {out,unknown}};
 const a=count(previous),b=count(current),added=[],removed=[];
 for(const key of new Set([...a.out.keys(),...b.out.keys()])){const d=(b.out.get(key)??0)-(a.out.get(key)??0);if(d>0)added.push({purl:key,count:d});if(d<0)removed.push({purl:key,count:-d})}
 return {added,removed,previous_unknown:a.unknown,current_unknown:b.unknown,notice:'Base PURL occurrence differences only; qualifiers, unknown identities and reachability are not compared.'};
}
const kind=new Set(['application','framework','library','container','platform','operating-system','device','firmware','file','machine-learning-model','data','cryptographic-asset']);
export function cyclonedx(g){
 if(!uuid.test(g.scan_id))throw Error('Invalid scan');
 const component=n=>({type:kind.has(n.type)?n.type:'library','bom-ref':n.id,name:n.name||'Unnamed component',...(n.version?{version:n.version}:{}),...(n.purl?{purl:n.purl}:{}),...(n.licenses.length?{licenses:n.licenses.map(name=>({license:{name}}))}:{})});
 const root=g.nodes.find(n=>n.root&&n.name==='Scanned source'),by=new Map();
 for(const e of g.edges){if(!by.has(e.from))by.set(e.from,[]);by.get(e.from).push(e.to)}
 return {bomFormat:'CycloneDX',specVersion:'1.6',serialNumber:'urn:uuid:'+g.scan_id,version:1,metadata:{...(root?{component:component(root)}:{}),properties:[{name:'depscope:projection',value:'Normalized subset; not original signed SBOM'},{name:'depscope:source-sha256',value:g.source_sha256}]},components:g.nodes.filter(n=>n!==root).map(component),dependencies:[...by].map(([ref,dependsOn])=>({ref,dependsOn}))};
}
export function spdx(g,completedAt){
 if(!uuid.test(g.scan_id))throw Error('Invalid scan');
 const id=n=>'SPDXRef-'+n,stamp=new Date(completedAt??Date.now());
 const date=Number.isFinite(stamp.valueOf())?stamp:new Date();
 return {spdxVersion:'SPDX-2.3',dataLicense:'CC0-1.0',SPDXID:'SPDXRef-DOCUMENT',name:'DEPSCOPE normalized SBOM '+g.scan_id,documentNamespace:'https://depscope.invalid/spdx/'+g.scan_id,creationInfo:{created:date.toISOString().replace(/\.\d{3}Z$/,'Z'),creators:['Tool: DEPSCOPE-Phase5'],comment:'Normalized subset of source SHA-256 '+g.source_sha256+'. Not original SBOM; no license conclusions.'},packages:g.nodes.map(n=>({SPDXID:id(n.id),name:n.name||'Unnamed component',...(n.version?{versionInfo:n.version}:{}),downloadLocation:'NOASSERTION',filesAnalyzed:false,licenseConcluded:'NOASSERTION',licenseDeclared:'NOASSERTION',copyrightText:'NOASSERTION',...(n.purl?{externalRefs:[{referenceCategory:'PACKAGE-MANAGER',referenceType:'purl',referenceLocator:n.purl}]}:{}),...(n.licenses.length?{comment:'Scanner-reported license labels: '+n.licenses.join('; ')}:{})})),relationships:[...g.roots.map(root=>({spdxElementId:'SPDXRef-DOCUMENT',relationshipType:'DESCRIBES',relatedSpdxElement:id(root)})),...g.edges.map(e=>({spdxElementId:id(e.from),relationshipType:'DEPENDS_ON',relatedSpdxElement:id(e.to)}))]};
}
export function graphExcel(g,analysis,root){
 const index=graphIndex(g,root),matches=correlate(g,analysis);
 const info=[['Scan',g.scan_id],['Original document SHA-256',g.source_sha256],['Coverage',g.notice],['Relationship root',root??'Unknown'],['Correlation','Base PURL package coordinate matching; absence is not safety']];
 const rows=[['Component','Version','PURL','Type','Reported licenses','Relationship','Associated advisories'],...g.nodes.map(n=>[n.name,n.version,n.purl,n.type,n.licenses.join('; '),relationship(index,n.id),(matches.get(n.id)??[]).map(m=>m.advisory).join('; ')])];
 return workbookXLSX(info,rows,'SBOM inventory');
}
