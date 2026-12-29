import test from 'node:test';import assert from 'node:assert/strict';import {graphReport,graphIndex,dependencyPath,relationship,correlate,compareGraphs,cyclonedx,spdx,graphExcel} from '../src/sbom-graph.mjs';
const scan='11111111-2222-4333-8444-555555555555',prev='22222222-2222-4333-8444-555555555555',project='project',sha='a'.repeat(64),a='b'.repeat(64),b='c'.repeat(64),c='d'.repeat(64);
const response={scan_id:scan,project_id:project,graph:{schema:'depscope-sbom-graph-v1',source_sha256:sha,source_spec:'1.6',nodes:[{id:a,name:'Scanned source',root:true,type:'application',licenses:[]},{id:b,name:'lodash',version:'4.17.20',purl:'pkg:npm/lodash@4.17.20',type:'library',licenses:['MIT'],secret:'NEVER_EXPORT'},{id:c,name:'requests',version:'2.19.1',purl:'pkg:pypi/requests@2.19.1',type:'library',licenses:[]}],roots:[a],edges:[{from:a,to:b},{from:b,to:c},{from:c,to:b}]}};
const g=graphReport(response,scan,project,[{sha256:sha}]);
test('digest and scope, dangling edge and duplicate node rejection',()=>{
 assert.equal(graphReport(response,prev,project,[{sha256:sha}]),null);assert.equal(graphReport(response,scan,project,[]),null);
 assert.throws(()=>graphReport({...response,graph:{...response.graph,edges:[{from:a,to:'missing'}]}},scan,project,[{sha256:sha}]));
 assert.throws(()=>graphReport({...response,graph:{...response.graph,nodes:[...response.graph.nodes,response.graph.nodes[0]]}},scan,project,[{sha256:sha}]));
 assert.doesNotMatch(JSON.stringify(g),/NEVER_EXPORT/);
});
test('cycle-safe paths and exact coordinate correlation, unknown is not safe',()=>{
 const idx=graphIndex(g,a);assert.equal(relationship(idx,b),'direct');assert.equal(relationship(idx,c),'transitive');assert.deepEqual(dependencyPath(idx,c),[a,b,c]);assert.equal(relationship(graphIndex(g,c),a),'unknown');
 const analysis={scan_id:scan,rows:[{ecosystem:'npm',package_name:'lodash',installed_version:'4.17.20',advisory:'CVE-1'},{ecosystem:'PyPI',package_name:'lodash',installed_version:'4.17.20',advisory:'CVE-2'},{ecosystem:'PyPI',package_name:'requests',installed_version:'2.19.2',advisory:'CVE-3'}]};
 const matches=correlate(g,analysis);assert.equal(matches.size,1);assert.equal(matches.get(b)[0].advisory,'CVE-1');assert.equal(correlate(g,{...analysis,scan_id:prev}).size,0);
});
test('same-project occurrence comparison & normalized exports',()=>{
 const difference=compareGraphs(g,{...g,scan_id:prev,nodes:g.nodes.slice(0,2)});assert.equal(difference.added[0].purl,'pkg:pypi/requests@2.19.1');assert.throws(()=>compareGraphs(g,{...g,scan_id:prev,project_id:'other'}));
 const cdx=cyclonedx(g),sp=spdx(g,'2026-01-01T00:00:00Z');assert.equal(cdx.components.length,2);assert.equal(cdx.dependencies.length,3);assert.equal(sp.packages.length,3);assert.equal(sp.packages[1].licenseDeclared,'NOASSERTION');assert.equal(sp.relationships.length,4);
 assert.equal(new DataView(graphExcel(g,null,a).buffer).getUint32(0,true),0x04034b50);
});
test('large 10000-node cycle traversal',()=>{const nodes=Array.from({length:10000},(_,i)=>({id:String(i)})),edges=nodes.map((n,i)=>({from:n.id,to:String((i+1)%nodes.length)}));assert.equal(graphIndex({nodes,edges},'0').depth.size,10000)});
