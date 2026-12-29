import test from 'node:test';
import assert from 'node:assert/strict';
import {sourceChoice,gateReport,queueReport,prioritize,compareSecurity,securityExcel,securitySARIF} from '../src/m8-final.mjs';
const project='aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',id='11111111-2222-3333-4444-555555555555',prior='21111111-2222-3333-4444-555555555555',sha='a'.repeat(40);
const scan={id,project_id:project,status:'partial',execution_mode:'isolated',created_at:'2026-12-30T00:00:00Z',commit_sha:sha};
const dep={id:'1',scan_id:id,scanner_type:'dependency',severity:'HIGH',title:'Dependency',resource:'lib',version:'1',cve:'CVE-2026-1234',fix:'2'};
const secret={id:'2',scan_id:id,scanner_type:'secret',severity:'HIGH',title:'RAW_SECRET_FIXTURE_DO_NOT_EXPORT',resource:'RAW_SECRET_FIXTURE_DO_NOT_EXPORT',file_path:'RAW_SECRET_FIXTURE_DO_NOT_EXPORT',evidence_redacted:'RAW_SECRET_FIXTURE_DO_NOT_EXPORT'};
const tasks=['dependency','secret','sbom','container'].map(scanner_type=>({scanner_type,scan_id:id,status:'partial'}));
const snap={scan,tasks,findings:[dep,secret],components:[{name:'=HYPERLINK("https://example.invalid")',version:'1',purl:'pkg:npm/lib@1',ecosystem:'npm'}],package_reviews:[],notice:'Partial'};
test('source selector validates branch or immutable SHA; rejects path tricks',()=>{
 assert.deepEqual(sourceChoice('default',''),{});assert.deepEqual(sourceChoice('branch','feature/one'),{branch:'feature/one'});assert.deepEqual(sourceChoice('commit',sha.toUpperCase()),{commit:sha});for(const [m,v] of [['branch','../../x'],['branch','foo//bar'],['branch','foo.lock'],['commit','abc'],['commit','0'.repeat(40)]])assert.throws(()=>sourceChoice(m,v));
});
test('gate is server attributed and cannot pass inconsistent coverage',()=>{
 const g={scan_id:id,commit:sha,policy:'m7-strict-v1',decision:'blocked',reason:'policy_findings',critical:1,high:2,unknown:0,known_malicious:0,completed_tasks:1};
 assert.equal(gateReport(g,id,sha).decision,'blocked');assert.throws(()=>gateReport({...g,decision:'passed'},id,sha));assert.throws(()=>gateReport(g,prior,sha));
 assert.equal(queueReport({scope:'owner',queue:{queued:0,running:0,expired_leases:0,failed_24h:0,partial_24h:0,oldest_queued_seconds:0}}).queued,0);assert.throws(()=>queueReport({scope:'global'}));
});
test('Fix First sorts, explains and redacts; unknown is not a low score',()=>{
 const r=prioritize([{...dep,id:'3',severity:'unknown'},dep,secret]);
 assert.equal(r[0].priority,'P1');assert.equal(r.at(-1).priority,'Review unknown');assert.match(r[0].threat_intelligence,/Not assessed/);assert.ok(!JSON.stringify(r).includes('RAW_SECRET_FIXTURE'));
 assert.match(r.find(f=>f.id==='2').action,/rotate/);
});
test('comparison rejects unrelated, duplicate and future results; no false fixed claim',()=>{
 const previous={scan:{...scan,id:prior,created_at:'2026-12-29T00:00:00Z'},tasks:tasks.map(t=>({...t,scan_id:prior})),findings:[{...dep,scan_id:prior,version:'0'}]};
 const current={scan,tasks,findings:[dep,secret]};
 const r=compareSecurity(project,current,previous);assert.equal(r.added.length,1);assert.equal(r.missing.length,1);assert.equal(r.unmatched_current,1);assert.match(r.notice,/Not proof/);
 assert.throws(()=>compareSecurity(project,current,{...previous,scan:{...previous.scan,project_id:prior}}));assert.throws(()=>compareSecurity(project,{...current,findings:[dep,dep]},previous));assert.throws(()=>compareSecurity(project,current,{...previous,scan:{...previous.scan,created_at:'2027-01-01'}}));
});
test('SARIF and Excel preserve redaction, scope and formula cells as text',()=>{
 const sarif=securitySARIF(snap);assert.equal(sarif.version,'2.1.0');assert.equal(sarif.runs[0].results.length,2);assert.ok(!JSON.stringify(sarif).includes('RAW_SECRET_FIXTURE'));assert.equal(sarif.runs[0].results[0].locations,undefined);
 const data=Buffer.from(securityExcel(snap));assert.equal(data.readUInt32LE(0),0x04034b50);const flat=data.toString();assert.match(flat,/Fix First/);assert.match(flat,/t="inlineStr"/);assert.match(flat,/=HYPERLINK/);assert.ok(!flat.includes('RAW_SECRET_FIXTURE'));assert.throws(()=>securityExcel({...snap,findings:[{...dep,scan_id:prior}]}));
});
