import test from 'node:test';import assert from 'node:assert/strict';import {secretReport,secretExcel,secretPDF} from '../src/secret-report.mjs';
const scan='11111111-2222-3333-4444-555555555555',project='22222222-2222-3333-4444-555555555555',commit='a'.repeat(40);
const fixture=()=>({scan_id:scan,project_id:project,analysis:{schema:'m4.5-v1',history_status:'bounded',snapshots:[{commit,scope:'current',status:'scanned',count:1}],findings:[{id:'b'.repeat(64),commit,scope:'current',kind:'aws-credential',file_alias:'File 1',file_type:'environment',severity:'HIGH',line:3,raw_secret:'NEVER_RETURN'}]}});
test('fixed safe M4 shape and exports',()=>{const r=secretReport(fixture(),scan,project);assert.match(r.findings[0].action,/rotate/);assert.doesNotMatch(JSON.stringify(r),/NEVER_RETURN/);assert.equal(new Uint8Array(secretExcel(r))[0],80);assert.match(secretPDF(r),/^%PDF-1.4/);assert.doesNotMatch(secretPDF(r),/NEVER_RETURN/)});
test('reject cross-scan and attacker-controlled aliases/categories',()=>{const r=fixture();assert.throws(()=>secretReport(r,project,project));r.analysis.findings[0].file_alias='NEVER_RETURN';assert.throws(()=>secretReport(r,scan,project));r.analysis.findings[0].file_alias='File 1';r.analysis.findings[0].kind='constructor';assert.throws(()=>secretReport(r,scan,project))});

test('merge ancestry is bounded and redaction survives the expanded snapshot list',()=>{
 const x=fixture();x.analysis.history_status='ancestry-bounded';
 for(let i=1;i<=32;i++)x.analysis.snapshots.push({commit:i.toString(16).padStart(40,'0'),scope:'ancestor',status:'scanned',count:0});
 const report=secretReport(x,scan,project);
 assert.equal(report.snapshots.length,33);
 assert.ok(!JSON.stringify(report).includes('NEVER_RETURN'));
 x.analysis.snapshots.push({commit:'e'.repeat(40),scope:'ancestor',status:'scanned',count:0});
 assert.throws(()=>secretReport(x,scan,project));
});
