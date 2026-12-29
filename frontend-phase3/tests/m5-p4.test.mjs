import test from 'node:test';
import assert from 'node:assert/strict';
import {safeFinding,exportSummary,filterFindings,pageCheck} from '../src/contracts.mjs';
import {securityPDF} from '../src/report.mjs';
import {sample} from './sample.mjs';
test('M5 container inventory, filter and PDF preserve advisory metadata',()=>{
 const d=sample(), row={id:'m5-fixture',scan_id:d.scan.id,scanner_type:'container',severity:'HIGH',title:'Container fixture',package_name:'busybox',installed_version:'1',fixed_version:'2',vulnerability_id:'CVE-2026-99999',evidence:'PRIVATE_CANARY'};
 assert.equal(safeFinding(row).cve,row.vulnerability_id);
 assert.equal(filterFindings([row],{scanner:'container',severity:'high',query:'busybox'}).length,1);
 const summary=exportSummary(d.scan,[],[row],[],[],null); assert.equal(summary.findings[0].fix,'2');
 assert.ok(!JSON.stringify(summary).includes('PRIVATE_CANARY')); const pdf=securityPDF(summary); assert.ok(pdf.includes('CVE-2026-99999')); assert.ok(!pdf.includes('PRIVATE_CANARY'));
});
test('M5 rejects duplicate and cross-scan API rows',()=>{const id=sample().scan.id;const row={id:'x',scan_id:id};assert.throws(()=>pageCheck({scan_id:id,total:2,findings:[row,row]},id,'findings',0,null,new Set()));assert.throws(()=>pageCheck({scan_id:id,total:1,findings:[{...row,scan_id:'other'}]},id,'findings',0,null,new Set()));});
