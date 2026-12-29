import test from 'node:test';
import assert from 'node:assert/strict';
import {securityPDF} from '../src/report.mjs';
import {exportSummary,safeFinding} from '../src/contracts.mjs';
import {sample} from './sample.mjs';

test('PDF is ASCII, escapes literals and has accurate cross-references',()=>{
  const data=sample();
  data.findings[1].title='Example (test)\\file\nعربي';
  const pdf=securityPDF(data);
  assert.match(pdf,/^%PDF-1\.4/);
  assert.equal(pdf.length,Buffer.byteLength(pdf));
  assert.ok(pdf.includes('Example \\(test\\)\\\\file'));
  const xref=Number(pdf.match(/startxref\n(\d+)/)[1]);
  assert.equal(pdf.slice(xref,xref+4),'xref');
  const lines=pdf.slice(xref).split('\n');
  for(let i=1;i<Number(lines[1].split(' ')[1]);i++){
    const off=Number(lines[i+2].slice(0,10));
    assert.ok(pdf.slice(off).startsWith(i+' 0 obj'));
  }
});
test('secret marker never enters JSON or PDF; preserve installed version',()=>{
  const data=sample();
  assert.ok(!JSON.stringify(data).includes('PRIVATE_MARKER'));
  assert.equal(data.findings[1].version,'1.0');
  assert.equal(safeFinding({category:'credential',title:'PRIVATE_MARKER'}).title,'Redacted secret finding');
  data.findings[0].title='PRIVATE_MARKER';
  assert.ok(!securityPDF(data).includes('PRIVATE_MARKER'));
  assert.match(securityPDF(data),/Rotate affected credential/);
});
test('partial and mock checks are identified, zero is distinct from unknown',()=>{
  const data=sample();
  assert.match(securityPDF(data),/Demonstration or unverified/);
  data.scan.execution_mode='real';
  assert.match(securityPDF(data),/Incomplete coverage/);
  data.risk.scanner_score=0;
  assert.match(securityPDF(data),/\(0\) Tj/);
  data.tasks[3].status='completed';data.scan.status='completed';
  assert.match(securityPDF(data),/All four tasks completed/);
});
test('reject stale data, duplicated scanners and unfinished scans',()=>{
  const data=sample();
  assert.throws(()=>exportSummary(data.scan,[],[],[],[],{scan_id:'other'}));
  assert.throws(()=>exportSummary(data.scan,[{scan_id:'other'}],[],[],[],null));
  data.findings[0].scan_id='other';assert.throws(()=>securityPDF(data));
  data.findings=[];data.tasks.push(data.tasks[0]);assert.throws(()=>securityPDF(data));
  data.tasks=[];data.scan.status='pending';assert.throws(()=>securityPDF(data));
});
test('ranking, page boundaries and finding cap',()=>{
  const d=sample(), lo=d.findings[3], hi=d.findings[0];
  for(const n of [0,1,10,11,60,61,10000]){
    d.findings=Array(n).fill(lo);
    const pdf=securityPDF(d);
    assert.ok(pdf.includes('/Count '+(1+Math.ceil(Math.min(60,n)/10))+' '));
  }
  d.findings.push(hi);
  assert.match(securityPDF(d),/Redacted secret finding/);
  assert.match(securityPDF(d),/60 of 10001/);
});
