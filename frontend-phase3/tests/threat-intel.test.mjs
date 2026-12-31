import test from 'node:test';import assert from 'node:assert/strict';
import {intelReport,intelText,coverageAdvice} from '../src/threat-intel.mjs';
import {prioritize} from '../src/m8-final.mjs';
const id='01234567-1234-1234-1234-0123456789ab';
const value={scan_id:id,status:'available',kev_date:'2026-12-28',epss_date:'2026-12-29',retrieved:'2026-12-30',sha256:'a'.repeat(64),rows:[{cve:'CVE-2021-44228',kev:'listed',epss:.94,percentile:.99},{cve:'CVE-2020-12345',kev:'not-listed',epss:0,percentile:0}]};
test('snapshot exact, redacted and zero distinct from missing',()=>{const x=intelReport(value,id);assert.match(intelText(x.rows[1]),/0.00%/);assert.match(intelText(null),/Not assessed/);assert.throws(()=>intelReport(value,'another'));assert.throws(()=>intelReport({...value,rows:[...value.rows,value.rows[0]]},id));assert.throws(()=>intelReport({...value,rows:[{...value.rows[0],epss:2}]},id))});
test('known exploited CVE first without modifying severity or leaking secret',()=>{const r=prioritize([{id:'1',scan_id:id,scanner_type:'container',severity:'medium',cve:'CVE-2021-44228'},{id:'2',scan_id:id,scanner_type:'dependency',severity:'critical',cve:'CVE-2020-12345'},{id:'3',scan_id:id,scanner_type:'secret',severity:'low',cve:'CVE-2021-44228',title:'RAW_SECRET'}],null,intelReport(value,id));assert.equal(r[0].id,'1');assert.equal(r[0].severity,'medium');assert.equal(r[0].priority,'P0');assert.equal(r[2].kev,'unknown');assert.ok(!JSON.stringify(r).includes('RAW_SECRET'))});
test('image advice reflects actual evidence and never asks to upload a scanned archive',()=>{
 const task=[{scanner_type:'container',status:'partial'}];
 const check=image_status=>coverageAdvice(task,null,{image_status})[0];
 assert.match(check('scanned').cause,/approved image packages/);
 assert.doesNotMatch(check('scanned').action,/approve|upload/i);
 assert.match(check('failed').cause,/failed/);
 assert.match(check('not-provided').cause,/No approved/);
 assert.match(check(undefined).cause,/No verified/);
 assert.doesNotMatch(coverageAdvice([{scanner_type:'secret',status:'partial'}],{history_status:'ancestry-complete',snapshots:[]})[0].cause,/budget reached/);
});
test('partial remains partial and actionable',()=>{const x=coverageAdvice([{scanner_type:'secret',status:'partial'},{scanner_type:'sbom',status:'completed'}],{snapshots:[1,2,3]},null);assert.equal(x.length,1);assert.equal(x[0].status,'partial');assert.match(x[0].cause,/3 snapshots/)});
