import test from 'node:test';
import assert from 'node:assert/strict';
import {safeReview,exportSummary,pageCheck} from '../src/contracts.mjs';
const id='81ed28a4-bec6-4065-9d56-b890f5d2ce32';
const row={scan_id:id,assessment_id:'a',package_name:'fixture',package_version:'1',score:null,risk_band:'UNASSESSED',priority_rank:1,payload_json:'PRIVATE_MARKER'};
test('M6 unknown stays null and raw payload excluded',()=>{const r=safeReview(row);assert.equal(r.score,null);assert.equal(r.rank,1);assert.equal(r.scan_id,id);assert.ok(!JSON.stringify(r).includes('PRIVATE_MARKER'));});
test('M6 rejects malformed numeric scores',()=>{for(const score of [-1,101,NaN,1.5,'0'])assert.throws(()=>safeReview({...row,score}));});
test('M6 export preserves unknown and provisional status and rejects cross scan',()=>{const scan={id,status:'completed'};const r=safeReview({...row,provisional:true});const x=exportSummary(scan,[],[],[],[r],null);assert.equal(x.package_reviews[0].score,null);assert.equal(x.package_reviews[0].provisional,true);assert.throws(()=>exportSummary(scan,[],[],[],[{...r,scan_id:'other'}],null));});
test('M6 page rejects duplicate and cross-scan rows',()=>{assert.throws(()=>pageCheck({scan_id:id,total:2,risks:[row,row]},id,'risks',0,null,new Set()));assert.throws(()=>pageCheck({scan_id:id,total:1,risks:[{...row,scan_id:'other'}]},id,'risks',0,null,new Set()));});
