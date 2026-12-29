import test from 'node:test';
import assert from 'node:assert/strict';
import {normalizeSBOM,normalizeReviews,canDownload,canDownloadSBOM,pageWindow,withDeadline} from '../src/m8-quality.mjs';
import {sbomInventory} from '../src/sbom-export.mjs';
const id='81ed28a4-bec6-4065-9d56-b890f5d2ce32';
const scan={id,status:'completed'};
const component={id:'c',scan_id:id,name:'fixture',version:'1',purl:'pkg:npm/fixture@1'};
const doc={id:'d',scan_id:id,format:'cyclonedx-json',spec_version:'1.7',sha256:'a'.repeat(64)};
test('M8 SBOM validates scan IDs and rejects duplicate inventory',()=>{
 const normalized=normalizeSBOM({scan_id:id,components:[component],documents:[doc]},id);
 assert.equal(normalized.components[0].scan_id,id);
 assert.equal(normalized.docs[0].scan_id,id);
 for(const data of [
 {scan_id:'other',components:[component],documents:[doc]},
 {scan_id:id,components:[component,component],documents:[doc]},
 {scan_id:id,components:[{...component,scan_id:'other'}],documents:[doc]},
 {scan_id:id,components:[component],documents:[{...doc,scan_id:'other'}]},
 ]) assert.throws(()=>normalizeSBOM(data,id));
});
test('M8 download requires current terminal scan and successful sources',()=>{
 const data={...normalizeSBOM({scan_id:id,components:[component],documents:[doc]},id),errors:[]};
 assert.equal(canDownload(scan,id,data),true);
 assert.equal(canDownloadSBOM(scan,id,data),true);
 assert.equal(canDownload(scan,'other',data),false);
 assert.equal(canDownload({...scan,status:'running'},id,data),false);
 assert.equal(canDownload(scan,id,{...data,errors:['Findings: failed']}),false);
 assert.equal(canDownloadSBOM(scan,id,{...data,errors:['SBOM: failed']}),false);
 assert.equal(canDownloadSBOM(scan,id,{...data,docs:[{...doc,sha256:'bad'}]}),false);
 assert.throws(()=>sbomInventory(scan,[{...component,scan_id:'other'}],[doc]));
 assert.throws(()=>sbomInventory(scan,[component],[{...doc,scan_id:'other'}]));
});
test('M8 review errors are rejected without trusting other scan rows',()=>{
 assert.throws(()=>normalizeReviews([{scan_id:'wrong',score:0}],id));
 assert.throws(()=>normalizeReviews([{scan_id:id,score:101}],id));
 assert.equal(normalizeReviews([{scan_id:id,score:null}],id)[0].score,null);
});
test('M8 pagination clamps after filtering and displays at most 25 rows',()=>{
 const rows=Array.from({length:101},(_,i)=>({name:'row '+i}));
 assert.equal(pageWindow(rows,['name'],'',0).rows.length,25);
 assert.equal(pageWindow(rows,['name'],'',99).rows.length,1);
 const one=pageWindow(rows,['name'],'row 100',99);
 assert.equal(one.count,1);assert.equal(one.p,0);
 assert.equal(pageWindow(rows,['name'],'  missing ',4).count,0);
});
const waitForAbort=signal=>new Promise((resolve,reject)=>{
 if(signal.aborted)reject(Error('aborted'));
 else signal.addEventListener('abort',()=>reject(Error('aborted')),{once:true});
});
test('M8 network deadline cancels slow requests and exposes actionable error',async()=>{
 await assert.rejects(withDeadline(waitForAbort,undefined,15),/timed out/);
 assert.equal(await withDeadline(async()=>42,undefined,50),42);
});
test('M8 external cancellation aborts pending requests',async()=>{
 const c=new AbortController();
 const pending=withDeadline(waitForAbort,c.signal,1000);c.abort();
 await assert.rejects(pending,/aborted/);
});
