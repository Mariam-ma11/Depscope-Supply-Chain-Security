import assert from 'node:assert/strict';
import {performance} from 'node:perf_hooks';
const api='http://127.0.0.1:8090/api/v1';
const owner=process.env.P5_ZIP_TOKEN,other=process.env.P5_ZIP_OTHER_TOKEN;
async function get(path,who){const t=performance.now();const r=await fetch(api+path,{headers:{Authorization:'Bearer '+who},signal:AbortSignal.timeout(10000)});const ms=performance.now()-t;return {r,ms}}
const projects=await (await get('/projects',owner)).r.json();
const project=projects.projects.find(p=>p.repository_url.startsWith('zip://'));
assert.ok(project);const list=await (await get('/projects/'+project.id+'/scans',owner)).r.json();const id=list.scans[0].id;
const samples=[];let remaining=80;
async function worker(i){while(remaining>0){const n=remaining--;const who=n%2?owner:other,path=n%4===0?'/job':n%4===1?'/monitor':n%4===2?'/tasks':'/sbom';const {r,ms}=await get('/scans/'+id+path,who);assert.equal(r.status,who===owner?200:404);await r.arrayBuffer();samples.push(ms)}}
await Promise.all(Array.from({length:8},(_,i)=>worker(i)));
samples.sort((a,b)=>a-b);console.log(JSON.stringify({requests:samples.length,concurrency:8,owner_isolation:'pass',p50_ms:Math.round(samples[39]),p95_ms:Math.round(samples[75]),max_ms:Math.round(samples.at(-1))}));
assert.equal(samples.length,80);
