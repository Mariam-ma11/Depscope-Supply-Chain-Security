import assert from 'node:assert/strict';
import {chromium} from 'playwright';
import {createHash,randomUUID} from 'node:crypto';
import fs from 'node:fs/promises';
const base='http://127.0.0.1:5178',api='http://127.0.0.1:8090/api/v1',token=process.env.P5_ZIP_TOKEN,other=process.env.P5_ZIP_OTHER_TOKEN;
assert.ok(token&&other);
const file=process.env.P5_ZIP_FILE,raw=await fs.readFile(file),sha=createHash('sha256').update(raw).digest('hex');
const browser=await chromium.launch({headless:true});
try{
 const page=await browser.newPage({acceptDownloads:true});
 await page.goto(base);await page.locator('#token').fill(token);await page.getByRole('button',{name:'Connect',exact:true}).click();
 await page.getByRole('button',{name:'Add Repository',exact:true}).click();
 const upload=page.getByRole('button',{name:'Upload and scan ZIP',exact:true});
 await upload.waitFor();assert.equal(await upload.isDisabled(),true);
 await page.getByLabel('Upload project ZIP').setInputFiles(file);
 await page.getByText('I have permission to inspect this uploaded project.',{exact:true}).click();
 const [res]=await Promise.all([page.waitForResponse(r=>r.url().includes('/phase5/zip-scans?')&&r.request().method()==='POST'),upload.click()]);
 assert.equal(res.status(),202);const req=new URL(res.url()).searchParams.get('request_id');
 async function call(path,who=token,options={}){return fetch(api+path,{...options,headers:{Authorization:'Bearer '+who,...options.headers}})}
 // Read the idempotent API response directly: Chromium may evict inspector
 // buffers for UI fetches when the dashboard immediately starts polling.
 const replay=await call('/phase5/zip-scans?authorized=yes&request_id='+req,token,{method:'POST',headers:{'Content-Type':'application/zip'},body:raw});
 assert.equal(replay.status,202);const d=await replay.json(),id=d.scan.id;
 assert.equal(d.reused,true);assert.equal(d.job.archive_sha256,sha);assert.equal(d.job.source_kind,'zip');assert.ok(!d.scan.commit_sha);
 assert.equal((await call('/scans/'+id+'/job',other)).status,404);
 assert.equal((await call('/phase5/zip-scans?authorized=yes&request_id='+randomUUID(),other,{method:'POST',headers:{'Content-Type':'application/zip'},body:Buffer.from('bad archive')})).status,400);
 await page.getByText('Uploaded archive SHA-256 verified',{exact:true}).waitFor({timeout:240000});
 let state,done=false;
 for(let i=0;i<180;i++){state=(await (await call('/scans/'+id+'/job')).json()).job;if(['completed','partial','failed','cancelled'].includes(state.status)){done=true;break}await new Promise(r=>setTimeout(r,2000))}
 assert.ok(done);assert.equal(state.status,'partial');assert.equal(state.archive_verified,true);
 const tasks=(await (await call('/scans/'+id+'/tasks')).json()).tasks;assert.equal(tasks.length,4);assert.equal(tasks.find(t=>t.scanner_type==='sbom').status,'completed');assert.equal(tasks.find(t=>t.scanner_type==='secret').status,'partial');
 assert.ok(tasks.every(t=>['completed','partial'].includes(t.status)),JSON.stringify(tasks.map(t=>[t.scanner_type,t.status])));
 assert.equal((await call('/scans/'+id+'/retry',token,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({authorized:true,request_id:randomUUID()})})).status,409);
 await page.getByRole('button',{name:'Reports',exact:true}).click();
 const btn=page.getByRole('button',{name:'Download JSON report',exact:true});await btn.waitFor({timeout:60000});
 await page.waitForFunction(()=>Array.from(document.querySelectorAll('button')).some(b=>b.textContent==='Download JSON report'&&!b.disabled),{},{timeout:60000});
 const [download]=await Promise.all([page.waitForEvent('download'),btn.click()]);const report=JSON.parse(await fs.readFile(await download.path()));assert.equal(report.scan.archive_sha256,sha);assert.equal(report.scan.archive_verified,true);
 console.log('PASS actual ZIP upload in existing dashboard, four isolated tasks, snapshot coverage, digest, replay, owner isolation, report');
}finally{await browser.close()}

