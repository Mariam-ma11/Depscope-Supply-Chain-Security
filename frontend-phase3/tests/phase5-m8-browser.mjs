import {chromium} from '@playwright/test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
const browser=await chromium.launch({headless:true});
const base='http://127.0.0.1:5178';
try{
 const page=await browser.newPage({acceptDownloads:true,viewport:{width:390,height:844}});
 async function login(token){await page.goto(base);await page.locator('#token').fill(token);await page.getByRole('button',{name:'Connect',exact:true}).click();await page.getByRole('button',{name:'Risk Dashboard',exact:true}).waitFor()}
 await login(process.env.P5_TEST_TOKEN);
 assert.match(await page.locator('meta[name="robots"]').getAttribute('content'),/noindex/);
 assert.match(await (await page.request.get(base+'/robots.txt')).text(),/Disallow: \//);
 assert.equal(await page.evaluate(()=>localStorage.length+sessionStorage.length),0);
 await page.getByRole('button',{name:'Operations',exact:true}).click();
 await page.getByRole('heading',{name:'My scan queue'}).waitFor();
 await page.getByText('Oldest queued:',{exact:false}).waitFor();
 await page.getByRole('button',{name:'Scan Details',exact:true}).click();
 const history=page.getByLabel('Scan history',{exact:true});
 await page.waitForFunction(()=>document.querySelector('select[aria-label="Scan history"]')?.options.length>=3);
 const id=await history.locator('option').nth(1).getAttribute('value');
 await history.selectOption(id);
 await page.getByRole('heading',{name:'GitHub security gate'}).waitFor();
 await page.getByText('BLOCKED',{exact:true}).waitFor();
 if(process.env.DEPSCOPE_INTEL_PATH)await page.getByRole('heading',{name:'Coverage limitations and next steps'}).waitFor();
 await page.getByRole('button',{name:'Vulnerabilities',exact:true}).click();
 await page.getByRole('heading',{name:'Fix First',exact:true}).waitFor();
 if(process.env.DEPSCOPE_INTEL_PATH)await page.getByText('CISA KEV:',{exact:false}).waitFor();
 await page.getByLabel('Search Fix First').fill('zzzzz-not-found-12345');
 await page.getByText('0 findings to review',{exact:true}).waitFor();
 await page.getByLabel('Search Fix First').fill('');
 await page.getByRole('button',{name:'Reports',exact:true}).click();
 await page.waitForFunction(()=>[...document.querySelectorAll('button')].some(b=>b.textContent==='Download Excel report'&&!b.disabled));
 for(const [name,ext] of [['Download PDF report','pdf'],['Download JSON report','json'],['Download Excel report','xlsx'],['Download SARIF report','sarif']]){
  const [d]=await Promise.all([page.waitForEvent('download'),page.getByRole('button',{name,exact:true}).click()]);
  const b=await fs.readFile(await d.path());
  assert.ok(!b.includes(Buffer.from(process.env.P5_TEST_TOKEN)));
  if(ext==='pdf')assert.match(b.toString(),/^%PDF-1.4/);
  if(ext==='json'){const s=JSON.parse(b);assert.equal(s.scan.id,id);assert.equal(s.security_gate.decision,'blocked');assert.ok(s.remediation.length>0);if(process.env.DEPSCOPE_INTEL_PATH){assert.equal(s.threat_intelligence.status,'available');assert.ok(s.threat_intelligence.rows.length>0);assert.ok(s.coverage_advice.length>0)}}
  if(ext==='xlsx'||ext==='sarif')await fs.writeFile(process.env.RUNNER_TEMP+'/depscope-m8.'+ext,b);
 }
 const compare=page.getByLabel('Compare earlier security scan');
 await compare.locator('option').nth(1).waitFor({state:'attached'});
 await compare.selectOption({index:1});
 await page.getByText('Observed differences only.',{exact:false}).waitFor();
 const [d]=await Promise.all([page.waitForEvent('download'),page.getByRole('button',{name:'Download comparison JSON'}).click()]);
 const comparison=JSON.parse(await fs.readFile(await d.path()));assert.equal(comparison.current,id);assert.notEqual(comparison.previous,id);assert.match(comparison.notice,/Not proof/);
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),true);
 // Exercise real commit selector from mobile browser, not a mocked endpoint.
 await page.getByRole('button',{name:'Scan Details',exact:true}).click();
 await page.getByLabel('Scan source',{exact:true}).selectOption('commit');
 await page.getByLabel('Commit SHA',{exact:true}).fill(process.env.GITHUB_SHA);
 await page.getByText('I have permission to inspect this repository.',{exact:false}).click();
 const [response]=await Promise.all([page.waitForResponse(r=>r.url().endsWith('/isolated-scans')&&r.request().method()==='POST'),page.getByRole('button',{name:'Queue isolated scan',exact:true}).click()]);
 assert.equal(response.status(),202);const created=await response.json();assert.equal(created.job.requested_commit,process.env.GITHUB_SHA);
 await page.getByText(created.scan.id,{exact:true}).waitFor();
 await page.waitForFunction(()=>['completed','Coverage gaps','failed'].includes(document.querySelector('.scanline .sev')?.textContent?.trim()),null,{timeout:480000});
 await page.getByText('BLOCKED',{exact:true}).waitFor({timeout:30000});
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),true);
 await page.getByRole('button',{name:'Settings',exact:true}).click();
 await page.getByRole('button',{name:'Disconnect',exact:true}).click();
 await page.locator('#token').waitFor();
 await login(process.env.P5_TEST_TOKEN);
 // Non-destructive disconnect preserved invitation. Revocation explicitly tested on other owner.
 const other=await browser.newPage();
 await other.goto(base);await other.locator('#token').fill(process.env.P5_OTHER_TOKEN);await other.getByRole('button',{name:'Connect',exact:true}).click();await other.getByRole('button',{name:'Risk Dashboard',exact:true}).waitFor();
 const cross=await other.request.get(base+'/api/v1/scans/'+id,{headers:{Authorization:'Bearer '+process.env.P5_OTHER_TOKEN}});assert.equal(cross.status(),404);
 other.once('dialog',dialog=>dialog.accept());
 await other.getByRole('button',{name:'Settings',exact:true}).click();
 await other.getByRole('button',{name:'Revoke access token',exact:true}).click();await other.locator('#token').waitFor();
 const revoked=await other.request.get(base+'/api/v1/phase5/me',{headers:{Authorization:'Bearer '+process.env.P5_OTHER_TOKEN}});assert.equal(revoked.status(),401);
 console.log('PASS real mobile invited session, owner isolation and revocation, pinned scan, gate, operations, Fix First, PDF/JSON/XLSX/SARIF and comparison');
}finally{await browser.close()}

