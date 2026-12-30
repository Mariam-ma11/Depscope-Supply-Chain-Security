import {chromium} from 'playwright';
import assert from 'node:assert/strict';
const api='http://127.0.0.1:8090/api/v1',base='http://127.0.0.1:5178',token=process.env.P5_ZIP_TOKEN,other=process.env.P5_ZIP_OTHER_TOKEN;
assert.ok(token&&other);
async function req(path,who=token,options={}){return fetch(api+path,{...options,headers:{Authorization:'Bearer '+who,...options.headers}})}
const p=(await (await req('/projects')).json()).projects.find(v=>v.repository_url.startsWith('zip://'));assert.ok(p);
const scan=(await (await req('/projects/'+p.id+'/scans')).json()).scans.find(v=>v.status==='partial');assert.ok(scan);
const path='/scans/'+scan.id+'/monitor';
assert.equal((await req(path,other)).status,404);
assert.equal((await req(path,token,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({enabled:true,consent:false})})).status,400);
const browser=await chromium.launch({headless:true});
try{
 const page=await browser.newPage();
 await page.goto(base);await page.locator('#token').fill(token);await page.getByRole('button',{name:'Connect',exact:true}).click();
 await page.getByRole('button',{name:'Scan Details',exact:true}).click();
 await page.getByLabel('Project',{exact:true}).selectOption(p.id);
 await page.getByLabel('Scan ID',{exact:true}).fill(scan.id);await page.getByRole('button',{name:'Open scan'}).click();
 await page.getByRole('button',{name:'Monitoring',exact:true}).click();
 const enable=page.getByRole('button',{name:'Enable monitoring',exact:true});await enable.waitFor();
 assert.ok(await enable.isDisabled());
 await page.getByText('I authorize sending package identifiers and versions from this snapshot to the public OSV service.',{exact:true}).click();
 await enable.click();
 const disable=page.getByRole('button',{name:'Disable monitoring',exact:true});await disable.waitFor({timeout:30000});
 let v;for(let i=0;i<105;i++){v=await (await req(path)).json();if(v.last_success)break;await new Promise(r=>setTimeout(r,2000))}
 assert.ok(v.last_success,JSON.stringify({state:v.state,checked:v.checked,skipped:v.skipped}));
 assert.ok(v.matches.some(m=>m.purl.includes('lodash')&&m.advisory), 'known package not matched');
 assert.equal(v.alerts.length,0);
 // Read-only status retained original source scan.
 const stored=(await (await req('/scans/'+scan.id)).json()).scan;assert.equal(stored.status,scan.status);
 await page.getByRole('heading',{name:'Current matches'}).waitFor({timeout:40000});
 await disable.click();
 for(let i=0;i<100;i++){v=await (await req(path)).json();if(!v.enabled)break;await new Promise(r=>setTimeout(r,200))}
 assert.equal(v.enabled,false);assert.equal(v.state,'disabled');assert.ok(v.matches.length>0);
 console.log('PASS live monitoring opt-in, real OSV matches, dashboard, owner isolation, opt-out, immutable historical scan');
}finally{await browser.close()}

