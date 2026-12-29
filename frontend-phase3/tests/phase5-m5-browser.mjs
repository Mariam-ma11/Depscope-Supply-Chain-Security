import {chromium} from '@playwright/test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
const browser=await chromium.launch({headless:true});
try {
 const page=await browser.newPage({acceptDownloads:true});
 await page.goto('http://127.0.0.1:5178');
 await page.locator('#token').fill(process.env.P5_TEST_TOKEN);
 await page.getByRole('button',{name:'Connect',exact:true}).click();
 await page.getByRole('button',{name:'Add repository',exact:true}).waitFor();
 await page.getByRole('button',{name:'Queue isolated scan',exact:true}).waitFor();
 await page.waitForFunction(()=>document.querySelector('select[aria-label="Scan history"]')?.options.length>1);
 const history=page.getByLabel('Scan history',{exact:true});
 const id=await history.locator('option').nth(1).getAttribute('value');
 await history.selectOption(id);
 await page.getByText('Mode: isolated',{exact:true}).waitFor();
 await page.getByText('Incomplete coverage. Missing results do not indicate safety.',{exact:true}).waitFor();
 await page.getByRole('button',{name:'Reports',exact:true}).click();
 await page.getByRole('heading',{name:'Private scan report'}).waitFor();
 const downloadButton=page.getByRole('button',{name:'Download JSON report'});
 await page.waitForFunction(()=>[...document.querySelectorAll('button')].some(b=>b.textContent==='Download JSON report'&&!b.disabled));
 const [download]=await Promise.all([page.waitForEvent('download'),downloadButton.click()]);
 assert.match(download.suggestedFilename(),/^depscope-.+-summary\.json$/);
 const excel=page.getByRole('button',{name:'Download dependency Excel'});
 await excel.waitFor();
 const [xl]=await Promise.all([page.waitForEvent('download'),excel.click()]);
 assert.match(xl.suggestedFilename(),/dependencies\.xlsx$/);
 await page.getByRole('button',{name:'Download secret JSON',exact:true}).waitFor();
 for(const [name,format] of [['Download secret PDF','pdf'],['Download secret JSON','json'],['Download secret Excel','xlsx']]){
  const [d]=await Promise.all([page.waitForEvent('download'),page.getByRole('button',{name,exact:true}).click()]);
  const b=await fs.readFile(await d.path());
  if(format==='xlsx')assert.equal(b.readUInt32LE(0),0x04034b50);
  else if(format==='pdf')assert.match(b.toString(),/^%PDF-1.4/);
  else{const doc=JSON.parse(b);assert.equal(doc.scan_id,id);assert.ok(doc.snapshots.some(x=>x.scope==='ancestor'&&x.status==='scanned'))}
 }
 console.log('PASS browser secret PDF, JSON, Excel downloads and real history coverage');
 await page.getByRole('button',{name:'Download container JSON',exact:true}).waitFor();
 for(const [name,format] of [['Download container PDF','pdf'],['Download container JSON','json'],['Download container Excel','xlsx']]){
  const [d]=await Promise.all([page.waitForEvent('download'),page.getByRole('button',{name,exact:true}).click()]);
  const b=await fs.readFile(await d.path());if(format==='xlsx')assert.equal(b.readUInt32LE(0),0x04034b50);
  else if(format==='pdf')assert.match(b.toString(),/^%PDF-1.4/);
  else{const doc=JSON.parse(b);assert.equal(doc.scan_id,id);assert.equal(doc.image_status,'scanned');assert.ok(doc.findings.some(f=>f.kind==='package-vulnerability'))}
 }
 await page.getByLabel('Search container findings').fill('no-matching-container-12345');
 await page.getByText(/0 matching container findings/).waitFor();
 console.log('PASS browser container filters and PDF/JSON/Excel export');
 await page.getByRole('button',{name:'Findings',exact:true}).click();
 await page.getByRole('heading',{name:'Dependency remediation'}).waitFor();
 await page.getByLabel('Search dependency remediation').fill('not-a-real-package-12345');
 await page.getByText('0 advisory matches',{exact:true}).waitFor();
 console.log('PASS dependency detail search and Excel download');
 await page.getByRole('button',{name:'SBOM',exact:true}).click();
 await page.getByRole('heading',{name:'Dependency graph',exact:true}).waitFor();
 await page.getByRole('button',{name:'Download CycloneDX JSON'}).waitFor();
 for(const [name,format] of [['Download CycloneDX JSON','cyclonedx'],['Download SPDX JSON','spdx'],['Download SBOM Excel','xlsx']]){
  const [d]=await Promise.all([page.waitForEvent('download'),page.getByRole('button',{name,exact:true}).click()]);
  const b=await fs.readFile(await d.path());
  if(format==='xlsx'){assert.equal(b.readUInt32LE(0),0x04034b50)}
  else{const doc=JSON.parse(b);assert.equal(format==='cyclonedx'?doc.bomFormat:doc.spdxVersion,format==='cyclonedx'?'CycloneDX':'SPDX-2.3');await fs.writeFile(process.env.RUNNER_TEMP+'/depscope-'+format+'.json',b)}
 }
 await page.getByLabel('Search graph components').fill('zzzz-no-such-component');
 await page.getByText('0 matching nodes',{exact:true}).waitFor();
 await page.getByLabel('Search graph components').fill('');
 const compare=page.getByLabel('Compare previous SBOM');
 await compare.locator('option').nth(1).waitFor({state:'attached'});
 await compare.selectOption({index:1});
 await page.getByText(/added\/increased coordinates/).waitFor();
 console.log('PASS real SBOM graph, search, CycloneDX/SPDX/Excel exports and same-project comparison');
 console.log('PASS existing dashboard invited access, real scan history, incomplete coverage, JSON report download');
}finally{await browser.close()}
