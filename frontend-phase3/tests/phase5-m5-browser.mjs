import {chromium} from '@playwright/test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
const browser=await chromium.launch({headless:true});
try {
 const page=await browser.newPage({acceptDownloads:true});
 await page.goto('http://127.0.0.1:5178');
 await page.locator('#token').fill(process.env.P5_TEST_TOKEN);
 await page.getByRole('button',{name:'Connect',exact:true}).click();
 await page.getByRole('button',{name:'Risk Dashboard',exact:true}).waitFor();
 await page.getByRole('button',{name:'Scan Details',exact:true}).click();
 await page.getByRole('button',{name:'Queue isolated scan',exact:true}).waitFor();
 await page.waitForFunction(()=>document.querySelector('select[aria-label="Scan history"]')?.options.length>1);
 const history=page.getByLabel('Scan history',{exact:true});
 const id=await history.locator('option').nth(1).getAttribute('value');
 await history.selectOption(id);
 await page.getByText('Mode: isolated',{exact:true}).waitFor();
 await page.getByText('Incomplete coverage. Missing results do not indicate safety.',{exact:true}).waitFor();
 await page.getByRole('button',{name:'Reports',exact:true}).click();
 await page.getByRole('heading',{name:'Private scan report'}).waitFor();
 await page.getByRole('button',{name:'Container Findings',exact:true}).click();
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
 await page.getByRole('button',{name:'Container Findings',exact:true}).click();
 await page.getByRole('heading',{name:'Container security review',exact:true}).waitFor();
 await page.getByLabel('Container scope').selectOption('image');
 await page.getByText(/matching container findings/).waitFor();
 console.log('PASS container review on its dedicated tab');
}finally{await browser.close()}

