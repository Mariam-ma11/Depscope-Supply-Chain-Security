import {chromium} from '@playwright/test';
import assert from 'node:assert/strict';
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
 const downloadButton=page.getByRole('button',{name:'Download JSON report'});
 await page.waitForFunction(()=>[...document.querySelectorAll('button')].some(b=>b.textContent==='Download JSON report'&&!b.disabled));
 const [download]=await Promise.all([page.waitForEvent('download'),downloadButton.click()]);
 assert.match(download.suggestedFilename(),/^depscope-.+-summary\.json$/);
 console.log('PASS existing dashboard invited access, real scan history, incomplete coverage, JSON report download');
}finally{await browser.close()}

