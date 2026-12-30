import {test,expect} from '@playwright/test';
import {readFileSync,mkdirSync} from 'node:fs';
import {join} from 'node:path';
test('English and Arabic PDF download from the existing Reports tab',async({page})=>{
 const project='7b3861aa-e894-4a7e-91ab-d29834d8d333',id='81ed28a4-bec6-4065-9d56-b890f5d2ce32',token='synthetic-test-token-not-secret';
 const row={id,project_id:project,status:'partial',execution_mode:'mock',completed_at:'2026-12-29T10:00:00Z'};
 const findings=[
 {id:'a',scan_id:id,scanner_type:'dependency',severity:'HIGH',title:'Prototype pollution - معالجة مدخلات غير موثوقة',package_name:'lodash',installed_version:'4.17.20',vulnerability_id:'CVE-2021-23337',fixed_version:'4.17.21'},
 {id:'b',scan_id:id,scanner_type:'secret',severity:'CRITICAL',title:'PRIVATE_TEST_MARKER',evidence_redacted:'PRIVATE_TEST_MARKER'},
 {id:'c',scan_id:id,scanner_type:'container',severity:'MEDIUM',title:'Container library with a long advisory title',package_name:'openssl',installed_version:'3.0.1',vulnerability_id:'CVE-2022-0778',fixed_version:'3.0.2'},
 {id:'d',scan_id:id,scanner_type:'dependency',severity:'UNKNOWN',title:'Unconfirmed severity',package_name:'example/library',installed_version:'1.0'}
 ];
 let fail=false;
 await page.setViewportSize({width:390,height:844});
 await page.route('**/api/v1/**',r=>{
  const p=new URL(r.request().url()).pathname,reply=(json,status=200)=>r.fulfill({json,status});
  if(p==='/api/v1/projects')return reply({projects:[{id:project,name:'Synthetic report'}]});
  if(p==='/api/v1/projects/'+project+'/scans')return reply({project_id:project,total:1,scans:[row]});
  const base='/api/v1/scans/'+id;
  if(p===base)return reply({scan:row});
  if(p===base+'/tasks')return reply({scan_id:id,tasks:['dependency','sbom','secret','container'].map(scanner_type=>({scanner_type,scan_id:id,status:scanner_type==='sbom'?'completed':'partial'}))});
  if(p===base+'/findings')return fail?reply({},503):reply({scan_id:id,total:findings.length,findings});
  if(p===base+'/sbom')return reply({scan_id:id,components:[],documents:[]});
  if(p===base+'/package-risks')return reply({scan_id:id,total:0,risks:[]});
  if(p===base+'/unified-risk')return reply({scan_id:id,scanner_risk:{score:0}});
  return reply({},404);
 });
 await page.goto('/');await page.getByLabel('Demo token').fill(token);await page.getByRole('button',{name:'Connect',exact:true}).click();
 await page.getByLabel('Scan history').selectOption(id);
 await page.getByRole('button',{name:'Reports',exact:true}).click();
 const ar=page.getByRole('button',{name:'تنزيل التقرير بالعربية (PDF)',exact:true});
 const en=page.getByRole('button',{name:'Download PDF report',exact:true});
 await expect(ar).toBeEnabled();await expect(en).toBeEnabled();
 for(const [button,lang] of [[en,'en'],[ar,'ar']]){
  const [download]=await Promise.all([page.waitForEvent('download'),button.click()]);
  const b=readFileSync(await download.path());
  expect(b.subarray(0,8).toString()).toBe('%PDF-1.4');expect(b.includes(Buffer.from(token))).toBe(false);expect(b.includes(Buffer.from('PRIVATE_TEST_MARKER'))).toBe(false);
  if(lang==='ar'){expect(download.suggestedFilename()).toBe('depscope-'+id+'-security-ar.pdf');expect(b.includes(Buffer.from('/Lang (ar)'))).toBe(true);expect(b.includes(Buffer.from('/Count 2'))).toBe(true)}
  else expect(download.suggestedFilename()).toBe('depscope-'+id+'-security.pdf');
  if(process.env.PDF_QA_DIR){mkdirSync(process.env.PDF_QA_DIR,{recursive:true});await download.saveAs(join(process.env.PDF_QA_DIR,'report-'+lang+'.pdf'))}
  await download.delete();
 }
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1)).toBe(true);
 fail=true;await page.getByRole('button',{name:'Refresh',exact:true}).click();
 await expect(page.getByText(/Some results unavailable/)).toBeVisible();await expect(ar).toBeDisabled();await expect(en).toBeDisabled();
});
