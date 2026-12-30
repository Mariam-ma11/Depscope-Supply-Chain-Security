import {test,expect} from '@playwright/test';
import {readFileSync} from 'node:fs';

test('M8 mobile SBOM download, risk and unavailable source',async({page})=>{
 const project='7b3861aa-e894-4a7e-91ab-d29834d8d333',scan='81ed28a4-bec6-4065-9d56-b890f5d2ce32';
 const row={id:scan,project_id:project,status:'completed',execution_mode:'mock'};
 const component={id:'c',scan_id:scan,name:'fixture-package',version:'1.0',purl:'pkg:npm/fixture-package@1.0'};
 const doc={id:'d',scan_id:scan,format:'cyclonedx-json',spec_version:'1.7',sha256:'a'.repeat(64)};
 let fail=false;
 await page.setViewportSize({width:390,height:844});
 await page.route('**/api/v1/**',route=>{
  const p=new URL(route.request().url()).pathname;
  const reply=(json,status=200)=>route.fulfill({json,status});
  if(p==='/api/v1/projects')return reply({projects:[{id:project,name:'Fixture'}]});
  if(p==='/api/v1/projects/'+project+'/scans')return reply({project_id:project,total:1,scans:[row]});
  const base='/api/v1/scans/'+scan;
  if(p===base)return reply({scan:row});
  if(p===base+'/tasks')return reply({scan_id:scan,tasks:['dependency','sbom','secret','container'].map(scanner_type=>({scanner_type,scan_id:scan,status:'completed'}))});
  if(p===base+'/findings')return reply({scan_id:scan,total:0,findings:[]});
  if(p===base+'/sbom')return fail?reply({},503):reply({scan_id:scan,components:[component],documents:[doc]});
  if(p===base+'/package-risks')return reply({scan_id:scan,total:1,risks:[{assessment_id:'r',scan_id:scan,rank:1,package_name:'fixture-package',score:null,risk_band:'UNASSESSED',review_priority:'P2'}]});
  if(p===base+'/unified-risk')return reply({scan_id:scan,package_review:{unassessed:1},eligible_packages:1});
  return reply({},404);
 });
 await page.goto('/');
 await page.getByLabel('Demo token').fill('synthetic-local-token-not-real');
 await page.getByRole('button',{name:'Connect',exact:true}).click();
 await expect(page.getByRole('heading',{name:'Risk Dashboard',exact:true})).toBeVisible();
 await expect(page.getByText('Assessment not available',{exact:true})).toBeVisible();
 await expect(page.locator('.portal-logo img')).toBeVisible();
 await expect.poll(()=>page.locator('.portal-logo img').evaluate(i=>i.complete&&i.naturalWidth>0)).toBeTruthy();
 await expect(page.getByRole('navigation',{name:'Workspace'}).getByRole('button',{name:'Secret Findings'})).toBeVisible();
 await expect(page.getByRole('navigation',{name:'Workspace'}).getByRole('button',{name:'Container Findings'})).toBeVisible();
 await expect(page.getByRole('navigation',{name:'Workspace'}).getByRole('button',{name:'Malicious Packages'})).toBeVisible();
 if(process.env.DEPSCOPE_UI_SCREENSHOTS){
   await page.screenshot({path:process.env.DEPSCOPE_UI_SCREENSHOTS+'/mobile-dashboard.png',fullPage:true});
   await page.setViewportSize({width:1600,height:1000});
   await page.screenshot({path:process.env.DEPSCOPE_UI_SCREENSHOTS+'/desktop-dashboard.png',fullPage:true});
   await page.setViewportSize({width:390,height:844});
 }
 await page.getByRole('button',{name:'Scan Details',exact:true}).click();
 await page.getByLabel('Scan history').selectOption(scan);
 await page.getByRole('button',{name:'SBOM Explorer',exact:true}).click();
 await expect(page.getByText('fixture-package',{exact:true})).toBeVisible();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1)).toBeTruthy();
 const pending=page.waitForEvent('download');
 await page.getByRole('button',{name:'Download SBOM inventory JSON'}).click();
 const dl=await pending, data=JSON.parse(readFileSync(await dl.path(),'utf8'));
 expect(data.scan_id).toBe(scan);expect(data.components).toHaveLength(1);
 expect(data.notice).toContain('not original');await dl.delete();
 await page.getByRole('button',{name:'Risk Assessment',exact:true}).click();
 await expect(page.getByText('UNASSESSED',{exact:true})).toBeVisible();
 fail=true;await page.getByRole('button',{name:'Refresh selected scan',exact:true}).click();
 await page.getByRole('button',{name:'SBOM Explorer',exact:true}).click();
 await expect(page.getByText('SBOM unavailable. Refresh to retry.')).toBeVisible();
 await expect(page.getByRole('button',{name:'Download SBOM inventory JSON'})).toHaveCount(0);
 await page.getByRole('button',{name:'Reports',exact:true}).click();
 await expect(page.getByRole('button',{name:'Download JSON report'})).toBeDisabled();
 await page.getByRole('button',{name:'Settings',exact:true}).click();
 await page.getByRole('button',{name:'Disconnect',exact:true}).click();
 await expect(page.getByLabel('Demo token')).toBeVisible();
});

