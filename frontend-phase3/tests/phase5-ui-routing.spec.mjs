import {test,expect} from '@playwright/test';

test('dedicated review pages, loading states and honest progress colors',async({page})=>{
 const project='7b3861aa-e894-4a7e-91ab-d29834d8d333',scan='81ed28a4-bec6-4065-9d56-b890f5d2ce32';
 let status='running';
 const scans=()=>({id:scan,project_id:project,status,execution_mode:'mock'});
 const scanners=['dependency','sbom','secret','container'];
 const findings=[
  {id:'low',scan_id:scan,scanner_type:'dependency',severity:'LOW',title:'Low fixture'},
  {id:'critical',scan_id:scan,scanner_type:'dependency',severity:'CRITICAL',title:'Critical fixture',fixed_version:'2.1'},
  {id:'unknown',scan_id:scan,scanner_type:'dependency',severity:'UNKNOWN',title:'Unrated fixture'}
 ];
 await page.route('**/api/v1/**',route=>{
  const p=new URL(route.request().url()).pathname;
  const json=(data,code=200)=>route.fulfill({json:data,status:code});
  if(p==='/api/v1/projects')return json({projects:[{id:project,name:'Synthetic fixture'}]});
  if(p==='/api/v1/projects/'+project+'/scans')return json({project_id:project,total:1,scans:[scans()]});
  const base='/api/v1/scans/'+scan;
  if(p===base)return json({scan:scans()});
  if(p===base+'/tasks')return json({scan_id:scan,tasks:scanners.map((scanner_type,i)=>({scan_id:scan,scanner_type,status:status==='partial'?(i===1?'completed':'partial'):status}))});
  if(p===base+'/findings')return json({scan_id:scan,total:status==='failed'?0:findings.length,findings:status==='failed'?[]:findings});
  if(p===base+'/sbom')return json({scan_id:scan,components:[],documents:[]});
  if(p===base+'/package-risks')return json({scan_id:scan,total:0,risks:[]});
  if(p===base+'/unified-risk')return json({scan_id:scan,severity_counts:{critical:1,high:0,medium:0,low:1,unknown:1}});
  return json({},404);
 });
 const nav=name=>page.getByRole('navigation',{name:'Workspace'}).getByRole('button',{name,exact:true}).click();
 const heads=['Dependency remediation','Secret review','Container security review','Malicious package review'];
 const check=async(expected)=>{for(const h of heads)await expect(page.getByRole('heading',{name:h,exact:true})).toHaveCount(h===expected?1:0)};
 await page.goto('/');
 await page.getByLabel('Demo token').fill('synthetic-routing-fixture-token');
 await page.getByRole('button',{name:'Connect',exact:true}).click();
 await nav('Vulnerabilities'); await check(null);
 await nav('Scan Details'); await page.getByLabel('Scan history').selectOption(scan);
 await expect(page.locator('.scanline .sev')).toHaveText('running');
 await nav('Vulnerabilities'); await expect(page.getByText('Results will appear here after the scan finishes.')).toBeVisible();await check(null);
 for(const [next,color] of [['failed','rgb(255, 82, 109)'],['partial','rgb(255, 196, 92)'],['completed','rgb(24, 213, 149)']]){
  status=next;
  await nav('Scan Details'); await page.getByRole('button',{name:'Refresh selected scan',exact:true}).click();
  await expect(page.locator('.scanline .sev')).toHaveText(next==='partial'?'Coverage gaps':next);
  await expect(page.getByRole('progressbar')).toHaveCSS('background-image',new RegExp(color.replace(/[()]/g,'\\$&')));
  await expect(page.getByRole('progressbar')).toHaveAttribute('aria-valuenow','4');
  if(next==='failed')await expect(page.getByText('Scan failed. Missing results do not indicate safety.')).toBeVisible();
  else if(next==='partial')await expect(page.getByText('Incomplete coverage. Missing results do not indicate safety.')).toBeVisible();
 }
 await nav('Vulnerabilities');await expect(page.getByRole('heading',{name:'Fix First'})).toBeVisible();
 await check('Dependency remediation');
 await expect(page.locator('table tbody tr').first()).toContainText('Critical fixture');
 await expect(page.locator('table tbody tr').nth(1)).toContainText('Needs review');
 await expect(page.locator('details.m8-fix').first()).toContainText('Critical fixture');
 await page.locator('details.m8-fix summary').first().click();
 const expanded=page.locator('details.m8-fix').first();
 await expect(expanded).toHaveAttribute('open','');
 await expect(expanded.getByText('How to fix',{exact:true})).toBeVisible();
 await expect(expanded.getByText('Why this matters',{exact:true})).toBeVisible();
 await expect(page.locator('details.m8-fix[open]')).toHaveCount(1);
 for(const [name,heading] of [['Secret Findings','Secret review'],['Container Findings','Container security review'],['Malicious Packages','Malicious package review'],['Reports',null],['Risk Assessment',null],['SBOM Explorer',null],['Projects',null],['Risk Dashboard',null],['Scan Details',null]]){
  await nav(name);await check(heading);
 }
 await nav('Reports');await expect(page.getByRole('button',{name:'Download JSON report'})).toBeVisible();
 await page.getByRole('button',{name:'Open Secret Findings'}).click();await check('Secret review');
});
