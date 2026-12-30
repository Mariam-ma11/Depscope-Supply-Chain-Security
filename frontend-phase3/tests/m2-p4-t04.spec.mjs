import {test,expect} from '@playwright/test';
import {readFileSync} from 'node:fs';

test('synthetic dependency results: filter, search, reports and unavailable findings',async({page})=>{
  const project='7b3861aa-e894-4a7e-91ab-d29834d8d333';
  const scan='81ed28a4-bec6-4065-9d56-b890f5d2ce32';
  const token='synthetic-local-test-token-not-a-secret';
  const scanRow={id:scan,project_id:project,status:'completed',execution_mode:'mock'};
  const findings=[
    {id:'dep1',scan_id:scan,scanner_type:'dependency',severity:'HIGH',title:'Synthetic library',package_name:'example.invalid/lib',installed_version:'1.0',fixed_version:'1.1',vulnerability_id:'CVE-2099-0001'},
    {id:'dep2',scan_id:scan,scanner_type:'dependency',severity:'UNKNOWN',title:'Synthetic unknown',package_name:'example.invalid/unknown',installed_version:'2.0'},
    {id:'secret',scan_id:scan,scanner_type:'secret',severity:'HIGH',title:'PRIVATE_TEST_MARKER'}
  ];
  let fail=false;
  await page.route('**/api/v1/**',async route=>{
    const u=new URL(route.request().url()),p=u.pathname;
    const reply=(json,status=200)=>route.fulfill({status,json});
    if(p==='/api/v1/projects')return reply({projects:[{id:project,name:'Synthetic project'}]});
    if(p==='/api/v1/projects/'+project+'/scans')return reply({project_id:project,total:1,scans:[scanRow]});
    const base='/api/v1/scans/'+scan;
    if(p===base)return reply({scan:scanRow});
    if(p===base+'/tasks')return reply({scan_id:scan,tasks:['dependency','sbom','secret','container'].map(scanner_type=>({scan_id:scan,scanner_type,status:'completed'}))});
    if(p===base+'/findings')return fail?reply({},503):reply({scan_id:scan,total:findings.length,findings});
    if(p===base+'/sbom')return reply({scan_id:scan,components:[],documents:[]});
    if(p===base+'/package-risks')return reply({scan_id:scan,total:0,risks:[]});
    if(p===base+'/unified-risk')return reply({scan_id:scan});
    if(p===base+'/risk-summary')return reply({},404);
    return reply({},404);
  });
  await page.goto('/');
  await page.getByLabel('Demo token').fill(token);
  await page.getByRole('button',{name:'Connect',exact:true}).click();
  await page.getByRole('button',{name:'Scan Details',exact:true}).click();
 await page.getByLabel('Scan history').selectOption(scan);
  await page.getByRole('button',{name:'Vulnerabilities',exact:true}).click();
  await expect(page.getByText('Synthetic library',{exact:true})).toBeVisible();
  await page.getByLabel('Scanner filter').selectOption('dependency');
  await page.getByLabel('Severity filter').selectOption('high');
  await expect(page.getByText('CVE-2099-0001',{exact:true})).toBeVisible();
  await expect(page.getByText('Synthetic unknown',{exact:true})).toHaveCount(0);
  await page.getByLabel('Search table').fill('1.1');
  await expect(page.getByText('Synthetic library',{exact:true})).toBeVisible();
  await page.getByLabel('Search table').fill('does-not-exist');
  await expect(page.getByText('No matching rows.')).toBeVisible();
  await page.getByRole('button',{name:'Reports',exact:true}).click();
  const d=page.waitForEvent('download');
  await page.getByRole('button',{name:'Download JSON report'}).click();
  const dl=await d, contents=readFileSync(await dl.path(),'utf8');
  expect(JSON.parse(contents).findings).toHaveLength(3);
  expect(contents).not.toContain('PRIVATE_TEST_MARKER');
  expect(contents).not.toContain(token);
  await dl.delete();
  fail=true;
  await page.getByRole('button',{name:'Refresh selected scan',exact:true}).click();
  await expect(page.getByText(/Some results unavailable/)).toBeVisible();
  await expect(page.getByRole('button',{name:'Download PDF report'})).toBeDisabled();
});

