import {test,expect} from '@playwright/test';
import {readFileSync} from 'node:fs';
test('isolated mock lifecycle, owner history, PDF and JSON downloads',async({page,request})=>{
  test.skip(!process.env.DEPSCOPE_RELEASE_TOKEN,'only used with the disposable verification database');
  const token=process.env.DEPSCOPE_RELEASE_TOKEN;
  const headers={Authorization:'Bearer '+token};
  const api='/api/v1';
  expect((await request.get(api+'/projects')).status()).toBe(401);
  const newProject=await request.post(api+'/projects',{headers,data:{name:'Private check',repository_url:'https://github.com/example/fixture'}});
  expect(newProject.status()).toBe(201);
  const project=(await newProject.json()).project.id;
  const history=api+'/projects/'+project+'/scans';
  const created=await request.post(history,{headers,data:{}});
  expect(created.status()).toBe(202);
  const scan=(await created.json()).scan.id;
  const run=api+'/scans/'+scan+'/execute-mock';
  expect((await request.post(run,{headers})).status()).toBe(202);
  expect((await request.post(run,{headers})).status()).toBe(409);
  await page.goto('/');
  await page.getByLabel('Demo token').fill(token);
  await page.getByRole('button',{name:'Connect',exact:true}).click();
  await page.getByLabel('Project',{exact:true}).selectOption(project);
  await page.getByLabel('Scan history').selectOption(scan);
  await expect(page.getByTestId('task-count')).toHaveText('4/4',{timeout:30000});
  await page.getByRole('button',{name:'Reports',exact:true}).click();
  for(const kind of ['PDF','JSON']){
    const pending=page.waitForEvent('download');
    await page.getByRole('button',{name:'Download '+kind+' report'}).click();
    const dl=await pending;
    const contents=readFileSync(await dl.path(),'utf8');
    expect(contents).not.toContain(token);
    expect(contents).toContain(scan);
    if(kind==='PDF'){
      expect(contents.startsWith('%PDF-1.4')).toBeTruthy();
      expect(contents).toContain('MOCK');
    } else {
      expect(JSON.parse(contents).scan.execution_mode).toBe('mock');
    }
    await dl.delete();
  }
  await page.getByRole('button',{name:'Disconnect'}).click();
  await expect(page.getByLabel('Demo token')).toBeVisible();
});
