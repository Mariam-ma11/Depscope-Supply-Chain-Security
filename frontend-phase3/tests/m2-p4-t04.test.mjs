import test from 'node:test';
import assert from 'node:assert/strict';
import {filterFindings,exportSummary} from '../src/contracts.mjs';
import {securityPDF} from '../src/report.mjs';
import {sample} from './sample.mjs';

test('severity and dependency scanner combine, case-insensitively',()=>{
  const s=sample();
  assert.equal(filterFindings(s.findings,{scanner:'DEPENDENCY',severity:'high'}).length,1);
  assert.equal(filterFindings(s.findings,{scanner:'dependency',severity:'critical'}).length,0);
  assert.equal(filterFindings(s.findings,{scanner:'dependency'}).length,2);
});
test('search allows exact displayed version, identifier and fix',()=>{
  const s=sample();
  s.findings[1].cve='CVE-2099-0001';
  assert.equal(filterFindings(s.findings,{query:' cve-2099-0001 '}).length,1);
  assert.equal(filterFindings(s.findings,{scanner:'dependency',query:'1.1'}).length,1);
  assert.equal(filterFindings(s.findings,{scanner:'dependency',query:'0.8'}).length,1);
});
test('secret evidence is neither searchable nor returned',()=>{
  const s=sample();
  const secret={...s.findings[0],description:'HIDDEN_QA_MARKER',title:'HIDDEN_QA_MARKER',
                package_name:'HIDDEN_QA_MARKER',fixed_version:'HIDDEN_QA_MARKER'};
  assert.equal(filterFindings([secret],{query:'HIDDEN_QA_MARKER'}).length,0);
  assert.ok(!JSON.stringify(filterFindings([secret])).includes('HIDDEN_QA_MARKER'));
});
test('unknown is not low and missing fix remains missing',()=>{
  const s=sample();
  s.findings[1].severity='unsupported';
  s.findings[1].fix='';
  assert.equal(filterFindings(s.findings,{severity:'low'}).length,0);
  const [f]=filterFindings(s.findings,{severity:'unknown'});
  assert.equal(f.fix,'');
});
test('filter is nonmutating; reports still include all findings',()=>{
  const s=sample(), old=JSON.stringify(s);
  const subset=filterFindings(s.findings,{scanner:'dependency',severity:'high'});
  assert.equal(subset.length,1);
  assert.equal(JSON.stringify(s),old);
  const pdf=securityPDF(s);
  assert.match(pdf,/4 of 4 findings/);
  assert.ok(pdf.includes('Reported fix \\(verify\\): 1.1'));
  assert.match(pdf,/Incomplete coverage|Demonstration or unverified/);
});
test('snapshot preserves dependency identifier and version and excludes hidden data',()=>{
  const s=sample();
  const raw={id:'x',scan_id:s.scan.id,scanner_type:'dependency',severity:'HIGH',package_name:'example.invalid/a',
             installed_version:'1.0',vulnerability_id:'CVE-2099-0001',fixed_version:'1.1',description:'HIDDEN_QA_MARKER'};
  const out=exportSummary(s.scan,[],[raw],[],[],null);
  assert.deepEqual([out.findings[0].resource,out.findings[0].version,out.findings[0].cve,out.findings[0].fix],
    ['example.invalid/a','1.0','CVE-2099-0001','1.1']);
  assert.ok(!JSON.stringify(out).includes('HIDDEN_QA_MARKER'));
});
