import test from 'node:test';
import assert from 'node:assert/strict';
import {safeFinding,exportSummary} from '../src/contracts.mjs';
import {securityPDF} from '../src/report.mjs';
import {sample} from './sample.mjs';
test('M4 secret metadata cannot reach normalized inventory or PDF',()=>{
 const marker='M4_SYNTHETIC_PRIVATE_9172';
 for(const kind of ['secret','gitleaks','credential']){
  const d=sample(); const row={id:'fixture',scan_id:d.scan.id,scanner_type:kind,severity:'HIGH'};
  for(const k of ['title','file_path','evidence','evidence_redacted','package_name','installed_version','remediation','fixed_version','cve_id','finding_type','resource']) row[k]=marker;
  assert.ok(!JSON.stringify(safeFinding(row)).includes(marker));
  const summary=exportSummary(d.scan,d.tasks.map(t=>({...t,scan_id:d.scan.id})),[row],[],[],null);
  assert.ok(!JSON.stringify(summary).includes(marker));
  assert.ok(!securityPDF(summary).includes(marker));
 }
});
