import {coverageLabel} from './coverage-label.mjs';
// Only validated, scan-bound, allowlisted analysis fields enter the UI/export.
const str=(x,n=500)=>typeof x==='string'?x.slice(0,n):'';
const list=(x,n=100)=>Array.isArray(x)?x.filter(v=>typeof v==='string').slice(0,n).map(v=>str(v,200)):[];
export function dependencyReport(response,id){
 if(response?.scan_id!==id||response.analysis?.schema_version!=='m2.3-v1'||response.analysis?.source_schema_version!=='m2.5-isolated-osv-v1')return null;
 const a=response.analysis;
 if(!Array.isArray(a.findings)||a.findings.length>10000||a.summary?.processed_findings!==a.findings.length)throw Error('Invalid dependency report');
 const seen=new Set();
 const rows=a.findings.map(f=>{
  if(!f.id||seen.has(f.id)||!f.package_name||!f.installed_version||!f.primary_advisory_id)throw Error('Invalid dependency identity');
  seen.add(f.id);
  const fixes=list(f.fixed_versions);
  return {id:str(f.id,128),package_name:str(f.package_name),installed_version:str(f.installed_version,100),ecosystem:str(f.ecosystem,50),manifest:str(f.manifest,80),relationship:str(f.relationship,30)||'unknown',severity:str(f.severity,20),priority:str(f.priority,20),advisory:str(f.primary_advisory_id,128),explanation:str(f.explanation,500),fixed_candidates:fixes.join(', '),fix_evidence:str(f.fix_evidence),metadata:str(f.metadata_status,80),references:list(f.references).filter(v=>/^https:\/\/osv\.dev\/vulnerability\/[A-Za-z0-9._-]+$/.test(v)).join(' '),action:fixes.length?'Review the advisory range for your version; choose a compatible patched release, update the manifest and lockfile, then test.':'Review the advisory; if no suitable patch exists, replace or mitigate the affected dependency.',verification:'Run project tests in your trusted development environment, then rescan the new commit and confirm coverage and absence of the same advisory.'};
 });
 return {scan_id:id,mode:str(a.metadata_mode,80),status:str(a.scanner_status,20),ecosystems:list(a.coverage?.observed_ecosystems),manifest_types:list(a.coverage?.observed_manifest_types),reported_coordinates:Array.isArray(a.coverage?.checked_coordinates)&&Number.isSafeInteger(a.coverage?.reported_package_coordinates)&&a.coverage.reported_package_coordinates>=0?a.coverage.reported_package_coordinates:null,coordinates_truncated:a.coverage?.coordinate_list_truncated===true,online_checked:Number.isSafeInteger(a.coverage?.online_coordinates_checked)?a.coverage.online_coordinates_checked:0,online_added:Number.isSafeInteger(a.coverage?.online_advisories_added)?a.coverage.online_advisories_added:0,online_unavailable:Number.isSafeInteger(a.coverage?.online_unavailable)?a.coverage.online_unavailable:0,warnings:list(a.warnings),rows};
}
export const dependencyColumns=[['priority','Priority'],['severity','Severity'],['ecosystem','Ecosystem'],['package_name','Package'],['installed_version','Installed version'],['advisory','Advisory'],['manifest','Manifest type'],['relationship','Relationship'],['explanation','Why / impact'],['fixed_candidates','Reported fixed endpoints'],['fix_evidence','Fix evidence'],['action','Remediation'],['verification','Verification'],['references','References'],['metadata','Metadata']];
const xml=s=>String(s??'').replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\ufffe\uffff]/g,'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
const encoder=new TextEncoder(), bytes=s=>encoder.encode(s);
function crc32(a){let c=0xffffffff;for(const b of a){c^=b;for(let j=0;j<8;j++)c=(c>>>1)^((c&1)?0xedb88320:0)}return(c^0xffffffff)>>>0;}
function zip(files){
 const parts=[],central=[];let off=0,cdSize=0;
 for(const [name,raw] of files){const n=bytes(name),b=bytes(raw),crc=crc32(b),l=new Uint8Array(30+n.length),v=new DataView(l.buffer);v.setUint32(0,0x04034b50,true);v.setUint16(4,20,true);v.setUint32(14,crc,true);v.setUint32(18,b.length,true);v.setUint32(22,b.length,true);v.setUint16(26,n.length,true);l.set(n,30);parts.push(l,b);
 const h=new Uint8Array(46+n.length),d=new DataView(h.buffer);d.setUint32(0,0x02014b50,true);d.setUint16(4,20,true);d.setUint16(6,20,true);d.setUint32(16,crc,true);d.setUint32(20,b.length,true);d.setUint32(24,b.length,true);d.setUint16(28,n.length,true);d.setUint32(42,off,true);h.set(n,46);central.push(h);cdSize+=h.length;off+=l.length+b.length;}
 const end=new Uint8Array(22),v=new DataView(end.buffer);v.setUint32(0,0x06054b50,true);v.setUint16(8,files.length,true);v.setUint16(10,files.length,true);v.setUint32(12,cdSize,true);v.setUint32(16,off,true);
 const result=new Uint8Array(off+cdSize+22);let pos=0;for(const b of [...parts,...central,end]){result.set(b,pos);pos+=b.length;}return result;
}
function sheet(rows){return '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'+rows.map((r,i)=>'<row r="'+(i+1)+'">'+r.map((c,j)=>'<c r="'+String.fromCharCode(65+j)+(i+1)+'" t="inlineStr"><is><t xml:space="preserve">'+xml(c)+'</t></is></c>').join('')+'</row>').join('')+'</sheetData></worksheet>'}
export function dependencyXLSX(report){
 if(!report||report.rows.length>10000)throw Error('Invalid report');
 const info=[['Scan',report.scan_id],['Coverage',coverageLabel(report.status)],['Mode',report.mode],['Observed ecosystems',report.ecosystems.join(', ')],['Observed manifest types',report.manifest_types.join(', ')],['Reported supported coordinates',report.reported_coordinates??'Not recorded'],['Online coordinates checked',report.online_checked??0],['Additional online advisory matches',report.online_added??0],['Online evidence unavailable',report.online_unavailable??0],...report.warnings.map(w=>['Warning',w])];
 return workbookXLSX(info,[dependencyColumns.map(c=>c[1]),...report.rows.map(r=>dependencyColumns.map(c=>r[c[0]]))],"Dependency findings");
}
export function workbookXLSX(info,rows,name){
 if(!Array.isArray(info)||!Array.isArray(rows)||rows.length>30002||typeof name!=="string"||name.length>31)throw Error("Workbook limit");
 return zip([
 ['[Content_Types].xml','<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>'],
 ['_rels/.rels','<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>'],
 ['xl/workbook.xml','<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Coverage" sheetId="1" r:id="rId1"/><sheet name="'+xml(name)+'" sheetId="2" r:id="rId2"/></sheets></workbook>'],
 ['xl/_rels/workbook.xml.rels','<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/></Relationships>'],
 ['xl/worksheets/sheet1.xml',sheet(info)],['xl/worksheets/sheet2.xml',sheet(rows)]]);
}

export function workbookSheets(sheets){
 if(!Array.isArray(sheets)||!sheets.length||sheets.length>12)throw Error('Workbook limit');
 let chars=0;
 const names=new Set();
 for(const [name,rows] of sheets){
  if(typeof name!=='string'||!name||name.length>31||/[:\\/?*\[\]]/.test(name)||names.has(name.toLowerCase())||!Array.isArray(rows)||rows.length>30002)throw Error('Workbook limit');
  names.add(name.toLowerCase());
  for(const row of rows){if(!Array.isArray(row)||row.length>26)throw Error('Workbook column limit');for(const cell of row){const s=String(cell??'');if(s.length>32767)throw Error('Workbook cell limit');chars+=s.length+64;if(chars>12000000)throw Error('Workbook size limit; use full JSON instead')}}
 }
 const files=[
 ['[Content_Types].xml','<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'+sheets.map((_,i)=>'<Override PartName="/xl/worksheets/sheet'+(i+1)+'.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>').join('')+'</Types>'],
 ['_rels/.rels','<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>'],
 ['xl/workbook.xml','<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>'+sheets.map(([name],i)=>'<sheet name="'+xml(name)+'" sheetId="'+(i+1)+'" r:id="rId'+(i+1)+'"/>').join('')+'</sheets></workbook>'],
 ['xl/_rels/workbook.xml.rels','<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'+sheets.map((_,i)=>'<Relationship Id="rId'+(i+1)+'" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet'+(i+1)+'.xml"/>').join('')+'</Relationships>'],
 ...sheets.map(([,rows],i)=>['xl/worksheets/sheet'+(i+1)+'.xml',sheet(rows)])];
 return zip(files)
}

