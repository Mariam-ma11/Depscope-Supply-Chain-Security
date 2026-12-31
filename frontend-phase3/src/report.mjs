import {coverageLabel} from './coverage-label.mjs';
import {UUID,terminal,safeFinding} from './contracts.mjs';

// PDF 1.4 with built-in fonts. Keep every byte ASCII so offsets are byte offsets.
// Only selected display fields are emitted. Full Unicode is retained in JSON.
const ink='0.07 0.14 0.23', teal='0.00 0.42 0.40', muted='0.28 0.36 0.46';
const paper='1 1 1', pale='0.94 0.96 0.97', red='0.72 0.16 0.21';
const levels=['CRITICAL','HIGH','MEDIUM','LOW','INFO','UNKNOWN'];
const kinds=['dependency','sbom','secret','container'];
const clean=(v,max)=> {
  const s=String(v??'Unknown').replace(/[^ -~]/g,'?');
  return (s.length>max?s.slice(0,max-3)+'...':s).replace(/[()\\]/g,'\\$&');
};
export function assemble(streams) {
  const objects=['<< /Type /Catalog /Pages 2 0 R >>',
    `<< /Type /Pages /Count ${streams.length} /Kids [${streams.map((_,i)=>`${5+2*i} 0 R`).join(' ')}] >>`,
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>'];
  for(const stream of streams) {
    objects.push(`<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents ${objects.length+2} 0 R >>`,
      `<< /Length ${stream.length} >>\nstream\n${stream}endstream`);
  }
  let pdf='%PDF-1.4\n';
  const offsets=[];
  for(const obj of objects){
    offsets.push(pdf.length);
    pdf+=`${offsets.length} 0 obj\n${obj}\nendobj\n`;
  }
  const pos=pdf.length;
  pdf+=`xref\n0 ${objects.length+1}\n0000000000 65535 f \n`;
  for(const n of offsets) pdf+=String(n).padStart(10,'0')+' 00000 n \n';
  return pdf+`trailer\n<< /Size ${objects.length+1} /Root 1 0 R >>\nstartxref\n${pos}\n%%EOF\n`;
}

export function securityPDF(snapshot) {
  const {scan,tasks,findings,components,package_reviews:reviews,risk}=snapshot;
  if(!UUID.test(scan?.id)||!terminal(scan.status)||![tasks,findings,components,reviews].every(Array.isArray))
    throw Error('Invalid report snapshot');
  const byType=new Map();
  for(const t of tasks){
    if((t.scan_id!==undefined&&t.scan_id!==scan.id)||!kinds.includes(t.scanner_type)||byType.has(t.scanner_type))
      throw Error('Invalid task scope');
    byType.set(t.scanner_type,t.status);
  }
  const buckets=levels.map(()=>[]), counts=levels.map(()=>0);
  for(const row of findings){
    if(row.scan_id!==scan.id)throw Error('Invalid finding scope');
    const f=safeFinding(row);
    const i=levels.indexOf(f.severity.toUpperCase());
    counts[i]++;
    if(buckets[i].length<60)buckets[i].push(f);
  }
  const top=buckets.flat().slice(0,60);
  const completed=kinds.filter(k=>byType.get(k)==='completed').length;
  const mode=scan.execution_mode==='real'?'REAL':scan.execution_mode==='mock'?'MOCK':scan.execution_mode==='isolated'?'ISOLATED':'UNVERIFIED';
  const full=['REAL','ISOLATED'].includes(mode)&&completed===4&&scan.status==='completed';
  const pages=1+Math.ceil(top.length/10);
  let content='';
  const streams=[];
  const rect=(x,y,w,h,color)=>{content+=`${color} rg ${x} ${842-y-h} ${w} ${h} re f\n`};
  const label=(x,y,v,n=10,color=ink,bold=false,max=85)=>{
    content+=`BT /${bold?'F2':'F1'} ${n} Tf ${color} rg ${x} ${842-y} Td (${clean(v,max)}) Tj ET\n`;
  };
  function begin(title) {
    content='';
    rect(0,0,595,111,ink);rect(0,0,9,111,'0.12 0.77 0.65');
    label(38,32,'DEPSCOPE    /    SUPPLY CHAIN SECURITY',10,'0.43 0.9 0.83',true);
    label(38,78,title,26,paper,true);
    label(453,31,'PRIVATE   /   '+mode,9,paper,true);
    label(38,135,'SCAN     '+scan.id,10,muted,true);
    rect(38,788,519,1,pale);
    label(38,810,'Private security report     /     Keep with authorized reviewers',9,muted);
    label(502,810,`${streams.length+1}  /  ${pages}`,10,teal,true);
  }
  begin('Scan overview');
  label(38,155,'PROJECT     '+(UUID.test(scan.project_id)?scan.project_id:'Unavailable'),9,muted);
  const stamp=Date.parse(scan.completed_at);
  label(380,155,Number.isFinite(stamp)?new Date(stamp).toISOString().replace('T',' ').slice(0,19)+' UTC':'Completion time unavailable',9,muted);
  const metrics=[['FINDINGS',findings.length],['TASKS DONE',completed+'/4'],['COMPONENTS',components.length],['RISK SCORE',Number.isFinite(risk?.scanner_score)?risk.scanner_score:'Unknown']];
  metrics.forEach(([name,value],i)=>{
    const x=38+i*132;
    rect(x,179,123,77,pale);label(x+12,202,name,9,muted,true);label(x+12,235,value,21,ink,true,8);
  });
  label(38,286,'Severity distribution',15,ink,true);
  label(335,286,'Scanner coverage',15,ink,true);
  levels.forEach((level,i)=>{
    const y=315+i*26;
    const color=i<2?red:i===2?'0.65 0.35 0.03':teal;
    label(38,y,level,9,color,true);
    rect(103,y-8,151,8,pale);
    rect(103,y-8,Math.round(counts[i]*151/Math.max(1,...counts)),8,color);
    label(263,y,counts[i],10,ink,true);
  });
  kinds.forEach((k,i)=>{
    const state=byType.get(k);
    label(335,315+26*i,['OSV / Libraries','Syft / SBOM','Gitleaks / Secrets','Trivy / Containers'][i],10);
    label(462,315+26*i,coverageLabel(state)??'Missing',10,state==='completed'?teal:red,true,14);
  });
  label(335,430,'Scan status   /   '+coverageLabel(scan.status),10,ink,true);
  label(38,448,scan.source_kind==='zip'?'ZIP SHA-256: '+(/^[a-f0-9]{64}$/.test(scan.archive_sha256??'')?scan.archive_sha256:'Unavailable'):'Commit: '+(/^[a-f0-9]{40}$/.test(scan.commit_sha??'')?scan.commit_sha:'Unavailable'),9,muted);
  label(335,448,'Policy: '+(snapshot.security_gate?.scan_id===scan.id?snapshot.security_gate.decision:'Unavailable'),9,muted);
  rect(38,467,519,69,full?pale:'1 0.94 0.9');
  label(51,490,full?'All four tasks completed':!['REAL','ISOLATED'].includes(mode)?'Demonstration or unverified scan':'Incomplete coverage',12,full?teal:red,true);
  label(51,513,full?'Review the inventory and remaining unknowns before making release decisions.':'Missing or simulated results cannot establish that a project is safe.',10);
  label(38,573,'Package review',15,ink,true);
  label(38,597,`Assessments: ${reviews.length}      Eligible: ${risk?.eligible_packages??'Unknown'}      Unassessed: ${risk?.unassessed??'Unknown'}`,11);
  label(38,619,'Package heuristics and scanner severity are separate measures.',10,muted);
  const supply=snapshot.supply_chain_summary;
  const dates=Array.isArray(supply?.threat_intel)?supply.threat_intel:[];
  const shown=kind=>{const d=dates.find(x=>x.source===kind);return /^\d{4}-\d{2}-\d{2}$/.test(d?.data_date??'')?d.data_date+(d.fresh?'':' (stale)'):'unavailable';};
  label(38,643,'KEV '+shown('kev')+'   |   EPSS '+shown('epss'),10,muted,true);
  label(38,660,'Recommended follow-up',15,ink,true);
  label(38,685,full?'01    Verify the highest severity results with package owners.':'01    Run missing checks on the approved target and verify their status.',10);
  label(38,707,'02    Rotate exposed credentials and verify reported dependency fixes before upgrading.',10);
  label(38,729,'03    Run the scan again to confirm the changes and compare the inventory.',10);
  label(38,765,`Details: ${top.length} of ${findings.length} findings. Use the JSON export for complete text and inventory.`,9,muted);
  streams.push(content);
  for(let i=0;i<top.length;i+=10){
    begin('Prioritized findings');
    label(38,159,'SEVERITY',9,muted,true);label(127,159,'FINDING   /   AFFECTED PACKAGE   /   ACTION',9,muted,true);
    top.slice(i,i+10).forEach((f,j)=>{
      const y=171+60*j;
      if(j%2===0)rect(38,y,519,59,pale);
      const level=f.severity.toUpperCase();
      label(46,y+19,level,9,levels.indexOf(level)<2?red:teal,true);
      label(46,y+39,f.scanner_type,8,muted,false,14);
      label(127,y+17,f.title,10,ink,true,52);
      label(127,y+34,[f.cve,f.resource,f.version].filter(Boolean).join('  /  ')||'No package reference',9,muted,false,62);
      label(127,y+49,f.scanner_type==='secret'?'Rotate affected credential and review the source privately.':f.fix?'Reported fix (verify): '+f.fix:'Review the advisory and confirm an upgrade path.',9,teal,false,65);
    });
    streams.push(content);
  }
  return assemble(streams);
}
