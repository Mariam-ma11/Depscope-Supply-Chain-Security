import {UUID,terminal,safeFinding} from './contracts.mjs';
import {intelReport} from './threat-intel.mjs';
import {prioritize} from './m8-final.mjs';

const kinds=['dependency','sbom','secret','container'];
const levels=['critical','high','medium','low','info','unknown'];
const severity={critical:'حرجة',high:'عالية',medium:'متوسطة',low:'منخفضة',info:'معلوماتية',unknown:'غير محددة'};
const scanner={dependency:'ثغرات المكتبات',sbom:'جرد المكونات',secret:'الأسرار ومفاتيح الوصول',container:'الحاويات'};
const statuses={completed:'مكتمل',partial:'تغطية جزئية',failed:'فشل',cancelled:'ملغى',canceled:'ملغى',missing:'غير متاح'};
const modes={isolated:'فحص معزول',real:'فحص فعلي',mock:'فحص تجريبي'};
const explanation={
 dependency:['أبلغت أداة الفحص عن ثغرة مرتبطة بإصدار إحدى المكتبات. لا يثبت ذلك إمكانية استغلالها داخل التطبيق.','راجع التنبيه الأمني والإصدار المُصلح، وحدّث المكتبة وملف القفل بعد اختبار التوافق.'],
 secret:['اكتشفت الأداة مؤشرًا على بيانات اعتماد مكشوفة. القيمة والمسار محجوبان لحماية البيانات.','ألغِ بيانات الاعتماد المتأثرة أو غيّرها، وراجع الوصول، وأزل المصدر المكشوف ثم أعد الفحص.'],
 container:['رصدت الأداة مشكلة في إعدادات الحاوية أو إحدى حزمها. راجع نطاق الفحص الفعلي.','راجع الحزمة أو الإعداد المعني، واستخدم إصدارًا آمنًا متوافقًا ثم أعد بناء الصورة وفحصها.'],
 sbom:['رصدت الأداة مشكلة في جرد مكونات المشروع.','راجع ملفات تعريف الاعتماديات وملفات القفل وأعد الفحص.']
};
const maxRows=60;
const present=(x,n=300)=>String(x??'').replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g,' ').trim().slice(0,n);
const local=(x,dict)=>dict[x]??'غير متاح';
export function arabicReportModel(s){
 if(!UUID.test(s?.scan?.id)||!terminal(s.scan.status)||![s.tasks,s.findings,s.components,s.package_reviews].every(Array.isArray))throw Error('Invalid report snapshot');
 const t=new Map(),ids=new Set();
 for(const task of s.tasks){if(task.scan_id!==undefined&&task.scan_id!==s.scan.id||!kinds.includes(task.scanner_type)||t.has(task.scanner_type))throw Error('Invalid task scope');t.set(task.scanner_type,task.status)}
 let intel=null;try{intel=intelReport(s.threat_intelligence,s.scan.id)}catch{/* invalid evidence must not be shown */}
 const counts=Object.fromEntries(levels.map(k=>[k,0]));
 const normalized=s.findings.map(row=>{
  if(row.scan_id!==s.scan.id||!row.id||ids.has(row.id))throw Error('Invalid finding scope');ids.add(row.id);
  const f=safeFinding(row);counts[f.severity.toLowerCase()]++;return f;
 });
 const threatDates=Array.isArray(s.supply_chain_summary?.threat_intel)?s.supply_chain_summary.threat_intel:[];
 const dateFor=(source)=>{const v=threatDates.find(x=>x.source===source);return /^\d{4}-\d{2}-\d{2}$/.test(v?.data_date??'')?v.data_date+(v.fresh?'':' (stale)'):'unavailable'};
 const rows=prioritize(normalized,null,intel).slice(0,maxRows).map(f=>{
  const kind=Object.hasOwn(scanner,f.scanner_type)?f.scanner_type:'unknown',secret=kind==='secret';
  const msg=explanation[kind]??['أبلغت الأداة عن نتيجة تحتاج إلى مراجعة.','راجع النتيجة وأعد الفحص بعد التحقق من الإصلاح.'];
  return {kind,scanner:local(kind,scanner),severity:local(f.severity.toLowerCase(),severity),level:f.severity.toLowerCase(),priority:present(f.priority,30),
   title:secret?'مؤشر على سر مكشوف':present(f.title,200),coordinate:secret?'':present([f.resource,f.version,f.cve].filter(Boolean).join(' / '),240),
   fix:secret?'':present(f.fix,100),cause:msg[0],action:msg[1],
   kev:f.kev==='listed'?'معروفة بالاستغلال':f.kev==='not-listed'?'غير مدرجة (لا يعني الأمان)':'غير مُقيّمة',
   epss:typeof f.epss==='number'&&Number.isFinite(f.epss)?(f.epss*100).toFixed(2)+'%':'غير مُقيّمة'};
 });
 const completed=kinds.filter(k=>t.get(k)==='completed').length;
 const mode=modes[s.scan.execution_mode]??'غير موثّق';
 const full=['real','isolated'].includes(s.scan.execution_mode)&&completed===4&&s.scan.status==='completed';
 const policy=s.security_gate?.scan_id===s.scan.id?({blocked:'محظور',passed:'اجتاز',pending:'قيد التقييم'}[s.security_gate.decision]??'غير متاح'):'غير متاح';
 return {id:s.scan.id,project:UUID.test(s.scan.project_id)?s.scan.project_id:'غير متاح',zip:s.scan.source_kind==='zip',commit:s.scan.source_kind==='zip'?(/^[a-f0-9]{64}$/.test(s.scan.archive_sha256??'')?s.scan.archive_sha256:'غير متاح'):(/^[a-f0-9]{40}$/.test(s.scan.commit_sha??'')?s.scan.commit_sha:'غير متاح'),
  date:Number.isFinite(Date.parse(s.scan.completed_at))?new Date(s.scan.completed_at).toISOString().replace('T',' ').slice(0,19)+' UTC':'غير متاح',
  status:local(s.scan.status,statuses),mode,full,completed,policy,total:s.findings.length,components:s.components.length,reviewCount:s.package_reviews.length,
  score:Number.isFinite(s.risk?.scanner_score)?s.risk.scanner_score:'غير مُقيّم',counts,
  tasks:kinds.map(k=>({scanner:scanner[k],status:local(t.get(k),statuses),complete:t.get(k)==='completed'})),
  intel:threatDates.length?{kev:dateFor('kev'),epss:dateFor('epss')}:intel?.status==='available'?{kev:intel.kev_date,epss:intel.epss_date}:null,rows};
}

// Binary PDF writer: byte offsets and binary JPEG streams, no third-party
// network services. Native browser shaping handles Arabic and mixed scripts.
export function imagePDF(images,width,height){
 if(!Array.isArray(images)||images.length<1||images.length>21||!Number.isInteger(width)||!Number.isInteger(height)||width<=0||height<=0)throw Error('Invalid PDF pages');
 const enc=new TextEncoder(),parts=[],offsets=[0];let length=0;
 const add=v=>{const b=typeof v==='string'?enc.encode(v):v;parts.push(b);length+=b.byteLength};
 function obj(n,body){offsets[n]=length;add(n+' 0 obj\n');body();add('\nendobj\n')}
 add('%PDF-1.4\n');add(new Uint8Array([37,226,227,207,211,10]));
 obj(1,()=>add('<< /Type /Catalog /Pages 2 0 R /Lang (ar) >>'));
 obj(2,()=>add('<< /Type /Pages /Count '+images.length+' /Kids ['+images.map((_,i)=>(3+i*3)+' 0 R').join(' ')+'] >>'));
 for(let i=0;i<images.length;i++){
  const jpg=images[i],n=3+i*3;
  if(!(jpg instanceof Uint8Array)||jpg.length<4||jpg[0]!==255||jpg[1]!==216||jpg.at(-2)!==255||jpg.at(-1)!==217||jpg.length>8*1024*1024)throw Error('Invalid image page');
  obj(n,()=>add('<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /XObject << /Im '+(n+1)+' 0 R >> >> /Contents '+(n+2)+' 0 R >>'));
  obj(n+1,()=>{add('<< /Type /XObject /Subtype /Image /Width '+width+' /Height '+height+' /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length '+jpg.length+' >>\nstream\n');add(jpg);add('\nendstream')});
  const stream='q\n595 0 0 842 0 0 cm\n/Im Do\nQ\n';
  obj(n+2,()=>add('<< /Length '+stream.length+' >>\nstream\n'+stream+'endstream'));
 }
 const start=length;add('xref\n0 '+offsets.length+'\n0000000000 65535 f \n');
 for(const off of offsets.slice(1))add(String(off).padStart(10,'0')+' 00000 n \n');
 add('trailer\n<< /Size '+offsets.length+' /Root 1 0 R >>\nstartxref\n'+start+'\n%%EOF\n');
 const result=new Uint8Array(length);let p=0;for(const b of parts){result.set(b,p);p+=b.length}return result;
}

let loaded;
async function font(){
 if(!loaded){loaded=(async()=>{const face=new FontFace('DepscopeArabic',`url("${new URL('./assets/NotoSansArabic-Regular.ttf',import.meta.url)}")`);await face.load();document.fonts.add(face)})().catch(e=>{loaded=null;throw e})}await loaded;
}
const colors={ink:'#102536',teal:'#006b65',muted:'#475b6b',pale:'#edf3f5',red:'#b42338',orange:'#9b5107',white:'#fff'};
const palette={critical:colors.red,high:'#c04a32',medium:colors.orange,low:colors.teal,info:'#345c91',unknown:'#64748b'};
export async function securityPDFArabic(snapshot){
 const m=arabicReportModel(snapshot);await font();
 const scale=2.5,W=595,H=842,canvas=document.createElement('canvas');canvas.width=Math.round(W*scale);canvas.height=Math.round(H*scale);
 const c=canvas.getContext('2d',{alpha:false});if(!c)throw Error('PDF renderer unavailable');
 const images=[],perPage=4,pages=1+Math.ceil(m.rows.length/perPage);
 const box=(x,y,w,h,color)=>{c.fillStyle=color;c.fillRect(x,y,w,h)};
 function style(n,bold,dir){c.font=`${bold?'bold ':''}${n}px DepscopeArabic, Arial, sans-serif`;c.direction=dir;c.textAlign=dir==='rtl'?'right':'left';c.textBaseline='alphabetic'}
 function line(str,x,y,n=12,color=colors.ink,bold=false,dir='rtl',max=515){
  style(n,bold,dir);let s=String(str);if(c.measureText(s).width>max){while(s.length&&c.measureText(s+'…').width>max)s=s.slice(0,-1);s+='…'}c.fillStyle=color;c.fillText(s,x,y);
 }
 function wrap(str,x,y,max,n=12,color=colors.ink,bold=false,maxLines=2,dir='rtl',leading=19){
  style(n,bold,dir);const words=String(str).split(/\s+/);let cur='',lines=[];
  for(const word of words){const next=cur?cur+' '+word:word;if(cur&&c.measureText(next).width>max){lines.push(cur);cur=word}else cur=next}if(cur)lines.push(cur);
  const truncated=lines.length>maxLines;lines=lines.slice(0,maxLines);if(truncated)lines[lines.length-1]+='…';
  lines.forEach((s,i)=>line(s,x,y+i*leading,n,color,bold,dir,max));return lines.length;
 }
 function start(title,page){
  c.setTransform(scale,0,0,scale,0,0);box(0,0,W,H,colors.white);box(0,0,W,108,colors.ink);box(W-8,0,8,108,'#15c5a8');
  line('DEPSCOPE / SUPPLY CHAIN SECURITY',38,29,10,'#a0eadb',true,'ltr',400);
  line(title,557,77,25,colors.white,true);line('معرّف الفحص',557,131,10,colors.muted);line(m.id,38,131,10,colors.muted,false,'ltr',410);
  box(38,792,519,1,colors.pale);line('تقرير خاص - للمراجعين المصرح لهم فقط',557,815,10,colors.muted);line(page+' / '+pages,38,815,10,colors.teal,true,'ltr');
 }
 async function finish(){const blob=await new Promise(resolve=>canvas.toBlob(resolve,'image/jpeg',0.94));if(!blob)throw Error('PDF page export failed');images.push(new Uint8Array(await blob.arrayBuffer()))}
 start('تقرير الأمان - نظرة عامة',1);
 line('المشروع',557,153,10,colors.muted);line(m.project,38,153,10,colors.muted,false,'ltr');
 line('وقت الانتهاء',557,173,10,colors.muted);line(m.date,38,173,10,colors.muted,false,'ltr');
 line(m.zip?'بصمة الملف':'نسخة المصدر',557,193,10,colors.muted);line(m.commit,38,193,10,colors.muted,false,'ltr',400);
 const metrics=[['إجمالي النتائج',m.total],['المهام المكتملة',m.completed+'/4'],['المكونات',m.components],['درجة الخطر',m.score]];
 metrics.forEach(([label,v],i)=>{const x=38+(3-i)*132;box(x,211,123,68,colors.pale);line(label,x+113,235,11,colors.muted,false,'rtl',109);line(v,x+113,264,20,colors.ink,true,'rtl',109)});
 line('توزيع الخطورة',557,310,15,colors.ink,true);line('تغطية أدوات الفحص',280,310,15,colors.ink,true);
 levels.forEach((k,i)=>{const y=336+i*23;line(severity[k],557,y,11,palette[k],true);box(335,y-8,124,7,colors.pale);box(459-Math.round(124*m.counts[k]/Math.max(1,...Object.values(m.counts))),y-8,Math.round(124*m.counts[k]/Math.max(1,...Object.values(m.counts))),7,palette[k]);line(m.counts[k],310,y,11,colors.ink,true,'ltr')});
 m.tasks.forEach((t,i)=>{const y=336+i*27;line(t.scanner,280,y,10,colors.ink,false,'rtl',146);line(t.status,38,y,10,t.complete?colors.teal:colors.red,true,'ltr',91)});
 line('حالة الفحص: '+m.status,280,452,11,colors.ink,true);line('بوابة الأمان: '+m.policy,280,474,11,colors.ink,true);
 box(38,491,519,66,m.full?colors.pale:'#fff1e6');
 line(m.full?'اكتملت المهام المطلوبة':'تغطية ناقصة أو نتائج غير موثقة',545,515,14,m.full?colors.teal:colors.red,true);
 wrap(m.full?'راجع النتائج والأدلة المتبقية قبل اتخاذ قرار الإصدار.':'غياب النتائج أو اكتمال بعض المهام لا يثبت أن المشروع آمن.',545,537,494,11,colors.ink);
 line('معلومات التهديدات',557,588,15,colors.ink,true);
 line(m.intel?'KEV '+m.intel.kev+'   /   EPSS '+m.intel.epss:'لا توجد بيانات حديثة متاحة',m.intel?38:557,612,11,colors.muted,false,m.intel?'ltr':'rtl');
 line('عدد تقييمات الحزم: '+m.reviewCount+'   |   نوع الفحص: '+m.mode,557,636,11,colors.muted);
 line('الخطوات التالية',557,666,15,colors.ink,true);
 line('١. راجع النتائج ذات الأولوية العالية وتحقق من الأدلة الناقصة.',557,690,11);
 line('٢. غيّر بيانات الاعتماد المكشوفة وتحقق من توافق الإصدارات المُصلحة.',557,713,11);
 line('٣. أعد الفحص بعد الإصلاح وقارن النتيجة بنفس نطاق التغطية.',557,736,11);
 line('يعرض التقرير '+m.rows.length+' من '+m.total+' نتيجة. التفاصيل الكاملة في تقرير JSON.',557,766,10,colors.muted);
 await finish();
 for(let i=0;i<m.rows.length;i+=perPage){
  start('النتائج ذات الأولوية',2+i/perPage);
  m.rows.slice(i,i+perPage).forEach((r,j)=>{
   const y=148+j*155;box(38,y,519,146,j%2===0?colors.pale:'#f8fafb');box(552,y,5,146,palette[r.level]??colors.muted);
   line(r.scanner+' | '+r.severity,542,y+20,11,palette[r.level]??colors.ink,true,'rtl',385);
   line(r.priority,48,y+20,10,colors.teal,true,'ltr',100);
   line(r.title||'نتيجة فحص',542,y+40,11,colors.ink,true,'rtl',490);
   line(r.coordinate||(r.kind==='secret'?'البيانات الحساسة محجوبة':'لا يوجد معرّف حزمة أو تنبيه'),r.coordinate?48:542,y+57,10,colors.muted,false,r.coordinate?'ltr':'rtl',490);
   line('السبب: '+r.cause,542,y+77,10,colors.ink,false,'rtl',490);
   wrap('الإجراء: '+r.action,542,y+96,490,10,colors.ink,false,2,'rtl',15);
   if(r.fix)line('إصدار مُبلغ عنه: '+r.fix,542,y+124,10,colors.teal,false,'rtl',490);
   if(['dependency','container'].includes(r.kind))line('KEV: '+r.kev+' | EPSS: '+r.epss,542,y+139,9,colors.muted,false,'rtl',490);
  });
  await finish();
 }
 return imagePDF(images,canvas.width,canvas.height);
}
