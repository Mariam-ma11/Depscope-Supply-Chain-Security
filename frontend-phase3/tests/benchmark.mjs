import {sample} from './sample.mjs';
import {securityPDF} from '../src/report.mjs';
import {performance} from 'node:perf_hooks';
const d=sample(), base=d.findings;
for(const size of [100,1000,10000]){
  d.findings=Array.from({length:size},(_,i)=>({...base[i%4],id:String(i)}));
  const times=[];
  for(let i=0;i<24;i++){
    const start=performance.now();
    const pdf=securityPDF(d);
    if(!pdf.includes('60 of '+size+' findings'))throw Error('incorrect finding count');
    if(i>=4)times.push(performance.now()-start);
  }
  times.sort((a,b)=>a-b);
  console.log(JSON.stringify({node:process.version,findings:size,runs:20,median_ms:+((times[9]+times[10])/2).toFixed(2),p95_ms:+times[18].toFixed(2)}));
}
