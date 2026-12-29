import {pageWindow} from '../src/m8-quality.mjs';
import {performance} from 'node:perf_hooks';
for(const count of [100,1000,10000,100000]){
 const data=Array.from({length:count},(_,i)=>({name:'fixture-'+i,version:'1',ecosystem:i%2?'npm':'go'}));
 const times=[];
 for(let i=0;i<24;i++){
  const t=performance.now();
  const window=pageWindow(data,['name','ecosystem'],'npm',0);
  if(window.count!==count/2||window.rows.length!==25)throw Error('wrong result');
  if(i>=4)times.push(performance.now()-t);
 }
 times.sort((a,b)=>a-b);
 console.log(JSON.stringify({rows:count,runs:20,median_ms:+((times[9]+times[10])/2).toFixed(3),p95_ms:+times[18].toFixed(3)}));
}
