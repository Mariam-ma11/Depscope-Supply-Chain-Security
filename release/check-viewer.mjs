import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';

// Exercise the bundled script with a tiny in-memory DOM. Browser rendering
// and the full React dashboard have their own Playwright release test.
const read=name=>readFileSync(new URL('../'+name,import.meta.url),'utf8');
const html=read('Open_Report.html');
const js=html.split('<script type="module">')[1].split('</script>')[0];
const elements=new Map();
let blob,download;
function element(tag) {
  return {tag,value:'',children:[],dataset:{},append(e){this.children.push(e)},
    replaceChildren(){this.children=[]},click(){if(tag==='a')download=this.download;else this.onclick?.()}};
}
for(const [,id] of html.matchAll(/ id="([^"]+)"/g))elements.set(id,element(id));
const get=id=>elements.get(id);
vm.runInNewContext(js,{
  document:{createElement:element,getElementById:get},Blob,
  URL:{createObjectURL(b){blob=b;return 'blob:local'}},setTimeout(){}
});
assert.equal(get('rows').children.length,4);
get('filter').value='HIGH';get('filter').onchange();
assert.equal(get('rows').children.length,1);
get('scanner').value='secret';get('scanner').onchange();assert.equal(get('rows').children.length,0);
get('scanner').value='dependency';get('scanner').onchange();assert.equal(get('rows').children.length,1);
get('q').value='no-match';get('q').oninput();assert.equal(get('rows').children.length,0);
get('sample').click();assert.equal(get('rows').children.length,4);
const load=text=>get('file').onchange({target:{files:[{size:text.length,text:async()=>text}]}});
const original=read('delivery/DEPSCOPE_Sample_MOCK.json');
await load(original);
assert.match(get('notice').textContent,/Imported/);
get('pdf').click();
assert.match(download,/security.pdf$/);
assert.equal(await blob.text(),read('delivery/DEPSCOPE_Sample_MOCK.pdf'));
const big=JSON.parse(original);big.findings=Array(41).fill(big.findings[0]);
await load(JSON.stringify(big));get('next').click();get('next').click();
assert.equal(get('rows').children.length,1);get('prev').click();assert.equal(get('rows').children.length,20);
await load('{}');assert.ok(get('pdf').disabled);
console.log('PASS: bundled viewer with simulated DOM (Node). Sample, combined severity/scanner filter, search, reset, JSON import, pagination, invalid file rejection and identical PDF bytes.');
// A slow import must not override a newer explicit demo selection.
let releaseRead;
const slow=get('file').onchange({target:{files:[{size:original.length,text:()=>new Promise(resolve=>{releaseRead=resolve})}]}});
assert.equal(get('pdf').disabled,true);
get('sample').click();
releaseRead(original);await slow;
assert.match(get('notice').textContent,/Demo data/);
assert.equal(get('pdf').disabled,false);
console.log('PASS: slow import cannot override newer selection.');
