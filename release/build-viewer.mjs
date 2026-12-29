import fs from 'node:fs';
const read=path=>fs.readFileSync(new URL(path,import.meta.url),'utf8');
const bundle=['src/contracts.mjs','src/report.mjs','tests/sample.mjs'].map(file=>
  read('../frontend-phase3/'+file).replace(/^import .*$/gm,'').replace(/^export /gm,'')
).join('\n');
fs.writeFileSync(new URL('../Open_Report.html',import.meta.url),read('viewer.template.html').replace('/* BUNDLE */',()=>bundle));
