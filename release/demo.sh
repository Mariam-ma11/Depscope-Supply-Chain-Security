#!/usr/bin/env bash
set -euo pipefail
mkdir /tmp/dashboard
cp -R /input/frontend-phase3/. /tmp/dashboard/
cd /tmp/dashboard
rm -f .env .env.*
npm ci --no-audit --no-fund
npm run build
node --input-type=module <<'JS'
const api='http://127.0.0.1:8090/api/v1';
async function post(path,body){
  const r=await fetch(api+path,{method:'POST',headers:{Authorization:'Bearer '+process.env.DEPSCOPE_RELEASE_TOKEN,'Content-Type':'application/json'},body:body?JSON.stringify(body):undefined});
  if(!r.ok)throw Error('Mock setup failed: '+r.status);
  return r.json();
}
const {project}=await post('/projects',{name:'DEPSCOPE mock demo',repository_url:'https://github.com/example/fixture'});
const {scan}=await post('/projects/'+project.id+'/scans',{});
await post('/scans/'+scan.id+'/execute-mock');
JS
unset DEPSCOPE_RELEASE_TOKEN
./node_modules/.bin/vite preview --host 0.0.0.0 --port 5178 --strictPort &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT
node --input-type=module <<'JS'
for(let i=0;i<60;i++){
  try{if((await fetch('http://127.0.0.1:5178/ready')).ok){console.log('DEPSCOPE_DEMO_READY');process.exit(0)}}catch{}
  await new Promise(resolve=>setTimeout(resolve,500));
}
throw Error('Local preview timed out');
JS
wait "$pid"
