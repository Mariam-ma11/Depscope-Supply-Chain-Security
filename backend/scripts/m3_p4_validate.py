"""Independent supported-subset SBOM acceptance; no network or secrets."""
import argparse, hashlib, json, re, sys, time
from pathlib import Path
from collections import deque
MAX=16*1024*1024

def require(ok,msg):
    if not ok: raise ValueError(msg)
def read(path):
    with open(path,'rb') as f: raw=f.read(MAX+1)
    require(len(raw)<=MAX,'input exceeds size limit'); return raw

def inspect(raw, api=None, scan=None):
    require(len(raw)<=MAX,'SBOM exceeds size limit')
    d=json.loads(raw); require(isinstance(d,dict),'expected object')
    require(d.get('bomFormat')=='CycloneDX' and isinstance(d.get('specVersion'),str) and bool(re.fullmatch(r'1\.[0-9]+',d['specVersion'])),'invalid header')
    rows=d.get('components',[]); deps=d.get('dependencies',[]); meta=d.get('metadata',{})
    require(isinstance(rows,list) and isinstance(deps,list) and isinstance(meta,dict),'invalid collections')
    root=meta.get('component',{}); require(isinstance(root,dict),'invalid root')
    refs=set(); purls=set()
    for c in [root]+rows:
        require(isinstance(c,dict),'invalid component')
        for k in ('bom-ref','name','version','purl'):
            require(isinstance(c.get(k,''),str),'invalid component field')
        if c is not root: require(bool(c.get('name','').strip()),'missing component name')
        r=c.get('bom-ref'); p=c.get('purl')
        if r: require(r not in refs,'duplicate BOM ref'); refs.add(r)
        if p:
            require(p.startswith('pkg:') and '/' in p and not any(x.isspace() for x in p),'invalid PURL shape')
            if c is not root: purls.add(p)
    graph={}
    for e in deps:
        require(isinstance(e,dict) and isinstance(e.get('ref'),str) and e['ref'] in refs,'unknown graph source')
        targets=e.get('dependsOn',[]); require(isinstance(targets,list),'invalid targets')
        for t in targets:
            require(isinstance(t,str) and t in refs,'unknown graph target'); graph.setdefault(e['ref'],set()).add(t)
    r=root.get('bom-ref'); direct=None; trans=None
    if r:
        direct=graph.get(r,set())-{r}; seen={r}; q=deque([r])
        while q:
            for t in graph.get(q.popleft(),()):
                if t not in seen: seen.add(t); q.append(t)
        trans=seen-direct-{r}
    digest=hashlib.sha256(raw).hexdigest()
    if api is not None:
        require(isinstance(api,dict) and isinstance(scan,str) and bool(re.fullmatch(r'[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}',scan)) and api.get('scan_id')==scan,'scan mismatch')
        docs=api.get('documents'); inventory=api.get('components'); require(isinstance(docs,list) and len(docs)==1 and isinstance(inventory,list),'invalid API inventory')
        doc=docs[0]; require(isinstance(doc,dict) and doc.get('scan_id')==scan and doc.get('format')=='cyclonedx-json' and doc.get('spec_version')==d['specVersion'] and doc.get('sha256')==digest and doc.get('relative_path')==scan+'/bom.cdx.json','document mismatch')
        ids=set(); actual=set()
        for c in inventory:
            require(isinstance(c,dict) and c.get('scan_id')==scan and isinstance(c.get('id'),str) and c['id'] and c['id'] not in ids,'duplicate or cross-scan row'); ids.add(c['id'])
            p=c.get('purl'); require(p is None or isinstance(p,str),'invalid API PURL')
            if p: actual.add(p)
        require(actual==purls,'PURL inventory mismatch')
    return dict(components=len(rows),unique_purls=len(purls),edges=sum(map(len,graph.values())),direct=None if direct is None else len(direct),transitive=None if trans is None else len(trans),sha256=digest,api_checked=api is not None)

def main():
    p=argparse.ArgumentParser(); p.add_argument('bom'); p.add_argument('--api'); p.add_argument('--scan'); a=p.parse_args()
    try: print(json.dumps(inspect(read(a.bom),json.loads(read(a.api)) if a.api else None,a.scan),indent=2))
    except (ValueError,TypeError,OSError,RecursionError): print('FAIL: invalid SBOM or API evidence',file=sys.stderr); return 1
    return 0
if __name__=='__main__': sys.exit(main())
