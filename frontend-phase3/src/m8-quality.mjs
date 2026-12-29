import {UUID,list,safeComponent,safeReview,terminal} from './contracts.mjs';

// These checks do not infer missing scan coverage or transform unknown risk into zero.
export function normalizeSBOM(data, scanId) {
  if (!data || data.scan_id !== scanId) throw Error('SBOM scan mismatch');
  const ids = new Set();
  const components = list(data,'components').map(c => {
    if (!c || c.scan_id !== scanId || typeof c.id !== 'string' || !c.id || ids.has(c.id)) throw Error('Component scan mismatch or duplicate');
    ids.add(c.id);
    return {...safeComponent(c),scan_id:scanId};
  });
  const docIDs = new Set();
  const docs = list(data,'documents').map(d => {
    if (!d || d.scan_id !== scanId) throw Error('Document scan mismatch');
    if (typeof d.id === 'string' && d.id) {
      if (docIDs.has(d.id)) throw Error('Duplicate SBOM document');
      docIDs.add(d.id);
    }
    return {scan_id:scanId,format:d.format,spec_version:d.spec_version,sha256:d.sha256};
  });
  return {components,docs};
}
export function normalizeReviews(rows, scanId) {
  return rows.map(r => {
    if (!r || r.scan_id !== scanId) throw Error('Package review scan mismatch');
    return safeReview(r);
  });
}
export function canDownload(scan, scanId, data) {
  return !!(scan && UUID.test(scanId) && scan.id===scanId && terminal(scan.status) && data && Array.isArray(data.errors) && !data.errors.length);
}
export function canDownloadSBOM(scan, scanId, data) {
  if (!scan || scan.id!==scanId || !UUID.test(scanId) || !['completed','partial','failed'].includes(scan.status) || !data || !Array.isArray(data.errors) || data.errors.some(e=>/^(SBOM|Component|Document)/.test(e))) return false;
  const d=data.docs?.[0];
  return data.docs?.length===1 && d?.scan_id===scanId && d.format==='cyclonedx-json' && /^1\.\d+$/.test(d.spec_version) && /^[a-f0-9]{64}$/i.test(d.sha256);
}
export function pageWindow(rows, columns, query, page, size=25) {
  const q=String(query).trim().toLowerCase();
  const filtered=q?rows.filter(row=>columns.some(k=>String(row[k]??'—').toLowerCase().includes(q))):rows;
  const n=Math.max(1,Math.ceil(filtered.length/size)), p=Math.max(0,Math.min(page,n-1));
  return {rows:filtered.slice(p*size,p*size+size),count:filtered.length,p,n};
}

// Bound every request; abort when a scan is changed or disconnected.
export async function withDeadline(operation, signal, ms=20000) {
  const controller=new AbortController();
  let expired=false;
  const abort=()=>controller.abort();
  if(signal?.aborted) abort();
  else signal?.addEventListener('abort',abort,{once:true});
  const timer=setTimeout(()=>{expired=true;abort()},ms);
  try {
    return await operation(controller.signal);
  } catch(e) {
    if(expired) throw Error('API request timed out; refresh or inspect the previous scan before retrying.');
    throw e;
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener('abort',abort);
  }
}
