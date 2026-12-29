export function sbomInventory(scan, components, documents) {
 if (!scan || !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(scan.id) || !['completed','partial','failed'].includes(scan.status)) throw Error('Terminal scan required');
 if (!Array.isArray(components)||!Array.isArray(documents)||documents.length!==1) throw Error('SBOM document unavailable');
 const d=documents[0]; if(d.scan_id!==undefined&&d.scan_id!==scan.id)throw Error('Document scan mismatch'); if(d.format!=='cyclonedx-json'||!/^1\.\d+$/.test(d.spec_version)||!/^([a-f0-9]{64})$/i.test(d.sha256)) throw Error('Invalid SBOM document metadata');
 const ids=new Set(); const rows=components.map(c=>{if(c.scan_id!==undefined&&c.scan_id!==scan.id)throw Error('Component scan mismatch');if(typeof c.id!=='string'||!c.id||ids.has(c.id))throw Error('Duplicate or missing component ID');ids.add(c.id);return {name:String(c.name??''),version:String(c.version??''),purl:String(c.purl??''),ecosystem:String(c.ecosystem??'')};});
 return {kind:'depscope-normalized-sbom-inventory',scan_id:scan.id,status:scan.status,document:{format:d.format,spec_version:d.spec_version,sha256:d.sha256},components:rows,notice:'Normalized API inventory only; not original CycloneDX bytes. Dependency edges unavailable.'};
}
