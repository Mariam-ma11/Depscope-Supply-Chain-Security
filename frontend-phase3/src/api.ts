import {withDeadline} from './m8-quality.mjs';
import {UUID,list,pageCheck} from './contracts.mjs';
export type Obj=Record<string,any>;
const publicErrors:Record<string,string>={
 DUPLICATE_PROJECT:'This repository and branch are already connected. Open the existing project from Projects, or choose a different branch.',
 INVALID_REQUEST:'The submitted input or permission confirmation is invalid. Review the form and retry.',
 ZIP_ENCRYPTION_UNAVAILABLE:'ZIP uploads are temporarily unavailable until the operator configures encryption.',
 QUEUE_FULL:'The scan queue is busy. Wait briefly and retry the same request.',
 ZIP_TOO_LARGE:'ZIP exceeds 8 MiB compressed. Remove generated dependencies or reduce the archive.',
 ZIP_EMPTY:'Choose a non-empty ZIP with regular project files.',
 ZIP_INVALID:'ZIP is corrupt or unreadable. Recreate it from trusted files.',
 ZIP_UNSAFE_PATH:'ZIP contains unsafe paths. Remove absolute paths, parent traversal, backslashes and .git entries.',
 ZIP_SPECIAL_FILE:'ZIP contains symbolic links or special files. Include regular files and directories only.',
 ZIP_UNSUPPORTED:'Use an unencrypted standard ZIP with supported compression.',
 ZIP_PATH_CONFLICT:'ZIP contains duplicate or conflicting paths. Recreate it from a clean directory.',
 ZIP_PATH_DEPTH:'ZIP paths exceed 64 directory levels. Reduce nesting.',
 ZIP_ENTRY_LIMIT:'ZIP exceeds 20,000 files and directories. Remove generated files or split the project.',
 ZIP_FILE_LIMIT:'A ZIP entry expands beyond 25 MiB. Remove large files.',
 ZIP_EXPANDED_LIMIT:'ZIP expands beyond 250 MiB. Remove generated files or split the project.',
 ZIP_VALIDATION_TIMEOUT:'ZIP validation timed out. Reduce the archive and retry.'
};
export class ApiError extends Error {constructor(public status:number,public code=''){super(Object.hasOwn(publicErrors,code)?publicErrors[code]:`API HTTP ${status}${status===401?' — authentication required':status===403?' — permission denied':status===404?' — not found or unavailable':''}`)}}
// Never display arbitrary server text or raw archive contents. Only known public codes.
async function responseError(r:Response){let code='';if([400,409,413,422,429,503].includes(r.status)){try{const v=await r.json();if(typeof v?.error?.code==='string'&&Object.hasOwn(publicErrors,v.error.code))code=v.error.code}catch{/* fall back to status */}}if(!code&&r.status===413)code='ZIP_TOO_LARGE';return new ApiError(r.status,code)}

export const idPath=(id:string)=>{if(!UUID.test(id))throw new Error('Enter a valid scan or project UUID');return encodeURIComponent(id)};
export async function request(token:string,path:string,method='GET',body?:object,signal?:AbortSignal):Promise<Obj>{if(!path.startsWith('/api/v1/')||path.includes('..'))throw new Error('Invalid API path');return withDeadline(async (boundedSignal:AbortSignal)=>{const r=await fetch(path,{method,headers:{Accept:'application/json',Authorization:`Bearer ${token}`,...(body?{'Content-Type':'application/json'}:{})},body:body?JSON.stringify(body):undefined,cache:'no-store',credentials:'omit',redirect:'error',signal:boundedSignal});if(!r.ok)throw await responseError(r);if(r.status===204)return {};const data=await r.json();if(!data||typeof data!=='object'||Array.isArray(data))throw new Error('Unexpected API response');return data;},signal);}
export async function pages(token:string,id:string,endpoint:string,key:string,signal:AbortSignal):Promise<Obj[]>{let out:Obj[]=[],total:number|null=null;const seen=new Set<string>();for(let i=0;i<2001;i++){const d=await request(token,`/api/v1/scans/${idPath(id)}/${endpoint}?limit=100&offset=${out.length}`,'GET',undefined,signal);const rows=pageCheck(d,id,key,out.length,total,seen);total=d.total;if(rows.length>100)throw new Error('Oversized result page');out.push(...rows);if(out.length===total)return out;}throw new Error('Result too large');}
export async function getScan(token:string,id:string,project:string,signal?:AbortSignal){const p=`/api/v1/scans/${idPath(id)}`;const d=await request(token,p,'GET',undefined,signal);if(d.scan?.id!==id||d.scan?.project_id!==project)throw new Error('Scan does not belong to the selected project');const td=await request(token,p+'/tasks','GET',undefined,signal);const tasks=list(td,'tasks') as Obj[];
if(td.scan_id!==id || tasks.some(t=>t.scan_id!==id) || new Set(tasks.map(t=>t.scanner_type)).size!==tasks.length)throw new Error('Invalid task scope');
return {scan:d.scan as Obj,tasks};}

export async function uploadZIP(token:string,file:File,requestID:string):Promise<Obj>{
 if(!UUID.test(requestID)||file.size<1||file.size>8*1024*1024)throw Error('Choose a ZIP up to 8 MiB');
 return withDeadline(async(signal:AbortSignal)=>{
  const r=await fetch('/api/v1/phase5/zip-scans?authorized=yes&request_id='+encodeURIComponent(requestID),{method:'POST',headers:{Accept:'application/json',Authorization:`Bearer ${token}`,'Content-Type':'application/zip'},body:file,credentials:'omit',cache:'no-store',redirect:'error',signal});
  if(!r.ok)throw await responseError(r);
  return r.json();
 },undefined,60000);
}
