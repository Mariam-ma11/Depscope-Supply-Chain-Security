// Preserve wire statuses for gate decisions, export JSON and polling.
export function coverageLabel(status){
 return status==='partial'?'Coverage gaps':status==='not_run'?'Not run':status;
}
export function reasonLabel(reason){
 return typeof reason==='string'?reason.replace(/\bpartial\b/gi,'limited'):reason;
}
