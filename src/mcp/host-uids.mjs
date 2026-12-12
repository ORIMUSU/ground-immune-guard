// IMMUNE Guard MCP shell: guard_host_uids check (F21-HOST-UIDS-CHECK.md).
// What the Broker does: guard_host_uids is an ALLOW-list of Guard-host peer uids. A call from one of them skips the
// owner-signature check ONLY when guard_uid_enabled is true (off by default). So this shell's own uid must NOT be in that list.
// Two pure functions, both fail-closed:
//   guardHostSkipsOwnerSignature(config, peerUid) -> true ONLY for: config is an object, guard_uid_enabled is exactly boolean true,
//     guard_host_uids is a well-formed list, and peerUid is one of its entries (strict equality). Anything else -> false (do NOT skip).
//   checkShellHostUidsCore(config, getuid) -> throws HostUidsError unless the config is usable AND the shell's uid is known AND the
//     shell's uid is NOT in the list. The in-list refusal does NOT depend on guard_uid_enabled (it can be switched on later).
// hostUidsStartup(config) is the production entry: it takes ONE argument (anything else is ignored), reads the uid from process.getuid,
// never throws, and returns {ok:false, rc:2, code, stderr:'<CODE>\n'} on any problem. It never writes to stdout.
// Limit: this only checks the values the installer copied into the launcher config; it cannot see the Broker's real config.
export const HOST_UIDS_CODES=Object.freeze({
  UNREADABLE:'STARTUP_HOST_UIDS_UNREADABLE',BAD:'STARTUP_HOST_UIDS_BAD',UID_UNKNOWN:'STARTUP_UID_UNKNOWN',
  IS_GUARD_HOST:'STARTUP_SHELL_UID_IS_GUARD_HOST',INTERNAL:'STARTUP_HOST_UIDS_INTERNAL'});
const C=HOST_UIDS_CODES;
export class HostUidsError extends Error{constructor(code){super(code);this.code=code;}}
const fail=(code)=>{throw new HostUidsError(code);};
const UID_MAX=4294967294;
const isObj=(v)=>v!==null&&typeof v==='object'&&!Array.isArray(v);
const validUid=(u)=>Number.isInteger(u)&&u>=0&&u<=UID_MAX;
/** null = well-formed; otherwise a reason string. */
function listProblem(l){
  if(!Array.isArray(l))return 'not-array';
  if(l.some((x)=>typeof x!=='number'))return 'elem-type';
  if(l.some((x)=>!Number.isInteger(x)||x<0||x>UID_MAX))return 'elem-range';
  if(new Set(l).size!==l.length)return 'duplicate';
  return null;
}
export function guardHostSkipsOwnerSignature(config,peerUid){
  try{
    if(!isObj(config))return false;
    const enabled=config.guard_uid_enabled;const list=config.guard_host_uids;
    if(enabled!==true)return false;
    if(listProblem(list)!==null)return false;
    return list.includes(peerUid);
  }catch{return false;}
}
/** Throws HostUidsError; returns a small frozen summary when the shell's uid is known and NOT in the list. */
export function checkShellHostUidsCore(config,getuid){
  if(!isObj(config))fail(C.UNREADABLE);
  const list=config.guard_host_uids;const enabled=config.guard_uid_enabled;
  if(listProblem(list)!==null)fail(C.BAD);
  if(typeof enabled!=='boolean')fail(C.BAD);
  let uid;try{uid=getuid();}catch{fail(C.UID_UNKNOWN);}
  if(!validUid(uid))fail(C.UID_UNKNOWN);
  if(list.includes(uid))fail(C.IS_GUARD_HOST);
  return Object.freeze({shellUid:uid,guardUidEnabled:enabled,hostUidCount:list.length});
}
/** Production entry. One argument; never throws; never writes. */
export function hostUidsStartup(config){
  try{return {ok:true,rc:0,...checkShellHostUidsCore(config,()=>process.getuid())};}
  catch(e){
    const code=e instanceof HostUidsError?e.code:C.INTERNAL;
    return {ok:false,rc:2,code,stderr:code+'\n'};
  }
}
