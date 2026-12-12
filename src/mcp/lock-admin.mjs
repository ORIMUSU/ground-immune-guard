// IMMUNE Guard MCP shell: admin side: `mcp-shell-admin release-stale-lock`. Trusted side; never reachable from an MCP tool.
// MANUAL ONLY: nothing in the shell calls this; there is still no auto-reclaim. It reads the lock file strictly, and releases it ONLY when the holder it names is gone:
//   the recorded boot_id differs from the running one (BOOT), or the recorded pid has no /proc entry (DEAD), or that pid is alive with another start time (START_TIME, pid reuse).
// It REFUSES when the recorded pid is alive with the same start time and the same boot_id (ALIVE), when the lock is malformed, or when /proc cannot be read (fail-closed).
// After a release it takes the lock itself (acquireInstanceLock, the same function the shell uses), opens the block store, appends ONE lock_release line, and closes (which
// removes its own lock). If that logging fails the stale lock is already gone and the code says so (ADMIN_RELEASED_NOT_LOGGED).
// N1: BEFORE it touches the lock it checks, read-only, that the store has room for its two normal events (start + lock_release) outside the reserve;
// if it has not, it REFUSES with ADMIN_LOCK_STORE_FULL and the stale lock is left exactly as it is.
// N1 rest: also BEFORE it touches the lock, it REFUSES and leaves the stale lock exactly as it is when
//   - the store cannot be inspected (missing although the config says it exists, unreadable, wrong owner/mode/type, symlink, hard link, torn, corrupt, broken chain)
//     -> ADMIN_LOCK_STORE_UNREADABLE;
//   - the store cannot be opened for append -> ADMIN_LOCK_STORE_UNWRITABLE;
//   - its own /proc entry cannot be read (it could not take its own lock to log) -> ADMIN_LOCK_PROC_UNREADABLE.
// Remaining window (recorded, not closed): an I/O failure or a change of the store AFTER these checks (between the check and the log) still ends in ADMIN_RELEASED_NOT_LOGGED.
// Every refusal is one code line.
// env: {ownerUid (integer, or TEST-ONLY function), now, proc (TEST-ONLY {readStat,readBootId}), fs (TEST-ONLY partial override), pid (TEST-ONLY the admin's own pid for its own lock)}.
import {dirname} from 'node:path';
import {openSync,readSync,closeSync,fstatSync,lstatSync,unlinkSync,constants as C} from 'node:fs';
import {parseStrict} from './strict-json.mjs';
import {acquireInstanceLock,removeLockIfSame,parseProcStart,REAL_PROC,BOOT_ID_RE,PROC_START_RE} from './instance-lock.mjs';
import {openBlockStoreCore,adminLogRoom} from './block-store-core.mjs';
export const ADMIN_CODES=Object.freeze({
  PARENT:'ADMIN_LOCK_PARENT',NO_LOCK:'ADMIN_LOCK_NONE',BAD:'ADMIN_LOCK_BAD',MALFORMED:'ADMIN_LOCK_MALFORMED',ALIVE:'ADMIN_LOCK_ALIVE',PROC:'ADMIN_LOCK_PROC_UNREADABLE',
  RELEASE_FAILED:'ADMIN_LOCK_RELEASE_FAILED',STORE_FULL:'ADMIN_LOCK_STORE_FULL',STORE_UNREADABLE:'ADMIN_LOCK_STORE_UNREADABLE',STORE_UNWRITABLE:'ADMIN_LOCK_STORE_UNWRITABLE',NOT_LOGGED:'ADMIN_RELEASED_NOT_LOGGED',INTERNAL:'ADMIN_INTERNAL',USAGE:'ADMIN_USAGE'});
const A=ADMIN_CODES;
const REAL_FS={openSync,readSync,closeSync,fstatSync,lstatSync,unlinkSync};
const uidOf=(spec,p)=>Number.isInteger(spec)?spec:typeof spec==='function'?spec(p):NaN;
const KEYS=['pid','started_at','proc_start','boot_id'];
const ISO=/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/;
const MAX_LOCK_BYTES=512;
/** reads the lock file strictly; {ok:true,rec,mine:{ino,dev}} | {ok:false,code} */
function inspectLock(fs,lockPath,env){
  const dir=dirname(lockPath);let fd=null;
  try{
    const ds=fs.lstatSync(dir);
    if(ds.isSymbolicLink()||!ds.isDirectory())return {ok:false,code:A.PARENT};
    if(ds.uid!==uidOf(env.ownerUid,dir))return {ok:false,code:A.PARENT};
    if((ds.mode&0o022)!==0)return {ok:false,code:A.PARENT};
    let l;try{l=fs.lstatSync(lockPath);}catch(e){return {ok:false,code:e&&e.code==='ENOENT'?A.NO_LOCK:A.BAD};}
    if(l.isSymbolicLink()||!l.isFile())return {ok:false,code:A.BAD};
    fd=fs.openSync(lockPath,C.O_RDONLY|C.O_NOFOLLOW);const f=fs.fstatSync(fd);
    if(!f.isFile()||f.ino!==l.ino||f.dev!==l.dev)return {ok:false,code:A.BAD};
    if(f.nlink!==1)return {ok:false,code:A.BAD};
    if(f.uid!==uidOf(env.ownerUid,lockPath)||(f.mode&0o7777)!==0o600)return {ok:false,code:A.BAD};
    if(f.size<1||f.size>MAX_LOCK_BYTES)return {ok:false,code:A.MALFORMED};
    const buf=Buffer.alloc(f.size);let n=0;while(n<f.size){const r=fs.readSync(fd,buf,n,f.size-n,n);if(r<=0)break;n+=r;}
    if(n!==f.size)return {ok:false,code:A.MALFORMED};
    const text=buf.toString('utf8');
    let o;try{o=parseStrict(text.endsWith('\n')?text.slice(0,-1):text);}catch{return {ok:false,code:A.MALFORMED};}
    if(o===null||typeof o!=='object'||Array.isArray(o))return {ok:false,code:A.MALFORMED};
    const ks=Object.keys(o);
    if(ks.length!==KEYS.length||!KEYS.every((k,i)=>ks[i]===k))return {ok:false,code:A.MALFORMED};
    if(!Number.isInteger(o.pid)||o.pid<1||o.pid>4194304)return {ok:false,code:A.MALFORMED};
    if(typeof o.started_at!=='string'||!ISO.test(o.started_at)||new Date(o.started_at).toISOString()!==o.started_at)return {ok:false,code:A.MALFORMED};
    if(typeof o.proc_start!=='string'||!PROC_START_RE.test(o.proc_start))return {ok:false,code:A.MALFORMED};
    if(typeof o.boot_id!=='string'||!BOOT_ID_RE.test(o.boot_id))return {ok:false,code:A.MALFORMED};
    return {ok:true,rec:{pid:o.pid,started_at:o.started_at,proc_start:o.proc_start,boot_id:o.boot_id},mine:{ino:f.ino,dev:f.dev}};
  }catch{return {ok:false,code:A.BAD};}
  finally{if(fd!==null)try{fs.closeSync(fd);}catch{}}
}
/** 'ALIVE' | 'BOOT' | 'DEAD' | 'START_TIME' | null (cannot tell -> the caller refuses) */
function staleness(rec,proc){
  let boot;try{boot=proc.readBootId();}catch{return null;}
  if(typeof boot!=='string'||!BOOT_ID_RE.test(boot))return null;
  if(boot!==rec.boot_id)return 'BOOT';
  let text;try{text=proc.readStat(rec.pid);}catch(e){return e&&(e.code==='ENOENT'||e.code==='ESRCH')?'DEAD':null;}
  const start=parseProcStart(text);if(start===null)return null;
  return start===rec.proc_start?'ALIVE':'START_TIME';
}
/**
 * release-stale-lock. cfg = the loader's config ({lock_path, block_store:{path,dir,exists}}). Never throws.
 * -> {ok:true,reason} | {ok:false,rc:2,code,stderr:'<CODE>\n'}
 */
export function releaseStaleLockCore(cfg,env){
  const refuse=(code)=>({ok:false,rc:2,code,stderr:code+'\n'});
  try{
    if(!cfg||typeof cfg.lock_path!=='string'||!cfg.block_store||typeof env.now!=='function')return refuse(A.INTERNAL);
    const fs={...REAL_FS,...(env.fs??{})},proc=env.proc??REAL_PROC;
    const ins=inspectLock(fs,cfg.lock_path,env);if(!ins.ok)return refuse(ins.code);
    const why=staleness(ins.rec,proc);
    if(why===null)return refuse(A.PROC);
    if(why==='ALIVE')return refuse(A.ALIVE);
    const room=adminLogRoom(cfg.block_store,{ownerUid:env.ownerUid,fs:env.fs,caps:env.caps});
    if(!room.ok)return refuse(A.STORE_UNREADABLE);   // lock untouched
    if(room.writable!==true)return refuse(A.STORE_UNWRITABLE);   // lock untouched
    if(room.room!==true)return refuse(A.STORE_FULL);   // lock untouched
    let own=null;try{own=parseProcStart(proc.readStat(env.pid??process.pid));}catch{}
    if(own===null)return refuse(A.PROC);   // lock untouched; acquireInstanceLock would fail
    if(!removeLockIfSame(fs,cfg.lock_path,ins.mine))return refuse(A.RELEASE_FAILED);                   // the SAME removal function as the holder's release()
    // from here the stale lock is gone: take our own lock, log one line, close
    const lock=acquireInstanceLock(cfg.lock_path,{ownerUid:env.ownerUid,now:env.now,pid:env.pid,proc,fs:env.fs});
    if(!lock.ok)return refuse(A.NOT_LOGGED);
    const o=openBlockStoreCore(cfg.block_store,{ownerUid:env.ownerUid,now:env.now,lock,fs:env.fs,caps:env.caps});
    if(!o.ok){lock.release();return refuse(A.NOT_LOGGED);}
    const r=o.store.recordLockRelease({pid:ins.rec.pid,proc_start:ins.rec.proc_start,boot_id:ins.rec.boot_id,reason:why});
    o.store.close();
    if(!r.ok)return refuse(A.NOT_LOGGED);
    return {ok:true,reason:why};
  }catch{return refuse(A.INTERNAL);}
}
