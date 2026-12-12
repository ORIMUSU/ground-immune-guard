// IMMUNE Guard MCP shell: owner clear. Trusted side; never reachable from an MCP tool.
// createClearer() runs the verification order of the owner-clear statement. Any failure refuses; the block stays; the answer is ONE fixed code (no statement, nonce, key or path):
//   1 latch / store integrity (full re-read of both stores)       CLEAR_LATCHED
//   2 shape (exact 7 lines, ASCII, no CR, rebuilt bytes equal)     CLEAR_STATEMENT_BAD
//   3 type / principal / target                                    CLEAR_TYPE_MISMATCH / CLEAR_PRINCIPAL_MISMATCH / CLEAR_NO_SUCH_BLOCK / CLEAR_TARGET_MISMATCH
//   4 clock rollback, then times                                   CLEAR_CLOCK_ROLLBACK / CLEAR_TIME_FORMAT / CLEAR_ISSUED_IN_FUTURE / CLEAR_EXPIRED / CLEAR_TOO_LONG
//   5 nonce unused, store not full (count >= 4096 is full)         CLEAR_NONCE_REUSED / CLEAR_NONCE_STORE_FULL
//   6 signature: verifier(bytes, sig, {namespace: NS_CLEAR, principal}) === true; the nonce is NOT recorded before this    CLEAR_VERIFY_FAILED
//   7 record the nonce: write, fsync(file), fsync(dir) — MUST succeed before anything is cleared; a failure latches       CLEAR_NONCE_FSYNC_FAILED
//   8 append the clear event (write + fsync(file)) and fsync(dir) of the block store; a failure latches                   CLEAR_STORE_WRITE_FAILED
// The latch is for the life of the process: once a store failed, was found changed, or the clock jumped, every later clear is refused, even if the
// cause went away (a restart that passes the start-up checks is the only way back).
// clearCore() is the owner's offline admin session: take the single-instance lock (refused while the shell runs), open the block store and the nonce store, cross-check
// them (a clear whose nonce is not recorded is STARTUP_CLEAR_WITHOUT_NONCE), build the verifier over the root-owned profile, run ONE clear, close.
// The shell reads the result at its next start (it replays the block store). Wiring it to bin/mcp-shell-admin is (not done here).
import {createHash} from 'node:crypto';
import {openSync,fsyncSync,closeSync,constants as C} from 'node:fs';
import {NS_CLEAR,CLEAR_TYPE,CLEAR_CODES,ROLLBACK_MS,parseClearStatement,checkClearTimes} from './clear-statement.mjs';
import {NONCE_CAP,NONCE_RUNTIME_CODES,openNonceStoreCore} from './nonce-store-core.mjs';
import {openBlockStoreCore} from './block-store-core.mjs';
import {acquireInstanceLock} from './instance-lock.mjs';
import {createClearVerifier} from './clear-verifier.mjs';
const K=CLEAR_CODES;
const REAL_FS={openSync,fsyncSync,closeSync};
const sha=(s)=>createHash('sha256').update(s).digest('hex');
/** the nonce hash written to both stores (sha256 of the 64-hex nonce text) */
export const nonceHash=(nonce)=>sha('immune-clear-nonce-v1\n'+nonce);
/** deps: {blockStore, blockDir, nonceStore, verifier, principal, now () => ms, mono () => ms, fs (TEST-ONLY {openSync,fsyncSync,closeSync})} */
export function createClearer(deps){
  const {blockStore,blockDir,nonceStore,verifier,principal,now,mono}=deps;
  const fs={...REAL_FS,...(deps.fs??{})};
  const wall0=now(),mono0=mono();
  let latch=null,clockLatched=false;
  const no=(code)=>({ok:false,code});
  const fsyncDir=(dir)=>{let d=null;try{d=fs.openSync(dir,C.O_RDONLY|C.O_DIRECTORY);fs.fsyncSync(d);return true;}catch{return false;}finally{if(d!==null)try{fs.closeSync(d);}catch{}}};
  const integrity=()=>{
    if(latch!==null)return true;
    if(blockStore.latched()!==null||nonceStore.latched()!==null)return true;
    if(blockStore.verify()!==null||nonceStore.verify()!==null){latch='STORE_INTEGRITY';return true;}
    return false;
  };
  const clockOk=(t)=>{
    if(clockLatched)return false;
    const hw=Math.max(blockStore.highWater(),nonceStore.highWater());
    if(t<hw-ROLLBACK_MS)return false;
    if(Math.abs((t-wall0)-(mono()-mono0))>ROLLBACK_MS){clockLatched=true;return false;}
    return true;
  };
  /** the cheap checks 1-5; null or a code. Run again after the signature (the verify is async). */
  const pre=(bytes)=>{
    if(integrity())return {code:K.LATCHED};
    const p=parseClearStatement(bytes);if(!p.ok)return {code:K.BAD};
    const f=p.fields;
    if(f.type!==CLEAR_TYPE)return {code:K.TYPE};
    if(f.principal!==principal)return {code:K.PRINCIPAL};
    const [key,bsha]=f.target.split(':');
    const b=blockStore.isBlocked(key);
    if(b===null)return {code:K.NO_SUCH_BLOCK};
    if(b.block_sha256!==bsha)return {code:K.TARGET};
    const t=now();
    if(!clockOk(t))return {code:K.ROLLBACK};
    const tc=checkClearTimes(f,t);if(tc!==null)return {code:tc};
    const nh=nonceHash(f.nonce);
    if(nonceStore.has(nh))return {code:K.NONCE_REUSED};
    if(nonceStore.count()>=NONCE_CAP)return {code:K.NONCE_FULL};   // count >= 4096
    return {key,bsha,nh};
  };
  const clear=async(bytes,signature)=>{
    try{
      const a=pre(bytes);if(a.code)return no(a.code);
      let good=false;
      try{good=(await verifier(bytes,signature,{namespace:NS_CLEAR,principal}))===true;}catch{good=false;}
      if(!good)return no(K.VERIFY);
      const b=pre(bytes);if(b.code)return no(b.code);   // the state may have changed during the await
      const r=nonceStore.record(b.nh);
      if(!r.ok){if(r.code===NONCE_RUNTIME_CODES.FULL)return no(K.NONCE_FULL);if(r.code===NONCE_RUNTIME_CODES.DUP)return no(K.NONCE_REUSED);
        latch=latch??'NONCE_RECORD';return no(r.code===NONCE_RUNTIME_CODES.INTEGRITY?K.LATCHED:K.NONCE_FSYNC);}   // nothing is cleared without a durable nonce
      const c=blockStore.recordClear({key:b.key,block_sha256:b.bsha,nonce_h:b.nh});
      if(!c.ok){latch=latch??'CLEAR_RECORD';return no(K.STORE_WRITE);}
      if(!fsyncDir(blockDir)){latch=latch??'CLEAR_DIR_FSYNC';return no(K.STORE_WRITE);}
      return {ok:true,key:b.key};
    }catch{latch=latch??'INTERNAL';return no(K.INTERNAL);}
  };
  return Object.freeze({clear,latched:()=>latch??(clockLatched?'CLOCK':null)});
}
/** start-up cross-check : every clear's nonce hash must be in the nonce store; null or STARTUP_CLEAR_WITHOUT_NONCE */
export function crossCheckStores(blockStore,nonceStore){
  for(const nh of blockStore.clearNonces())if(!nonceStore.has(nh))return K.WITHOUT_NONCE;
  return null;
}
/** Offline admin session. cfg = the config. env: {ownerUid, now, mono, rootUid, sigDir, pid, proc, fs, caps, sshKeygen}. Never throws. */
export async function clearCore(cfg,{statement,signature},env){
  const refuse=(code)=>({ok:false,rc:2,code,stderr:code+'\n'});
  let lock=null,bs=null,ns=null;
  try{
    if(!cfg||!cfg.block_store||!cfg.nonce_store||!cfg.owner_clear||typeof cfg.lock_path!=='string'||!env||typeof env.now!=='function'||typeof env.mono!=='function')return refuse(K.INTERNAL);
    lock=acquireInstanceLock(cfg.lock_path,env);if(!lock.ok){const c=lock.code;lock=null;return refuse(c);}   // refused while the shell runs
    const b=openBlockStoreCore(cfg.block_store,{...env,lock});if(!b.ok)return refuse(b.code);bs=b.store;
    const n=openNonceStoreCore(cfg.nonce_store,{...env,lock});if(!n.ok)return refuse(n.code);ns=n.store;
    const x=crossCheckStores(bs,ns);if(x!==null)return refuse(x);
    let verifier;try{verifier=createClearVerifier(cfg.owner_clear,env);}catch(e){return refuse(typeof e?.code==='string'&&/^[A-Z][A-Z0-9_]{0,63}$/.test(e.code)?e.code:K.INTERNAL);}
    const c=createClearer({blockStore:bs,blockDir:cfg.block_store.dir,nonceStore:ns,verifier,principal:cfg.owner_clear.principal,now:env.now,mono:env.mono,fs:env.fs});
    const r=await c.clear(statement,signature);
    return r.ok?{ok:true,rc:0,key:r.key}:refuse(r.code);
  }catch{return refuse(K.INTERNAL);}
  finally{try{ns&&ns.close();}catch{}try{if(bs)bs.close();else if(lock)lock.release();}catch{}}
}
