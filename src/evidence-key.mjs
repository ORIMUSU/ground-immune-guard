// r20 (DEC-GUARD-0005, founder 11/26 23:44): destination fingerprints in evidence are HMAC(K, ·) with a persistent key
// held OUTSIDE every repo. The path comes from createGuard({evidenceKeyPath}) or the env IMMUNE_GUARD_EVIDENCE_KEY_PATH;
// it is never committed. Fail closed — startup is refused when:
//   - the path is missing or not ABSOLUTE (a relative path depends on the cwd);
//   - the file is a symlink or not a regular file, has another owner, or its mode is not exactly 0400 or 0600;
//   - the key's own directory has any group/other bit, or another owner;
//   - ANY ancestor directory up to / is a symlink, is group- or world-writable, or is owned by a user other than root or
//     this process. One exception: a root-owned directory with the sticky bit (like /tmp, mode 1777) may be
//     group/world-writable, because others cannot rename or delete entries they do not own there;
//   - the key is not exactly 32 bytes.
// There is no unkeyed fallback. The key bytes never leave this closure: only key_id (first 8 hex of sha256(key); r42 widened to 32,
// r50 digestfix reverts to 8: key_id is a value-INDEPENDENT, unkeyed commitment to the secret key K, emitted on nearly every row;
// widening it only disclosed more of sha256(K) with no security benefit — it is an identifier, not an authenticator) and
// an hmac(domain, value) function are exposed.
import {lstatSync,openSync,readSync,closeSync} from 'node:fs';
import {dirname,isAbsolute,normalize} from 'node:path';
import {createHash,createHmac} from 'node:crypto';

export const EVIDENCE_KEY_ENV='IMMUNE_GUARD_EVIDENCE_KEY_PATH';
const fail=(code)=>{const e=Error(code);e.code=code;return e;};
const me=()=>typeof process.getuid==='function'?process.getuid():null;

// Shared path / mode / ancestor / length checks for the evidence key (K) and the denial-fp key (FPK).
// prefix is 'EVIDENCE_KEY' or 'DENIAL_FP_KEY'. Fail closed: any miss throws, no unkeyed fallback.
// r44: the per-directory rule as a pure function of an lstat result (unchanged rule; exported so the root-owned sticky
// exception is tested without creating anything under /tmp)
export function ancestorAllowed(st,uid){
  if(st.isSymbolicLink()||!st.isDirectory())return false;
  const rootOwned=st.uid===0, mine=uid!=null&&st.uid===uid;
  if(!rootOwned&&!mine)return false;
  const writableByOthers=(st.mode&0o022)!==0, sticky=(st.mode&0o1000)!==0;
  if(writableByOthers&&!(sticky&&rootOwned))return false;
  return true;
}
function checkAncestors(dir,prefix){
  const uid=me();
  for(let d=dir;;d=dirname(d)){
    let st;try{st=lstatSync(d);}catch{throw fail(prefix+'_MISSING');}
    if(!ancestorAllowed(st,uid))throw fail(prefix+'_BAD_ANCESTOR');
    if(d===dirname(d))break;
  }
}

function readKeyBytes(path,prefix){
  if(typeof path!=='string'||!path)throw fail(prefix+'_MISSING');
  if(!isAbsolute(path)||normalize(path)!==path)throw fail(prefix+'_RELATIVE_PATH');
  let st,dst;
  try{st=lstatSync(path);dst=lstatSync(dirname(path));}catch{throw fail(prefix+'_MISSING');}
  if(st.isSymbolicLink()||!st.isFile()||!dst.isDirectory())throw fail(prefix+'_BAD_FILE');
  const fm=st.mode&0o7777;
  if(fm!==0o400&&fm!==0o600)throw fail(prefix+'_BAD_PERMS');
  if((dst.mode&0o077)!==0)throw fail(prefix+'_BAD_PERMS');
  if(me()!=null&&(st.uid!==me()||dst.uid!==me()))throw fail(prefix+'_BAD_OWNER');
  checkAncestors(dirname(path),prefix);
  if(st.size!==32)throw fail(prefix+'_BAD_LENGTH');
  // r33: open / read / close in this function so the key file is not left as a live fd
  // (/proc/<pid>/fd). The 32 bytes stay only in the loadEvidenceKey closure.
  let fd,k;
  try{fd=openSync(path,'r');}catch{throw fail(prefix+'_UNREADABLE');}
  try{
    k=Buffer.alloc(32);
    const n=readSync(fd,k,0,32,0);
    if(n!==32){k.fill(0);throw fail(prefix+'_BAD_LENGTH');}
    return k;
  }catch(e){if(k)k.fill(0);if(e&&e.code&&String(e.code).startsWith(prefix+'_'))throw e;throw fail(prefix+'_UNREADABLE');}
  finally{try{if(fd!==undefined)closeSync(fd);}catch{}}
}

export function loadEvidenceKey(path){
  const k=readKeyBytes(path,'EVIDENCE_KEY');
  // r50 digestfix: EMITTED key_id = first 8 hex (32 bits) of sha256(key), reverting r42's widen-to-32. key_id is an IDENTIFIER,
  // not an authenticator (every replayed value is an HMAC that must still match); it is value-independent and unkeyed, so the
  // secure direction is MINIMAL disclosure of sha256(K), not more. 8 hex distinguishes the few keys in play; collisions negligible.
  // r50b kidstrict: ALSO derive the full 128-bit commitment id32 (first 32 hex of the SAME sha256) and keep it INTERNALLY only.
  // id32 is NEVER written to evidence (r42..r49 wrote 32 hex to every row; r50+ writes only the 8-hex id). It exists so a
  // replayed 32-hex key_id (written by r42..r49) is matched on ALL 32 hex, not just its 8-hex prefix. id32.slice(0,8)===id.
  const full=createHash('sha256').update(k).digest('hex').slice(0,32);
  const id=full.slice(0,8);
  // domain-separated: 'dest' for entry_hash values, 'destid' for destination identifiers (ids, addresses, endpoints)
  const hmac=(raw,domain='dest')=>raw==null?null:createHmac('sha256',k).update(`immune-evidence-${domain}-v1\u0000`+String(raw)).digest('hex');
  return Object.freeze({id,id32:full,hmac});
}

// r20 (ATLAS 11/27 04:22): the denial-fp key (IMMUNE_GUARD_DENIAL_FP_KEY / denialFpKeyPath) uses the same path, mode,
// ancestor, length and fail-closed rules as K. A configured path that fails these checks refuses startup (no carry-only
// fallback, no stamp-and-continue). The key bytes never leave this closure. Fingerprint format is unchanged
// (HMAC-SHA256(FPK, kind+"\0"+v)), so existing human-denial-bound rows under a valid key still verify.
export const DENIAL_FP_KEY_ENV='IMMUNE_GUARD_DENIAL_FP_KEY';
export function loadDenialFpKey(path){
  const k=readKeyBytes(path,'DENIAL_FP_KEY');
  const hmac=(kind,v)=>createHmac('sha256',k).update(String(kind)+'\u0000'+String(v??'')).digest('hex');
  const kid=createHmac('sha256',k).update('kid\u0000').digest('hex');
  return Object.freeze({hmac,kid});
}
