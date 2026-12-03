// ssh-keygen -Y verify wrapper (DA §4-2 ii). Spawn without shell, empty env, fixed argv, exit code only (S14).
// The verifier is created for ONE mode ('prod' | 'test'; no default — REVIEW H3) and checks its own configuration
// at creation (REVIEW H2, T-S7/T-S7b): it refuses to exist if the allowed_signers file is not acceptable for that mode.
// In prod it also refuses files that are not root-owned regular files, writable by group/other, symlinks, or whose
// parent directory is not root-owned and non-writable (T-S9b / T-S10 code side; the real root-owned placement is
// verified in DA-D5). REVIEW R4-1: there is NO stat injection here (a `stat` option is refused) and src imports nothing
// from test/. The ownership check always uses the real lstat; ownershipMocked is therefore always false. Tests that need a
// prod verifier without root use test/helpers/prod-sim.mjs, which exists only in test/.
// REVIEW R4-2: a missing allowedSigners / krl / testSigners / founderPin (not given, or no such file) is VERIFY_CONFIG_MISSING.
// REVIEW R2-1: prod is an ALLOW-list. A root-owned pin file (founderPin) lists the SHA256 fingerprints of the founder
// key and its offline backup (Q2; 1..4 entries). Every allowed_signers line must be exactly founder@orimusu with a key
// whose fingerprint is pinned; anything else refuses to start. testSigners is required (R3-1) so the pin can be checked against the test keys.
// REVIEW R2-2: verifiers made here are registered in a module-private WeakMap; verifierInfo() is the only way to
// read that brand, so a hand-made function with .mode='prod' is not accepted by the prod guard.
import {spawn} from 'node:child_process';
import {mkdtempSync,writeFileSync,rmSync,readFileSync,lstatSync} from 'node:fs';
import {tmpdir} from 'node:os';import {join,dirname} from 'node:path';import {createHash} from 'node:crypto';
import {NS,PRINCIPAL} from './approval.mjs';
export const SSH_KEYGEN='/usr/bin/ssh-keygen';
const SIG_RE=/^-----BEGIN SSH SIGNATURE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END SSH SIGNATURE-----\r?\n?$/;
const PRINCIPAL_RE=/^[a-z0-9][a-z0-9._-]*@[a-z0-9.-]+$/;
const NS_SET=new Set(Object.values(NS));
const PROD_NS=new Set([NS.APPROVE,NS.TASK,NS.ADMIN,NS.REGISTRY,NS.RESEND]);
const KEYTYPES=new Set(['ssh-ed25519','sk-ssh-ed25519@openssh.com','ecdsa-sha2-nistp256','ecdsa-sha2-nistp384','ecdsa-sha2-nistp521','sk-ecdsa-sha2-nistp256@openssh.com','ssh-rsa']);
const err=(c)=>Object.assign(Error(c),{code:c});
const GENUINE=new WeakMap();
/** brand check for verifiers created by createSshVerifier (not forgeable from outside this module) */
export function verifierInfo(v){return (typeof v==='function'&&GENUINE.get(v))||null;}
function run(argv,input){return new Promise((res)=>{const p=spawn(SSH_KEYGEN,argv,{env:{},stdio:['pipe','ignore','ignore'],shell:false});
  let done=false;const t=setTimeout(()=>{if(!done)p.kill('SIGKILL');},10000);
  p.on('error',()=>{done=true;clearTimeout(t);res(-1);});p.on('close',(c)=>{done=true;clearTimeout(t);res(c);});
  p.stdin.on('error',()=>{});p.stdin.end(input);});}

/** parse allowed_signers lines strictly: principals [options] keytype base64 [comment] */
export function parseSigners(text){
  const out=[];
  for(const raw of text.split('\n')){
    const l=raw.replace(/\r$/,'').trim();if(!l||l.startsWith('#'))continue;
    const toks=[];let i=0;
    while(i<l.length){while(l[i]===' '||l[i]==='\t')i++;if(i>=l.length)break;let tok='',q=false;
      while(i<l.length&&(q||(l[i]!==' '&&l[i]!=='\t'))){if(l[i]==='"')q=!q;tok+=l[i++];}if(q)throw err('BAD_SIGNERS_LINE');toks.push(tok);}
    const ki=toks.findIndex(t=>KEYTYPES.has(t));if(ki<1||!toks[ki+1])throw err('BAD_SIGNERS_LINE');
    const principals=toks[0];const opts=toks.slice(1,ki).join(' ');const blob=toks[ki+1];
    if(!/^[A-Za-z0-9+/]+=*$/.test(blob))throw err('BAD_SIGNERS_LINE');
    const options={};
    for(const o of opts?splitOpts(opts):[]){const m=/^([A-Za-z-]+)(?:="([^"]*)")?$/.exec(o);if(!m)throw err('BAD_SIGNERS_LINE');options[m[1].toLowerCase()]=m[2]??true;}
    out.push({principals:principals.split(','),options,keytype:toks[ki],blob,fingerprint:'SHA256:'+createHash('sha256').update(Buffer.from(blob,'base64')).digest('base64').replace(/=+$/,'')});
  }
  return out;
}
function splitOpts(s){const r=[];let cur='',q=false;for(const ch of s){if(ch==='"')q=!q;if(ch===','&&!q){r.push(cur);cur='';}else cur+=ch;}if(cur)r.push(cur);return r.map(x=>x.trim()).filter(Boolean);}

/** founder pin file: lines "SHA256:<43 base64 chars>" [comment]; '#' comments; 1..4 distinct entries */
export function parsePin(text){
  const out=[];
  for(const raw of text.split('\n')){const l=raw.replace(/\r$/,'').trim();if(!l||l.startsWith('#'))continue;
    const fp=l.split(/\s+/)[0];if(!/^SHA256:[A-Za-z0-9+/]{43}$/.test(fp))throw err('BAD_FOUNDER_PIN');out.push(fp);}
  if(!out.length||out.length>4||new Set(out).size!==out.length)throw err('BAD_FOUNDER_PIN');
  return new Set(out);
}
/** S7 / H2 / R2-1: mode-specific rules. prod needs founderPin (allow-list); testSigners is an optional extra check. */
export function checkSignersConfig(path,mode,{testSigners,founderPin}={}){
  if(mode!=='prod'&&mode!=='test')throw err('MODE_REQUIRED');
  const lines=parseSigners(readFileSync(path,'utf8'));
  if(!lines.length)throw err('NO_SIGNERS');
  if(mode==='prod'){
    if(!founderPin)throw err('FOUNDER_PIN_REQUIRED');
    const pins=parsePin(readFileSync(founderPin,'utf8'));
    // REVIEW R3-1: testSigners is REQUIRED in prod — without it nobody can check that the pin holds no test key.
    if(testSigners===undefined||testSigners===null||testSigners==='')throw err('TEST_SIGNERS_REQUIRED');
    const t=parseSigners(readFileSync(testSigners,'utf8'));
    if(!t.length||!t.some(x=>x.principals.length===1&&x.principals[0]===PRINCIPAL.TEST))throw err('TEST_SIGNERS_INVALID');
    const testKeys=new Set(t.map(x=>x.fingerprint));
    for(const p of pins)if(testKeys.has(p))throw err('TEST_KEY_IN_PROD');          // pin ∩ test keys -> always refuse
    for(const l of lines){
      if(!pins.has(l.fingerprint))throw err(testKeys.has(l.fingerprint)?'TEST_KEY_IN_PROD':'FOUNDER_KEY_NOT_PINNED');   // allow-list
      if(l.principals.length!==1||l.principals[0]!==PRINCIPAL.FOUNDER)throw err('TEST_KEY_IN_PROD');
      for(const k of Object.keys(l.options))if(!['namespaces','valid-before','valid-after'].includes(k))throw err('SIGNERS_OPTION_REFUSED');
      if(typeof l.options.namespaces!=='string')throw err('NAMESPACES_REQUIRED');
      const nss=l.options.namespaces.split(',');if(!nss.length||nss.some(n=>!PROD_NS.has(n)))throw err('TEST_KEY_IN_PROD');
    }
  }else{
    for(const l of lines){
      if(l.principals.length!==1||l.principals[0]!==PRINCIPAL.TEST)throw err('NON_TEST_KEY_IN_TEST');
      for(const k of Object.keys(l.options))if(!['namespaces','valid-before','valid-after'].includes(k))throw err('NON_TEST_KEY_IN_TEST');
      if(l.options.namespaces!==NS.TEST)throw err('NON_TEST_KEY_IN_TEST');
    }
  }
  return true;
}
/** T-S9b code side: root-owned regular file, not group/other writable, parent root-owned and not group/other writable */
export function checkRootOwned(path,stat=lstatSync){
  for(const [p,isDir] of [[path,false],[dirname(path),true]]){
    let st;try{st=stat(p);}catch{throw err('VERIFY_CONFIG_MISSING');}
    if(st.isSymbolicLink())throw err('NOT_ROOT_OWNED');
    if(isDir?!st.isDirectory():!st.isFile())throw err('NOT_ROOT_OWNED');
    if(st.uid!==0)throw err('NOT_ROOT_OWNED');
    if(st.mode&0o022)throw err('NOT_ROOT_OWNED');
  }
  return true;
}
export function createSshVerifier(opts={}){
  if(opts!==null&&typeof opts==='object'&&'stat' in opts)throw err('STAT_INJECTION_REFUSED');          // REVIEW R4-1
  const {mode,allowedSigners,krl,testSigners,founderPin,sigDir}=opts??{};
  if(mode!=='prod'&&mode!=='test')throw err('MODE_REQUIRED');
  const must=mode==='prod'?[allowedSigners,krl,testSigners,founderPin]:[allowedSigners,krl];
  for(const f of must){if(typeof f!=='string'||f==='')throw err('VERIFY_CONFIG_MISSING');try{lstatSync(f);}catch{throw err('VERIFY_CONFIG_MISSING');}}   // REVIEW R4-2
  checkSignersConfig(allowedSigners,mode,{testSigners,founderPin});
  if(mode==='prod')for(const f of [allowedSigners,krl,founderPin,testSigners])checkRootOwned(f);
  const verify=async function verify(bytes,signature,{namespace,principal}){
    if(!NS_SET.has(namespace)||!PRINCIPAL_RE.test(principal))return false;
    if(mode==='prod'&&(namespace===NS.TEST||principal!==PRINCIPAL.FOUNDER))return false;
    if(mode==='test'&&(namespace!==NS.TEST||principal!==PRINCIPAL.TEST))return false;
    if(typeof signature!=='string'||signature.length>4096||!SIG_RE.test(signature))return false;
    const d=mkdtempSync(join(sigDir??tmpdir(),'da-verify-'));
    try{const sig=join(d,'sig');writeFileSync(sig,signature,{mode:0o600});
      return (await run(['-Y','verify','-f',allowedSigners,'-I',principal,'-n',namespace,'-r',krl,'-s',sig],Buffer.from(bytes)))===0;}
    finally{rmSync(d,{recursive:true,force:true});}
  };
  Object.defineProperty(verify,'mode',{value:mode,enumerable:true});
  Object.defineProperty(verify,'ownershipMocked',{value:false,enumerable:true});
  Object.freeze(verify);GENUINE.set(verify,Object.freeze({mode,ownershipMocked:false}));
  return verify;
}
