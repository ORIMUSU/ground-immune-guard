// ssh-keygen -Y verify wrapper. Spawn without shell, empty env, fixed argv, exit code only.
// The verifier is created for ONE mode and checks its own configuration
// at creation: it refuses to exist if the allowed_signers file is not acceptable for that mode.
// In prod it also refuses files that are not root-owned regular files, writable by group/other, symlinks, or whose
// parent directory is not root-owned and non-writable (code side only; the real root-owned placement is
// a deployment step). There is NO stat injection here (a `stat` option is refused) and src imports nothing
// from test/. The ownership check always uses the real lstat; ownershipMocked is therefore always false. Tests that need a
// prod verifier without root use test/helpers/prod-sim.mjs, which exists only in test/.
// A missing allowedSigners / krl / testSigners / founderPin (not given, or no such file) is VERIFY_CONFIG_MISSING.
// prod is an ALLOW-list. A root-owned pin file lists the SHA256 fingerprints of the owner
// key and its offline backup (1..4 entries). Every allowed_signers line must be exactly founder@orimusu with a key
// whose fingerprint is pinned; anything else refuses to start. testSigners is required so the pin can be checked against the test keys.
// verifiers made here are registered in a module-private WeakMap; verifierInfo() is the only way to
// read that brand, so a hand-made function with .mode='prod' is not accepted by the prod guard.
import {spawn} from 'node:child_process';
import {mkdtempSync,writeFileSync,rmSync,readFileSync,lstatSync,accessSync,constants as FSC} from 'node:fs';
import {tmpdir} from 'node:os';import {join,dirname} from 'node:path';import {createHash} from 'node:crypto';
import {NS,PRINCIPAL} from './approval.mjs';
export const SSH_KEYGEN='/usr/bin/ssh-keygen';
const SIG_RE=/^-----BEGIN SSH SIGNATURE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END SSH SIGNATURE-----\r?\n?$/;
const PRINCIPAL_RE=/^[a-z0-9][a-z0-9._-]*@[a-z0-9.-]+$/;
const NS_SET=new Set(Object.values(NS));
const PROD_NS=new Set([NS.APPROVE,NS.TASK,NS.ADMIN,NS.REGISTRY,NS.RESEND]);
// a profile verifier accepts ONLY these three namespaces, never ADMIN / REGISTRY / RESEND / TEST,
// only ed25519 keys. The profile-less prod set above is NOT changed: a profile-less prod allowed_signers cannot list CLEAR.
const PROFILE_NS=new Set([NS.TASK,NS.APPROVE,NS.CLEAR]);
const PROFILE_KEYTYPES=new Set(['ssh-ed25519','sk-ssh-ed25519@openssh.com']);
const PROFILE_PRINCIPAL_RE=/^owner-[0-9a-f]{32}@deploy\.invalid$/;
const KEYTYPES=new Set(['ssh-ed25519','sk-ssh-ed25519@openssh.com','ecdsa-sha2-nistp256','ecdsa-sha2-nistp384','ecdsa-sha2-nistp521','sk-ecdsa-sha2-nistp256@openssh.com','ssh-rsa']);
const err=(c)=>Object.assign(Error(c),{code:c});
const GENUINE=new WeakMap();
/** brand check for verifiers created by createSshVerifier (not forgeable from outside this module) */
export function verifierInfo(v){return (typeof v==='function'&&GENUINE.get(v))||null;}
/** the principal a genuine PROD verifier verifies for. Profile verifier: its own (re-checked) principal; profile-less prod: FOUNDER (as before).
 *  Anything else (no brand, not prod) throws; there is no path from a profile failure to FOUNDER (a failed profile means no verifier exists). */
export function verifierPrincipal(v){
  const info=verifierInfo(v);
  if(!info)throw err('VERIFIER_NOT_GENUINE');
  if(info.profile===true){if(!PROFILE_PRINCIPAL_RE.test(info.principal))throw err('VERIFIER_NOT_GENUINE');return info.principal;}
  if(info.mode!=='prod')throw err('VERIFIER_NOT_GENUINE');
  return PRINCIPAL.FOUNDER;
}
/** a copy of a GENUINE verifier that runs the synchronous part of every verify (mkdtemp + writing the signature file) under the given umask, and carries
 *  the same brand. It takes a verifier, never a bare function: a function that is not genuine is refused, so this cannot make a genuine one out of nothing. */
export function withScratchUmask(v,mask){
  const info=verifierInfo(v);
  if(!info)throw err('VERIFIER_NOT_GENUINE');   // P: C-UMASK-BRAND
  const w=function verify(bytes,signature,o2){const old=process.umask(mask);try{return v(bytes,signature,o2);}finally{process.umask(old);}};
  Object.defineProperty(w,'mode',{value:info.mode,enumerable:true});Object.defineProperty(w,'ownershipMocked',{value:false,enumerable:true});
  Object.freeze(w);GENUINE.set(w,info);return w;
}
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

/** owner pin file: lines "SHA256:<43 base64 chars>" [comment]; '#' comments; 1..4 distinct entries */
export function parsePin(text){
  const out=[];
  for(const raw of text.split('\n')){const l=raw.replace(/\r$/,'').trim();if(!l||l.startsWith('#'))continue;
    const fp=l.split(/\s+/)[0];if(!/^SHA256:[A-Za-z0-9+/]{43}$/.test(fp))throw err('BAD_FOUNDER_PIN');out.push(fp);}
  if(!out.length||out.length>4||new Set(out).size!==out.length)throw err('BAD_FOUNDER_PIN');
  return new Set(out);
}
/** Mode-specific rules. prod needs founderPin (allow-list); testSigners is an optional extra check. */
export function checkSignersConfig(path,mode,{testSigners,founderPin}={}){
  if(mode!=='prod'&&mode!=='test')throw err('MODE_REQUIRED');
  const lines=parseSigners(readFileSync(path,'utf8'));
  if(!lines.length)throw err('NO_SIGNERS');
  if(mode==='prod'){
    if(!founderPin)throw err('FOUNDER_PIN_REQUIRED');
    const pins=parsePin(readFileSync(founderPin,'utf8'));
    // testSigners is REQUIRED in prod — without it nobody can check that the pin holds no test key.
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
/** Code side of the prod placement check: root-owned regular file, not group/other writable, parent root-owned and not group/other writable */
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
/** deployment profile file. Lines: `profile v1` first; `principal owner-<32 hex>@deploy.invalid` once; `pin SHA256:<43>` 1..4 distinct. '#' and blank lines ignored.
 *  Returns {principal,pins:Set}. Every refusal is BAD_PROFILE (shape) or BAD_PROFILE_PRINCIPAL (principal). */
export function parseProfile(text){
  let head=false,principal=null;const pins=[];
  for(const raw of text.split('\n')){const l=raw.replace(/\r$/,'').trim();if(!l||l.startsWith('#'))continue;
    if(!head){if(l!=='profile v1')throw err('BAD_PROFILE');head=true;continue;}
    const m=/^(principal|pin) (\S+)$/.exec(l);if(!m)throw err('BAD_PROFILE');
    if(m[1]==='principal'){if(principal!==null)throw err('BAD_PROFILE');principal=m[2];}
    else{if(!/^SHA256:[A-Za-z0-9+/]{43}$/.test(m[2]))throw err('BAD_PROFILE');pins.push(m[2]);}
  }
  if(principal===null)throw err('BAD_PROFILE');
  if(pins.length<1)throw err('BAD_PROFILE');
  if(pins.length>4)throw err('BAD_PROFILE');
  if(new Set(pins).size!==pins.length)throw err('BAD_PROFILE');
  if(!PROFILE_PRINCIPAL_RE.test(principal))throw err('BAD_PROFILE_PRINCIPAL');
  if(principal===PRINCIPAL.FOUNDER||principal===PRINCIPAL.TEST)throw err('BAD_PROFILE_PRINCIPAL');
  if(principal.endsWith('@orimusu'))throw err('BAD_PROFILE_PRINCIPAL');
  return {principal,pins:new Set(pins)};
}
/** allowed_signers rules for a profile verifier (checkSignersConfig is not changed). Every line: exactly the profile principal, an ed25519 key
 *  whose fingerprint is pinned, options only namespaces / valid-before / valid-after, namespaces required and a subset of PROFILE_NS. */
export function checkProfileSigners(path,{principal,pins,testSigners}){
  const lines=parseSigners(readFileSync(path,'utf8'));
  if(!lines.length)throw err('NO_SIGNERS');
  const t=parseSigners(readFileSync(testSigners,'utf8'));
  if(!t.length||!t.some(x=>x.principals.length===1&&x.principals[0]===PRINCIPAL.TEST))throw err('TEST_SIGNERS_INVALID');
  const testKeys=new Set(t.map(x=>x.fingerprint));
  for(const p of pins)if(testKeys.has(p))throw err('TEST_KEY_IN_PROD');
  for(const l of lines){
    if(!pins.has(l.fingerprint))throw err(testKeys.has(l.fingerprint)?'TEST_KEY_IN_PROD':'SIGNER_KEY_NOT_PINNED');
    if(l.principals.length!==1||l.principals[0]!==principal)throw err('TEST_KEY_IN_PROD');
    if(!PROFILE_KEYTYPES.has(l.keytype))throw err('BAD_KEY_TYPE');
    for(const k of Object.keys(l.options))if(!['namespaces','valid-before','valid-after'].includes(k))throw err('SIGNERS_OPTION_REFUSED');
    if(typeof l.options.namespaces!=='string')throw err('NAMESPACES_REQUIRED');
    const nss=l.options.namespaces.split(',');if(!nss.length||nss.some(n=>!PROFILE_NS.has(n)))throw err('TEST_KEY_IN_PROD');
  }
  return true;
}
/** prod verifier for a deployment profile. The ownership checks are the real lstat ones. */
function createProfileVerifier(opts){
  const {mode,allowedSigners,krl,testSigners,founderPin,deploymentProfile,sigDir}=opts;
  if(typeof deploymentProfile!=='string'||deploymentProfile==='')throw err('PROFILE_INVALID');
  if('founderPin' in opts)throw err('PROFILE_AMBIGUOUS');
  if(mode!=='prod')throw err('MODE_REQUIRED');
  for(const f of [allowedSigners,krl,testSigners,deploymentProfile]){if(typeof f!=='string'||f==='')throw err('VERIFY_CONFIG_MISSING');try{lstatSync(f);}catch{throw err('VERIFY_CONFIG_MISSING');}}
  const prof=parseProfile(readFileSync(deploymentProfile,'utf8'));
  checkProfileSigners(allowedSigners,{principal:prof.principal,pins:prof.pins,testSigners});
  checkRootOwned(deploymentProfile);
  checkRootOwned(allowedSigners);
  checkRootOwned(krl);
  checkRootOwned(testSigners);
  try{accessSync(SSH_KEYGEN,FSC.X_OK);}catch{throw err('SSH_KEYGEN_MISSING');}
  const principal=prof.principal;
  const verify=async function verify(bytes,signature,{namespace,principal:who}){
    if(!PROFILE_NS.has(namespace))return false;
    if(who!==principal)return false;
    if(typeof signature!=='string'||signature.length>4096||!SIG_RE.test(signature))return false;
    const d=mkdtempSync(join(sigDir??tmpdir(),'da-verify-'));
    try{const sig=join(d,'sig');writeFileSync(sig,signature,{mode:0o600});
      return (await run(['-Y','verify','-f',allowedSigners,'-I',who,'-n',namespace,'-r',krl,'-s',sig],Buffer.from(bytes)))===0;}
    finally{rmSync(d,{recursive:true,force:true});}
  };
  Object.defineProperty(verify,'mode',{value:'prod',enumerable:true});
  Object.defineProperty(verify,'ownershipMocked',{value:false,enumerable:true});
  Object.freeze(verify);GENUINE.set(verify,Object.freeze({mode:'prod',ownershipMocked:false,profile:true,principal}));
  return verify;
}
export function createSshVerifier(opts={}){
  if(opts!==null&&typeof opts==='object'&&'stat' in opts)throw err('STAT_INJECTION_REFUSED');
  if(opts!==null&&typeof opts==='object'&&'deploymentProfile' in opts)return createProfileVerifier(opts);   // the only new branch; without the key the code below runs unchanged
  const {mode,allowedSigners,krl,testSigners,founderPin,sigDir}=opts??{};
  if(mode!=='prod'&&mode!=='test')throw err('MODE_REQUIRED');
  const must=mode==='prod'?[allowedSigners,krl,testSigners,founderPin]:[allowedSigners,krl];
  for(const f of must){if(typeof f!=='string'||f==='')throw err('VERIFY_CONFIG_MISSING');try{lstatSync(f);}catch{throw err('VERIFY_CONFIG_MISSING');}}
  checkSignersConfig(allowedSigners,mode,{testSigners,founderPin});
  if(mode==='prod')for(const f of [allowedSigners,krl,founderPin,testSigners])checkRootOwned(f);
  const verify=async function verify(bytes,signature,{namespace,principal}){
    if(!NS_SET.has(namespace)||!PRINCIPAL_RE.test(principal))return false;
    if(mode==='prod'&&(namespace===NS.TEST||namespace===NS.CLEAR||principal!==PRINCIPAL.FOUNDER))return false;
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
