// IMMUNE Guard MCP shell: clear verifier: `ssh-keygen -Y verify` over the ROOT-OWNED deployment signer profile.
// mcp-shell does not import the Guard body, so this is mcp-shell's own copy of the s4 profile rules (src/sshsig.mjs parseProfile / checkProfileSigners /
// checkRootOwned / the verify argv), restricted to what the owner clear needs. The contract with s4 is pinned by test/s4-signer-contract.test.mjs.
//   profile        `profile v1` first; `principal owner-<32 hex>@deploy.invalid` exactly once; `pin SHA256:<43>` 1..4 distinct; '#' and blank lines ignored
//   allowed_signers every line: exactly the profile principal, an ed25519 / sk-ed25519 key whose fingerprint is pinned, options only namespaces / valid-before /
//                  valid-after, namespaces required and a subset of {task, approve, clear}
//   krl            required (may be empty); passed to ssh-keygen with -r, so a revoked key never verifies
//   ownership      profile, allowed_signers, krl and each parent directory: not a symlink, the right type, uid == rootUid (0 in production), not group/other writable
//   principal      the config's owner_clear.principal must equal the profile principal (PROFILE_PRINCIPAL_MISMATCH); no FOUNDER / TEST / @orimusu
// verify(bytes, signature, {namespace, principal}) -> boolean. Anything but NS_CLEAR, any other principal, a malformed signature, a missing ssh-keygen,
// a timeout (10 s) or an exception is `false`. The verifier is branded (module-private WeakMap); isClearVerifier() is the only way to read the brand.
// Every refusal throws Error(code) whose message is the code only.
// env: {rootUid (0 in production; TEST-ONLY the test uid), sigDir (absolute scratch dir for the signature file), sshKeygen (TEST-ONLY another path)}.
import {spawn} from 'node:child_process';
import {mkdtempSync,writeFileSync,rmSync,readFileSync,lstatSync,statSync,accessSync,constants as FSC} from 'node:fs';
import {join,dirname,isAbsolute} from 'node:path';
import {createHash} from 'node:crypto';
import {NS_CLEAR} from './clear-statement.mjs';
export const SSH_KEYGEN='/usr/bin/ssh-keygen';
// the s4 namespace values the profile may list (s4 src/approval.mjs NS.TASK / NS.APPROVE / NS.CLEAR; pinned by the contract test)
export const PROFILE_NS=Object.freeze(['immune-guard-task-v1','immune-guard-approve-v1',NS_CLEAR]);
export const PROFILE_KEYTYPES=Object.freeze(['ssh-ed25519','sk-ssh-ed25519@openssh.com']);
export const PROFILE_PRINCIPAL_RE=/^owner-[0-9a-f]{32}@deploy\.invalid$/;
export const RESERVED_PRINCIPALS=Object.freeze(['founder@orimusu','test-approver@orimusu']);
export const VERIFIER_CODES=Object.freeze({MISSING:'VERIFY_CONFIG_MISSING',NOT_ROOT:'NOT_ROOT_OWNED',BAD_PROFILE:'BAD_PROFILE',BAD_PRINCIPAL:'BAD_PROFILE_PRINCIPAL',
  PRINCIPAL_MISMATCH:'PROFILE_PRINCIPAL_MISMATCH',NAMESPACE:'CLEAR_NAMESPACE_MISMATCH',NO_SIGNERS:'NO_SIGNERS',BAD_LINE:'BAD_SIGNERS_LINE',NOT_PINNED:'SIGNER_KEY_NOT_PINNED',
  WRONG_PRINCIPAL:'TEST_KEY_IN_PROD',KEY_TYPE:'BAD_KEY_TYPE',OPTION:'SIGNERS_OPTION_REFUSED',NAMESPACES_REQUIRED:'NAMESPACES_REQUIRED',KEYGEN:'SSH_KEYGEN_MISSING'});
const V=VERIFIER_CODES;
const SIG_RE=/^-----BEGIN SSH SIGNATURE-----\n[A-Za-z0-9+/=\n]+-----END SSH SIGNATURE-----\n?$/;
const KEYTYPES=new Set(['ssh-ed25519','sk-ssh-ed25519@openssh.com','ecdsa-sha2-nistp256','ecdsa-sha2-nistp384','ecdsa-sha2-nistp521','sk-ecdsa-sha2-nistp256@openssh.com','ssh-rsa']);
const err=(c)=>Object.assign(new Error(c),{code:c});
const GENUINE=new WeakMap();
export function isClearVerifier(v){return typeof v==='function'&&GENUINE.has(v);}
export function clearVerifierPrincipal(v){const i=typeof v==='function'?GENUINE.get(v):undefined;if(!i)throw err('VERIFIER_NOT_GENUINE');return i.principal;}
/** s4 parseSigners, unchanged rules: principals [options] keytype base64 [comment] */
export function parseSigners(text){
  const out=[];
  for(const raw of text.split('\n')){
    const l=raw.replace(/\r$/,'').trim();if(!l||l.startsWith('#'))continue;
    const toks=[];let i=0;
    while(i<l.length){while(l[i]===' '||l[i]==='\t')i++;if(i>=l.length)break;let tok='',q=false;
      while(i<l.length&&(q||(l[i]!==' '&&l[i]!=='\t'))){if(l[i]==='"')q=!q;tok+=l[i++];}if(q)throw err(V.BAD_LINE);toks.push(tok);}
    const ki=toks.findIndex((t)=>KEYTYPES.has(t));if(ki<1||!toks[ki+1])throw err(V.BAD_LINE);
    const opts=toks.slice(1,ki).join(' ');const blob=toks[ki+1];
    if(!/^[A-Za-z0-9+/]+=*$/.test(blob))throw err(V.BAD_LINE);
    const options={};
    for(const o of opts?splitOpts(opts):[]){const m=/^([A-Za-z-]+)(?:="([^"]*)")?$/.exec(o);if(!m)throw err(V.BAD_LINE);options[m[1].toLowerCase()]=m[2]??true;}
    out.push({principals:toks[0].split(','),options,keytype:toks[ki],fingerprint:'SHA256:'+createHash('sha256').update(Buffer.from(blob,'base64')).digest('base64').replace(/=+$/,'')});
  }
  return out;
}
function splitOpts(s){const r=[];let cur='',q=false;for(const ch of s){if(ch==='"')q=!q;if(ch===','&&!q){r.push(cur);cur='';}else cur+=ch;}if(cur)r.push(cur);return r.map((x)=>x.trim()).filter(Boolean);}
/** s4 parseProfile rules: {principal, pins:Set} or throws BAD_PROFILE / BAD_PROFILE_PRINCIPAL */
export function parseProfile(text){
  let head=false,principal=null;const pins=[];
  for(const raw of text.split('\n')){const l=raw.replace(/\r$/,'').trim();if(!l||l.startsWith('#'))continue;
    if(!head){if(l!=='profile v1')throw err(V.BAD_PROFILE);head=true;continue;}
    const m=/^(principal|pin) (\S+)$/.exec(l);if(!m)throw err(V.BAD_PROFILE);
    if(m[1]==='principal'){if(principal!==null)throw err(V.BAD_PROFILE);principal=m[2];}
    else{if(!/^SHA256:[A-Za-z0-9+/]{43}$/.test(m[2]))throw err(V.BAD_PROFILE);pins.push(m[2]);}
  }
  if(principal===null)throw err(V.BAD_PROFILE);
  if(pins.length<1||pins.length>4)throw err(V.BAD_PROFILE);
  if(new Set(pins).size!==pins.length)throw err(V.BAD_PROFILE);
  if(!PROFILE_PRINCIPAL_RE.test(principal))throw err(V.BAD_PRINCIPAL);
  if(RESERVED_PRINCIPALS.includes(principal)||principal.endsWith('@orimusu'))throw err(V.BAD_PRINCIPAL);
  return {principal,pins:new Set(pins)};
}
/** s4 checkProfileSigners rules without testSigners */
export function checkProfileSigners(text,{principal,pins}){
  const lines=parseSigners(text);
  if(!lines.length)throw err(V.NO_SIGNERS);
  for(const l of lines){
    if(!pins.has(l.fingerprint))throw err(V.NOT_PINNED);
    if(l.principals.length!==1||l.principals[0]!==principal)throw err(V.WRONG_PRINCIPAL);
    if(!PROFILE_KEYTYPES.includes(l.keytype))throw err(V.KEY_TYPE);
    for(const k of Object.keys(l.options))if(!['namespaces','valid-before','valid-after'].includes(k))throw err(V.OPTION);
    if(typeof l.options.namespaces!=='string')throw err(V.NAMESPACES_REQUIRED);
    const nss=l.options.namespaces.split(',');if(!nss.length||nss.some((n)=>!PROFILE_NS.includes(n)))throw err(V.WRONG_PRINCIPAL);
  }
  return true;
}
/** s4 checkRootOwned with the owner uid as a parameter: the file and its parent dir */
export function checkRootOwned(path,rootUid){
  for(const [p,isDir] of [[path,false],[dirname(path),true]]){
    let st;try{st=lstatSync(p);}catch{throw err(V.MISSING);}
    if(st.isSymbolicLink())throw err(V.NOT_ROOT);
    if(isDir?!st.isDirectory():!st.isFile())throw err(V.NOT_ROOT);
    if(st.uid!==rootUid)throw err(V.NOT_ROOT);
    if(st.mode&0o022)throw err(V.NOT_ROOT);
  }
  return true;
}
function run(bin,argv,input){return new Promise((res)=>{let p;try{p=spawn(bin,argv,{env:{},stdio:['pipe','ignore','ignore'],shell:false});}catch{res(-1);return;}
  let done=false;const t=setTimeout(()=>{if(!done)p.kill('SIGKILL');},10000);
  p.on('error',()=>{done=true;clearTimeout(t);res(-1);});p.on('close',(c)=>{done=true;clearTimeout(t);res(c);});
  p.stdin.on('error',()=>{});p.stdin.end(input);});}
/** oc = config.owner_clear {namespace, principal, allowed_signers, profile, krl}. Throws Error(code) or returns the branded verify function. */
export function createClearVerifier(oc,env){
  if(!oc||typeof oc!=='object'||!env||typeof env!=='object')throw err(V.MISSING);
  if(oc.namespace!==NS_CLEAR)throw err(V.NAMESPACE);
  const rootUid=env.rootUid,sigDir=env.sigDir,bin=env.sshKeygen??SSH_KEYGEN;
  if(!Number.isInteger(rootUid)||typeof sigDir!=='string'||!isAbsolute(sigDir))throw err(V.MISSING);
  for(const f of [oc.profile,oc.allowed_signers,oc.krl]){if(typeof f!=='string'||f===''||!isAbsolute(f))throw err(V.MISSING);try{lstatSync(f);}catch{throw err(V.MISSING);}}
  checkRootOwned(oc.profile,rootUid);
  checkRootOwned(oc.allowed_signers,rootUid);
  checkRootOwned(oc.krl,rootUid);
  const prof=parseProfile(readFileSync(oc.profile,'utf8'));
  if(oc.principal!==prof.principal)throw err(V.PRINCIPAL_MISMATCH);
  checkProfileSigners(readFileSync(oc.allowed_signers,'utf8'),prof);
  try{const s=statSync(bin);if(!s.isFile()||(s.mode&0o022)!==0)throw 0;accessSync(bin,FSC.X_OK);}catch{throw err(V.KEYGEN);}
  const principal=prof.principal,signers=oc.allowed_signers,krl=oc.krl;
  const verify=async function verify(bytes,signature,o){
    try{
      if(!o||o.namespace!==NS_CLEAR)return false;
      if(o.principal!==principal)return false;
      if(typeof signature!=='string'||signature.length>4096||!SIG_RE.test(signature))return false;
      if(!Buffer.isBuffer(bytes))return false;
      const d=mkdtempSync(join(sigDir,'clr-verify-'));
      try{const sig=join(d,'sig');writeFileSync(sig,signature,{mode:0o600});
        return (await run(bin,['-Y','verify','-f',signers,'-I',principal,'-n',NS_CLEAR,'-r',krl,'-s',sig],bytes))===0;}
      finally{rmSync(d,{recursive:true,force:true});}
    }catch{return false;}
  };
  Object.freeze(verify);GENUINE.set(verify,Object.freeze({principal}));
  return verify;
}
