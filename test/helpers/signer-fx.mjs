// U2c/U2b test helper: throwaway ed25519 keys (ssh-keygen, inside the caller's base dir), a signer-profile configuration whose files each sit in their own
// 0700 directory (so one file's check can be told from another's), and a profile-less FOUNDER configuration. Fake keys only.
import {mkdirSync,writeFileSync,readFileSync,copyFileSync,chmodSync} from 'node:fs';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {NS,PRINCIPAL} from '../../src/approval.mjs';
export const KG='/usr/bin/ssh-keygen';
export const PRIN='owner-0123456789abcdef0123456789abcdef@deploy.invalid';
export function createFx(base){
  let seq=0;const sub=(n)=>{const d=join(base,`${n}-${seq++}`);mkdirSync(d,{mode:0o700});return d;};
  const genKey=()=>{const f=join(sub('k'),'key');if(spawnSync(KG,['-q','-t','ed25519','-N','','-C','t','-f',f]).status!==0)throw Error('ssh-keygen');
    const [kt,blob]=readFileSync(f+'.pub','utf8').trim().split(' ');return {f,kt,blob,fp:'SHA256:'+createHash('sha256').update(Buffer.from(blob,'base64')).digest('base64').replace(/=+$/,'')};};
  const OWNER=genKey(),TESTK=genKey(),FOUNDERK=genKey(),STRANGER=genKey();
  const KRL=join(sub('krl'),'krl');if(spawnSync(KG,['-q','-k','-f',KRL]).status!==0)throw Error('krl');
  const sign=(key,ns,bytes)=>{const r=spawnSync(KG,['-Y','sign','-f',key.f,'-n',ns,'-q'],{input:Buffer.from(bytes)});if(r.status!==0)throw Error('sign');return r.stdout.toString();};
  const put=(n,text,mode=0o644)=>{const d=sub(n);const p=join(d,n);writeFileSync(p,text,{mode});chmodSync(p,mode);return p;};
  const krl=()=>{const d=sub('krl');const p=join(d,'krl');copyFileSync(KRL,p);chmodSync(p,0o644);return p;};
  const testSigners=()=>put('testsigners',`${PRINCIPAL.TEST} namespaces="${NS.TEST}" ${TESTK.kt} ${TESTK.blob}\n`);
  /** profile configuration (createSshVerifier options) */
  const profileOpts=(o={})=>({mode:'prod',allowedSigners:put('signers',`${PRIN} namespaces="${NS.APPROVE},${NS.TASK},${NS.CLEAR}" ${OWNER.kt} ${OWNER.blob}\n`),krl:krl(),testSigners:testSigners(),
    deploymentProfile:put('profile',o.profile??`profile v1\nprincipal ${PRIN}\npin ${OWNER.fp}\n`),sigDir:sub('sig')});
  /** profile-less FOUNDER configuration */
  const founderOpts=()=>({mode:'prod',allowedSigners:put('signers',`${PRINCIPAL.FOUNDER} namespaces="${NS.APPROVE},${NS.TASK}" ${FOUNDERK.kt} ${FOUNDERK.blob}\n`),krl:krl(),testSigners:testSigners(),
    founderPin:put('pin',FOUNDERK.fp+'\n'),sigDir:sub('sig')});
  return {sub,OWNER,TESTK,FOUNDERK,STRANGER,PRIN,sign,put,profileOpts,founderOpts};
}
