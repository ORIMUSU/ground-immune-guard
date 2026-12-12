// Test fixtures: throwaway ed25519 keys made by ssh-keygen (fake keys only, under <root>/.tmp-run/u5-fx, removed at exit), a signer profile whose
// files are "root-owned" by the test uid, block / nonce
// stores in 0700 directories, a clock with a separate monotonic part, an independent nonce-line builder (does not import the code under test).
import {mkdirSync,mkdtempSync,rmSync,writeFileSync,readFileSync,chmodSync,copyFileSync,readdirSync,statSync,lstatSync} from 'node:fs';
import {join,dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
const HERE=dirname(fileURLToPath(import.meta.url));const ROOT=join(HERE,'..','..','..');
const FXROOT=join(ROOT,'.tmp-run','u5-fx');mkdirSync(FXROOT,{recursive:true});
export const REAL=process.getuid();
export const KG='/usr/bin/ssh-keygen';
export const NS_CLEAR='immune-guard-mcp-clear-v1',NS_APPROVE='immune-guard-approve-v1',NS_TASK='immune-guard-task-v1',NS_TEST='immune-guard-test-v1',NS_ADMIN='immune-guard-admin-v1';
export const PRIN='owner-0123456789abcdef0123456789abcdef@deploy.invalid',PRIN2='owner-fedcba9876543210fedcba9876543210@deploy.invalid';
const sha=(s)=>createHash('sha256').update(s).digest('hex');
const KEYBASE=mkdtempSync(join(FXROOT,'keys-'));
process.on('exit',()=>{try{rmSync(KEYBASE,{recursive:true,force:true});}catch{}});
let kseq=0;
export function genKey(type='ed25519',bits){
  const d=join(KEYBASE,'k'+(kseq++));mkdirSync(d,{mode:0o700});const f=join(d,'key');
  const r=spawnSync(KG,['-q','-t',type,...(bits?['-b',String(bits)]:[]),'-N','','-C','t','-f',f]);if(r.status!==0)throw new Error('ssh-keygen keygen');
  const [kt,blob]=readFileSync(f+'.pub','utf8').trim().split(' ');
  return {f,kt,blob,fp:'SHA256:'+createHash('sha256').update(Buffer.from(blob,'base64')).digest('base64').replace(/=+$/,'')};
}
export const OWNER=genKey(),OWNER2=genKey();
export const KRL_EMPTY=join(KEYBASE,'krl-empty');if(spawnSync(KG,['-q','-k','-f',KRL_EMPTY]).status!==0)throw new Error('krl');
export const KRL_REVOKE_OWNER=join(KEYBASE,'krl-owner');if(spawnSync(KG,['-q','-k','-f',KRL_REVOKE_OWNER,OWNER.f+'.pub']).status!==0)throw new Error('krl2');
export function sign(key,ns,bytes){const r=spawnSync(KG,['-Y','sign','-f',key.f,'-n',ns,'-q'],{input:Buffer.from(bytes)});if(r.status!==0)throw new Error('ssh-keygen sign');return r.stdout.toString();}
export const sline=(p,key,ns=`${NS_APPROVE},${NS_TASK},${NS_CLEAR}`,extra='')=>`${p} ${ns===null?'':`namespaces="${ns}"`}${extra} ${key.kt} ${key.blob}\n`;
export const ptext=({principal=PRIN,pins=[OWNER.fp],head='profile v1'}={})=>`${head}\n${principal===null?'':`principal ${principal}\n`}${pins.map((p)=>`pin ${p}\n`).join('')}`;
export const T0=Date.parse('2026-12-11T01:00:00.000Z');
export const isoS=(ms)=>new Date(ms).toISOString().replace(/\.\d{3}Z$/,'Z');
/** wall clock t and monotonic m move together with tick(); jump() moves the wall clock only */
export function mkClock(t0=T0+10000){const c={t:t0,m:5000,now:()=>c.t,mono:()=>c.m,tick:(ms=1000)=>{c.t+=ms;c.m+=ms;},jump:(ms)=>{c.t+=ms;}};return c;}
/** independent nonce-store line builder: [{nonce_h, at}] -> text */
export function nonceText(entries){
  let prev='0'.repeat(64),seq=0,out='';
  for(const e of entries){seq++;const body={v:1,seq,type:'nonce',nonce_h:e.nonce_h,at:e.at};const bj=JSON.stringify(body);const h=sha(prev+'\n'+bj);out+=JSON.stringify({...body,h})+'\n';prev=h;}
  return out;
}
export const nh=(i)=>sha('nonce-fixture-'+i);
export function mkClearFx(o={}){
  const base=mkdtempSync(join(FXROOT,'c-'));const d=(n,mode=0o700)=>{const p=join(base,n);mkdirSync(p,{mode});chmodSync(p,mode);return p;};
  const state=d('state'),nstate=d('nstate'),locks=d('locks'),sig=d('sig'),pdir=d('pdir'),sdir=d('sdir'),kdir=d('kdir');
  const put=(p,text,mode=0o644)=>{writeFileSync(p,text,{mode});chmodSync(p,mode);return p;};
  const fx={base,state,nstate,locks,sig,
    blockPath:join(state,'blocks.jsonl'),noncePath:join(nstate,'nonces.jsonl'),lockPath:join(locks,'shell.lock'),
    profile:put(join(pdir,'profile'),o.profile??ptext()),signers:put(join(sdir,'allowed_signers'),o.signers??sline(PRIN,OWNER)),krl:join(kdir,'krl')};
  copyFileSync(o.krl??KRL_EMPTY,fx.krl);chmodSync(fx.krl,0o644);
  fx.writeBlocks=(text)=>put(fx.blockPath,text,0o600);
  fx.writeNonces=(text)=>put(fx.noncePath,text,0o600);
  fx.cfg=(over={})=>({lock_path:fx.lockPath,block_store:{path:fx.blockPath,dir:state,exists:over.blockExists??true},nonce_store:{path:fx.noncePath,dir:nstate,exists:over.nonceExists??false},
    owner_clear:{namespace:NS_CLEAR,principal:PRIN,allowed_signers:fx.signers,profile:fx.profile,krl:fx.krl,...(over.oc??{})}});
  // Never follow a symlink while making the tree removable (chmod and stat follow links: a link to a directory outside the
  // fixture made this walk chmod that directory's whole tree). Links are skipped; rmSync removes the link itself.
  fx.clean=()=>{const walk=(p)=>{let st;try{st=lstatSync(p);}catch{return;}if(st.isSymbolicLink())return;try{chmodSync(p,0o700);}catch{}try{if(st.isDirectory())for(const n of readdirSync(p))walk(join(p,n));}catch{}};walk(base);rmSync(base,{recursive:true,force:true});};
  return fx;
}
export const withClearFx=async(o,f)=>{if(typeof o==='function'){f=o;o={};}const fx=mkClearFx(o);try{return await f(fx);}finally{fx.clean();}};
