// Test fixtures: fake store/lock directories under <root>/.tmp-run/u3-fx (never a real Guard, Broker or key), an independent line builder that does not
// import the code under test (so a chain/canonical bug in the code cannot hide in the test), and a clock.
import {mkdirSync,mkdtempSync,rmSync,readdirSync,lstatSync,chmodSync,writeFileSync,readFileSync} from 'node:fs';
import {join,dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
const HERE=dirname(fileURLToPath(import.meta.url));const ROOT=join(HERE,'..','..','..');
const FXROOT=join(ROOT,'.tmp-run','u3-fx');mkdirSync(FXROOT,{recursive:true});
export const REAL=process.getuid();
export const sha=(s)=>createHash('sha256').update(s).digest('hex');
export const hx=(n)=>sha('x'+n);                      // 64 hex, distinct per n
export const ZERO='0'.repeat(64);
export const T0=Date.parse('2026-12-11T01:00:00.000Z');
export const iso=(ms)=>new Date(ms).toISOString();
export function mkClock(){const c={t:T0,now:()=>c.t,tick:(ms=1000)=>{c.t+=ms;return c.t;}};return c;}
const ORDER={start:['at'],block:['key','cause','nh','at','tool'],outcome:['nh','status','code','attempt_ref','at'],clear:['key','block_sha256','nonce_h','at'],lock_release:['pid','proc_start','boot_id','reason','at']};
/** builds a chain-correct file text from [{type,...fields}] (independent implementation); returns {text, lines, blockSha:[...], hs:[...]} */
export function build(events,{startSeq=1,prev=ZERO}={}){
  let seq=startSeq-1,out=[],blockSha=[],hs=[];
  for(const e of events){seq++;const {type,...f}=e;const body={v:1,seq,type};for(const k of ORDER[type])body[k]=f[k];const bj=JSON.stringify(body);const h=sha(prev+'\n'+bj);
    out.push(JSON.stringify({...body,h})+'\n');blockSha.push(sha(bj));hs.push(h);prev=h;}
  return {text:out.join(''),lines:out,blockSha,hs};
}
export const START=(ms=T0)=>({type:'start',at:iso(ms)});
export const BLOCK=(n,cause='OUTCOME_NOT_OBSERVED',ms=T0+1000,tool='git_push')=>({type:'block',key:hx('k'+n),cause,nh:hx('n'+n),at:iso(ms),tool});
export const OUTCOME=(n,status,ms=T0+2000)=>({type:'outcome',nh:hx('n'+n),status,code:'EXECUTED',attempt_ref:'a'+n,at:iso(ms)});
export const CLEAR=(n,blockSha,ms=T0+3000)=>({type:'clear',key:hx('k'+n),block_sha256:blockSha,nonce_h:hx('c'+n),at:iso(ms)});
export function mkFx(){
  const base=mkdtempSync(join(FXROOT,'s-'));const dir=join(base,'state');mkdirSync(dir,{mode:0o700});chmodSync(dir,0o700);
  const lockDir=join(base,'locks');mkdirSync(lockDir,{mode:0o700});chmodSync(lockDir,0o700);
  const fx={base,dir,path:join(dir,'blocks.jsonl'),lockDir,lockPath:join(lockDir,'shell.lock')};
  fx.write=(text,mode=0o600)=>{try{chmodSync(fx.path,0o600);}catch{}writeFileSync(fx.path,text,{mode});chmodSync(fx.path,mode);};
  fx.read=()=>readFileSync(fx.path,'utf8');
  // D3-C1 (same fix as clear-fx.mjs, an earlier incident): never follow a symlink while making the tree removable (chmod and stat follow links: a link to a
  // directory outside the fixture made this walk chmod that directory's whole tree). Links are skipped; rmSync removes the link itself.
  fx.clean=()=>{const walk=(p)=>{let st;try{st=lstatSync(p);}catch{return;}if(st.isSymbolicLink())return;try{chmodSync(p,0o700);}catch{}try{if(st.isDirectory())for(const n of readdirSync(p))walk(join(p,n));}catch{}};walk(base);rmSync(base,{recursive:true,force:true});};
  return fx;
}
export const withFx=async(f)=>{const fx=mkFx();try{return await f(fx);}finally{fx.clean();}};
