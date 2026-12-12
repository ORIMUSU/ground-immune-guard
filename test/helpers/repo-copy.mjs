// U2c test helper (test-only): a PRIVATE COPY of src/ and tools/ (so the real tools/guard-broker.mjs and tools/verify-actuate-record.mjs run unchanged
// against it), with the same optional text edits as test/helpers/src-copy.mjs. With NOROOT the one uid check of sshsig.mjs is removed, which lets a prod
// configuration whose files are owned by this user be accepted (everything but real root ownership is then really executed). Also: start the Broker of such a copy.
import {cpSync,mkdtempSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
import {spawn} from 'node:child_process';
import {createConnection} from 'node:net';
import {ROOT,applyEdits} from './src-copy.mjs';
import {buildHelpers,sleep} from '../rig.mjs';
export {ROOT};
export function repoCopy(base,edits=[]){
  const d=mkdtempSync(join(base,'rc-'));for(const n of ['src','tools'])cpSync(join(ROOT,n),join(d,n),{recursive:true});applyEdits(join(d,'src'),edits);
  return {root:d,tool:(n)=>join(d,'tools',n)};
}
/** like rig.startBroker, from <root>/tools/guard-broker.mjs; resolves {child,stderr,exited} or rejects with {code,stderr} when the Broker exits first */
export function startBrokerFrom(root,base,dir,sock,ready){
  const h=buildHelpers(base);let err='';
  const child=spawn(process.execPath,[join(root,'tools/guard-broker.mjs'),'--socket',sock,'--serve-guard','--preload',h.so,'--peercred-helper',h.pc,'--ready-file',ready],{cwd:dir,stdio:['ignore','pipe','pipe']});
  child.stdout.on('data',()=>{});child.stderr.on('data',(d)=>err+=d);
  const exited=new Promise((r)=>child.on('exit',(c,s)=>r({code:c,signal:s})));
  return (async()=>{const t=Date.now();while(Date.now()-t<15000){let rd=null;try{rd=JSON.parse(readFileSync(ready,'utf8'));}catch{}
    if(rd&&rd.pid===child.pid)return {child,stderr:()=>err,exited};
    const e=await Promise.race([exited,sleep(30).then(()=>null)]);if(e)throw Object.assign(Error('broker exited '+e.code+': '+err.trim()),{code:e.code,stderr:err});}
    throw Error('broker not ready: '+err);})();
}
export function rpcClient(sock){
  const c=createConnection(sock);let buf='',n=0;const waits=new Map();c.setEncoding('utf8');
  c.on('data',(d)=>{buf+=d;let i;while((i=buf.indexOf('\n'))>=0){const j=JSON.parse(buf.slice(0,i));buf=buf.slice(i+1);waits.get(j.id)?.(j);waits.delete(j.id);}});
  const ready=new Promise((r,e)=>{c.once('connect',r);c.once('error',e);});
  return {call:async(o)=>{await ready;const id=++n;return new Promise((r)=>{waits.set(id,r);c.write(JSON.stringify({id,...o})+'\n');});},close:()=>c.destroy()};
}
