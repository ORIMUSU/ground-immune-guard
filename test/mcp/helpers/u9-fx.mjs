// Test fixtures: a full launcher config over the owner-clear fixture (throwaway ssh-keygen keys, signer files owned by the test uid standing in for root:
// root ownership itself is NOT proved here), a fake Guard factory (fake-guard.mjs + a scripted approve()), the seam env for launcher-core, and stdio helpers.
// Everything lives under <root>/.tmp-run/u5-fx (removed by the fixture). No real Guard, Broker, network or key.
import {mkdirSync,writeFileSync,chmodSync} from 'node:fs';
import {join,dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {PassThrough} from 'node:stream';
import {mkClearFx,REAL} from './clear-fx.mjs';
import {computeListSha256} from '../../../src/mcp/tool-table.mjs';
import {startupWithSeams} from './config-seams.mjs';
import {hostUidsStartup} from '../../../src/mcp/host-uids.mjs';
import {createFakeGuard} from './fake-guard.mjs';
export const ROOT=join(dirname(fileURLToPath(import.meta.url)),'..','..','..');
export const PIN=computeListSha256(['git_push']);
export const isExternalSendFake=(t)=>t==='git_push'||t==='mail_send';
export const NON_OV='NON_OVERRIDABLE';
export const PUSH=Object.freeze({ref:'refs/heads/feature-x',path:'notes/a.txt',content:'hello'});
/** an owner-clear fixture plus etc/cfg.json (0600 in a 0700 dir); blocks and nonces in their own 0700 dirs; o.cfg(c) edits the config object */
export function mkU9Fx(o={}){
  const fx=mkClearFx(o);
  const etc=join(fx.base,'etc');mkdirSync(etc,{mode:0o700});chmodSync(etc,0o700);
  fx.cfgPath=join(etc,'cfg.json');
  fx.cfgObj=()=>({version:1,expose:['git_push'],tool_table_pin:PIN,guard_host_uids:[REAL+1000],guard_uid_enabled:false,
    block_store_path:fx.blockPath,nonce_store_path:fx.noncePath,lock_path:fx.lockPath,
    owner_clear:{namespace:'immune-guard-mcp-clear-v1',principal:'owner-0123456789abcdef0123456789abcdef@deploy.invalid',allowed_signers:fx.signers,profile:fx.profile,krl:fx.krl}});
  fx.writeCfg=(edit=()=>{})=>{const c=fx.cfgObj();edit(c);try{chmodSync(fx.cfgPath,0o600);}catch{}writeFileSync(fx.cfgPath,JSON.stringify(c),{mode:0o600});chmodSync(fx.cfgPath,0o600);return c;};
  fx.writeCfg(o.cfg);
  return fx;
}
export const withU9Fx=async(o,f)=>{if(typeof o==='function'){f=o;o={};}const fx=mkU9Fx(o);try{return await f(fx);}finally{fx.clean();}};
/** fake Guard factory. approve answers come from fg.approveRet (value or function); every approve call is logged in fg.approves */
export function fakeGuardFactory({mode='card',throwOnCreate=false,noApprove=false}={}){
  const fg={guard:null,approves:[],approveRet:{decision:'EXECUTED'},created:0};
  fg.factory=async()=>{fg.created++;if(throwOnCreate)throw new Error('factory /secret/path');
    const g=createFakeGuard({mode});if(!noApprove)g.approve=async(nonce,sig,opts)=>{fg.approves.push({nonce,sig,opts});g.pending.delete(nonce);return typeof fg.approveRet==='function'?fg.approveRet(nonce):fg.approveRet;};
    fg.guard=g;return {guard:g,sessionId:'E-C-test-session',isExternalSend:isExternalSendFake,nonOverridable:NON_OV};};
  return fg;
}
/** the seam env: rootUid = the test uid stands in for root (config loader and verifier); real clock, real /proc unless overridden */
export function seamEnv(o={}){
  const warns=[];
  const env={loadConfig:(p)=>startupWithSeams(p,{ownerUid:REAL,fileOwnerUid:REAL,ancestorUids:[REAL,0],afterLstat:null,rootUid:REAL}),hostUids:hostUidsStartup,
    ownerUid:REAL,now:Date.now,rootUid:REAL,createGuard:null,warn:(l)=>warns.push(l),...o};
  return {env,warns};
}
/** a stdio pair for runShellProcess: write lines in, collect JSON lines out */
export function mkIo(){
  const input=new PassThrough(),output=new PassThrough();const out=[];let buf='';const errs=[];let rc=null;const waiters=[];
  output.on('data',(d)=>{buf+=d.toString('utf8');let i;while((i=buf.indexOf('\n'))>=0){out.push(JSON.parse(buf.slice(0,i)));buf=buf.slice(i+1);}for(const w of waiters.splice(0))w();});
  const io={input,output,stderr:(l)=>errs.push(l),exit:(c)=>{rc=c;for(const w of waiters.splice(0))w();}};
  const send=(o)=>input.write(JSON.stringify(o)+'\n');
  const waitFor=(pred,ms=5000)=>new Promise((res,rej)=>{const t0=Date.now();const chk=()=>{const v=pred();if(v)return res(v);if(Date.now()-t0>ms)return rej(new Error('timeout'));waiters.push(chk);setTimeout(chk,20);};chk();});
  const reply=(id)=>waitFor(()=>out.find((m)=>m.id===id));
  return {io,out,errs,rc:()=>rc,send,reply,waitFor};
}
export const INIT=[{jsonrpc:'2.0',id:1,method:'initialize',params:{protocolVersion:'2025-11-25',capabilities:{},clientInfo:{name:'t',version:'0'}}},{jsonrpc:'2.0',method:'notifications/initialized'}];
export const callMsg=(id,args=PUSH,name='git_push')=>({jsonrpc:'2.0',id,method:'tools/call',params:{name,arguments:args}});
/** the structuredContent / parsed text of a tools/call reply */
export const sc=(m)=>m.result.structuredContent??JSON.parse(m.result.content[0].text);
