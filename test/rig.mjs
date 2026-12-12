// Shared helpers for the onboarding tests: a throwaway Broker (own state dir) + loopback mock receiver, as in examples/loopback-demo.mjs.
import {spawn,spawnSync} from 'node:child_process';
import {mkdirSync,writeFileSync,readFileSync,existsSync,chmodSync,mkdtempSync,openSync} from 'node:fs';
import {join,resolve,dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {randomBytes} from 'node:crypto';
import {delegationSha} from '../src/delegation.mjs';
import {sshApprover} from './ssh-approver.mjs';
export const ROOT=resolve(dirname(fileURLToPath(import.meta.url)),'..');
export const sleep=(ms)=>new Promise(r=>setTimeout(r,ms));
export async function waitFor(f,ms=15000){const t=Date.now();while(!existsSync(f)){if(Date.now()-t>ms)throw Error('timeout waiting for '+f);await sleep(20);}}
let helpers=null;
export function buildHelpers(base){   // the two tiny C helpers, once per test process
  if(helpers)return helpers;const d=join(base,'helpers');mkdirSync(d,{recursive:true,mode:0o755});
  const so=join(d,'libset-nondumpable.so'),pc=join(d,'broker-peercred');
  for(const [out,args,src] of [[so,['-shared','-fPIC'],'set-nondumpable.c'],[pc,['-O2'],'broker-peercred.c']]){
    const r=spawnSync('cc',[...args,'-o',out,join(ROOT,'src',src)],{encoding:'utf8'});if(r.status!==0)throw Error('cc failed: '+r.stderr);chmodSync(out,0o755);}
  return helpers={so,pc};
}
export async function startMock(base,script){
  const d=mkdtempSync(join(base,'mock-'));let sargs=[];
  if(script){writeFileSync(join(d,'script.json'),JSON.stringify(script));sargs=['--script',join(d,'script.json')];}
  const child=spawn(process.execPath,[join(ROOT,'tools/discord-mock-receiver.mjs'),'--log',join(d,'log.jsonl'),'--ready-file',join(d,'ready.json'),...sargs],{stdio:'ignore'});
  await waitFor(join(d,'ready.json'));const {port}=JSON.parse(readFileSync(join(d,'ready.json'),'utf8'));
  const lines=()=>existsSync(join(d,'log.jsonl'))?readFileSync(join(d,'log.jsonl'),'utf8').split('\n').filter(Boolean).map(JSON.parse):[];
  return {port,lines,stop:()=>stopChild(child)};
}
// test-only: stop() returns only after the mock process has really gone (exited, or a zombie: its sockets are closed). Before, stop()
// only sent SIGTERM, and a request made right after it could still be answered (conformance [discord.post] item 4 failed ~1%).
// Synchronous on purpose: callers (and test.after hooks) call stop() without awaiting it.
const nap=(ms)=>Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,ms);
const gone=(pid)=>{try{const st=readFileSync(`/proc/${pid}/stat`,'utf8');return st.slice(st.lastIndexOf(')')+2,st.lastIndexOf(')')+3)==='Z';}catch{return true;}};
export function stopChild(child,ms=5000){
  const pid=child.pid;if(!pid||child.exitCode!==null||child.signalCode!==null)return;
  try{child.kill('SIGTERM');}catch{return;}
  for(const [sig,limit] of [[null,ms],['SIGKILL',2000]]){if(sig)try{child.kill(sig);}catch{}
    const t=Date.now();while(Date.now()-t<limit){if(gone(pid))return;nap(5);}}
}
/** a Broker state dir (0700) with key, webhook-url (dummy loopback URL) and guard-broker.json */
export function brokerDir(base,{port,mode='enforce'}){
  const d=mkdtempSync(join(base,'bd-'));chmodSync(d,0o700);
  writeFileSync(join(d,'evidence-hmac.key'),randomBytes(32),{mode:0o600});
  writeFileSync(join(d,'webhook-url'),`http://127.0.0.1:${port}/api/webhooks/1234567890123456789/dummy-${randomBytes(8).toString('hex')}\n`,{mode:0o600});
  const cfg={evidence_key_path:join(d,'evidence-hmac.key'),allowed_uids:[process.getuid()],
    webhook:{dest_id:'discord:trial',url_path:join(d,'webhook-url'),mode,trial_expires_at:new Date(Date.now()+86400000).toISOString(),test_loopback_only:true,max_tries:1}};
  writeFileSync(join(d,'guard-broker.json'),JSON.stringify(cfg),{mode:0o600});chmodSync(join(d,'guard-broker.json'),0o600);
  return d;
}
/** start the Broker; resolves {child,stderr(),exited} once the ready file exists, or rejects with its exit code + stderr */
export function startBroker(base,dir,sock,ready){
  const h=buildHelpers(base);let err='';
  const child=spawn(process.execPath,[join(ROOT,'tools/guard-broker.mjs'),'--socket',sock,'--serve-guard','--preload',h.so,'--peercred-helper',h.pc,'--ready-file',ready],{cwd:dir,stdio:['ignore','pipe','pipe']});
  let out='';child.stdout.on('data',(d)=>out+=d);   // S3: captured so the conformance suite can look for secrets in it
  child.stderr.on('data',(d)=>err+=d);
  const exited=new Promise((r)=>child.on('exit',(c,s)=>r({code:c,signal:s})));
  const up=(async()=>{const t=Date.now();while(Date.now()-t<15000){{let rd=null;try{rd=JSON.parse(readFileSync(ready,'utf8'));}catch{}if(rd&&rd.pid===child.pid)return {child,stderr:()=>err,stdout:()=>out,exited};}
    const e=await Promise.race([exited,sleep(30).then(()=>null)]);if(e)throw Object.assign(Error('broker exited '+e.code+': '+err.trim()),{code:e.code,stderr:err});}
    throw Error('broker not ready: '+err);})();
  return up;
}

/** write a discord.post delegation, agents, actuators and a test-mode approval block into a brokerDir(); returns env for the delegated agent sample */
export function enableActuate(dir,{dest='discord:trial',base}={}){
  const ap=sshApprover(base??dir);
  const DEL={v:1,delegator:'owner:s',agent:'agent:a1',op_kind:'discord.post',target:{kind:'discord_dest',id:dest},conditions:[{fact:'chars',cmp:'le',value:2000}],expires_at:new Date(Date.now()+86400000).toISOString(),approval:'pre'};
  writeFileSync(join(dir,'delegations.json'),JSON.stringify([DEL]),{mode:0o600});
  mkdirSync(join(dir,'sig'),{recursive:true,mode:0o700});chmodSync(join(dir,'sig'),0o700);
  const cfg=JSON.parse(readFileSync(join(dir,'guard-broker.json'),'utf8'));
  Object.assign(cfg,{delegations_path:join(dir,'delegations.json'),agents:{'agent:a1':[process.getuid()]},actuators:{'discord.post':{}},approval:{...ap.cfg,sig_dir:join(dir,'sig')}});
  writeFileSync(join(dir,'guard-broker.json'),JSON.stringify(cfg),{mode:0o600});chmodSync(join(dir,'guard-broker.json'),0o600);
  return {DEL,sha:delegationSha(DEL),ap,env:{DELEGATION_SHA:delegationSha(DEL),AGENT:'agent:a1',ALLOWED_SIGNERS:ap.cfg.allowed_signers,KRL:ap.cfg.krl,SIG_DIR:join(dir,'sig'),APPROVER_KEY:ap.key}};
}
