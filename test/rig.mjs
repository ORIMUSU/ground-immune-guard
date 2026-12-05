// Shared helpers for the onboarding tests: a throwaway Broker (own state dir) + loopback mock receiver, as in examples/loopback-demo.mjs.
import {spawn,spawnSync} from 'node:child_process';
import {mkdirSync,writeFileSync,readFileSync,existsSync,chmodSync,mkdtempSync,openSync} from 'node:fs';
import {join,resolve,dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {randomBytes} from 'node:crypto';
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
  return {port,lines,stop:()=>{try{child.kill('SIGTERM');}catch{}}};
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
  const child=spawn(process.execPath,[join(ROOT,'tools/guard-broker.mjs'),'--socket',sock,'--serve-guard','--preload',h.so,'--peercred-helper',h.pc,'--ready-file',ready],{cwd:dir,stdio:['ignore','ignore','pipe']});
  child.stderr.on('data',(d)=>err+=d);
  const exited=new Promise((r)=>child.on('exit',(c,s)=>r({code:c,signal:s})));
  const up=(async()=>{const t=Date.now();while(Date.now()-t<15000){{let rd=null;try{rd=JSON.parse(readFileSync(ready,'utf8'));}catch{}if(rd&&rd.pid===child.pid)return {child,stderr:()=>err,exited};}
    const e=await Promise.race([exited,sleep(30).then(()=>null)]);if(e)throw Object.assign(Error('broker exited '+e.code+': '+err.trim()),{code:e.code,stderr:err});}
    throw Error('broker not ready: '+err);})();
  return up;
}
