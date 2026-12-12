// the SO_PEERCRED helper's env is an empty allowlist (tools/guard-broker.mjs, PEERCRED_ENV).
// The helper (src/broker-peercred.c) uses no environment: only getsockopt(fd 3, SO_PEERCRED) and printf. Nothing of the
// Broker's process.env may appear in its exec-time /proc environ (tracer ENV record). Timeout and fail-closed are unchanged;
// the helper still reports the connecting uid (a health call from this process is accepted).
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';
import {mkdtempSync,rmSync,readFileSync,writeFileSync,chmodSync,mkdirSync,existsSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {randomBytes} from 'node:crypto';
import {createConnection} from 'node:net';
import {ROOT,buildHelpers,brokerDir} from './rig.mjs';
import {parseTrace} from './helpers/leakfind.mjs';
for(const k of Object.keys(process.env))if(/^GIT_/.test(k)||k==='SSH_ASKPASS')delete process.env[k];
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'pe-'));const kids=[];
test.after(()=>{for(const k of kids)try{k();}catch{}rmSync(base,{recursive:true,force:true});});
const sleep=(ms)=>new Promise((r)=>setTimeout(r,ms));
const argvOf=(b)=>b.replace(/\n$/,'').split('\0').filter((x)=>x!=='');
let TRACER=null;const tracer=()=>{if(TRACER)return TRACER;const d=join(base,'tr');mkdirSync(d,{mode:0o755});TRACER=join(d,'trace-exec');
  const r=spawnSync('cc',['-O2','-o',TRACER,join(ROOT,'test/helpers/trace-exec.c')],{encoding:'utf8'});if(r.status!==0)throw Error('cc');chmodSync(TRACER,0o755);return TRACER;};

test('peercred env: structural: spawn uses the empty allowlist; timeout and fail-closed are unchanged',()=>{
  const src=readFileSync(join(ROOT,'tools/guard-broker.mjs'),'utf8');
  assert.match(src,/const PEERCRED_ENV=Object\.freeze\(\{\}\)/);
  assert.match(src,/spawn\(PEERCRED_HELPER,\[\],\{stdio:\['ignore','pipe','ignore',fd\],env:PEERCRED_ENV\}\)/);
  assert.match(src,/const PEER_TIMEOUT_MS=2000/);
  assert.match(src,/setTimeout\(\(\)=>finish\(null,'timeout'\),PEER_TIMEOUT_MS\)/);
  const finishes=[...src.matchAll(/finish\(null,'([^']+)'\)/g)].map((m)=>m[1]);
  for(const w of ['spawn','error','bad-output','exit','timeout'])assert.ok(finishes.includes(w),'fail-closed still '+w);
  const helper=readFileSync(join(ROOT,'src/broker-peercred.c'),'utf8');
  assert.ok(!/\bgetenv\b|\benviron\b/.test(helper),'the helper source uses no environment');
});

test('peercred env: injected Broker env (GIT_*, SSH_*, proxies, XDG_*, secret-like canaries) is absent from the helper at exec time; the helper still reports the uid',async()=>{
  const tag='INJ'+randomBytes(8).toString('hex');
  const injected={
    GIT_CONFIG_COUNT:'1',GIT_CONFIG_KEY_0:'core.hooksPath',GIT_CONFIG_VALUE_0:'/nonexistent/'+tag,
    GIT_DIR:'/nonexistent/'+tag,GIT_SSH_COMMAND:'/bin/false',GIT_TRACE:'/nonexistent/'+tag+'.trace',GIT_ASKPASS:'/bin/false',
    SSH_ASKPASS:'/bin/false',SSH_AUTH_SOCK:'/nonexistent/'+tag+'.agent',SSH_COMMAND:'/bin/false',
    HTTPS_PROXY:'http://127.0.0.1:1/'+tag,https_proxy:'http://127.0.0.1:1/'+tag,ALL_PROXY:'http://127.0.0.1:1/'+tag,http_proxy:'http://127.0.0.1:1/'+tag,
    XDG_CONFIG_HOME:'/nonexistent/'+tag+'-xdg',XDG_DATA_HOME:'/nonexistent/'+tag+'-data',
    SECRET_CANARY:'secret-canary-'+tag,BROKER_TOKEN_CANARY:'tok-'+tag,EVIDENCE_HMAC_CANARY:'hmac-'+tag,
  };
  const d=brokerDir(base,{port:9});const rdir=mkdtempSync(join(base,'r-'));chmodSync(rdir,0o700);
  const sock=join(rdir,'b.sock'),ready=join(rdir,'b.ready'),log=join(mkdtempSync(join(base,'log-')),'trace.log');
  const h=buildHelpers(base);
  const child=spawn(tracer(),[process.execPath,join(ROOT,'tools/guard-broker.mjs'),'--socket',sock,'--serve-guard','--preload',h.so,'--peercred-helper',h.pc,'--ready-file',ready],
    {cwd:d,stdio:['ignore','pipe','pipe'],env:{...process.env,...injected,CANARY_TRACE_LOG:log}});
  kids.push(()=>{try{child.kill('SIGKILL');}catch{}});
  let bpid=null,err='';child.stderr.on('data',(x)=>err+=x);
  const exited=new Promise((res)=>child.on('exit',(c,s)=>res({code:c,signal:s})));
  for(const t=Date.now();Date.now()-t<30000;){let rd=null;try{rd=JSON.parse(readFileSync(ready,'utf8'));}catch{}if(rd&&Number.isInteger(rd.pid)){bpid=rd.pid;break;}
    if(await Promise.race([exited,sleep(30).then(()=>null)]))throw Error('broker exited: '+err);}
  assert.ok(bpid,'broker ready');
  const call=(o)=>new Promise((res,rej)=>{const c=createConnection(sock);let buf='';c.setEncoding('utf8');c.on('error',rej);
    c.on('data',(x)=>{buf+=x;const i=buf.indexOf('\n');if(i>=0){c.destroy();res(buf.slice(0,i));}});c.on('connect',()=>c.write(JSON.stringify({id:1,...o})+'\n'));});
  const a1=JSON.parse(await call({op:'health'}));const a2=JSON.parse(await call({op:'health'}));
  try{process.kill(bpid,'SIGTERM');}catch{}await exited;
  assert.equal(a1.ok,true,JSON.stringify(a1));assert.equal(a2.ok,true,JSON.stringify(a2));   // peer uid accepted (this process is in allowed_uids)
  const {recs}=parseTrace(existsSync(log)?readFileSync(log,'latin1'):'');
  const execs=[];const cur=new Map();
  for(const r of recs){if(r.tag==='EXEC')cur.set(r.pid,{pid:r.pid,argv:argvOf(r.body)});
    else if(r.tag==='ENV'&&cur.has(r.pid)){const e=cur.get(r.pid);execs.push({...e,env:argvOf(r.body),keys:argvOf(r.body).map((x)=>x.split('=')[0])});}}
  const helper=execs.filter((e)=>e.pid!==bpid&&(e.argv[0]===h.pc));
  assert.ok(helper.length>=2,'helper ran at least once per health call: '+helper.length);
  const helperKeys=[...new Set(helper.flatMap((e)=>e.keys))].sort();
  const injKeys=helper.filter((e)=>e.keys.some((k)=>k in injected)||e.env.some((x)=>x.includes(tag)));
  const anyKeys=helper.filter((e)=>e.keys.length>0);
  if(process.env.CX_EVIDENCE)console.error('S42PEER_ENV '+JSON.stringify({helperExecs:helper.length,helperKeys,injectedKeys:Object.keys(injected),injExecs:injKeys.length,healthOk:[a1.ok,a2.ok]}));
  assert.deepEqual(helperKeys,[],'helper environ is empty (no inherited key): '+JSON.stringify(helper.map((e)=>e.env)));
  assert.equal(injKeys.length,0,'no injected key or value in the helper environ');
  assert.equal(anyKeys.length,0,'no leftover keys in the helper environ');
  // the Broker itself DID have the injected env (the observation is of the helper, not a dead tracer)
  const brokerEnv=execs.find((e)=>e.pid===bpid||e.argv.some((a)=>/guard-broker\.mjs$/.test(a)));
  assert.ok(brokerEnv&&brokerEnv.env.some((x)=>x.includes(tag)),'the Broker environ contained the injected canary (tracer is live)');
});
