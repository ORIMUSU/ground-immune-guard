#!/usr/bin/env node
// Loopback demo runner: a throwaway Broker + a local mock "Discord" receiver (127.0.0.1 only, DUMMY webhook URL), then
// examples/discord-agent-sample.mjs against them in `observe` and `enforce`. Nothing leaves this machine. No sudo needed.
//   node examples/loopback-demo.mjs [--workdir DIR] [--ssh]   (default DIR = ./.guard-demo ; must not exist ; removed at the end)
//   DIR must be somewhere you can write: if this tree is read-only (e.g. root-owned), pass --workdir /some/writable/path/guard-demo.
//   --ssh: instead of the fake approver, run examples/discord-agent-ssh.mjs with a throwaway ed25519 key (no passphrase) in DIR and the real
//   tools/immune-approve.py sign (stdin piped, no TTY needed): enforce phase only, ends with EXECUTED. Needs python3 and /usr/bin/ssh-keygen.
// Needs: node, cc (to build two tiny helpers from src/*.c). The demo runs as ONE OS user (yours): it shows the
// Guard / Broker flow, not the OS-user separation (that is what docs/DISCORD-QUICKSTART.md sets up).
import {spawn,spawnSync} from 'node:child_process';
import {mkdirSync,writeFileSync,readFileSync,existsSync,rmSync,chmodSync,statSync,openSync} from 'node:fs';
import {join,resolve,dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {randomBytes} from 'node:crypto';
const ROOT=resolve(dirname(fileURLToPath(import.meta.url)),'..');
const wi=process.argv.indexOf('--workdir');const W=resolve(wi>0?process.argv[wi+1]:'.guard-demo');
if(existsSync(W)){console.error('refusing: '+W+' exists');process.exit(2);}
const SSH=process.argv.includes('--ssh');const sleep=(ms)=>new Promise(r=>setTimeout(r,ms));const kids=[];let rc=1;
const waitFor=async(f,ms=15000)=>{const t=Date.now();while(!existsSync(f)){if(Date.now()-t>ms)throw Error('timeout waiting for '+f);await sleep(20);}};
const stopAll=async()=>{for(const k of kids)try{k.kill('SIGTERM');}catch{}await sleep(300);rmSync(W,{recursive:true,force:true});};
try{
  for(const d of ['',  'broker','broker/bin','run','mock'])mkdirSync(join(W,d),{recursive:true,mode:0o700});
  for(const d of ['', 'broker','broker/bin','run','mock'])chmodSync(join(W,d),0o700);
  const B=join(W,'broker');
  writeFileSync(join(B,'evidence-hmac.key'),randomBytes(32),{mode:0o600});               // throwaway key K (32 bytes, 0600)
  for(const [o,args] of [['libset-nondumpable.so',['-shared','-fPIC']],['broker-peercred',['-O2']]]){
    const src=join(ROOT,'src',o==='broker-peercred'?'broker-peercred.c':'set-nondumpable.c');
    const r=spawnSync('cc',[...args,'-o',join(B,'bin',o),src],{encoding:'utf8'});if(r.status!==0)throw Error('cc failed: '+r.stderr);chmodSync(join(B,'bin',o),0o755);}
  const mock=spawn(process.execPath,[join(ROOT,'tools/discord-mock-receiver.mjs'),'--log',join(W,'mock/receiver.jsonl'),'--ready-file',join(W,'mock/ready.json')],{stdio:'ignore'});kids.push(mock);
  await waitFor(join(W,'mock/ready.json'));const {port}=JSON.parse(readFileSync(join(W,'mock/ready.json'),'utf8'));
  writeFileSync(join(B,'webhook-url'),`http://127.0.0.1:${port}/api/webhooks/1234567890123456789/dummy-${randomBytes(12).toString('hex')}\n`,{mode:0o600});
  const example=JSON.parse(readFileSync(join(ROOT,'examples/guard-broker.json.example'),'utf8'));
  const sock=join(W,'run/broker.sock'),ready=join(W,'run/broker.ready');
  const lines=()=>existsSync(join(W,'mock/receiver.jsonl'))?readFileSync(join(W,'mock/receiver.jsonl'),'utf8').split('\n').filter(Boolean).map(JSON.parse):[];
  async function phase(mode){
    const cfg={...example,evidence_key_path:join(B,'evidence-hmac.key'),allowed_uids:[process.getuid()],
      webhook:{...example.webhook,url_path:join(B,'webhook-url'),mode,observe_until:undefined,trial_expires_at:new Date(Date.now()+86400000).toISOString(),test_loopback_only:true}};
    writeFileSync(join(B,'guard-broker.json'),JSON.stringify(cfg),{mode:0o600});chmodSync(join(B,'guard-broker.json'),0o600);
    const br=spawn(process.execPath,[join(ROOT,'tools/guard-broker.mjs'),'--socket',sock,'--serve-guard','--preload',join(B,'bin/libset-nondumpable.so'),
      '--peercred-helper',join(B,'bin/broker-peercred'),'--ready-file',ready],{cwd:B,stdio:['ignore','ignore',openErr(join(B,'stderr.txt'))]});kids.push(br);
    await waitFor(ready);
    const m=(statSync(ready).mode&0o777).toString(8);const rd=JSON.parse(readFileSync(ready,'utf8'));
    console.log(`\n== phase ${mode}: Broker ready (ready-file mode ${m}, webhook.mode ${rd.webhook.mode}, ready ${rd.webhook.ready})`);
    const before=lines().length;
    const env={...process.env,IMMUNE_GUARD_EVIDENCE_BROKER_SOCKET:sock};let s;
    if(!SSH)s=spawnSync(process.execPath,[join(ROOT,'examples/discord-agent-sample.mjs'),mode],{env,encoding:'utf8'});
    else{   // real signature: the agent script writes the statement; this runner plays the OWNER and runs the real immune-approve.py
      const A=join(W,'approver'),AD=join(W,'approve');for(const d of [A,AD,join(A,'screens')])mkdirSync(d,{recursive:true,mode:0o700});
      const key=join(A,'key'),day=(n)=>new Date(Date.now()+n*86400000).toISOString().slice(0,10).replace(/-/g,'');
      const k=spawnSync('/usr/bin/ssh-keygen',['-q','-t','ed25519','-N','','-C','throwaway','-f',key]);if(k.status!==0)throw Error('ssh-keygen failed');
      writeFileSync(join(A,'allowed_signers'),`test-approver@orimusu namespaces="immune-guard-test-v1",valid-after="${day(-1)}",valid-before="${day(2)}" ${readFileSync(key+'.pub','utf8').split(' ').slice(0,2).join(' ')}\n`);
      if(spawnSync('/usr/bin/ssh-keygen',['-q','-k','-f',join(A,'krl')]).status!==0)throw Error('krl failed');
      let out='';const c=spawn(process.execPath,[join(ROOT,'examples/discord-agent-ssh.mjs')],{env:{...env,APPROVE_DIR:AD,ALLOWED_SIGNERS:join(A,'allowed_signers'),KRL:join(A,'krl'),SIG_DIR:AD},stdio:['ignore','pipe','pipe']});
      kids.push(c);c.stdout.on('data',d=>out+=d);c.stderr.on('data',d=>out+=d);const exited=new Promise(r=>c.on('exit',r));
      await waitFor(join(AD,'stmt.txt'));
      const o=spawnSync('python3',[join(ROOT,'tools/immune-approve.py'),'sign',join(AD,'stmt.txt'),'--key',key,'--ns','immune-guard-test-v1','--record',join(A,'screens')],
        {input:'discord:trial\n',env:{PATH:process.env.PATH,PYTHONIOENCODING:'utf-8'},encoding:'utf8'});
      const recs=spawnSync('ls',[join(A,'screens')],{encoding:'utf8'}).stdout.trim().split('\n').filter(Boolean);
      console.log(`   immune-approve.py sign exit ${o.status}; screen record: ${recs.join(', ')}`);
      writeFileSync(join(AD,'sign.err'),o.stderr);writeFileSync(join(AD,'sign.out'),o.stdout);
      const rec=recs.find(n=>n.startsWith('screen-')&&n.endsWith('.txt'));
      if(rec){const screen=readFileSync(join(A,'screens',rec),'utf8');
        process.stdout.write('--- approval screen (rendered by tools/immune-approve.py) ---\n');
        process.stdout.write(screen);
        if(!screen.endsWith('\n'))process.stdout.write('\n');
        process.stdout.write('--- end approval screen ---\n');}
      s={status:await exited,stdout:out,stderr:''};}
    process.stdout.write(s.stdout);if(s.status!==0)process.stdout.write(s.stderr);
    const got=lines().slice(before);console.log(`   mock receiver requests in this phase: ${got.length}`+got.map(g=>` [message_id=${g.response.message_id} content="${g.content}"]`).join(''));
    br.kill('SIGTERM');await sleep(400);
    return s.status===0&&(mode==='observe'?got.length===0:got.length===1&&got[0].content===(SSH?'Hello from the Guard ssh sample.':'Hello from the Guard sample.'));
  }
  if(SSH){const b=await phase('enforce');console.log(`\nssh enforce phase ${b?'PASS':'FAIL'}`);rc=b?0:1;}
  else{const a=await phase('observe'),b=await phase('enforce');
  console.log(`\nobserve phase ${a?'PASS':'FAIL'}; enforce phase ${b?'PASS':'FAIL'}`);rc=a&&b?0:1;}
}catch(e){console.error('demo failed: '+e.message);}
await stopAll();process.exit(rc);
function openErr(p){return openSync(p,'w',0o600);}
