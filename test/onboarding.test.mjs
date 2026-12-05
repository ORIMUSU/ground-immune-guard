// Onboarding regression tests (plain node:test, no dependencies):  node --test test/*.test.mjs
// They cover the first-run failure modes seen when following the README for the first time: unreadable demo failures, long socket paths,
// old Node, missing cc/python3, interrupted demo, demo.mjs outside the npm package, and the real demos still passing.
// Linux + Node >= 22.15 + cc + python3 + /usr/bin/ssh-keygen. Nothing leaves this machine (loopback mock receiver, dummy URL).
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync,spawn} from 'node:child_process';
import {mkdtempSync,mkdirSync,writeFileSync,existsSync,rmSync,chmodSync,symlinkSync,readFileSync} from 'node:fs';
import {join,resolve,dirname} from 'node:path';
import {tmpdir} from 'node:os';
import {fileURLToPath} from 'node:url';
const ROOT=resolve(dirname(fileURLToPath(import.meta.url)),'..');
const DEMO=join(ROOT,'examples/loopback-demo.mjs'),BROKER=join(ROOT,'tools/guard-broker.mjs');
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'go-'));
test.after(()=>rmSync(base,{recursive:true,force:true}));
const run=(args,opt={})=>spawnSync(process.execPath,args,{encoding:'utf8',timeout:60000,cwd:ROOT,...opt});
const sleep=(ms)=>new Promise(r=>setTimeout(r,ms));

test('demo: a too-long Broker socket path fails fast with a readable message (no 15 s timeout)',()=>{
  const deep=join(base,'d'.repeat(60),'e'.repeat(60));const t0=Date.now();
  const r=run([DEMO,'--workdir',join(deep,'gd')]);
  assert.equal(r.status,2);assert.match(r.stderr,/socket path would be \d+ bytes \(limit 107\)/);assert.match(r.stderr,/--workdir/);
  assert.ok(Date.now()-t0<5000);assert.ok(!existsSync(join(base,'d'.repeat(60))));
});
test('demo: an existing workdir is refused with a hint',()=>{
  const w=join(base,'exists');mkdirSync(w);const r=run([DEMO,'--workdir',w]);
  assert.equal(r.status,2);assert.match(r.stderr,/refusing: .* exists \(left over from an interrupted run\?/);
});
test('demo: no C compiler -> clear message, no "undefined"',()=>{
  const empty=join(base,'nocc');mkdirSync(empty);
  for(const t of ['ls'])try{symlinkSync('/usr/bin/'+t,join(empty,t));}catch{}
  const r=run([DEMO,'--workdir',join(base,'w-nocc')],{env:{...process.env,PATH:empty}});
  assert.equal(r.status,1);assert.match(r.stderr,/cc failed: no C compiler named "cc" on PATH/);assert.ok(!/undefined/.test(r.stderr));
});
test('demo --ssh: no python3 -> clear message',()=>{
  const bin=join(base,'nopy');mkdirSync(bin);for(const t of ['ls','cc','gcc','as','ld'])for(const d of ['/usr/bin','/bin'])if(existsSync(join(d,t))){try{symlinkSync(join(d,t),join(bin,t));}catch{}break;}
  const r=run([DEMO,'--ssh','--workdir',join(base,'w-nopy')],{env:{...process.env,PATH:bin}});
  assert.equal(r.status,1);assert.match(r.stderr,/python3 not found on PATH/);
});
test('demo: SIGTERM cleans up the workdir and the child processes',async()=>{
  const w=join(base,'w-sig');const c=spawn(process.execPath,[DEMO,'--workdir',w],{cwd:ROOT,stdio:'ignore'});
  for(let i=0;i<100&&!existsSync(join(w,'mock/ready.json'));i++)await sleep(50);
  assert.ok(existsSync(w));c.kill('SIGTERM');const code=await new Promise(r=>c.on('exit',r));
  assert.equal(code,130);assert.ok(!existsSync(w));
  const left=spawnSync('pgrep',['-f',w],{encoding:'utf8'}).stdout.trim();assert.equal(left,'');
});
test('demo.mjs outside the npm package: explains what to do instead of ERR_MODULE_NOT_FOUND',()=>{
  const r=run([join(ROOT,'demo.mjs')]);assert.equal(r.status,2);assert.match(r.stderr,/needs the installed npm package/);assert.ok(!/ERR_MODULE_NOT_FOUND/.test(r.stderr));
});
// Broker start-up errors need a minimal Broker directory: 0700 dir, 0600 config, 32-byte key, and the preload helper.
function brokerKit(){
  const d=mkdtempSync(join(base,'bk-'));chmodSync(d,0o700);
  writeFileSync(join(d,'evidence-hmac.key'),Buffer.alloc(32,7),{mode:0o600});
  writeFileSync(join(d,'guard-broker.json'),JSON.stringify({evidence_key_path:join(d,'evidence-hmac.key'),allowed_uids:[process.getuid()]}),{mode:0o600});
  const so=join(d,'libset-nondumpable.so');const cc=spawnSync('cc',['-shared','-fPIC','-o',so,join(ROOT,'src/set-nondumpable.c')]);assert.equal(cc.status,0,'cc');
  const pc=join(d,'broker-peercred');assert.equal(spawnSync('cc',['-O2','-o',pc,join(ROOT,'src/broker-peercred.c')]).status,0);return {d,so,pc};
}
test('Broker: a too-long --socket path is refused with BROKER_SOCKET (no unhandled listen EINVAL)',()=>{
  const k=brokerKit();const deep=join(k.d,'x'.repeat(110),'b.sock');mkdirSync(dirname(deep),{recursive:true});
  const r=run([BROKER,'--socket',deep,'--preload',k.so,'--peercred-helper',k.pc],{cwd:k.d});
  assert.equal(r.status,2);assert.match(r.stderr,/BROKER_SOCKET: path too long \(\d+ bytes; the Unix-socket limit is 107\)/);assert.ok(!/Unhandled 'error' event/.test(r.stderr));
});
test('Broker: a socket path with ".." is refused with a hint that it must be normalised',()=>{
  const k=brokerKit();const r=run([BROKER,'--socket',k.d+'/../'+k.d.split('/').pop()+'/s.sock','--preload',k.so,'--peercred-helper',k.pc],{cwd:k.d});
  assert.equal(r.status,2);assert.match(r.stderr,/BROKER_SOCKET: need an absolute --socket path \(normalised/);
});
test('Broker: Node without process.execve -> BROKER_NODE_TOO_OLD (still fail-closed, exit 2)',()=>{
  const k=brokerKit();
  const wrap=join(k.d,'old-node.mjs');writeFileSync(wrap,`delete process.execve;await import(${JSON.stringify(BROKER)});`);   // simulate Node < 22.15
  const r=spawnSync(process.execPath,[wrap,'--socket',join(k.d,'s.sock'),'--preload',k.so,'--peercred-helper',k.pc],{cwd:k.d,encoding:'utf8',timeout:20000});
  assert.equal(r.status,2);assert.match(r.stderr,/BROKER_NODE_TOO_OLD: .*Node >= 22\.15\.0/);assert.ok(!/re-exec failed/.test(r.stderr));
});
test('loopback demo still passes (observe + enforce) and cleans up',()=>{
  const w=join(base,'w-ok');const r=run([DEMO,'--workdir',w]);
  assert.equal(r.status,0,r.stdout+r.stderr);assert.match(r.stdout,/observe phase PASS; enforce phase PASS/);assert.ok(!existsSync(w));
});
test('loopback demo --ssh still passes (real ssh-keygen signature)',()=>{
  const w=join(base,'w-ssh');const r=run([DEMO,'--ssh','--workdir',w]);
  assert.equal(r.status,0,r.stdout+r.stderr);assert.match(r.stdout,/ssh enforce phase PASS/);assert.ok(!existsSync(w));
});
