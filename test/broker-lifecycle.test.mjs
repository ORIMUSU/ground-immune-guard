// Broker single-instance, stale-state reclaim, and the webhook failure `detail` field. node --test test/*.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync,spawn} from 'node:child_process';
import {mkdtempSync,rmSync,existsSync,writeFileSync,readFileSync,mkdirSync,chmodSync,statSync} from 'node:fs';
import {createConnection} from 'node:net';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {ROOT,sleep,startMock,brokerDir,startBroker,enableActuate} from './rig.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'gl-'));
const kids=[];test.after(()=>{for(const k of kids)try{k.kill('SIGKILL');}catch{}rmSync(base,{recursive:true,force:true});});
const runDir=()=>{const d=mkdtempSync(join(base,'run-'));chmodSync(d,0o700);return d;};
const live=(sock)=>new Promise((res)=>{const c=createConnection(sock);c.on('connect',()=>{c.destroy();res(true);});c.on('error',()=>res(false));});
const owner=(sock,op)=>spawnSync(process.execPath,[join(ROOT,'tools/guard-webhook-owner.mjs'),'--socket',sock,op],{encoding:'utf8'});

test('second Broker in the same state dir is refused; the first keeps its socket, ready file and lock',async()=>{
  const m=await startMock(base);kids.push({kill:m.stop});const d=brokerDir(base,{port:m.port}),r=runDir(),sock=join(r,'b.sock'),ready=join(r,'b.ready');
  const a=await startBroker(base,d,sock,ready);kids.push(a.child);
  const pid1=JSON.parse(readFileSync(ready,'utf8')).pid;
  await assert.rejects(startBroker(base,d,join(r,'other.sock'),ready),(e)=>e.code===2&&/BROKER_ALREADY_RUNNING: another Broker \(pid \d+\) holds \.\/guard-broker\.lock/.test(e.stderr));
  assert.ok(existsSync(ready),'ready file survived');assert.equal(JSON.parse(readFileSync(ready,'utf8')).pid,pid1);
  assert.ok(await live(sock),'first Broker still reachable');assert.equal(JSON.parse(owner(sock,'unknown').stdout).ok,true);
  assert.equal(readFileSync(join(d,'guard-broker.lock'),'utf8').split(' ')[0],String(pid1));
  a.child.kill('SIGTERM');await a.exited;assert.ok(!existsSync(join(d,'guard-broker.lock')),'lock removed on clean stop');
  const b=await startBroker(base,d,sock,ready);kids.push(b.child);assert.notEqual(JSON.parse(readFileSync(ready,'utf8')).pid,pid1);b.child.kill('SIGTERM');await b.exited;
});
test('second Broker with a different state dir but the same live socket path is refused and does not steal the socket',async()=>{
  const m=await startMock(base);kids.push({kill:m.stop});const d1=brokerDir(base,{port:m.port}),d2=brokerDir(base,{port:m.port}),r=runDir(),sock=join(r,'b.sock');
  const a=await startBroker(base,d1,sock,join(r,'a.ready'));kids.push(a.child);
  await assert.rejects(startBroker(base,d2,sock,join(r,'b.ready')),(e)=>e.code===2&&/BROKER_ALREADY_RUNNING: a Broker is already listening on /.test(e.stderr));
  assert.ok(await live(sock));assert.equal(JSON.parse(owner(sock,'unknown').stdout).ok,true);
  assert.ok(!existsSync(join(r,'b.ready')),'refused Broker wrote no ready file');
  assert.ok(!existsSync(join(d2,'guard-broker.lock')),'refused Broker left no lock');
  a.child.kill('SIGTERM');await a.exited;
});
test('stale lock + socket + ready file of a killed Broker (kill -9) are reclaimed',async()=>{
  const m=await startMock(base);kids.push({kill:m.stop});const d=brokerDir(base,{port:m.port}),r=runDir(),sock=join(r,'b.sock'),ready=join(r,'b.ready');
  const a=await startBroker(base,d,sock,ready);const pid1=a.child.pid;a.child.kill('SIGKILL');await a.exited;
  assert.ok(existsSync(join(d,'guard-broker.lock'))&&existsSync(sock),'kill -9 leaves the lock and the socket behind');
  assert.equal(await live(sock),false);
  const b=await startBroker(base,d,sock,ready);kids.push(b.child);
  const rd=JSON.parse(readFileSync(ready,'utf8'));assert.notEqual(rd.pid,pid1);assert.ok(await live(sock));b.child.kill('SIGTERM');await b.exited;
});
test('a lock whose pid was reused by another process (start time differs) is stale',async()=>{
  const m=await startMock(base);kids.push({kill:m.stop});const d=brokerDir(base,{port:m.port}),r=runDir();
  writeFileSync(join(d,'guard-broker.lock'),`${process.pid} 1\n`,{mode:0o600});   // alive pid, wrong start time
  const b=await startBroker(base,d,join(r,'b.sock'),join(r,'b.ready'));kids.push(b.child);b.child.kill('SIGTERM');await b.exited;
});
test('an unreadable lock file refuses to start (fail closed)',async()=>{
  const m=await startMock(base);kids.push({kill:m.stop});const d=brokerDir(base,{port:m.port}),r=runDir();
  writeFileSync(join(d,'guard-broker.lock'),'garbage',{mode:0o600});
  await assert.rejects(startBroker(base,d,join(r,'b.sock'),join(r,'b.ready')),(e)=>e.code===2&&/BROKER_LOCK: .*unreadable/.test(e.stderr));
  assert.equal(readFileSync(join(d,'guard-broker.lock'),'utf8'),'garbage');
});
test('a --socket path that is a regular file is never removed',async()=>{
  const m=await startMock(base);kids.push({kill:m.stop});const d=brokerDir(base,{port:m.port}),r=runDir(),sock=join(r,'precious');writeFileSync(sock,'keep me');
  await assert.rejects(startBroker(base,d,sock,join(r,'b.ready')),(e)=>e.code===2&&/exists and is not a socket/.test(e.stderr));
  assert.equal(readFileSync(sock,'utf8'),'keep me');
});
test('webhook 404: DENY stays reasons:[SINK_FAILED] and gains detail WEBHOOK_GONE; no URL, token or host leaks',async()=>{
  const m=await startMock(base,[{status:404}]);kids.push({kill:m.stop});const d=brokerDir(base,{port:m.port}),r=runDir(),sock=join(r,'b.sock');
  const act=enableActuate(d,{base});const a=await startBroker(base,d,sock,join(r,'b.ready'));kids.push(a.child);
  const s=spawnSync(process.execPath,[join(ROOT,'examples/discord-agent-sample.mjs'),'enforce'],{encoding:'utf8',env:{...process.env,IMMUNE_GUARD_EVIDENCE_BROKER_SOCKET:sock,...act.env},timeout:30000});
  const line=s.stdout.split('\n').map((x)=>{try{return JSON.parse(x);}catch{return null;}}).find((j)=>j&&j.state==='3-executed');
  assert.ok(line,s.stdout+s.stderr);
  assert.equal(line.decision,'DENY');assert.deepEqual(line.reasons,['SINK_FAILED']);assert.equal(line.detail,'WEBHOOK_GONE');
  assert.ok(!/dummy|127\.0\.0\.1|api\/webhooks|1234567890123456789/.test(s.stdout+s.stderr),'nothing about the URL reaches the caller');
  assert.equal(m.lines().length,1,'exactly one request, no retry');assert.equal(m.lines()[0].response.status,404);
  a.child.kill('SIGTERM');await a.exited;
});
test('a normal send is unchanged: no detail field, EXECUTED',async()=>{
  const m=await startMock(base);kids.push({kill:m.stop});const d=brokerDir(base,{port:m.port}),r=runDir(),sock=join(r,'b.sock');
  const act=enableActuate(d,{base});const a=await startBroker(base,d,sock,join(r,'b.ready'));kids.push(a.child);
  const s=spawnSync(process.execPath,[join(ROOT,'examples/discord-agent-sample.mjs'),'enforce'],{encoding:'utf8',env:{...process.env,IMMUNE_GUARD_EVIDENCE_BROKER_SOCKET:sock,...act.env},timeout:30000});
  assert.equal(s.status,0,s.stdout+s.stderr);assert.ok(!/"detail"/.test(s.stdout));assert.match(s.stdout,/"decision":"EXECUTED"/);
  a.child.kill('SIGTERM');await a.exited;
});
test('a https Discord URL with test_loopback_only:true is refused with WEBHOOK_TEST_TARGET_NOT_LOOPBACK (docs name this code)',async()=>{
  const m=await startMock(base);kids.push({kill:m.stop});const d=brokerDir(base,{port:m.port}),r=runDir();
  writeFileSync(join(d,'webhook-url'),'https://discord.com/api/webhooks/123456789012345678/aaaaBBBBcccc_dddd-EEEE0000\n',{mode:0o600});   // made-up, never contacted: the Broker refuses at start
  await assert.rejects(startBroker(base,d,join(r,'b.sock'),join(r,'b.ready')),(e)=>e.code===2&&/BROKER_WEBHOOK: WEBHOOK_TEST_TARGET_NOT_LOOPBACK/.test(e.stderr)&&!/aaaaBBBB|123456789012345678/.test(e.stderr));
  assert.ok(!existsSync(join(r,'b.sock')),'no socket was opened');
});
