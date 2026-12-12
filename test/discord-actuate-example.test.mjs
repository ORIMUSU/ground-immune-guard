// The delegated agent example, against the loopback Discord mock: one approved send goes through actuate,
// the mock sees one body, actuate_pending is empty, the actuator journal has a begin and an end. Nothing leaves this machine.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,rmSync,readFileSync,chmodSync,existsSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {ROOT,startMock,brokerDir,startBroker,enableActuate} from './rig.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'dx-'));const kids=[];
test.after(()=>{for(const k of kids)try{k.kill?k.kill('SIGKILL'):k();}catch{}rmSync(base,{recursive:true,force:true});});

test('the delegated discord-agent-sample posts once through actuate on the loopback mock; actuate_pending is empty and the journal has begin+end',async()=>{
  const m=await startMock(base);kids.push({kill:m.stop});const d=brokerDir(base,{port:m.port});
  const act=enableActuate(d,{base});const r=mkdtempSync(join(base,'r-'));chmodSync(r,0o700);const sock=join(r,'b.sock');
  const b=await startBroker(base,d,sock,join(r,'b.ready'));kids.push(b.child);
  const s=spawnSync(process.execPath,[join(ROOT,'examples/discord-agent-sample.mjs'),'enforce'],{encoding:'utf8',env:{...process.env,IMMUNE_GUARD_EVIDENCE_BROKER_SOCKET:sock,...act.env},timeout:30000});
  assert.equal(s.status,0,s.stdout+s.stderr);
  assert.match(s.stdout,/"decision":"EXECUTED"/);
  assert.equal(m.lines().length,1);assert.equal(m.lines()[0].content,'Hello from the Guard sample.');
  const pend=spawnSync(process.execPath,[join(ROOT,'tools/guard-webhook-owner.mjs'),'--socket',sock,'actuate-pending'],{encoding:'utf8'});
  assert.equal(pend.status,0,pend.stdout+pend.stderr);const p=JSON.parse(pend.stdout);
  assert.equal(p.ok,true);assert.equal((p.cards??[]).length,0);assert.equal((p.warnings??[]).length,0);
  const jf=join(d,'actuator-journal.jsonl');assert.ok(existsSync(jf),'actuator journal was written');
  const types=readFileSync(jf,'utf8').trim().split('\n').filter(Boolean).map((l)=>(JSON.parse(l).rec??JSON.parse(l)).type);
  assert.ok(types.includes('begin')&&types.includes('end'),'journal types '+types.join(','));
  b.child.kill('SIGTERM');await b.exited;
});
