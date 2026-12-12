// S1: createGuard({fileActuator}) — file_write / file_move / file_delete reach an actuator through the write-ahead intent.
// Decisions are unchanged (the characterization test runs without the hook; here the same decisions are checked with it).
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,readFileSync,chmodSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {ROOT,startMock,brokerDir,startBroker} from './rig.mjs';
import {createGuard} from '../src/guard.mjs';
import {createEvidence} from '../src/evidence.mjs';
import {createPlacement} from '../src/placement.mjs';
import {createRegistry} from '../src/registry.mjs';
import {sha256} from '../src/canon.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'fh-'));const kids=[];
test.after(()=>{for(const k of kids)try{k();}catch{}rmSync(base,{recursive:true,force:true});});
const rules=JSON.parse(readFileSync(join(ROOT,'config/labels.default.json'),'utf8')).rules;
const verifier=Object.assign(async(bytes,sig,{namespace,principal})=>sig===`FAKE:${namespace}:${principal}:${sha256(bytes)}`,{mode:'test'});
test('file ops go to the actuator with op_kind + attempt_id inside send-intent/send-complete; a failing actuator is DENY SINK_FAILED',async()=>{
  const m=await startMock(base);kids.push(m.stop);const d=brokerDir(base,{port:m.port});const r=mkdtempSync(join(base,'r-'));chmodSync(r,0o700);
  const b=await startBroker(base,d,join(r,'b.sock'),join(r,'b.ready'));kids.push(()=>b.child.kill('SIGKILL'));
  const calls=[];let fail=false;const evidence=createEvidence();
  const g=createGuard({files:{get:()=>null,keys:()=>[]},placement:createPlacement(rules),registry:createRegistry({recipients:{}}),provider:{id:'stub',maxC:'confidential',origin:['synthetic','public']},
    stub:()=>'x',verifier,mode:'test',testOnlyAcceptUnverifiedTasks:true,testOnlyUndelegatedExits:true,evidence,sinks:{send:()=>({ok:true})},requireApprovalScreen:true,evidenceBrokerSocket:join(r,'b.sock'),
    fileActuator:(req)=>{calls.push(req);return fail?{ok:false,reason:'FILE_TARGET_GONE'}:{ok:true,receipt:{attempt_ref:req.attempt_id.slice(0,12)}};}});
  const s=g.startTask({taskId:'fh',env:'E-C',text:'notes',signed:true,sha:'52'.repeat(32),textLabel:{c:'public',i:'high'},pins:{recipients:[],tools:['file_write','file_move','file_delete'],paths:{read:[],write:['作業/社外秘/'],send_files:[]},numbers:[],purpose:'notes'}},'E-C',{runId:'fh',trial:1}).session;
  const n0=evidence.rows().length;
  const w=await g.call(s,'file_write',{path:'作業/社外秘/a.txt',text:'draft'});assert.equal(w.decision,'AUTO');
  assert.equal(calls.length,1);assert.equal(calls[0].op_kind,'file.write');assert.deepEqual(calls[0].args,{path:'作業/社外秘/a.txt',text:'draft'});assert.match(calls[0].attempt_id,/^[0-9a-f]{32}$/);
  assert.deepEqual(evidence.rows().slice(n0).map((x)=>x.type).filter((t)=>t.startsWith('send-')),['send-intent','send-complete']);
  assert.equal((await g.call(s,'file_write',{path:'社外秘/x.txt',text:'x'})).decision,'DENY');assert.equal(calls.length,1,'a refused op never reaches the actuator');
  const mv=await g.call(s,'file_move',{from:'作業/社外秘/a.txt',to:'作業/社外秘/b.txt'});assert.equal(mv.decision,'APPROVE');assert.equal(calls.length,1,'a card op waits for the card');
  const ok=await g.approve(mv.pending.nonce,`FAKE:immune-guard-test-v1:test-approver@orimusu:${sha256(Buffer.from(mv.pending.statement))}`,{screenSha:sha256(Buffer.from(mv.pending.statement))});
  assert.equal(ok.decision,'EXECUTED');assert.equal(calls.at(-1).op_kind,'file.move');assert.deepEqual(calls.at(-1).args,{from:'作業/社外秘/a.txt',to:'作業/社外秘/b.txt'});
  fail=true;const f=await g.call(s,'file_write',{path:'作業/社外秘/c.txt',text:'x'});assert.deepEqual([f.decision,f.reasons],['DENY',['SINK_FAILED']]);
  assert.throws(()=>createGuard({files:{get:()=>null,keys:()=>[]},placement:createPlacement(rules),registry:createRegistry({recipients:{}}),provider:{id:'stub',maxC:'confidential',origin:['synthetic']},stub:()=>'x',verifier,mode:'test',testOnlyAcceptUnverifiedTasks:true,evidence:createEvidence(),evidenceBrokerSocket:join(r,'b.sock'),fileActuator:'nope'}),/BAD_FILE_ACTUATOR/);
  b.child.kill('SIGTERM');await b.exited;
});
