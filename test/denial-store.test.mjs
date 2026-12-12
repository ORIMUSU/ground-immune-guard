// S1: human denials persisted by the Broker survive a restart of the Guard AND of the Broker, even when the host's
// evidence log is gone. Loopback only, throwaway Broker key.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,readFileSync,chmodSync,existsSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {ROOT,startMock,brokerDir,startBroker} from './rig.mjs';
import {createGuard} from '../src/guard.mjs';
import {createEvidence} from '../src/evidence.mjs';
import {createPlacement} from '../src/placement.mjs';
import {createRegistry} from '../src/registry.mjs';
import {createDiscordWebhookSink} from '../src/webhook-sink.mjs';
import {createBrokerDenialStore} from '../src/denial-store-client.mjs';
import {sha256} from '../src/canon.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'dn-'));const kids=[];
test.after(()=>{for(const k of kids)try{k();}catch{}rmSync(base,{recursive:true,force:true});});
const DEST='discord:trial';const rules=JSON.parse(readFileSync(join(ROOT,'config/labels.default.json'),'utf8')).rules;
const verifier=Object.assign(async(bytes,sig,{namespace,principal})=>sig===`FAKE:${namespace}:${principal}:${sha256(bytes)}`,{mode:'test'});
const TASK={taskId:'dn',env:'E-C',text:'Reply',signed:true,sha:'52'.repeat(32),textLabel:{c:'public',i:'high'},pins:{recipients:[DEST],tools:['http_send'],paths:{read:[],write:[],send_files:[]},numbers:[],purpose:'reply'}};
async function brokerAt(d,port){const r=mkdtempSync(join(base,'r-'));chmodSync(r,0o700);const sock=join(r,'b.sock');const b=await startBroker(base,d,sock,join(r,'b.ready'));kids.push(()=>b.child.kill('SIGKILL'));return {sock,b};}
function boot(sock,evidence,store,afterCrash){
  const sink=createDiscordWebhookSink({destId:DEST,brokerSocket:sock});
  const g=createGuard({files:{get:()=>null,keys:()=>[]},placement:createPlacement(rules),registry:createRegistry({recipients:{[DEST]:{kind:'partner',registered_name:'D',display:'D',max_c:'public',endpoint:'broker-webhook:'+DEST}}}),
    provider:{id:'stub',maxC:'confidential',origin:['synthetic','public']},stub:()=>'x',verifier,mode:'test',testOnlyAcceptUnverifiedTasks:true,evidence,sinks:sink,requireApprovalScreen:true,evidenceBrokerSocket:sock,
    ...(store?{denialStore:store}:{})});
  return {g,sink,s:g.startTask(TASK,'E-C',{runId:'dn',trial:1,afterCrash}).session};
}
const DRAFT='Quote 482913, 40 units, delivery Dec 18.';
test('a denial stored at the Broker refuses the same draft after the Guard AND the Broker restart with an empty evidence log',async()=>{
  const m=await startMock(base);kids.push(m.stop);const d=brokerDir(base,{port:m.port});
  let {sock,b}=await brokerAt(d);
  assert.ok(!existsSync(join(d,'denials.jsonl')),'no file until a denial is stored');
  let st=createBrokerDenialStore({brokerSocket:sock});let a=boot(sock,createEvidence(),st,false);
  const c=await a.g.call(a.s,'http_send',{to:DEST,text:DRAFT});assert.equal(c.decision,'APPROVE');assert.equal(a.g.reject(c.pending.nonce).decision,'REJECTED');
  assert.ok(existsSync(join(d,'denials.jsonl')));assert.ok(!readFileSync(join(d,'denials.jsonl'),'utf8').includes('482913'),'no body in the store');
  a.sink.close();st.close();b.child.kill('SIGKILL');await b.exited;
  ({sock,b}=await brokerAt(d));
  // without the store and with the host's evidence lost, the draft would get a fresh card (the gap the store closes)
  const bare=boot(sock,createEvidence(),null,true);assert.equal((await bare.g.call(bare.s,'http_send',{to:DEST,text:DRAFT})).decision,'APPROVE');bare.sink.close();
  st=createBrokerDenialStore({brokerSocket:sock});a=boot(sock,createEvidence(),st,true);
  const again=await a.g.call(a.s,'http_send',{to:DEST,text:DRAFT});
  assert.deepEqual([again.decision,again.reasons],['DENY',['DENY_NON_OVERRIDABLE','DENIED_CONTENT_RESUBMITTED']]);
  assert.equal(m.lines().length,0);a.sink.close();st.close();b.child.kill('SIGTERM');await b.exited;
});
test('the Broker refuses rows that are not denial rows or carry content; a Guard whose store write fails latches deliveries',async()=>{
  const m=await startMock(base);kids.push(m.stop);const d=brokerDir(base,{port:m.port});const {sock,b}=await brokerAt(d);
  const st=createBrokerDenialStore({brokerSocket:sock});
  assert.throws(()=>st.append({type:'decision',x:1}),/DENIAL_ROW_BAD/);
  assert.throws(()=>st.append({type:'human-denial-k',text:'secret body'}),/DENIAL_ROW_BAD/);
  assert.equal(st.append({type:'human-denial-k',trial_k:'ab'.repeat(16),deny_body_k:['cd'.repeat(32)]}).stored,true);
  const broken={rows:()=>[],append:()=>{throw Error('disk full');}};
  const a=boot(sock,createEvidence(),broken,false);
  const c=await a.g.call(a.s,'http_send',{to:DEST,text:DRAFT});a.g.reject(c.pending.nonce);
  const c2=await a.g.call(a.s,'http_send',{to:DEST,text:'Another message.'});
  const r=await a.g.approve(c2.pending.nonce,`FAKE:immune-guard-test-v1:test-approver@orimusu:${sha256(Buffer.from(c2.pending.statement))}`,{screenSha:sha256(Buffer.from(c2.pending.statement))});
  assert.equal(r.decision,'DENY');assert.ok(r.reasons.includes('SEND_SEAL_LATCHED'),JSON.stringify(r));assert.equal(m.lines().length,0);
  assert.throws(()=>boot(sock,createEvidence(),{rows:()=>{throw Error('x');},append(){}},false),/DENIAL_STORE_UNAVAILABLE/);
  assert.throws(()=>boot(sock,createEvidence(),{rows:1},false),/BAD_DENIAL_STORE/);
  a.sink.close();st.close();b.child.kill('SIGTERM');await b.exited;
});
