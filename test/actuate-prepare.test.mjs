// S4 ④(a) C3: the Broker's 'actuate_prepare' issues bind_sha256 for the Guard approval statement v1; actuate keeps every check.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,readFileSync,writeFileSync,chmodSync,existsSync,mkdirSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {createConnection} from 'node:net';
import {createHash} from 'node:crypto';
import {REGISTRY} from '../src/actuators/index.mjs';
import {loadActuators} from '../src/actuators/load.mjs';
import {delegationSha} from '../src/delegation.mjs';
import {declaredBind,bindSha256} from '../src/actuate-approval.mjs';
import {statementBindField} from '../src/actuate-prepare.mjs';
import {startBroker} from './rig.mjs';
import {sshApprover} from './ssh-approver.mjs';
import {UID,RID,loadFixture,delegationSet,guardStatement} from './conformance/harness.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'ap-'));const kids=[];
test.after(()=>{for(const k of kids)try{k();}catch{}rmSync(base,{recursive:true,force:true});});
const EXP=new Date(Date.now()+3600000).toISOString();const acts=await loadActuators(REGISTRY);
async function setup(kind){const fx=await loadFixture(kind);const dels=delegationSet(kind,fx,EXP);const bc=await fx.brokerCounterparty(base,['ok','ok','ok','ok','ok']);kids.push(bc.stop);const d=bc.dir;const ap=sshApprover(base);
  const cfg=JSON.parse(readFileSync(join(d,'guard-broker.json'),'utf8'));
  Object.assign(cfg,{delegations_path:join(d,'delegations.json'),agents:{'agent:c1':[UID],'agent:other':[UID+100000]},actuators:{[kind]:{}},guard_uids:[],approval:ap.cfg});
  writeFileSync(join(d,'guard-broker.json'),JSON.stringify(cfg),{mode:0o600});writeFileSync(join(d,'delegations.json'),JSON.stringify(Object.values(dels)),{mode:0o600});chmodSync(join(d,'delegations.json'),0o600);
  const r=mkdtempSync(join(base,'r-'));chmodSync(r,0o700);const sock=join(r,'b.sock');const b=await startBroker(base,d,sock,join(r,'b.ready'));kids.push(()=>b.child.kill('SIGKILL'));
  const call=(o)=>new Promise((res,rej)=>{const c=createConnection(sock);let buf='';c.setEncoding('utf8');c.on('error',rej);c.on('data',(x)=>{buf+=x;const i=buf.indexOf('\n');if(i>=0){c.destroy();res(JSON.parse(buf.slice(0,i)));}});c.on('connect',()=>c.write(JSON.stringify({id:1,...o})+'\n'));});
  const J=join(d,'actuator-journal.jsonl');const lines=()=>existsSync(J)?readFileSync(J,'utf8').trim().split('\n').filter(Boolean).length:0;
  const prep=(text,rid,extra={})=>call({op:'actuate_prepare',request_id:rid,agent:'agent:c1',op_kind:kind,delegation_sha:delegationSha(dels.valid),args:fx.args(text),...extra});
  const act=(text,rid,stExtra)=>{const st=guardStatement(fx.target.id,text,undefined,undefined,stExtra);return call({op:'actuate',request_id:rid,agent:'agent:c1',op_kind:kind,delegation_sha:delegationSha(dels.valid),args:fx.args(text),proof:{statement:st,sig:ap.sign(Buffer.from(st))}});};
  return {fx,dels,bc,d,call,lines,prep,act,b};}
test('C3 file.write (bound): prepare issues bind_sha256, writes nothing; the v1 statement carrying it is admitted once; missing / wrong / target moved stay refused',async()=>{
  const S=await setup('file.write');const n0=S.lines();
  const rid=RID();const p=await S.prep('prepared body',rid);
  assert.equal(p.verdict,'PREPARED',JSON.stringify(p));assert.match(p.bind_sha256,/^[0-9a-f]{64}$/);assert.equal(p.target_id,S.fx.target.id);
  assert.deepEqual(Object.keys(p).filter((k)=>k!=='id'&&k!=='ok').sort(),['bind_sha256','body_sha256','content','op_kind','reason','reasons','request_id','statement','target_id','verdict'],'hashes only, never the bind itself');
  assert.equal(S.lines(),n0,'no journal line');assert.equal((await S.call({op:'actuate_pending'})).cards?.length??0,0,'no card');
  // the same value the Broker will recompute
  const cfg=JSON.parse(readFileSync(join(S.d,'actuator-config','file.write.json'),'utf8'));const rt=acts.get('file.write').resolveTarget({request_id:rid,op_kind:'file.write',agent:'agent:c1',args:S.fx.args('prepared body')},{config:cfg});
  assert.equal(p.bind_sha256,bindSha256(declaredBind(rt.plan)));
  const f=statementBindField(p,{request_id:rid,op_kind:'file.write',target_id:S.fx.target.id});assert.deepEqual(f,{bind_sha256:p.bind_sha256});
  const ok=await S.act('prepared body',rid,f);assert.deepEqual([ok.verdict,ok.outcome],['ADMITTED','DELIVERED'],JSON.stringify(ok));
  assert.equal((await S.prep('prepared body',rid)).reason,'REQUEST_ID_REUSED','a used request id is not prepared again');
  assert.equal((await S.act('no bind field',RID(),{})).reason,'IFC_PROOF_INCOMPLETE','unchanged');
  {const r2=RID();const p2=await S.prep('wrong bind',r2);assert.equal(p2.verdict,'PREPARED');assert.equal((await S.act('wrong bind',r2,{bind_sha256:'0'.repeat(64)})).reason,'IFC_PROOF_MISMATCH','unchanged');}
  {const r3=RID();const t='target moves after prepare';const p3=await S.prep(t,r3);const fx=S.fx.args(t);
   writeFileSync(join(S.bc.canary,fx.path),'appeared after the card',{mode:0o600});
   assert.equal((await S.act(t,r3,{bind_sha256:p3.bind_sha256})).reason,'IFC_PROOF_MISMATCH','the Broker recomputes: a stale prepared hash is refused');}
});
test('C3 prepare refuses like actuate: no delegation, unbound agent, bad request id, other target; nothing written',async()=>{
  const S=await setup('file.write');const n0=S.lines();
  assert.equal((await S.prep('x',RID(),{delegation_sha:'0'.repeat(64)})).verdict,'DENIED');
  assert.equal((await S.prep('x',RID(),{agent:'agent:other'})).verdict,'DENIED','the peer uid is not bound to that agent');
  assert.equal((await S.prep('x','not-an-id')).reason,'REQUEST_ID_BAD');
  assert.notEqual((await S.prep('x',RID(),{args:S.fx.argsOtherTarget('x')})).verdict,'PREPARED','outside the delegated scope');
  assert.equal((await S.prep('x',RID(),{op_kind:'file.delete'})).verdict,'DENIED','op_kind not delegated');
  assert.equal(S.lines(),n0);
});
test('C3 discord.post (no bind): prepare answers bind_sha256 null; the Guard adds no field; the statement without it is admitted as before',async()=>{
  const S=await setup('discord.post');const rid=RID();const p=await S.prep('hello',rid);
  assert.equal(p.verdict,'PREPARED',JSON.stringify(p));assert.equal(p.bind_sha256,null);
  assert.deepEqual(statementBindField(p,{request_id:rid,op_kind:'discord.post',target_id:S.fx.target.id}),{});
  const ok=await S.act('hello',rid,{});assert.equal(ok.verdict,'ADMITTED',JSON.stringify(ok));
});
test('C3 statementBindField fails closed on anything but a matching PREPARED answer',()=>{
  const good={verdict:'PREPARED',statement:'guard-approval-v1',request_id:'ab'.repeat(8),op_kind:'git.push',target_id:'t',body_sha256:'1'.repeat(64),bind_sha256:'2'.repeat(64)};const want={request_id:'ab'.repeat(8),op_kind:'git.push',target_id:'t'};
  assert.deepEqual(statementBindField(good,want),{bind_sha256:'2'.repeat(64)});
  for(const [bad,code] of [[null,'PREPARE_REFUSED'],[{...good,verdict:'DENIED'},'PREPARE_REFUSED'],[{...good,target_id:'u'},'PREPARE_ANSWER_BAD'],[{...good,op_kind:'mail.send'},'PREPARE_ANSWER_BAD'],
    [{...good,request_id:'cd'.repeat(8)},'PREPARE_ANSWER_BAD'],[{...good,statement:'v2'},'PREPARE_ANSWER_BAD'],[{...good,bind_sha256:'XYZ'},'PREPARE_ANSWER_BAD'],[{...good,bind_sha256:undefined},'PREPARE_ANSWER_BAD']])
    assert.throws(()=>statementBindField(bad,want),(e)=>e.code===code,JSON.stringify(bad));
});
