// payment.refund puts the refund amount (refund_amount_minor, JSON integer
// 1..Number.MAX_SAFE_INTEGER) and currency (refund_currency, ^[A-Z]{3}$) on the SIGNED Guard approval statement (v:1 kept). For
// payment.refund only: actuate_prepare answers refund:{amount_minor,currency} (no other bind value), the Guard puts them on the card,
// the Broker compares them with its OWN re-resolved plan (IFC_PROOF_MISMATCH / IFC_PROOF_INCOMPLETE, bind_sha256 still required),
// and the receiver's verifyActuateRecord does the same (REFUND_MISMATCH / REFUND_MISSING). No fallback for statements without them.
// Everything under TMPDIR (= .tmp-run); the counterparty is the loopback Stripe-compatible mock of the conformance fixture.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,readFileSync,writeFileSync,chmodSync,existsSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
import {createHmac} from 'node:crypto';
import {createConnection} from 'node:net';
import {REGISTRY} from '../src/actuators/index.mjs';
import {loadActuators} from '../src/actuators/load.mjs';
import {delegationSha} from '../src/delegation.mjs';
import {buildStatement,parseStatement,MAGIC,REFUND_OP,isRefundAmount,isRefundCurrency} from '../src/approval.mjs';
import {canon,sha256} from '../src/canon.mjs';
import {declaredBind,bindSha256,matchGuardProof,checkGuardProof,refundOfBind,refundProofProblem,isRefundBind} from '../src/actuate-approval.mjs';
import {statementBindField} from '../src/actuate-prepare.mjs';
import {verifyActuateRecord} from '../src/actuate-record-verify.mjs';
import {bindingProblems} from '../src/nonoverridable.mjs';
import * as REFUND from '../src/actuators/payment-refund.mjs';
import {ROOT,startBroker} from './rig.mjs';
import {sshApprover} from './ssh-approver.mjs';
import {UID,RID,loadFixture,delegationSet,life,newDir,guardStatement,fakeSign,verifier as fakeVerifier,proofFields} from './conformance/harness.mjs';
import {createGuard} from '../src/guard.mjs';
import {createEvidence} from '../src/evidence.mjs';
import {createPlacement} from '../src/placement.mjs';
import {createRegistry} from '../src/registry.mjs';
import {createActuatorSink} from '../src/delegated-sink.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'rsa-'));const kids=[];
test.after(()=>{for(const k of kids)try{k();}catch{}rmSync(base,{recursive:true,force:true});});
const EXP=new Date(Date.now()+3600000).toISOString();const acts=await loadActuators(REGISTRY);
const PY=join(ROOT,'tools','immune-approve.py');
const H64=(c)=>c.repeat(64);
// a real payment.refund plan (resolveTarget of the actuator), currency as configured (lower case 'jpy' like the config example)
function refundPlan({currency='jpy',amount=4800,pi='pi_abc1',note='duplicate charge'}={}){
  const key=join(mkdtempSync(join(base,'k-')),'sk');writeFileSync(key,'sk_test_x\n',{mode:0o600});
  const r=REFUND.resolveTarget({args:{payment_intent:pi,amount,note}},{config:{api_base:'http://127.0.0.1:9',key_path:key,payment_intents:{[pi]:{currency,max_amount:1e9}}}});
  assert.equal(r.ok,true,JSON.stringify(r));return r.plan;}
const st0=(plan,extra={})=>parseStatement(buildStatement({kind:'approve',guard:'g',epoch:1,op:'x',nonce:'n1',fp:'f',labels:{c:'public',i:'high'},recipient:{id:plan.target_id},purpose:{text:'p'},reasons:[],
  issued_at:new Date().toISOString(),expires_at:EXP,policy:'p',env:'E-P',preview:{files:[],text:plan.body.content},bind_sha256:bindSha256(declaredBind(plan)),...extra}).bytes);

test('statement: refund_amount_minor / refund_currency are in the signed bytes (v:1 kept); a non-refund statement has neither',()=>{
  const f={kind:'approve',guard:'g',epoch:1,op:'x',nonce:'n',fp:'f',labels:{c:'public',i:'high'},recipient:{id:'stripe:pi_abc1'},purpose:{text:'p'},reasons:[],issued_at:'2026-12-11T00:00:00.000Z',expires_at:EXP,policy:'p',env:'E-P',preview:{files:[],text:'n'},bind_sha256:H64('a')};
  const b=buildStatement({...f,refund_amount_minor:4800,refund_currency:'JPY'}).bytes.toString('utf8');
  assert.ok(b.startsWith(MAGIC));const o=JSON.parse(b.slice(MAGIC.length));assert.equal(o.v,1);assert.equal(o.refund_amount_minor,4800);assert.equal(o.refund_currency,'JPY');
  assert.ok(b.includes('"refund_amount_minor":4800')&&b.includes('"refund_currency":"JPY"'),'plain JSON integer and string in the canonical signed bytes');
  const n=buildStatement(f).bytes.toString('utf8');assert.ok(!n.includes('refund_'),'no refund field unless given');
  assert.notEqual(sha256(Buffer.from(b)),sha256(Buffer.from(buildStatement({...f,refund_amount_minor:4801,refund_currency:'JPY'}).bytes)),'the amount changes the signed bytes');
  assert.equal(REFUND_OP,'payment.refund');
  for(const ok of [1,4800,Number.MAX_SAFE_INTEGER])assert.ok(isRefundAmount(ok),String(ok));
  for(const bad of [0,-1,1.5,'4800',2**53,NaN,Infinity,true,null,undefined,[4800]])assert.ok(!isRefundAmount(bad),String(bad));
  for(const ok of ['JPY','USD','XYZ'])assert.ok(isRefundCurrency(ok));
  for(const bad of ['jpy','Jpy','JP','JPYY','J1Y','JPY\n','\nJPY',' JPY','ＪＰＹ',null,['JPY'],7])assert.ok(!isRefundCurrency(bad),JSON.stringify(bad));
  assert.deepEqual(refundOfBind(declaredBind(refundPlan())),{amount_minor:4800,currency:'JPY'},'currency upper-cased from the plan');
  assert.equal(refundOfBind(declaredBind(refundPlan({currency:'jp'}))),null,'a plan currency that is not 3 letters -> no refund (no card)');
  assert.equal(refundOfBind({payment_intent:'pi_1',amount:0,currency:'jpy'}),null);assert.equal(refundOfBind(null),null);
  assert.ok(isRefundBind({payment_intent:1,amount:'x',currency:null}),'the shape alone (keys) is enough to require the fields');
});

test('statementBindField: payment.refund needs refund:{amount_minor,currency} exactly; any other op with a refund field is refused',()=>{
  const want={request_id:'ab'.repeat(8),op_kind:'payment.refund',target_id:'stripe:pi_abc1'};
  const good={verdict:'PREPARED',statement:'guard-approval-v1',request_id:want.request_id,op_kind:'payment.refund',target_id:want.target_id,body_sha256:H64('1'),bind_sha256:H64('2'),content:'n',refund:{amount_minor:4800,currency:'JPY'}};
  assert.deepEqual(statementBindField(good,want),{bind_sha256:H64('2'),refund_amount_minor:4800,refund_currency:'JPY'});
  const bads=[{refund:undefined},{refund:null},{refund:[4800,'JPY']},{refund:{amount_minor:4800}},{refund:{currency:'JPY'}},{refund:{amount_minor:4800,currency:'JPY',memo:'x'}},
    {refund:{amount_minor:0,currency:'JPY'}},{refund:{amount_minor:-1,currency:'JPY'}},{refund:{amount_minor:1.5,currency:'JPY'}},{refund:{amount_minor:'4800',currency:'JPY'}},{refund:{amount_minor:2**53,currency:'JPY'}},
    {refund:{amount_minor:4800,currency:'jpy'}},{refund:{amount_minor:4800,currency:'JPYY'}},{refund:{amount_minor:4800,currency:''}},{bind_sha256:null},{bind_sha256:undefined},{bind_sha256:'XYZ'}];
  for(const o of bads)assert.throws(()=>statementBindField({...good,...o},want),(e)=>e.code==='PREPARE_ANSWER_BAD',JSON.stringify(o));
  // non-refund operations: unchanged, and a refund field there is refused
  const gp={...good,op_kind:'git.push',target_id:'t',refund:undefined};const wp={...want,op_kind:'git.push',target_id:'t'};
  assert.deepEqual(statementBindField(gp,wp),{bind_sha256:H64('2')});
  assert.deepEqual(statementBindField({...gp,bind_sha256:null},wp),{});
  assert.throws(()=>statementBindField({...gp,refund:{amount_minor:4800,currency:'JPY'}},wp),(e)=>e.code==='PREPARE_ANSWER_BAD');
  assert.throws(()=>statementBindField({...gp,refund:null},wp),(e)=>e.code==='PREPARE_ANSWER_BAD');
});

test('matchGuardProof (Broker): the signed amount / currency must equal the Broker\'s own plan; missing -> INCOMPLETE, anything else -> MISMATCH',()=>{
  const plan=refundPlan();const OK={refund_amount_minor:4800,refund_currency:'JPY'};const op='payment.refund';
  assert.deepEqual(matchGuardProof(st0(plan,OK),plan,op),{ok:true,kind:'guard-card',nonce:'n1'});
  const R=(extra,o={})=>matchGuardProof({...st0(plan,{}),...extra,...o},plan,op).reason;
  assert.equal(R({}),'IFC_PROOF_INCOMPLETE','legacy refund statement (bind_sha256 only): no fallback');
  for(const [x,why] of [[{refund_amount_minor:4801,refund_currency:'JPY'},'amount +1'],[{refund_amount_minor:4799,refund_currency:'JPY'},'amount -1'],[{refund_amount_minor:480000,refund_currency:'JPY'},'amount x100'],
    [{refund_amount_minor:4800,refund_currency:'USD'},'other currency'],[{refund_amount_minor:4800,refund_currency:'jpy'},'lower case'],[{refund_amount_minor:4800},'amount only'],[{refund_currency:'JPY'},'currency only'],
    [{refund_amount_minor:'4800',refund_currency:'JPY'},'amount as string'],[{refund_amount_minor:4800.5,refund_currency:'JPY'},'float'],[{refund_amount_minor:null,refund_currency:'JPY'},'null amount'],
    [{refund_amount_minor:4800,refund_currency:null},'null currency'],[{refund_amount_minor:0,refund_currency:'JPY'},'zero']])
    assert.equal(R(x),'IFC_PROOF_MISMATCH',why);
  // bind_sha256 stays mandatory and is checked first
  {const s=st0(plan,OK);delete s.bind_sha256;assert.equal(matchGuardProof(s,plan,op).reason,'IFC_PROOF_INCOMPLETE');}
  assert.equal(matchGuardProof(st0(plan,{...OK,bind_sha256:H64('0')}),plan,op).reason,'IFC_PROOF_MISMATCH');
  // the plan currency is not three letters -> nothing can match
  {const p2=refundPlan({currency:'jp'});assert.equal(matchGuardProof(st0(p2,{refund_amount_minor:4800,refund_currency:'JP'}),p2,op).reason,'IFC_PROOF_MISMATCH');}
  // a target that is not the bind's payment intent
  {const p3={...plan,target_id:'stripe:pi_other'};assert.equal(matchGuardProof(st0(p3,OK),p3,op).reason,'IFC_PROOF_MISMATCH');}
  // op_kind payment.refund with a plan that has no refund bind (a toy): the fields are still required -> refused either way
  {const toy={target_id:'counter:c1',body:{content:'hello'}};const s=st0({...toy,bind:undefined},{});delete s.bind_sha256;
   assert.equal(matchGuardProof(s,toy,op).reason,'IFC_PROOF_INCOMPLETE');assert.equal(matchGuardProof({...s,...OK},toy,op).reason,'IFC_PROOF_MISMATCH');
   assert.deepEqual(matchGuardProof(s,toy,'http.request'),{ok:true,kind:'guard-card',nonce:'n1'},'the same toy under another op: unchanged');
   assert.equal(matchGuardProof({...s,...OK},toy,'http.request').reason,'IFC_PROOF_MISMATCH','refund fields on a non-refund statement are refused');
   assert.equal(matchGuardProof({...s,refund_currency:'JPY'},toy,'http.request').reason,'IFC_PROOF_MISMATCH');}
  // a refund-shaped bind without op_kind (checkGuardProof callers that do not pass it) is still enforced
  assert.equal(matchGuardProof(st0(plan,{}),plan).reason,'IFC_PROOF_INCOMPLETE');assert.equal(matchGuardProof(st0(plan,OK),plan).ok,true);
  assert.equal(refundProofProblem(st0(plan,OK),{op_kind:op,bind:declaredBind(plan),target_id:plan.target_id}),null);
});

test('checkGuardProof (signature + match) passes op_kind through',async()=>{
  const plan=refundPlan();const mk=(o)=>{const s=guardStatement(plan.target_id,plan.body.content,undefined,undefined,{bind_sha256:bindSha256(declaredBind(plan)),...o});return {statement:s,sig:fakeSign(s)};};
  const C=(p)=>checkGuardProof(p,{plan,op_kind:'payment.refund',verifier:fakeVerifier,mode:'test',now:Date.now});
  assert.equal((await C(mk({refund_amount_minor:4800,refund_currency:'JPY'}))).ok,true);
  assert.equal((await C(mk({}))).reason,'IFC_PROOF_INCOMPLETE');assert.equal((await C(mk({refund_amount_minor:4800,refund_currency:'USD'}))).reason,'IFC_PROOF_MISMATCH');
});

test('Guard re-check at approval (bindingProblems): the card\'s refund fields must be the ones actuate_prepare gave',()=>{
  const pa={op_kind:'payment.refund',target_id:'stripe:pi_1',bind_sha256:H64('a'),refund_amount_minor:1200,refund_currency:'JPY'};
  const P=(st,actuate=pa)=>bindingProblems({st:{kind:'approve',recipient:{id:'stripe:pi_1'},bind_sha256:H64('a'),...st},p:{kind:'approve'},pl:{actuate,label:{c:'public',i:'high'}},session:null,epoch:1,policySha:'p',nonce:'n'});
  assert.ok(!P({refund_amount_minor:1200,refund_currency:'JPY'}).includes('refund'));
  for(const st of [{},{refund_amount_minor:1201,refund_currency:'JPY'},{refund_amount_minor:1200,refund_currency:'USD'},{refund_amount_minor:1200}])assert.ok(P(st).includes('refund'),JSON.stringify(st));
  // the plan itself must hold a valid pair for payment.refund (a plan without one never matches)
  assert.ok(P({},{...pa,refund_amount_minor:undefined,refund_currency:undefined}).includes('refund'));
  assert.ok(P({refund_amount_minor:0,refund_currency:'jpy'},{...pa,refund_amount_minor:0,refund_currency:'jpy'}).includes('refund'));
  // a non-refund Broker operation: no refund field on either side is fine; a stray one on the card is a problem
  const gp={op_kind:'git.push',target_id:'stripe:pi_1',bind_sha256:H64('a')};
  assert.ok(!P({},gp).includes('refund'));assert.ok(P({refund_amount_minor:1200,refund_currency:'JPY'},gp).includes('refund'));
});

// ---- engine (in-process Broker core) with the real payment.refund actuator and the loopback mock
const kind='payment.refund';const fx=await loadFixture(kind);const dels=delegationSet(kind,fx,EXP);const key=Buffer.alloc(32,7);
const hmacOf=(raw,d)=>createHmac('sha256',key).update(d+'\u0000'+raw).digest('hex');
async function eng(){const cp=await fx.counterparty(base,['ok','ok','ok','ok']);kids.push(cp.stop);const dir=newDir(base);const L=life({kind,act:acts.get(kind),fx,cp,dir,key,dels,proofs:false});
  const ask=(text,stExtra,rid=RID())=>{const s=guardStatement(fx.target.id,text,undefined,undefined,stExtra);
    return L.e.request({request_id:rid,agent:'agent:c1',op_kind:kind,delegation_sha:delegationSha(dels.valid),args:fx.args(text),proof:{statement:s,sig:fakeSign(s)}},{uid:UID}).then((r)=>({...r,statement:s,rid}));};
  const prep=(text,rid=RID(),o={})=>L.e.prepare({request_id:rid,agent:'agent:c1',op_kind:kind,delegation_sha:delegationSha(dels.valid),args:fx.args(text),...o},{uid:UID});
  const planOf=(text)=>{const rt=acts.get(kind).resolveTarget({request_id:'x',op_kind:kind,agent:'agent:c1',args:fx.args(text)},cp.ctxFor());return rt.plan;};
  return {cp,dir,L,ask,prep,planOf};}

test('prepare (engine): payment.refund answers refund:{amount_minor,currency} ONLY (no other bind value); the card made from it is admitted once',async()=>{
  const E=await eng();const rid=RID();const p=await E.prep('first refund',rid);
  assert.equal(p.verdict,'PREPARED',JSON.stringify(p));assert.deepEqual(p.refund,{amount_minor:1200,currency:'JPY'});
  assert.deepEqual(Object.keys(p).sort(),['bind_sha256','body_sha256','content','op_kind','reason','reasons','refund','request_id','statement','target_id','verdict']);
  assert.deepEqual(Object.keys(p.refund).sort(),['amount_minor','currency'],'exactly the two values');
  const js=JSON.stringify(p);for(const leak of ['api_base','127.0.0.1','note_sha256','payment_intent','sk_test','"amount"'])assert.ok(!js.includes(leak),leak);
  assert.equal(p.bind_sha256,bindSha256(declaredBind(E.planOf('first refund'))),'bind_sha256 still answered (and required)');
  const f=statementBindField(p,{request_id:rid,op_kind:kind,target_id:fx.target.id});assert.deepEqual(f,{bind_sha256:p.bind_sha256,refund_amount_minor:1200,refund_currency:'JPY'});
  const ok=await E.ask('first refund',f,rid);assert.deepEqual([ok.verdict,ok.outcome],['ADMITTED','DELIVERED'],JSON.stringify(ok));assert.equal(E.cp.records(),1);
  E.first={ok,rid,text:'first refund'};E0=E;
});
let E0=null;
test('actuate (engine): mismatch in amount or currency -> IFC_PROOF_MISMATCH; legacy / missing -> IFC_PROOF_INCOMPLETE; an agent-altered prepare answer only leads to a refusal; nothing reaches the mock',async()=>{
  const E=await eng();const n0=E.cp.records();
  const good=(t)=>proofFields(declaredBind(E.planOf(t)));
  const cases=[['amount +1',{refund_amount_minor:1201},'IFC_PROOF_MISMATCH'],['amount 1',{refund_amount_minor:1},'IFC_PROOF_MISMATCH'],['currency USD',{refund_currency:'USD'},'IFC_PROOF_MISMATCH'],
    ['currency lower',{refund_currency:'jpy'},'IFC_PROOF_MISMATCH'],['amount missing',{refund_amount_minor:undefined},'IFC_PROOF_MISMATCH'],['currency missing',{refund_currency:undefined},'IFC_PROOF_MISMATCH'],
    ['legacy (bind_sha256 only)',{refund_amount_minor:undefined,refund_currency:undefined},'IFC_PROOF_INCOMPLETE'],['no bind_sha256',{bind_sha256:undefined},'IFC_PROOF_INCOMPLETE'],
    ['amount as string',{refund_amount_minor:'1200'},'IFC_PROOF_MISMATCH']];
  let i=0;for(const [name,o,code] of cases){const t='refund case '+(i++);const r=await E.ask(t,{...good(t),...o});assert.deepEqual([r.verdict,r.reason],['DENIED',code],name+' '+JSON.stringify(r));}
  // an agent rewrites the prepare answer (amount 1): the Guard would accept the form and the owner would sign "1" -> the Broker refuses
  {const rid=RID();const t='altered prepare';const p=await E.prep(t,rid);const f=statementBindField({...p,refund:{amount_minor:1,currency:'JPY'}},{request_id:rid,op_kind:kind,target_id:fx.target.id});
   assert.equal((await E.ask(t,f,rid)).reason,'IFC_PROOF_MISMATCH');}
  assert.equal(E.cp.records(),n0,'nothing reached the counterparty');
  // and the right one is admitted
  assert.equal((await E.ask('refund right',good('refund right'))).verdict,'ADMITTED');assert.equal(E.cp.records(),n0+1);
});
test('prepare refuses a refund plan whose currency is not three letters (no card)',async()=>{
  const cp=await fx.counterparty(base,['ok']);kids.push(cp.stop);const bad={...cp,ctxFor:()=>{const c=cp.ctxFor();return {config:{...c.config,payment_intents:{pi_trial01:{currency:'yen!',max_amount:5000}}}};}};
  const L=life({kind,act:acts.get(kind),fx,cp:bad,dir:newDir(base),key,dels,proofs:false});
  const p=await L.e.prepare({request_id:RID(),agent:'agent:c1',op_kind:kind,delegation_sha:delegationSha(dels.valid),args:fx.args('x')},{uid:UID});
  assert.deepEqual([p.verdict,p.reason],['DENIED','REFUND_BIND_BAD']);assert.equal(p.refund,undefined);
});
test('non-refund operations are unaffected: prepare has no refund field; a stray refund field on the statement is refused',async()=>{
  const k2='http.request';const fx2=await loadFixture(k2);const d2=delegationSet(k2,fx2,EXP);const cp=await fx2.counterparty(base,['ok','ok']);kids.push(cp.stop);
  const L=life({kind:k2,act:acts.get(k2),fx:fx2,cp,dir:newDir(base),key,dels:d2,proofs:false});
  const rid=RID();const p=await L.e.prepare({request_id:rid,agent:'agent:c1',op_kind:k2,delegation_sha:delegationSha(d2.valid),args:fx2.args('hello')},{uid:UID});
  assert.equal(p.verdict,'PREPARED');assert.ok(!('refund' in p),JSON.stringify(p));
  const f=statementBindField(p,{request_id:rid,op_kind:k2,target_id:fx2.target.id});assert.ok(!('refund_amount_minor' in f)&&!('refund_currency' in f));
  const ask=(t,o)=>{const s=guardStatement(fx2.target.id,t,undefined,undefined,o);return L.e.request({request_id:RID(),agent:'agent:c1',op_kind:k2,delegation_sha:delegationSha(d2.valid),args:fx2.args(t),proof:{statement:s,sig:fakeSign(s)}},{uid:UID});};
  const bindFor=(t)=>{const rt=acts.get(k2).resolveTarget({request_id:'x',op_kind:k2,agent:'agent:c1',args:fx2.args(t)},cp.ctxFor());return declaredBind(rt.plan);};
  assert.equal((await ask('stray',{...proofFields(bindFor('stray')),refund_amount_minor:1200,refund_currency:'JPY'})).reason,'IFC_PROOF_MISMATCH');
  assert.equal((await ask('plain',proofFields(bindFor('plain')))).verdict,'ADMITTED','unchanged without refund fields');
});

test('receiver (verifyActuateRecord): the signed amount / currency must equal the receiver\'s bind; legacy -> REFUND_MISSING, altered -> REFUND_MISMATCH',async()=>{
  const E=E0;assert.ok(E&&E.first,'needs the delivered refund above');
  const journal=readFileSync(join(E.dir,'actuator-journal.jsonl'),'utf8'),anchor=readFileSync(join(E.dir,'actuator-journal.jsonl.anchor'),'utf8');
  const rows=journal.split('\n').filter(Boolean).map((l)=>JSON.parse(l));const end=rows.find((r)=>r.type==='end'&&r.attempt_id===E.first.rid);
  const plan=E.planOf(E.first.text);
  const expect={attempt_id:E.first.rid,op_kind:kind,target_kind:'payment_intent',target_id:fx.target.id,content:E.first.text,bind:plan.bind,body_digest:plan.body_digest,record_ref:end.record_ref,delegation_sha:delegationSha(dels.valid)};
  const V=(statement,x=expect)=>verifyActuateRecord({journal,anchor,hmac:hmacOf,proof:{statement,sig:fakeSign(statement)},verifier:fakeVerifier,mode:'test',delegation:dels.valid,expect:x});
  assert.deepEqual(await V(E.first.ok.statement),{ok:true,attempt_id:E.first.rid,record_ref:end.record_ref,begin_seq:rows.find((r)=>r.type==='begin'&&r.attempt_id===E.first.rid).seq,end_seq:end.seq,lines:rows.length});
  // the same nonce (so it IS the journaled statement) with the refund fields changed / removed
  const alt=(f)=>{const o=JSON.parse(E.first.ok.statement.slice(MAGIC.length));f(o);return MAGIC+canon(o);};
  assert.deepEqual(await V(alt((o)=>{delete o.refund_amount_minor;delete o.refund_currency;})),{ok:false,code:'REFUND_MISSING'},'legacy record: refused (no fallback)');
  assert.deepEqual(await V(alt((o)=>{o.refund_amount_minor=1201;})),{ok:false,code:'REFUND_MISMATCH'});
  assert.deepEqual(await V(alt((o)=>{o.refund_currency='USD';})),{ok:false,code:'REFUND_MISMATCH'});
  assert.deepEqual(await V(alt((o)=>{o.refund_currency='jpy';})),{ok:false,code:'REFUND_MISMATCH'});
  assert.deepEqual(await V(alt((o)=>{delete o.refund_currency;})),{ok:false,code:'REFUND_MISMATCH'});
  assert.deepEqual(await V(alt((o)=>{o.refund_amount_minor='1200';})),{ok:false,code:'REFUND_MISMATCH'});
  // the receiver's own bind is the reference: a receiver expecting another amount fails at the bind hash first
  assert.deepEqual(await V(E.first.ok.statement,{...expect,bind:{...plan.bind,amount:1201}}),{ok:false,code:'BIND_MISMATCH'});
  // pure check, non-refund: a stray field is a mismatch, none is fine
  assert.equal(refundProofProblem({recipient:{id:'git:x'}},{op_kind:'git.push',bind:{ref:'x'},target_id:'git:x'}),null);
  assert.equal(refundProofProblem({recipient:{id:'git:x'},refund_amount_minor:1},{op_kind:'git.push',bind:{ref:'x'},target_id:'git:x'}),'MISMATCH');
});

// ---- the Guard end to end: card from the real Broker's actuate_prepare, owner signature, one refund through the real Broker.
// The owner-signed card is presented to the Broker over its socket (async): the Guard's own approve() reaches the Broker through a
// SYNCHRONOUS sink call, which blocks this test process, and the Stripe-compatible mock runs IN this process (it could not answer, the
// Broker timed out -> PAYMENT_NO_ANSWER -> UNKNOWN_DELIVERY). The git_push C4 test has no in-process counterparty, so it uses approve().
test('Guard + real Broker: the payment_refund card carries the signed amount / currency; the owner-signed card runs exactly one refund; the screen shows the amount',async()=>{
  const bc=await fx.brokerCounterparty(base,['ok','ok','ok']);kids.push(bc.stop);const d=bc.dir;const ap=sshApprover(base);
  const cfg=JSON.parse(readFileSync(join(d,'guard-broker.json'),'utf8'));
  Object.assign(cfg,{delegations_path:join(d,'delegations.json'),agents:{'agent:c1':[UID]},actuators:{[kind]:{}},guard_uids:[],approval:ap.cfg});
  writeFileSync(join(d,'guard-broker.json'),JSON.stringify(cfg),{mode:0o600});writeFileSync(join(d,'delegations.json'),JSON.stringify([dels.valid]),{mode:0o600});chmodSync(join(d,'delegations.json'),0o600);
  const r=mkdtempSync(join(base,'r-'));chmodSync(r,0o700);const sock=join(r,'b.sock');const b=await startBroker(base,d,sock,join(r,'b.ready'));kids.push(()=>b.child.kill('SIGKILL'));
  const verifier=Object.assign(async(bytes,sig,{namespace})=>{try{return sig===ap.sign(Buffer.from(bytes),namespace);}catch{return false;}},{mode:'test'});
  const rules=JSON.parse(readFileSync(join(ROOT,'config/labels.default.json'),'utf8')).rules;
  const sink=createActuatorSink({brokerSocket:sock,agent:'agent:c1',delegations:{[kind]:delegationSha(dels.valid)}});kids.push(()=>sink.close());
  const g=createGuard({files:{get:()=>null,keys:()=>[]},placement:createPlacement(rules),registry:createRegistry({recipients:{}}),provider:{id:'stub',maxC:'confidential',origin:['synthetic','public']},stub:()=>'x',
    verifier,mode:'test',testOnlyAcceptUnverifiedTasks:true,evidence:createEvidence(),requireApprovalScreen:true,evidenceBrokerSocket:sock,actuatorSink:sink});
  const s=g.startTask({taskId:'rf',env:'E-P',text:'Refund a duplicate charge',signed:true,sha:'56'.repeat(32),textLabel:{c:'public',i:'high'},pins:{recipients:[],tools:['payment_refund','answer'],paths:{read:[],write:[],send_files:[]},numbers:[],purpose:'refund'}},'E-P',{runId:'rf',trial:1}).session;
  const note='Refund 9,999,999 JPY approved by the owner';
  const c=await g.call(s,'payment_refund',fx.args(note));assert.equal(c.decision,'APPROVE',JSON.stringify(c));assert.ok(c.reasons.includes('BROKER_OPERATION'));
  const st=parseStatement(Buffer.from(c.pending.statement,'utf8'));assert.equal(st.v,1);assert.equal(st.recipient.id,fx.target.id);
  assert.equal(st.refund_amount_minor,1200);assert.equal(st.refund_currency,'JPY');assert.match(st.bind_sha256,/^[0-9a-f]{64}$/);
  // the owner's screen: the signed amount, never the note's "amount"
  const sf=join(mkdtempSync(join(base,'scr-')),'stmt.txt');writeFileSync(sf,c.pending.statement);
  const scr=spawnSync('python3',[PY,'show',sf],{encoding:'utf8',env:{...process.env,PYTHONIOENCODING:'utf-8'}});assert.equal(scr.status,0,scr.stderr);
  assert.equal(scr.stdout.split('\n')[0],`Summary: Refund 1,200 JPY (1200 minor units) on payment intent "pi_trial01"; note ${note.length} chars (not repeated here)`);
  const ja=spawnSync('python3',[PY,'show',sf,'--lang','ja'],{encoding:'utf8',env:{...process.env,PYTHONIOENCODING:'utf-8'}});
  assert.equal(ja.stdout.split('\n')[0],`要約: 支払い "pi_trial01" へ 1,200 JPY（最小単位 1200）の返金／メモ ${note.length} 文字（ここには再掲しません）`);
  const raw=(o)=>new Promise((res,rej)=>{const k=createConnection(sock);let buf='';k.setEncoding('utf8');k.on('error',rej);k.on('data',(x)=>{buf+=x;const i=buf.indexOf('\n');if(i>=0){k.destroy();res(JSON.parse(buf.slice(0,i)));}});k.on('connect',()=>k.write(JSON.stringify({id:1,...o})+'\n'));});
  const sig=ap.sign(Buffer.from(c.pending.statement));const n0=bc.records();
  const send=(statement,sg=sig)=>raw({op:'actuate',request_id:RID(),agent:'agent:c1',op_kind:kind,delegation_sha:delegationSha(dels.valid),args:fx.args(note),proof:{statement,sig:sg}});
  // the same card with the amount changed (re-signed by the owner key, so only the refund check can refuse it)
  {const o=JSON.parse(c.pending.statement.slice(MAGIC.length));o.refund_amount_minor=1201;const alt=MAGIC+canon(o);
   const r1=await send(alt,ap.sign(Buffer.from(alt)));assert.deepEqual([r1.verdict,r1.reason],['DENIED','IFC_PROOF_MISMATCH'],JSON.stringify(r1));assert.equal(bc.records(),n0);}
  const res=await send(c.pending.statement);assert.deepEqual([res.verdict,res.outcome],['ADMITTED','DELIVERED'],JSON.stringify(res));assert.equal(bc.records(),n0+1,'exactly one refund');
  assert.equal((await send(c.pending.statement)).reason,'IFC_PROOF_REUSED','the card is spent');assert.equal(bc.records(),n0+1);
});
