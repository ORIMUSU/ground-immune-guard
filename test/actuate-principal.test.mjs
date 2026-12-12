// U2c slice A: the Broker-side approval checks (actuate-approval.mjs, actuate.mjs, actuate-record-verify.mjs) take the principal from the verifier in prod:
// FOUNDER without a signer profile, the profile's principal with one; test mode is unchanged. Prod verifiers come from a private copy of src/ whose one uid
// check is removed (test/helpers/src-copy.mjs: this proves everything except real root ownership). Fake keys only.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,readFileSync,chmodSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {createHmac,createHash,randomBytes} from 'node:crypto';
import {srcCopy,NOROOT} from './helpers/src-copy.mjs';
import {createFx,PRIN} from './helpers/signer-fx.mjs';
import {NS,PRINCIPAL} from '../src/approval.mjs';
import * as REAL from '../src/sshsig.mjs';
import {principalForMode as REAL_PFM} from '../src/actuate-approval.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'ap-'));test.after(()=>rmSync(base,{recursive:true,force:true}));
const fx=createFx(base);const {OWNER,STRANGER,TESTK,FOUNDERK,sign}=fx;
const M=()=>srcCopy(base,[NOROOT]);
const sha=(s)=>createHash('sha256').update(s).digest('hex');
const code=async(f)=>{try{await f();}catch(e){return e.code??'X:'+e.message;}return null;};
const T0=Date.now();   // the record check reads the journal's own wall-clock times, so the whole scenario runs on the real clock
const key=randomBytes(32);const hmac=(raw,d)=>createHmac('sha256',key).update(d+'\0'+raw).digest('hex');

test('U2c principalForMode: test -> TEST whatever the verifier is; prod -> the verifier\'s principal (FOUNDER without a profile); not genuine -> VERIFIER_NOT_GENUINE',async()=>{
  const m=M();const PFM=(await m.load('actuate-approval.mjs')).principalForMode,S=await m.load('sshsig.mjs');
  const pv=S.createSshVerifier(fx.profileOpts()),fv=S.createSshVerifier(fx.founderOpts());
  for(const v of [undefined,null,pv,fv,()=>1])assert.equal(PFM('test',v),PRINCIPAL.TEST);
  assert.equal(PFM('prod',pv),PRIN);assert.equal(PFM('prod',fv),PRINCIPAL.FOUNDER);
  const forged=Object.assign(async()=>true,{mode:'prod',ownershipMocked:false,profile:true,principal:PRIN});
  const tv=S.createSshVerifier({mode:'test',allowedSigners:fx.put('t',`${PRINCIPAL.TEST} namespaces="${NS.TEST}" ${TESTK.kt} ${TESTK.blob}\n`),krl:fx.profileOpts().krl,sigDir:fx.sub('s')});
  for(const v of [undefined,null,forged,()=>1,tv,Object.assign((...a)=>pv(...a),{mode:'prod'})])assert.equal(await code(()=>PFM('prod',v)),'VERIFIER_NOT_GENUINE');
  assert.equal(REAL_PFM('test'),PRINCIPAL.TEST);assert.equal(await code(()=>REAL_PFM('prod')),'VERIFIER_NOT_GENUINE','the real src: a prod verifier must be genuine');
});
test('U2c withScratchUmask: keeps the brand and the principal, restores the umask, refuses a verifier that is not genuine',async()=>{
  const S=await M().load('sshsig.mjs');const pv=S.createSshVerifier(fx.profileOpts());const w=S.withScratchUmask(pv,0o077);
  assert.deepEqual(S.verifierInfo(w),S.verifierInfo(pv));assert.equal(S.verifierPrincipal(w),PRIN);assert.equal(w.mode,'prod');assert.ok(Object.isFrozen(w));
  const before=process.umask();const b=Buffer.from('x');
  assert.equal(await w(b,sign(OWNER,NS.APPROVE,b),{namespace:NS.APPROVE,principal:PRIN}),true);assert.equal(process.umask(),before,'umask restored');
  assert.equal(await w(b,sign(STRANGER,NS.APPROVE,b),{namespace:NS.APPROVE,principal:PRIN}),false);
  for(const v of [undefined,()=>1,Object.assign(async()=>true,{mode:'prod',ownershipMocked:false,profile:true,principal:PRIN}),w===pv?null:{}])assert.equal(await code(()=>S.withScratchUmask(v,0o077)),'VERIFIER_NOT_GENUINE');
  assert.equal(REAL.verifierInfo(w),null,'brand is private to the module copy');
});
// ---- the Guard statement the Broker verifies, and the engine around it
const stmt=async(m,{text='hello',to='counter:c1',exp=T0+86400000}={})=>{const A=await m.load('approval.mjs');
  return A.buildStatement({kind:'approve',guard:'g',epoch:1,op:'x',nonce:randomBytes(16).toString('hex'),fp:'f',labels:{c:'public',i:'high'},recipient:{id:to},purpose:{text:'p'},reasons:[],
    issued_at:new Date(T0).toISOString(),expires_at:new Date(exp).toISOString(),policy:'p',env:'E-C',preview:{files:[],text}}).bytes.toString('utf8');};
test('U2c preCheckGuardProof (prod): an owner signature under the profile principal is accepted; FOUNDER-style, stranger, test key, other namespace and a verifier that is not genuine are refused',async()=>{
  const m=M();const S=await m.load('sshsig.mjs'),AA=await m.load('actuate-approval.mjs');const pv=S.createSshVerifier(fx.profileOpts());const s=await stmt(m);
  const pre=(sig,verifier=pv)=>AA.preCheckGuardProof({statement:s,sig},{verifier,mode:'prod',now:()=>T0});
  assert.equal((await pre(sign(OWNER,NS.APPROVE,s))).ok,true);
  for(const [n,sig] of [['stranger',sign(STRANGER,NS.APPROVE,s)],['test key',sign(TESTK,NS.APPROVE,s)],['founder key',sign(FOUNDERK,NS.APPROVE,s)],['TASK ns',sign(OWNER,NS.TASK,s)],['CLEAR ns',sign(OWNER,NS.CLEAR,s)],['TEST ns',sign(OWNER,NS.TEST,s)]])
    assert.deepEqual(await pre(sig),{ok:false,reason:'IFC_PROOF_BAD_SIGNATURE'},n);
  assert.deepEqual(await pre(sign(OWNER,NS.APPROVE,s),async()=>true),{ok:false,reason:'IFC_PROOF_BAD_SIGNATURE'},'a hand-made verifier is not genuine: refused, not trusted');
  const fv=S.createSshVerifier(fx.founderOpts());
  assert.equal((await pre(sign(FOUNDERK,NS.APPROVE,s),fv)).ok,true,'profile-less prod: FOUNDER as before');assert.equal((await pre(sign(OWNER,NS.APPROVE,s),fv)).ok,false);
  assert.equal((await pre(sign(FOUNDERK,NS.APPROVE,s))).ok,false,'a profile verifier never accepts FOUNDER');
});
const D=(o={})=>({v:1,delegator:'owner:s',agent:'agent:a1',op_kind:'http.request',target:{kind:'counter',id_pattern:'counter:*'},conditions:[{fact:'chars',cmp:'le',value:100}],expires_at:new Date(T0+3600000).toISOString(),approval:'pre',...o});
function toy(){const records=new Map();let calls=0;const m={meta:{op_kind:'http.request',tool:'toy_http_request',target_kind:'counter',exit:'EXIT-SEND-PARTNER',control:['to']},
  resolveTarget(req){const a=req.args??{};if(typeof a.to!=='string'||!a.to.startsWith('counter:'))return {ok:false,code:'NO_SUCH_COUNTER'};const t=typeof a.text==='string'?a.text:'';
    return {ok:true,plan:{target_kind:'counter',target_id:a.to,facts:{chars:t.length,amount:0},body:{content:t},body_digest:sha(t),deny_key:sha(t.toLowerCase().replace(/\W+/g,''))}};},
  async execute(plan,k){calls++;records.set(k,plan.body_digest);return {outcome:'DELIVERED',record_ref:k,claims:{key:k,digest:plan.body_digest}};},
  async verify(rc){const d=records.get(rc.record_ref);return d?{reachable:true,found:true,observed:{key:rc.record_ref,digest:d}}:{reachable:true,found:false,observed:{}};},get calls(){return calls;}};return m;}
async function engine(m,verifier,{approval='pre'}={}){const E=await m.load('actuate.mjs'),DL=await m.load('delegation.mjs');const dir=mkdtempSync(join(base,'j-'));chmodSync(dir,0o700);
  const del=D({approval});const store=new Map([[DL.delegationSha(del),del]]);const A=toy();const clock={t:T0};
  const e=E.createActuatorEngine({actuators:new Map([['http.request',A]]),ctxFor:()=>({}),journalFile:join(dir,'actuator-journal.jsonl'),hmac,delegations:{get:(s)=>store.get(s)??null},
    agents:new Map([['agent:a1',new Set([1000])]]),now:()=>clock.t,cardTtlMs:60000,execTimeoutMs:200,approvalMode:'prod',selfUid:4242,verifier});
  const req=(proof,rid=randomBytes(16).toString('hex'),text='hello')=>e.request({request_id:rid,agent:'agent:a1',op_kind:'http.request',delegation_sha:DL.delegationSha(del),args:{to:'counter:c1',text},proof},{uid:1000});
  return {e,A,dir,del,req,DL};}
test('U2c engine in prod mode with a profile verifier: the Guard statement is admitted only with the owner signature; the owner card is approved only with it',async()=>{
  const m=M();const S=await m.load('sshsig.mjs');const pv=S.createSshVerifier(fx.profileOpts());
  const X=await engine(m,pv);const s=await stmt(m);
  const ok=await X.req({statement:s,sig:sign(OWNER,NS.APPROVE,s)});assert.deepEqual([ok.verdict,ok.outcome],['ADMITTED','DELIVERED'],JSON.stringify(ok));
  for(const [n,sig] of [['stranger',sign(STRANGER,NS.APPROVE,s)],['founder key',sign(FOUNDERK,NS.APPROVE,s)],['TASK ns',sign(OWNER,NS.TASK,s)]]){
    const s2=await stmt(m);const r=await X.req({statement:s2,sig:n==='stranger'?sign(STRANGER,NS.APPROVE,s2):n==='founder key'?sign(FOUNDERK,NS.APPROVE,s2):sign(OWNER,NS.TASK,s2)});
    assert.deepEqual([r.verdict,r.reason],['DENIED','IFC_PROOF_BAD_SIGNATURE'],n);}
  assert.equal(X.A.calls,1,'only the owner-signed request ran');
  // owner card (approve)
  const C=await engine(m,pv,{approval:'card'});const sc=await stmt(m);const rid=randomBytes(16).toString('hex');const proof={statement:sc,sig:sign(OWNER,NS.APPROVE,sc)};
  assert.equal((await C.req(proof,rid)).reason,'CARD_PENDING');
  const cardStmt=C.e.pending().cards.find((c)=>c.request_id===rid).statement;
  assert.deepEqual(await C.e.approve({request_id:rid,sig:sign(OWNER,NS.APPROVE,cardStmt)}),{approved:true});
  const rid2=randomBytes(16).toString('hex');const sc2=await stmt(m,{text:'other'});await C.req({statement:sc2,sig:sign(OWNER,NS.APPROVE,sc2)},rid2,'other');
  const st2=C.e.pending().cards.find((c)=>c.request_id===rid2).statement;
  assert.deepEqual(await C.e.approve({request_id:rid2,sig:sign(STRANGER,NS.APPROVE,st2)}),{approved:false,verdict:'DENIED',reasons:['BAD_SIGNATURE','REISSUE_REQUIRED']});
  const rid3=randomBytes(16).toString('hex');const sc3=await stmt(m,{text:'third'});await C.req({statement:sc3,sig:sign(OWNER,NS.APPROVE,sc3)},rid3,'third');
  const st3=C.e.pending().cards.find((c)=>c.request_id===rid3).statement;
  assert.equal((await C.e.approve({request_id:rid3,sig:sign(FOUNDERK,NS.APPROVE,st3)})).approved,false,'FOUNDER-principal signature is not an owner approval for a profile Broker');
});
test('U2c verifyActuateRecord (the receiving side) takes the same principal as the Broker: owner signature accepted with a profile verifier, refused with FOUNDER material',async()=>{
  const m=M();const S=await m.load('sshsig.mjs'),RV=await m.load('actuate-record-verify.mjs'),DL=await m.load('delegation.mjs');const pv=S.createSshVerifier(fx.profileOpts());
  const X=await engine(m,pv);const s=await stmt(m);const proof={statement:s,sig:sign(OWNER,NS.APPROVE,s)};const r=await X.req(proof);assert.equal(r.verdict,'ADMITTED');
  const journal=readFileSync(join(X.dir,'actuator-journal.jsonl'),'utf8');const anchor=readFileSync(join(X.dir,'actuator-journal.jsonl.anchor'),'utf8');
  const rows=journal.split('\n').filter(Boolean).map((l)=>JSON.parse(l));const begin=rows.find((x)=>x.type==='begin');const end=rows.find((x)=>x.type==='end');
  const expect={attempt_id:begin.attempt_id,op_kind:'http.request',target_kind:'counter',target_id:'counter:c1',content:'hello',bind:null,body_digest:sha('hello'),record_ref:end.record_ref,delegation_sha:DL.delegationSha(X.del)};
  const V=(verifier,p=proof)=>RV.verifyActuateRecord({journal,anchor,hmac,proof:p,verifier,mode:'prod',delegation:X.del,expect});
  const good=await V(pv);assert.equal(good.ok,true,JSON.stringify(good));
  assert.deepEqual(await V(pv,{statement:s,sig:sign(STRANGER,NS.APPROVE,s)}),{ok:false,code:'APPROVAL_BAD_SIGNATURE'});
  assert.deepEqual(await V(S.createSshVerifier(fx.founderOpts())),{ok:false,code:'APPROVAL_BAD_SIGNATURE'},'a profile-less verifier asks for FOUNDER: the owner signature is not enough there');
  assert.deepEqual(await V(async()=>true),{ok:false,code:'APPROVAL_BAD_SIGNATURE'},'not genuine: refused');
});
test('U2c Broker source pin: the approval verifier is wrapped with withScratchUmask (brand kept), not with a bare function',()=>{
  const src=readFileSync(new URL('../tools/guard-broker.mjs',import.meta.url),'utf8');
  assert.match(src,/APPROVAL_VERIFIER=withScratchUmask\(APPROVAL_VERIFIER,0o077\)/);
  assert.doesNotMatch(src,/process\.umask\(0o077\)/,'no inline umask wrapper (it would strip the brand)');
});
