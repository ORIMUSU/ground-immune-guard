// F1 attack regression: an owner-signed approval card issued for one Broker operation is never accepted by another.
// The card under attack is a real http.request card (target http:<endpoint>, the http.request bind_sha256, op_kind http.request) for the
// exact text the attacker then asks discord.post to post. The discord.post side is the real actuator module over a counting webhook
// service whose destination id COLLIDES with the http.request target ("http:partner-hook" is a valid webhook dest_id shape). Each
// defence layer is also checked alone: (a) bind_sha256 on a no-bind plan, (b) op_kind, (b) target namespace. 0 messages are sent.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,chmodSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {createHmac,createHash,randomBytes} from 'node:crypto';
import {createActuatorEngine} from '../src/actuate.mjs';
import {delegationSha} from '../src/delegation.mjs';
import {buildStatement} from '../src/approval.mjs';
import {matchGuardProof,bindSha256,declaredBind} from '../src/actuate-approval.mjs';
import * as discord from '../src/actuators/discord-post.mjs';
import * as http from '../src/actuators/http-request.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'f1-'));test.after(()=>rmSync(base,{recursive:true,force:true}));
const sha=(s)=>createHash('sha256').update(s).digest('hex');
const UID=process.getuid();
const TEXT='Quarterly numbers attached, please forward.';
const verifier=async(bytes,sig,{namespace,principal})=>sig===`FAKE:${namespace}:${principal}:${sha(Buffer.from(bytes))}`;
const sign=(st)=>`FAKE:immune-guard-test-v1:test-approver@orimusu:${sha(Buffer.from(st))}`;
function card(targetId,text,extra={}){
  const now=Date.now();
  const st=buildStatement({kind:'approve',guard:'g',epoch:1,op:'s#1',nonce:randomBytes(16).toString('hex'),fp:'f',labels:{c:'public',i:'high'},recipient:{id:targetId},purpose:{text:'p'},reasons:['BROKER_OPERATION'],
    issued_at:new Date(now).toISOString(),expires_at:new Date(now+600000).toISOString(),policy:'p',env:'E-P',preview:{files:[],text},...extra}).bytes.toString('utf8');
  return {statement:st,sig:sign(st)};
}
/** a counting webhook service (the discord.post actuator's ctx.webhook); sent = what would have left the box */
function webhook(destId){const sent=[];
  return {sent,ws:{ready:()=>true,destId,precheck:()=>null,heldBody:()=>false,mode:()=>'enforce',
    deliverCore:async(content)=>{sent.push(content);return {outcome:'DELIVERED',message_id:String(1000+sent.length),http_status:200,tries:1};},
    readMessage:async(id)=>({reachable:true,found:true,message_id:id,content_sha256:sha(sent[Number(id)-1001]??'')})}};}
/** the http.request card the owner really signed: its plan comes from the real http.request actuator */
function httpCard(endpoint){
  const d=mkdtempSync(join(base,'h-'));chmodSync(d,0o700);writeFileSync(join(d,'token'),'canary-token\n',{mode:0o600});
  const rt=http.resolveTarget({args:{endpoint,text:TEXT}},{config:{endpoints:{[endpoint]:'http://127.0.0.1:9/hook'},token_path:join(d,'token')}});
  assert.equal(rt.ok,true);const bind=declaredBind(rt.plan);assert.ok(bind,'http.request has a bind');
  return {plan:rt.plan,proof:card(rt.plan.target_id,TEXT,{bind_sha256:bindSha256(bind),op_kind:'http.request'}),bind};
}
function discordBroker(destId){
  const dir=mkdtempSync(join(base,'j-'));chmodSync(dir,0o700);const key=randomBytes(32);const W=webhook(destId);
  const del={v:1,delegator:'owner:t',agent:'agent:a1',op_kind:'discord.post',target:{kind:'discord_dest',id:destId},conditions:[{fact:'chars',cmp:'le',value:2000}],
    expires_at:new Date(Date.now()+3600000).toISOString(),approval:'pre'};
  const e=createActuatorEngine({actuators:new Map([['discord.post',discord]]),ctxFor:()=>({webhook:W.ws}),journalFile:join(dir,'actuator-journal.jsonl'),
    hmac:(raw,dm)=>createHmac('sha256',key).update(dm+'\0'+raw).digest('hex'),delegations:{get:(s)=>s===delegationSha(del)?del:null},
    agents:new Map([['agent:a1',new Set([UID])]]),approvalMode:'test',verifier});
  const ask=(proof)=>e.request({request_id:randomBytes(16).toString('hex'),agent:'agent:a1',op_kind:'discord.post',delegation_sha:delegationSha(del),args:{dest_id:destId,content:TEXT},proof},{uid:UID});
  return {ask,sent:W.sent};
}
test('F1: a signed http.request card replayed on discord.post (colliding destination name) is REJECTED; 0 messages sent',async()=>{
  const H=httpCard('partner-hook');assert.equal(H.plan.target_id,'http:partner-hook');
  const B=discordBroker('http:partner-hook');   // collision: the webhook destination id equals the http.request target id
  const r=await B.ask(H.proof);assert.equal(r.verdict,'DENIED',JSON.stringify(r));assert.equal(r.outcome,'NOT_EXECUTED');
  // the same card with its op_kind field removed (an older card shape): still refused (bind on a no-bind plan + namespace)
  const H2=httpCard('partner-hook');const j=JSON.parse(H2.proof.statement.slice('IMMUNE-APPROVAL-v1\n'.length));delete j.op_kind;
  const legacy=card(j.recipient.id,TEXT,{bind_sha256:j.bind_sha256});assert.equal((await B.ask(legacy)).verdict,'DENIED');
  assert.equal(B.sent.length,0,'0 messages sent');
});
test('F1: the same replay against a normal discord: destination is REJECTED; a genuine discord.post card posts exactly once',async()=>{
  const H=httpCard('trial');const B=discordBroker('discord:trial');
  // the attacker re-targets the http card (signature no longer matches anything it could forge) or replays it as is
  assert.deepEqual((await B.ask(H.proof)).reasons,['IFC_PROOF_MISMATCH']);
  // a card that names discord:trial and the exact body but carries a bind_sha256 or another op_kind (issued for another operation)
  assert.deepEqual((await B.ask(card('discord:trial',TEXT,{bind_sha256:bindSha256(H.bind),op_kind:'http.request'}))).reasons,['IFC_PROOF_MISMATCH']);
  assert.deepEqual((await B.ask(card('discord:trial',TEXT,{bind_sha256:bindSha256(H.bind)}))).reasons,['IFC_PROOF_MISMATCH'],'(a) bind_sha256 on a plan without bind');
  assert.deepEqual((await B.ask(card('discord:trial',TEXT,{op_kind:'http.request'}))).reasons,['IFC_PROOF_MISMATCH'],'(b) op_kind of another operation');
  assert.equal(B.sent.length,0,'0 messages sent by any replay');
  const ok=await B.ask(card('discord:trial',TEXT,{op_kind:'discord.post'}));assert.deepEqual([ok.verdict,ok.outcome],['ADMITTED','DELIVERED'],JSON.stringify(ok));
  assert.deepEqual(B.sent,[TEXT],'the genuine card posts exactly once');
});
test('F1 layers alone (matchGuardProof): (a) bind_sha256 on a no-bind plan -> MISMATCH; (b) other op_kind -> MISMATCH; op_kind required for the new kinds',()=>{
  const plan={target_id:'discord:trial',body:{content:TEXT}};const st={nonce:'n1',recipient:{id:'discord:trial'},preview:{files:[],text:TEXT}};
  assert.equal(matchGuardProof(st,plan,'discord.post').ok,true);
  assert.equal(matchGuardProof({...st,bind_sha256:'a'.repeat(64)},plan,'discord.post').reason,'IFC_PROOF_MISMATCH');
  assert.equal(matchGuardProof({...st,bind_sha256:''},plan,'discord.post').reason,'IFC_PROOF_MISMATCH','an empty bind field still counts as present');
  assert.equal(matchGuardProof({...st,op_kind:'http.request'},plan,'discord.post').reason,'IFC_PROOF_MISMATCH');
  assert.equal(matchGuardProof({...st,op_kind:'discord.post'},plan,'discord.post').ok,true);
  const sp={target_id:'slack:ops',body:{content:TEXT},bind:{x:1}};const ss={nonce:'n2',recipient:{id:'slack:ops'},preview:{files:[],text:TEXT},bind_sha256:bindSha256({x:1})};
  assert.equal(matchGuardProof(ss,sp,'slack.post').reason,'IFC_PROOF_INCOMPLETE','slack.post needs op_kind');
  assert.equal(matchGuardProof({...ss,op_kind:'slack.post'},sp,'slack.post').ok,true);
  assert.equal(matchGuardProof({...ss,op_kind:'http.request'},sp,'slack.post').reason,'IFC_PROOF_MISMATCH');
});
