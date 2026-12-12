// a 2xx from the Discord Webhook is DELIVERED only WITH a
// usable message id: a string of 1..25 ASCII digits. A 2xx whose body has no id, a null / empty / blank / non-numeric / over-long /
// non-string id, or cannot be parsed (empty, not JSON, cut off, connection aborted) is UNKNOWN_DELIVERY (the message may exist),
// is never DELIVERED and is never resent; a later send of the SAME body is refused (UNKNOWN_PRIOR_SAME_BODY) until the owner resolves it.
// Covered on three levels: deliverCore() itself, the webhook service send() (legacy journal), and discord.post through the
// common actuator layer (actuate.mjs) with its own journal. LOOPBACK ONLY: an in-process http server on 127.0.0.1 and a DUMMY
// webhook URL; real Discord is never contacted. No Broker process, no keys.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {mkdtempSync,rmSync,chmodSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {createHmac,createHash,randomBytes} from 'node:crypto';
import {createWebhookService} from '../src/webhook-broker.mjs';
import {createActuatorEngine} from '../src/actuate.mjs';
import * as discordPost from '../src/actuators/discord-post.mjs';
import {delegationSha} from '../src/delegation.mjs';
import {buildStatement} from '../src/approval.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'mid-'));chmodSync(base,0o700);
const servers=[];test.after(()=>{for(const s of servers)try{s.closeAllConnections?.();s.close();}catch{}rmSync(base,{recursive:true,force:true});});
const key=randomBytes(32);const hmac=(raw,d)=>createHmac('sha256',key).update(d+'\0'+raw).digest('hex');   // throwaway, memory only
const sha=(s)=>createHash('sha256').update(s).digest('hex');
const DEST='discord:trial';const GOOD_ID='1300000000000000001';

// a loopback receiver: answers request #n with script[min(n,len)-1]; counts every request that reaches it
async function receiver(script){
  const state={n:0};
  const s=createServer((req,res)=>{req.resume();req.on('end',()=>{if(req.method!=='POST'){res.writeHead(404);res.end();return;}const beh=script[Math.min(state.n,script.length-1)];state.n++;
    if(beh.abort){   // promise a long body, send a piece, then cut the connection: the client sees an aborted body
      res.writeHead(beh.status??200,{'content-type':'application/json','content-length':'400'});res.write(beh.part??'{"id":"13000');
      setTimeout(()=>res.socket.destroy(),30);return;}
    res.writeHead(beh.status,{'content-type':'application/json'});res.end(beh.raw);});});
  servers.push(s);await new Promise((r)=>s.listen(0,'127.0.0.1',r));
  return {port:s.address().port,count:()=>state.n};
}
function service(port,tag){
  const d=mkdtempSync(join(base,'w-'));chmodSync(d,0o700);const uf=join(d,'webhook-url');
  writeFileSync(uf,`http://127.0.0.1:${port}/api/webhooks/1234567890123456789/dummy-token-${tag}\n`,{mode:0o600});chmodSync(uf,0o600);
  return {d,svc:createWebhookService({destId:DEST,urlPath:uf,mode:'enforce',observeUntil:null,trialExpiresAt:new Date(Date.now()+86400000).toISOString(),testLoopbackOnly:true,
    requestTimeoutMs:3000,max429WaitMs:0,maxTries:1,budgetMs:5000},{hmac,journalFile:join(d,'webhook-journal.jsonl')})};
}
const J=(o)=>JSON.stringify(o);
// every one of these is a 2xx that does NOT prove a delivered message. [name, behaviour, code]
const HOLES=[
  ['id missing',{status:200,raw:J({type:0,content:'x'})},'WEBHOOK_NO_MESSAGE_ID'],
  ['id null',{status:200,raw:J({id:null,type:0})},'WEBHOOK_NO_MESSAGE_ID'],
  ['id empty string',{status:200,raw:J({id:'',type:0})},'WEBHOOK_NO_MESSAGE_ID'],
  ['id blank',{status:200,raw:J({id:'   ',type:0})},'WEBHOOK_NO_MESSAGE_ID'],
  ['id non-numeric',{status:200,raw:J({id:'abc123',type:0})},'WEBHOOK_NO_MESSAGE_ID'],
  ['id too long (26 digits)',{status:200,raw:J({id:'1'.repeat(26),type:0})},'WEBHOOK_NO_MESSAGE_ID'],
  ['id a JSON number, not a string',{status:200,raw:'{"id":1300000000000000001,"type":0}'},'WEBHOOK_NO_MESSAGE_ID'],
  ['id an object',{status:200,raw:J({id:{a:1}})},'WEBHOOK_NO_MESSAGE_ID'],
  ['body a JSON array',{status:200,raw:'[]'},'WEBHOOK_NO_MESSAGE_ID'],
  ['body not JSON',{status:200,raw:'not json'},'WEBHOOK_BODY_UNPARSABLE'],
  ['body empty',{status:200,raw:''},'WEBHOOK_BODY_UNPARSABLE'],
  ['204 no content',{status:204,raw:''},'WEBHOOK_BODY_UNPARSABLE'],
  // the response body stops early
  ['body cut off mid-JSON (complete HTTP message, truncated text)',{status:200,raw:'{"id":"1300000000000000001","content":"par'},'WEBHOOK_BODY_UNPARSABLE'],
  ['body aborted (connection cut after part of the body)',{status:200,abort:true},'WEBHOOK_BODY_ABORTED'],
  ['body aborted although the id was already in the part received',{status:200,abort:true,part:'{"id":"1300000000000000001","con'},'WEBHOOK_BODY_ABORTED'],
];
const GOODS=[['id 1 digit',J({id:'1'})],['id 25 digits',J({id:'9'.repeat(25)})],['normal id',J({id:GOOD_ID,type:0})]];

for(const [name,beh,code] of HOLES){
  test(`deliverCore: 2xx with ${name} is UNKNOWN_DELIVERY (${code}), never DELIVERED; one request, no resend`,async()=>{
    const rx=await receiver([beh,{status:200,raw:J({id:GOOD_ID})}]);const {svc}=service(rx.port,'a');
    const r=await svc.deliverCore('本文 '+name,'ref000000001','enforce');
    assert.notEqual(r.outcome,'DELIVERED',J(r));
    assert.equal(r.outcome,'UNKNOWN_DELIVERY',J(r));assert.equal(r.code,code);assert.equal(r.message_id,null);assert.equal(r.http_status,beh.status);assert.equal(r.tries,1);
    assert.equal(rx.count(),1,'exactly one request reached the receiver');
  });
  test(`send (webhook journal): 2xx with ${name} is UNKNOWN_DELIVERY; the same body again is NOT_SENT UNKNOWN_PRIOR_SAME_BODY; the receiver sees one request`,async()=>{
    const rx=await receiver([beh,{status:200,raw:J({id:GOOD_ID})}]);const {svc}=service(rx.port,'b');const body='本文 send '+name;
    const r1=await svc.send({dest_id:DEST,attempt_id:randomBytes(16).toString('hex'),content:body});
    assert.equal(r1.outcome,'UNKNOWN_DELIVERY',J(r1));assert.equal(r1.code,code);assert.equal(r1.message_id,null);
    const r2=await svc.send({dest_id:DEST,attempt_id:randomBytes(16).toString('hex'),content:body});
    assert.equal(r2.outcome,'NOT_SENT',J(r2));assert.equal(r2.code,'UNKNOWN_PRIOR_SAME_BODY');assert.ok(svc.heldBody(body));
    assert.equal(rx.count(),1,'the resend never left the box');
  });
}
for(const [name,raw] of GOODS){
  test(`deliverCore: 2xx with ${name} is DELIVERED with that id (positive control)`,async()=>{
    const rx=await receiver([{status:200,raw}]);const {svc}=service(rx.port,'c');
    const r=await svc.deliverCore('本文 ok','ref000000002','enforce');
    assert.equal(r.outcome,'DELIVERED',J(r));assert.equal(r.message_id,JSON.parse(raw).id);assert.equal(r.code,undefined);assert.equal(rx.count(),1);
  });
}

// ---- discord.post through the common actuator layer (actuate.mjs, its own journal) ----
const T0=Date.now();
const DEL={v:1,delegator:'owner:s',agent:'agent:a1',op_kind:'discord.post',target:{kind:'discord_dest',id:DEST},conditions:[{fact:'chars',cmp:'le',value:2000}],expires_at:new Date(T0+3600000).toISOString(),approval:'pre'};
const verifier=async(bytes,sig,{namespace,principal})=>sig===`FAKE:${namespace}:${principal}:${sha(bytes)}`;
function proofFor(text){
  const st=buildStatement({kind:'approve',guard:'g',epoch:1,op:'x',nonce:randomBytes(16).toString('hex'),fp:'f',labels:{c:'public',i:'high'},
    recipient:{id:DEST},purpose:{text:'p'},reasons:[],issued_at:new Date(T0).toISOString(),expires_at:new Date(T0+86400000).toISOString(),policy:'p',env:'E-C',preview:{files:[],text}}).bytes.toString('utf8');
  return {statement:st,sig:`FAKE:immune-guard-test-v1:test-approver@orimusu:${sha(Buffer.from(st))}`};
}
function engine(svc){
  const dir=mkdtempSync(join(base,'j-'));chmodSync(dir,0o700);const store=new Map([[delegationSha(DEL),DEL]]);
  return createActuatorEngine({actuators:new Map([['discord.post',discordPost]]),ctxFor:()=>({webhook:svc}),journalFile:join(dir,'actuator-journal.jsonl'),hmac,
    delegations:{get:(s)=>store.get(s)??null},agents:new Map([['agent:a1',new Set([1000])]]),now:()=>Date.now(),cardTtlMs:60000,execTimeoutMs:8000,approvalMode:'test',
    guardUidEnabled:false,selfUid:4242,verifier});
}
const post=(e,text)=>e.request({request_id:randomBytes(16).toString('hex'),agent:'agent:a1',op_kind:'discord.post',delegation_sha:delegationSha(DEL),args:{dest_id:DEST,content:text},proof:proofFor(text)},{uid:1000});
for(const [name,beh,code] of HOLES){
  test(`actuate discord.post: 2xx with ${name} is outcome UNKNOWN (UNKNOWN_DELIVERY, ${code}); the same text again is NOT_SENT UNKNOWN_PRIOR_SAME_BODY; the receiver sees one request`,async()=>{
    const rx=await receiver([beh,{status:200,raw:J({id:GOOD_ID})}]);const {svc}=service(rx.port,'d');const e=engine(svc);const text='本文 actuate '+name;
    const r1=await post(e,text);
    assert.equal(r1.verdict,'ADMITTED',J(r1));assert.notEqual(r1.outcome,'DELIVERED',J(r1));assert.equal(r1.outcome,'UNKNOWN',J(r1));assert.deepEqual(r1.reasons,['UNKNOWN_DELIVERY']);assert.equal(r1.code,code);assert.equal(r1.record_ref,null);
    const r2=await post(e,text);
    assert.equal(r2.verdict,'ADMITTED',J(r2));assert.equal(r2.outcome,'NOT_SENT',J(r2));assert.equal(r2.code,'UNKNOWN_PRIOR_SAME_BODY');
    assert.equal(rx.count(),1,'the second request never left the box');
    const r3=await post(e,text+' (reworded)');   // a different body is not held by this attempt
    assert.equal(r3.outcome,'DELIVERED',J(r3));assert.equal(rx.count(),2);
  });
}
test('actuate discord.post: a normal id is DELIVERED with that record_ref (positive control)',async()=>{
  const rx=await receiver([{status:200,raw:J({id:GOOD_ID})}]);const {svc}=service(rx.port,'e');const e=engine(svc);
  const r=await post(e,'本文 normal');assert.equal(r.outcome,'DELIVERED',J(r));assert.equal(r.record_ref,GOOD_ID);assert.equal(rx.count(),1);
});
