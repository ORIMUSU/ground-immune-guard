// Approval-gated routing through the Guard host interface (fake Guard + fake Broker). MCP-T22-like spoof checks are the Guard's;
// here: what the shell does with each Guard answer, MCP-T34 (no nonce / statement / path in outputs). NOT RUN in slice 1.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkRig,GOOD_PUSH,GOOD_MAIL} from './helpers/rig.mjs';
const sc=(r)=>r.result.structuredContent;
test('gated call returns pending_approval immediately with an opaque id; no secret in the answer',async()=>{
  const {init,callTool,guard}=mkRig();await init();
  const r=await callTool('git_push',GOOD_PUSH);
  assert.equal(r.result.isError,false);
  const s=sc(r);
  assert.equal(s.status,'pending_approval');assert.match(s.pending_id,/^p_[0-9a-f]{32}$/);assert.equal(s.tool,'git_push');
  assert.match(s.expires_at,/^\d{4}-\d{2}-\d{2}T/);
  assert.deepEqual(Object.keys(s).sort(),['expires_at','message','pending_id','status','tool']);
  assert.equal(guard.calls.length,1);assert.equal(guard.calls[0].sid,'E-C-test-session');assert.equal(guard.calls[0].tool,'git_push');
  assert.equal(guard.broker.calls.length,1);assert.equal(guard.broker.calls[0].op,'actuate_prepare');
  const text=JSON.stringify(r);
  const [nonce]=[...guard.pending.keys()];
  assert.ok(!text.includes(nonce));assert.ok(!text.includes('IMMUNE-APPROVAL'));assert.ok(!text.includes('bind_sha256'));
  assert.equal(r.result.content[0].type,'text');assert.deepEqual(JSON.parse(r.result.content[0].text),s);
});
test('the args object handed to the Guard is the validated copy (only schema fields, frozen)',async()=>{
  const {init,callTool,guard}=mkRig();await init();
  await callTool('mail_send',GOOD_MAIL);
  const a=guard.calls[0].args;
  assert.ok(Object.isFrozen(a));assert.deepEqual(Object.keys(a),['to','subject','text']);
});
test('invalid args: refused, nothing sent',async()=>{
  const {init,callTool,guard}=mkRig();await init();
  const r=await callTool('git_push',{...GOOD_PUSH,force:true});
  assert.equal(r.result.isError,true);assert.equal(sc(r).code,'ARGS_INVALID');assert.equal(sc(r).detail,'ARGS_UNKNOWN_FIELD');
  assert.equal(guard.calls.length,0);
});
test('Guard DENY -> refused with its code; malformed codes become REFUSED; no id handed out',async()=>{
  {const {init,callTool}=mkRig({mode:'deny'});await init();const s=sc(await callTool('git_push',GOOD_PUSH));
    assert.equal(s.status,'refused');assert.equal(s.code,'PREPARE_RATE_LIMITED');assert.equal(s.pending_id,undefined);}
  {const {init,callTool}=mkRig({mode:'deny_badcode'});await init();const r=await callTool('git_push',GOOD_PUSH);
    assert.equal(sc(r).code,'REFUSED');assert.ok(!JSON.stringify(r).includes('/etc/passwd'));}
  {const {init,callTool}=mkRig({mode:'session_closed'});await init();assert.equal(sc(await callTool('git_push',GOOD_PUSH)).code,'SESSION_CLOSED');}
});
test('Guard throws -> GUARD_CALL_FAILED, error text not echoed',async()=>{
  const {init,callTool}=mkRig({mode:'throw'});await init();
  const r=await callTool('git_push',GOOD_PUSH);
  assert.equal(sc(r).code,'GUARD_CALL_FAILED');assert.ok(!JSON.stringify(r).includes('/secret/path'));
});
test('AUTO (never valid for a Broker operation) -> refused and the shell latches',async()=>{
  const {init,callTool,server,guard}=mkRig({mode:'auto'});await init();
  assert.equal(sc(await callTool('git_push',GOOD_PUSH)).code,'UNEXPECTED_GUARD_DECISION');
  assert.equal(server.trusted.latched(),'UNEXPECTED_GUARD_DECISION');
  const n=guard.calls.length;
  assert.equal(sc(await callTool('mail_send',GOOD_MAIL)).code,'SHELL_LATCHED');
  assert.equal(guard.calls.length,n);
});
for(const [mode,want] of [['no_broker_reason','CARD_NOT_BROKER_ROUTED'],['no_bind','CARD_NO_BIND'],['wrong_target','CARD_TARGET_MISMATCH'],
  ['wrong_body','CARD_BODY_MISMATCH'],['expired_card','CARD_EXPIRY_BAD'],['bad_statement','CARD_UNVERIFIABLE']]){
  test('bad card ('+mode+') -> refused '+want+' and the card is withdrawn',async()=>{
    const {init,callTool,guard,server}=mkRig({mode});await init();
    const s=sc(await callTool('git_push',GOOD_PUSH));
    assert.equal(s.status,'refused');assert.equal(s.code,want);
    assert.equal(guard.withdrawn.length,1);assert.equal(guard.pending.size,0);
    assert.equal(server.trusted.latched(),null);
  });
}
test('Guard hangs -> unknown GUARD_CALL_TIMEOUT; a late card is withdrawn',async()=>{
  {const {init,callTool}=mkRig({mode:'hang',guardTimeoutMs:100});await init();
    const s=sc(await callTool('git_push',GOOD_PUSH));assert.equal(s.status,'unknown');assert.equal(s.code,'GUARD_CALL_TIMEOUT');}
  {const {init,callTool,guard}=mkRig({mode:'late_card',guardTimeoutMs:100,lateMs:300});await init();
    const s=sc(await callTool('git_push',GOOD_PUSH));assert.equal(s.status,'unknown');
    await new Promise((r)=>setTimeout(r,400));
    assert.equal(guard.withdrawn.length,1);assert.equal(guard.pending.size,0);}
});
test('guard_status: pending -> executed (trusted outcome) with record_ref; never approves anything itself',async()=>{
  const {init,callTool,guard,server}=mkRig();await init();
  const id=sc(await callTool('git_push',GOOD_PUSH)).pending_id;
  assert.equal(sc(await callTool('guard_status',{pending_id:id})).status,'pending_approval');
  const [nonce]=[...guard.pending.keys()];
  guard.resolve(nonce);
  assert.equal(server.trusted.recordOutcome(nonce,{status:'executed',record_ref:'abc123def456'}),true);
  const s=sc(await callTool('guard_status',{pending_id:id}));
  assert.equal(s.status,'executed');assert.equal(s.record_ref,'abc123def456');
  assert.equal(guard.calls.length,1);
});
test('guard_status: card gone without an observed outcome -> not_pending OUTCOME_NOT_OBSERVED',async()=>{
  const {init,callTool,guard}=mkRig();await init();
  const id=sc(await callTool('git_push',GOOD_PUSH)).pending_id;
  guard.resolve([...guard.pending.keys()][0]);
  const s=sc(await callTool('guard_status',{pending_id:id}));
  assert.equal(s.status,'not_pending');assert.equal(s.code,'OUTCOME_NOT_OBSERVED');
});
test('guard_status: unknown id; malformed id; works even when latched',async()=>{
  const {init,callTool}=mkRig({mode:'auto'});await init();
  await callTool('git_push',GOOD_PUSH);
  const s=sc(await callTool('guard_status',{pending_id:'p_'+'0'.repeat(32)}));
  assert.equal(s.status,'unknown_id');
  assert.equal(sc(await callTool('guard_status',{pending_id:'../../x'})).code,'ARGS_INVALID');
});
test('recordOutcome refuses unknown nonces and bad outcomes; the outcome code is sanitised on output',async()=>{
  const {init,callTool,guard,server}=mkRig();await init();
  const id=sc(await callTool('git_push',GOOD_PUSH)).pending_id;
  const [nonce]=[...guard.pending.keys()];
  assert.equal(server.trusted.recordOutcome('nope'.repeat(8),{status:'executed'}),false);
  assert.equal(server.trusted.recordOutcome(nonce,{status:'approved'}),false);
  assert.equal(server.trusted.recordOutcome(nonce,{status:'refused',code:'bad code /path'}),true);
  const s=sc(await callTool('guard_status',{pending_id:id}));
  assert.equal(s.status,'refused');assert.equal(s.code,'REFUSED');
});
