// Follow-up to a conditional review verdict: the two F-05 withdraw sites that had no test
// (late-arriving card, BIND_BAD) and the dead latch not being cleared by guard_status. Fake Guard / fake Broker only; writes nothing.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkRig,GOOD_PUSH,GOOD_MAIL,EXPOSE,isExternalSendFake} from './helpers/rig.mjs';
import {createFakeGuard} from './helpers/fake-guard.mjs';
import {createToolTable,computeListSha256} from '../../src/mcp/tool-table.mjs';
import {createGuardHost} from '../../src/mcp/guard-host.mjs';
import {createMcpServer} from '../../src/mcp/server.mjs';
const sc=(r)=>r.result.structuredContent;
const sleep=(ms)=>new Promise((r)=>setTimeout(r,ms));
const cannotWithdraw=(g)=>{const real=g.withdraw;g.withdraw=(n)=>{g.withdrawn.push(n);return {decision:'ERROR'};};void real;};   // returns a value, throws nothing, card stays

test('F-05 late card: a card that arrives after the timeout and cannot be confirmed withdrawn latches the shell',async()=>{
  const guard=createFakeGuard({mode:'late_card',lateMs:250});cannotWithdraw(guard);
  const table=createToolTable({expose:[...EXPOSE],isExternalSend:isExternalSendFake,pinnedListSha256:computeListSha256([...EXPOSE])});
  const host=createGuardHost({guard,sessionId:'E-C-test-session',isExternalSend:isExternalSendFake});
  const server=createMcpServer({host,table,guardTimeoutMs:100});
  let n=0;const rpc=(method,params)=>server.handleLine(JSON.stringify({jsonrpc:'2.0',id:++n,method,...(params!==undefined?{params}:{})}),null);
  await rpc('initialize',{protocolVersion:'2025-11-25',capabilities:{},clientInfo:{name:'t',version:'0'}});
  const s=sc(await rpc('tools/call',{name:'git_push',arguments:GOOD_PUSH}));
  assert.equal(s.status,'unknown');assert.equal(s.code,'GUARD_CALL_TIMEOUT');
  await sleep(450);
  assert.equal(guard.withdrawn.length,1);          // the shell tried to withdraw the late card
  assert.equal(guard.pending.size,1);              // ... but it is still there
  assert.equal(server.trusted.latched(),'WITHDRAW_FAILED');
  assert.equal(sc(await rpc('tools/call',{name:'git_push',arguments:{...GOOD_PUSH,content:'other'}})).code,'SHELL_LATCHED');
});

test('F-05 BIND_BAD: bindingOf fails after a valid card; the withdrawal cannot be confirmed -> WITHDRAW_FAILED and latch. (BIND_BAD is a defensive branch the real path cannot reach; this test reaches it with a crafted table.)',async()=>{
  // No card that passes interpretGuardResult can fail bindingOf on its own fields: card.mjs checks the same target-length and bind
  // hex rules first. So the table's serverPin is made to turn invalid between the two reads in one gated call (the idempotency key
  // at server.mjs ~72, then bindingOf at ~87). Test-only; the real table is frozen.
  const guard=createFakeGuard();cannotWithdraw(guard);
  const real=createToolTable({expose:[...EXPOSE],isExternalSend:isExternalSendFake,pinnedListSha256:computeListSha256([...EXPOSE])});
  let reads=0;
  const table={get:real.get,list:real.list,get serverPin(){reads++;return reads>=3?'not-a-sha256':real.serverPin;}};
  const host=createGuardHost({guard,sessionId:'E-C-test-session',isExternalSend:isExternalSendFake});
  const server=createMcpServer({host,table});
  let n=0;const rpc=(method,params)=>server.handleLine(JSON.stringify({jsonrpc:'2.0',id:++n,method,...(params!==undefined?{params}:{})}),null);
  await rpc('initialize',{protocolVersion:'2025-11-25',capabilities:{},clientInfo:{name:'t',version:'0'}});
  const s=sc(await rpc('tools/call',{name:'git_push',arguments:GOOD_PUSH}));
  assert.equal(reads>=3,true);
  assert.equal(s.status,'refused');
  assert.equal(s.code,'WITHDRAW_FAILED');
  assert.equal(guard.withdrawn.length,1);
  assert.equal(server.trusted.latched(),'WITHDRAW_FAILED');
  reads=-100;   // later calls see the valid pin again
  assert.equal(sc(await rpc('tools/call',{name:'git_push',arguments:{...GOOD_PUSH,content:'other'}})).code,'SHELL_LATCHED');
});

test('F-05 BIND_BAD (withdrawal succeeds): after the BIND_BAD refusal the pending card is gone from the Guard\'s list. (BIND_BAD is a defensive branch the real path cannot reach; this test reaches it with a crafted table.)',async()=>{
// a BIND_BAD whose withdrawal succeeds: the card must be gone from the Guard's pending list afterwards
const g2=createFakeGuard();
const real2=createToolTable({expose:[...EXPOSE],isExternalSend:isExternalSendFake,pinnedListSha256:computeListSha256([...EXPOSE])});
let r2=0;const table2={get:real2.get,list:real2.list,get serverPin(){r2++;return r2>=3?'not-a-sha256':real2.serverPin;}};
const host2=createGuardHost({guard:g2,sessionId:'E-C-test-session',isExternalSend:isExternalSendFake});
const server2=createMcpServer({host:host2,table:table2});
let m=0;const rpc2=(method,params)=>server2.handleLine(JSON.stringify({jsonrpc:'2.0',id:++m,method,...(params!==undefined?{params}:{})}),null);
await rpc2('initialize',{protocolVersion:'2025-11-25',capabilities:{},clientInfo:{name:'t',version:'0'}});
const s2=sc(await rpc2('tools/call',{name:'git_push',arguments:GOOD_PUSH}));
assert.equal(s2.status,'refused');assert.equal(s2.code,'BIND_BAD');
assert.equal(g2.pending.size,0);          // the card is gone from the Guard's list (checked first)
assert.equal(g2.withdrawn.length,1);
assert.equal(server2.trusted.latched(),null);
});

test('dead latch: guard_status (and other non-owner MCP requests) never clear the latch',async()=>{
  const {init,callTool,rpc,server}=mkRig({mode:'auto'});await init();
  assert.equal(sc(await callTool('git_push',GOOD_PUSH)).code,'UNEXPECTED_GUARD_DECISION');
  assert.equal(server.trusted.latched(),'UNEXPECTED_GUARD_DECISION');
  const PID='p_'+'0'.repeat(32);
  for(let i=0;i<3;i++){
    await callTool('guard_status',{pending_id:PID});
    await callTool('guard_status',{pending_id:'bad'});
    await rpc('ping');
    await rpc('tools/list');
    await server.handleLine(JSON.stringify({jsonrpc:'2.0',method:'notifications/initialized'}),null);
  }
  assert.equal(server.trusted.latched(),'UNEXPECTED_GUARD_DECISION');
  assert.equal(sc(await callTool('git_push',GOOD_PUSH)).code,'SHELL_LATCHED');
  assert.equal(sc(await callTool('mail_send',GOOD_MAIL)).code,'SHELL_LATCHED');
});
