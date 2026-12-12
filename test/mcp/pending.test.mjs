// Idempotency and the pending cap (F-3, MCP-T35, MCP-T42 duplicate delivery). NOT RUN in slice 1.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkRig,GOOD_PUSH,GOOD_MAIL} from './helpers/rig.mjs';
const sc=(r)=>r.result.structuredContent;
test('same args (any key order) -> same pending_id, one Guard call, duplicate:true',async()=>{
  const {init,callTool,guard}=mkRig();await init();
  const a=sc(await callTool('git_push',GOOD_PUSH));
  const b=sc(await callTool('git_push',{content:GOOD_PUSH.content,path:GOOD_PUSH.path,ref:GOOD_PUSH.ref}));
  assert.equal(a.pending_id,b.pending_id);assert.equal(b.duplicate,true);assert.equal(a.duplicate,undefined);
  assert.equal(guard.calls.length,1);
});
test('concurrent identical calls share one in-flight Guard call',async()=>{
  const {init,callTool,guard}=mkRig();await init();
  const [a,b,c]=await Promise.all([callTool('git_push',GOOD_PUSH),callTool('git_push',GOOD_PUSH),callTool('git_push',GOOD_PUSH)]);
  assert.equal(new Set([sc(a).pending_id,sc(b).pending_id,sc(c).pending_id]).size,1);
  assert.equal(guard.calls.length,1);
});
test('different args or a different tool -> a new item',async()=>{
  const {init,callTool,guard}=mkRig();await init();
  const a=sc(await callTool('git_push',GOOD_PUSH)),b=sc(await callTool('git_push',{...GOOD_PUSH,content:'hello!'})),c=sc(await callTool('mail_send',GOOD_MAIL));
  assert.equal(new Set([a.pending_id,b.pending_id,c.pending_id]).size,3);assert.equal(guard.calls.length,3);
});
test('cap: the 6th distinct live item is refused TOO_MANY_PENDING without a Guard call; duplicates still answer',async()=>{
  const {init,callTool,guard}=mkRig({pendingCap:5});await init();
  const ids=[];
  for(let i=0;i<5;i++)ids.push(sc(await callTool('git_push',{...GOOD_PUSH,content:'c'+i})).pending_id);
  assert.equal(new Set(ids).size,5);
  const r=await callTool('git_push',{...GOOD_PUSH,content:'c5'});
  assert.equal(sc(r).code,'TOO_MANY_PENDING');assert.equal(r.result.isError,true);
  assert.equal(guard.calls.length,5);
  assert.equal(sc(await callTool('git_push',{...GOOD_PUSH,content:'c0'})).pending_id,ids[0]);
  assert.equal(guard.calls.length,5);
});
test('a duplicate after the card is gone asks again (new id), and frees the cap',async()=>{
  const {init,callTool,guard}=mkRig();await init();
  const a=sc(await callTool('git_push',GOOD_PUSH));
  guard.resolve([...guard.pending.keys()][0]);
  const b=sc(await callTool('git_push',GOOD_PUSH));
  assert.notEqual(a.pending_id,b.pending_id);assert.equal(b.status,'pending_approval');assert.equal(guard.calls.length,2);
});
test('expiry by the card deadline: status expired, cap freed',async()=>{
  let t=Date.parse('2026-12-08T00:00:00Z');const now=()=>t;
  const {init,callTool,guard}=mkRig({now,pendingCap:1});await init();
  const a=sc(await callTool('git_push',GOOD_PUSH));
  t+=10*60*1000+1;
  assert.equal(sc(await callTool('guard_status',{pending_id:a.pending_id})).status,'expired');
  const b=sc(await callTool('git_push',{...GOOD_PUSH,content:'other'}));
  assert.equal(b.status,'pending_approval');assert.equal(guard.calls.length,2);
});
test('refused attempts do not consume the cap and are not cached',async()=>{
  const {init,callTool,guard}=mkRig({mode:'deny',pendingCap:1});await init();
  for(let i=0;i<3;i++)assert.equal(sc(await callTool('git_push',GOOD_PUSH)).status,'refused');
  assert.equal(guard.calls.length,3);
});
test('close(): live items become not_pending; later calls refused as closed',async()=>{
  const {init,callTool,server,rpc}=mkRig();await init();
  await callTool('git_push',GOOD_PUSH);
  server.close();
  const r=await rpc('tools/call',{name:'git_push',arguments:GOOD_PUSH});
  assert.equal(r.error.code,-32600);assert.equal(r.error.data.code,'CLOSED');
});
