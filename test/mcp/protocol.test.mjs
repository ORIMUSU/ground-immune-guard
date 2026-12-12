// MCP-T01, MCP-T02, MCP-T03, MCP-T06 (+ lifecycle). Fake Guard only. NOT RUN in slice 1.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkRig,GOOD_PUSH} from './helpers/rig.mjs';
test('T01 initialize: 2025-11-25 echoed; 2025-06-18 echoed; unknown well-formed -> latest; malformed -> -32602',async()=>{
  for(const [pv,want] of [['2025-11-25','2025-11-25'],['2025-06-18','2025-06-18'],['2099-01-01','2025-11-25'],['2024-11-05','2025-11-25']]){
    const {rpc}=mkRig();const r=await rpc('initialize',{protocolVersion:pv,capabilities:{},clientInfo:{name:'c',version:'1'}});
    assert.equal(r.result.protocolVersion,want);
  }
  for(const pv of [undefined,'',1,'latest','2025-11-25x']){
    const {rpc}=mkRig();const r=await rpc('initialize',{protocolVersion:pv,capabilities:{}});
    assert.equal(r.error.code,-32602);
  }
});
test('T06 capabilities: tools only; client sampling/elicitation/roots ignored',async()=>{
  const {rpc}=mkRig();
  const r=await rpc('initialize',{protocolVersion:'2025-11-25',capabilities:{sampling:{},elicitation:{form:{}},roots:{listChanged:true}},clientInfo:{name:'c',version:'1'}});
  assert.deepEqual(r.result.capabilities,{tools:{listChanged:false}});
  assert.equal(r.result.serverInfo.name,'immune-guard-mcp');
});
test('second initialize refused',async()=>{
  const {init,rpc}=mkRig();await init();
  const r=await rpc('initialize',{protocolVersion:'2025-11-25',capabilities:{}});
  assert.equal(r.error.code,-32600);assert.equal(r.error.data.code,'ALREADY_INITIALIZED');
});
test('before initialize: ping ok, tools/* refused, nothing sent to the Guard',async()=>{
  const {rpc,guard}=mkRig();
  assert.deepEqual((await rpc('ping')).result,{});
  assert.equal((await rpc('tools/list')).error.code,-32600);
  assert.equal((await rpc('tools/call',{name:'git_push',arguments:GOOD_PUSH})).error.code,-32600);
  assert.equal(guard.calls.length,0);
});
test('T02 malformed lines: parse errors, batches, bad ids, bad jsonrpc — all answered, shell keeps working',async()=>{
  const {raw,rpc,init,guard}=mkRig();await init();
  const cases=[
    ['{',-32700],['[]',-32600],['[{"jsonrpc":"2.0","id":1,"method":"ping"}]',-32600],['"str"',-32600],['null',-32600],['1',-32600],
    ['{"jsonrpc":"1.0","id":1,"method":"ping"}',-32600],['{"id":1,"method":"ping"}',-32600],
    ['{"jsonrpc":"2.0","id":null,"method":"ping"}',-32600],['{"jsonrpc":"2.0","id":1.5,"method":"ping"}',-32600],
    ['{"jsonrpc":"2.0","id":{},"method":"ping"}',-32600],['{"jsonrpc":"2.0","id":true,"method":"ping"}',-32600],
    ['{"jsonrpc":"2.0","id":1,"method":7}',-32600],['{"jsonrpc":"2.0","id":1,"method":"ping","extra":1}',-32600],
    ['{"jsonrpc":"2.0","id":1,"method":"ping","params":[]}',-32602],['{"jsonrpc":"2.0","id":1,"method":"ping","id":2}',-32700],
    ['{"jsonrpc":"2.0","id":1}',-32600],
  ];
  for(const [line,want] of cases){const r=await raw(line);assert.equal(r.jsonrpc,'2.0',line);assert.equal(r.error.code,want,line);assert.ok(!('result' in r),line);}
  assert.deepEqual((await rpc('ping')).result,{});
  assert.equal(guard.calls.length,0);
});
test('string and integer ids are echoed',async()=>{
  const {raw}=mkRig();
  assert.equal((await raw('{"jsonrpc":"2.0","id":"abc","method":"ping"}')).id,'abc');
  assert.equal((await raw('{"jsonrpc":"2.0","id":0,"method":"ping"}')).id,0);
  assert.equal((await raw('{"jsonrpc":"2.0","id":-7,"method":"ping"}')).id,-7);
});
test('notifications and client responses get no answer',async()=>{
  const {raw}=mkRig();
  assert.equal(await raw('{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}'),null);
  assert.equal(await raw('{"jsonrpc":"2.0","method":"no/such/notification"}'),null);
  assert.equal(await raw('{"jsonrpc":"2.0","id":5,"result":{}}'),null);
  assert.equal(await raw('{"jsonrpc":"2.0","id":5,"error":{"code":1,"message":"x"}}'),null);
});
test('T03 unknown method -> -32601; unknown tool -> -32602 UNKNOWN_TOOL; nothing sent',async()=>{
  const {rpc,init,guard}=mkRig();await init();
  for(const m of ['resources/list','prompts/list','logging/setLevel','completion/complete','tasks/get','sampling/createMessage','elicitation/create'])
    assert.equal((await rpc(m,{})).error.code,-32601,m);
  for(const name of ['approve','reject','declassify','set_label','register_recipient','payment_refund','file_write','http_send','x_git_push','GIT_PUSH','__proto__','constructor','toString',''])
    {const r=await rpc('tools/call',{name,arguments:{}});assert.equal(r.error.code,-32602,name);assert.equal(r.error.data.code,'UNKNOWN_TOOL',name);}
  assert.equal(guard.calls.length,0);
});
test('tools/call params: unknown field (incl. task) refused; arguments must be an object',async()=>{
  const {rpc,init,guard}=mkRig();await init();
  assert.equal((await rpc('tools/call',{name:'git_push',arguments:GOOD_PUSH,task:{ttl:1000}})).error.data.code,'PARAMS_UNKNOWN_FIELD');
  assert.equal((await rpc('tools/call',{name:7})).error.data.code,'TOOL_NAME_BAD');
  const r=await rpc('tools/call',{name:'git_push',arguments:[1]});
  assert.equal(r.result.isError,true);assert.equal(r.result.structuredContent.code,'ARGS_INVALID');
  assert.equal(guard.calls.length,0);
});
test('tools/list: fixed table, gated tools + guard_status, cursor refused, error messages do not echo input',async()=>{
  const {rpc,init}=mkRig();await init();
  const r=await rpc('tools/list');
  assert.deepEqual(r.result.tools.map((t)=>t.name),['git_push','mail_send','guard_status']);
  for(const t of r.result.tools){assert.equal(t.inputSchema.type,'object');assert.equal(t.inputSchema.additionalProperties,false);}
  const c=await rpc('tools/list',{cursor:'<script>'});
  assert.equal(c.error.code,-32602);assert.ok(!JSON.stringify(c).includes('<script>'));
});
