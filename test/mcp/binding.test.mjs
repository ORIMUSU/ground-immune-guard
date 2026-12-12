// Binding record and canonical JSON vectors. NOT RUN in slice 1.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {canon,sha256} from '../../src/mcp/canon.mjs';
import {argsSha256,idempotencyKey,bindingOf,BIND_V} from '../../src/mcp/binding.mjs';
const H=(c)=>c.repeat(64);
const code=(fn)=>{try{fn();return null;}catch(e){return e.code;}};
test('canon vectors (same rules as the Guard canon.mjs: sorted keys, no spaces, undefined dropped)',()=>{
  assert.equal(canon({b:1,a:[true,null,'x'],c:undefined}),'{"a":[true,null,"x"],"b":1}');
  assert.equal(canon('é'),'"é"');
  assert.equal(canon(Object.assign(Object.create(null),{z:1,y:2})),'{"y":2,"z":1}');
});
test('canon refuses non-finite numbers and non-JSON values',()=>{
  for(const v of [NaN,Infinity,1n,()=>1,Symbol('x'),undefined])assert.equal(code(()=>canon(v)),'CANON_BAD');
});
test('idempotency key depends on pin, tool, schema hash and args only',()=>{
  const base={serverPin:H('a'),tool:'git_push',inputSchemaSha256:H('b'),argsSha:argsSha256('{"x":"1"}')};
  const k=idempotencyKey(base);
  assert.equal(k,idempotencyKey({...base}));
  for(const d of [{serverPin:H('c')},{tool:'mail_send'},{inputSchemaSha256:H('d')},{argsSha:argsSha256('{"x":"2"}')}])
    assert.notEqual(idempotencyKey({...base,...d}),k);
  assert.equal(k,sha256(canon({v:BIND_V,server_pin:H('a'),tool:'git_push',input_schema_sha256:H('b'),args_sha256:base.argsSha})));
});
test('binding includes pre-state; any change changes binding_sha256; malformed refused',()=>{
  const base={serverPin:H('a'),tool:'git_push',inputSchemaSha256:H('b'),argsSha:H('c'),targetId:'git:refs/heads/main',brokerBindSha256:H('d')};
  const b=bindingOf(base);
  assert.ok(Object.isFrozen(b.binding));assert.equal(b.binding.pre_state.broker_bind_sha256,H('d'));
  assert.notEqual(bindingOf({...base,brokerBindSha256:H('e')}).binding_sha256,b.binding_sha256);
  assert.notEqual(bindingOf({...base,targetId:'git:refs/heads/x'}).binding_sha256,b.binding_sha256);
  for(const d of [{brokerBindSha256:'x'},{targetId:''},{serverPin:'A'.repeat(64)},{tool:1}])assert.equal(code(()=>bindingOf({...base,...d})),'BIND_BAD');
});
