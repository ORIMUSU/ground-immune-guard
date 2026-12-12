// MCP-T02 / MCP-T04 (parser part). NOT RUN in slice 1.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {parseStrict} from '../../src/mcp/strict-json.mjs';
const code=(fn)=>{try{fn();return null;}catch(e){return e.code;}};
test('parses ordinary JSON into null-prototype objects',()=>{
  const v=parseStrict('{"a":[1,2.5,-3e2,true,false,null,"x\\u00e9\\n"],"b":{}}');
  assert.equal(Object.getPrototypeOf(v),null);
  assert.deepEqual(JSON.parse(JSON.stringify(v)),{a:[1,2.5,-300,true,false,null,'xé\n'],b:{}});
});
test('duplicate keys are refused',()=>{assert.equal(code(()=>parseStrict('{"ref":"a","ref":"b"}')),'DUPLICATE_KEY');});
test('__proto__ is an own key, prototype unchanged',()=>{
  const v=parseStrict('{"__proto__":{"polluted":1}}');
  assert.equal(Object.getPrototypeOf(v),null);
  assert.ok(Object.hasOwn(v,'__proto__'));
  assert.equal(({}).polluted,undefined);
});
test('depth limit (default 64: the outermost value is depth 0)',()=>{
  assert.equal(code(()=>parseStrict('['.repeat(66)+']'.repeat(66))),'TOO_DEEP');
  assert.equal(code(()=>parseStrict('['.repeat(65)+']'.repeat(65))),null);
});
test('lone surrogates refused, pairs accepted',()=>{
  assert.equal(code(()=>parseStrict('"\\ud800"')),'LONE_SURROGATE');
  assert.equal(code(()=>parseStrict('"\\udc00x"')),'LONE_SURROGATE');
  assert.equal(parseStrict('"\\ud83d\\ude00"'),'\u{1F600}');
});
test('grammar errors',()=>{
  for(const s of ['','{','{"a"}','{"a":1,}','[1,]','01','1.','-','tru','"a','"\\x"','"\t"','{a:1}','NaN','Infinity','{"a":1}x','\ufeff{}'])
    assert.ok(['PARSE_ERROR','TRAILING'].includes(code(()=>parseStrict(s))),JSON.stringify(s));
});
test('number overflow refused',()=>{assert.equal(code(()=>parseStrict('1e400')),'NUMBER_RANGE');});
test('surrounding whitespace allowed',()=>{assert.deepEqual(JSON.parse(JSON.stringify(parseStrict(' \t{"a":1}\r\n '))),{a:1});});
