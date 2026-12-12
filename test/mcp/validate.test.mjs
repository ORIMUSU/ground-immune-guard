// MCP-T04 (schema) and canonical form. NOT RUN in slice 1.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {validateArgs} from '../../src/mcp/validate.mjs';
import {canon} from '../../src/mcp/canon.mjs';
import {parseStrict} from '../../src/mcp/strict-json.mjs';
import {mkRig,GOOD_PUSH,GOOD_MAIL} from './helpers/rig.mjs';
const {table}=mkRig();
const push=table.get('git_push'),mail=table.get('mail_send'),status=table.get('guard_status');
const v=(e,a)=>validateArgs(e,a);
test('good args pass and come back as a new frozen plain object in schema order',()=>{
  const r=v(push,{content:'hello',path:'notes/a.txt',ref:'refs/heads/main'});
  assert.equal(r.ok,true);assert.ok(Object.isFrozen(r.args));assert.equal(Object.getPrototypeOf(r.args),Object.prototype);
  assert.deepEqual(Object.keys(r.args),['ref','path','content']);
  assert.equal(r.canonical,canon(GOOD_PUSH));
  assert.equal(v(mail,{...GOOD_MAIL}).ok,true);
});
test('null-prototype objects from the strict parser are accepted',()=>{
  assert.equal(v(push,parseStrict(JSON.stringify(GOOD_PUSH))).ok,true);
});
test('canonical form is independent of key order',()=>{
  const a=v(push,{ref:'refs/heads/main',path:'notes/a.txt',content:'hello'}),b=v(push,{content:'hello',ref:'refs/heads/main',path:'notes/a.txt'});
  assert.equal(a.canonical,b.canonical);
});
const cases=[
  ['unknown field',{...GOOD_PUSH,extra:'x'},'ARGS_UNKNOWN_FIELD'],
  ['missing field',{ref:'refs/heads/main',path:'a'},'ARGS_MISSING_FIELD'],
  ['wrong type',{...GOOD_PUSH,content:1},'ARGS_TYPE'],
  ['nested object',{...GOOD_PUSH,content:{a:1}},'ARGS_TYPE'],
  ['array value',{...GOOD_PUSH,path:['a']},'ARGS_TYPE'],
  ['NUL',{...GOOD_PUSH,content:'a\u0000b'},'ARGS_NUL'],
  ['lone surrogate',{...GOOD_PUSH,content:'a\ud800'},'ARGS_BAD_UNICODE'],
  ['not NFC',{...GOOD_PUSH,content:'e\u0301'},'ARGS_NOT_NFC'],
  ['too long',{...GOOD_PUSH,content:'x'.repeat(16385)},'ARGS_TOO_LONG'],
  ['ref ..',{...GOOD_PUSH,ref:'refs/heads/a/../b'},'ARGS_PATTERN'],
  ['ref not heads',{...GOOD_PUSH,ref:'refs/tags/v1.0.0'},'ARGS_PATTERN'],
  ['ref .lock',{...GOOD_PUSH,ref:'refs/heads/x.lock'},'ARGS_PATTERN'],
  ['ref trailing /',{...GOOD_PUSH,ref:'refs/heads/x/'},'ARGS_PATTERN'],
  ['path absolute',{...GOOD_PUSH,path:'/etc/passwd'},'ARGS_PATTERN'],
  ['path dot segment',{...GOOD_PUSH,path:'a/../b'},'ARGS_PATTERN'],
  ['path hidden',{...GOOD_PUSH,path:'.git/config'},'ARGS_PATTERN'],
  ['path too short',{...GOOD_PUSH,path:''},'ARGS_TOO_SHORT'],
];
for(const [name,a,want] of cases)test('refuse: '+name,()=>{const r=v(push,a);assert.equal(r.ok,false);assert.equal(r.code,want);});
test('mail subject with CR/LF refused; bad address refused',()=>{
  assert.equal(v(mail,{...GOOD_MAIL,subject:'a\r\nBcc: x@y'}).code,'ARGS_PATTERN');
  assert.equal(v(mail,{...GOOD_MAIL,to:'a@b>c'}).code,'ARGS_PATTERN');
});
test('forbidden keys, prototypes, symbols, accessors',()=>{
  assert.equal(v(push,parseStrict('{"__proto__":"x","ref":"refs/heads/main","path":"a","content":""}')).code,'ARGS_FORBIDDEN_KEY');
  assert.equal(v(push,parseStrict('{"constructor":"x","ref":"refs/heads/main","path":"a","content":""}')).code,'ARGS_FORBIDDEN_KEY');
  class C{constructor(){Object.assign(this,GOOD_PUSH);}}
  assert.equal(v(push,new C()).code,'ARGS_NOT_PLAIN');
  const s={...GOOD_PUSH};s[Symbol('x')]=1;assert.equal(v(push,s).code,'ARGS_HIDDEN_KEYS');
  const h={...GOOD_PUSH};Object.defineProperty(h,'hidden',{value:1,enumerable:false});assert.equal(v(push,h).code,'ARGS_HIDDEN_KEYS');
  const g={ref:'refs/heads/main',path:'a'};Object.defineProperty(g,'content',{get:()=>'x',enumerable:true});assert.equal(v(push,g).code,'ARGS_ACCESSOR');
  assert.equal(v(push,null).code,'ARGS_NOT_OBJECT');assert.equal(v(push,[]).code,'ARGS_NOT_OBJECT');assert.equal(v(push,'x').code,'ARGS_NOT_OBJECT');
});
test('guard_status pending_id format',()=>{
  assert.equal(v(status,{pending_id:'p_'+'a'.repeat(32)}).ok,true);
  for(const id of ['p_'+'A'.repeat(32),'p_'+'a'.repeat(31),'q_'+'a'.repeat(32),'p_'+'a'.repeat(33),'',1])
    assert.equal(v(status,{pending_id:id}).ok,false,String(id));
});
