// MCP-T02 (line layer) and MCP-T05 (stdin closes). In-memory streams only; no child process. NOT RUN in slice 1.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {PassThrough} from 'node:stream';
import {createLineReader,attachStdio} from '../../src/mcp/transport.mjs';
import {mkRig} from './helpers/rig.mjs';
function collect(maxBytes=64){const lines=[];let over=0;const r=createLineReader({onLine:(s,e)=>lines.push(e?{err:e}:s),onOversize:()=>over++,maxBytes});return {r,lines,over:()=>over};}
test('splits lines across chunks, strips CR, skips blank lines',()=>{
  const c=collect();
  c.r.push(Buffer.from('{"a"'));c.r.push(Buffer.from(':1}\r\n\n  \n{"b":2}\n'));
  assert.deepEqual(c.lines,['{"a":1}','{"b":2}']);
});
test('oversize line is dropped up to its newline and reported once',()=>{
  const c=collect(16);
  c.r.push(Buffer.from('x'.repeat(10)));c.r.push(Buffer.from('y'.repeat(10)));c.r.push(Buffer.from('z'.repeat(50)));
  c.r.push(Buffer.from('tail\n{"ok":1}\n'));
  assert.equal(c.over(),1);
  assert.deepEqual(c.lines,['{"ok":1}']);
});
test('oversize ending exactly at a newline',()=>{
  const c=collect(4);c.r.push(Buffer.from('123456\nab\n'));
  assert.equal(c.over(),1);assert.deepEqual(c.lines,['ab']);
});
test('invalid UTF-8 is reported, not decoded with replacement',()=>{
  const c=collect();c.r.push(Buffer.from([0x7b,0xff,0x7d,0x0a]));
  assert.deepEqual(c.lines,[{err:'BAD_UTF8'}]);
});
test('a multibyte character split across chunks decodes',()=>{
  const c=collect();const b=Buffer.from('"é"\n');c.r.push(b.subarray(0,2));c.r.push(b.subarray(2));
  assert.deepEqual(c.lines,['"é"']);
});
test('unterminated data at end is dropped',()=>{
  const c=collect();c.r.push(Buffer.from('{"a":1}'));
  assert.equal(c.r.end(),true);assert.deepEqual(c.lines,[]);
});
test('attachStdio: one JSON line per response, stdout carries JSON-RPC only, close on end',async()=>{
  const {server,guard}=mkRig();
  const input=new PassThrough(),output=new PassThrough();
  let closed=false;
  attachStdio({server,input,output,onClosed:()=>{closed=true;}});
  const out=[];output.on('data',(d)=>out.push(d.toString('utf8')));
  input.write('{"jsonrpc":"2.0","id":1,"method":"ping"}\n');
  input.write('not json\n');
  await new Promise((r)=>setTimeout(r,20));
  input.end();
  await new Promise((r)=>setTimeout(r,20));
  const lines=out.join('').split('\n').filter(Boolean).map((l)=>JSON.parse(l));
  assert.equal(lines.length,2);
  for(const l of lines)assert.equal(l.jsonrpc,'2.0');
  assert.deepEqual(lines.find((l)=>l.id===1).result,{});
  assert.equal(lines.find((l)=>l.id===null).error.code,-32700);
  assert.equal(closed,true);
  assert.equal(server.trusted.state(),'closed');
  assert.equal(guard.calls.length,0);
});
