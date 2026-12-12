// . Acceptance line 6: a new operation
// is its module (three parts + meta) + ONE registry line (+ its test fixture). No OP_KINDS line, no Broker change, no config code.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {cpSync,mkdtempSync,readFileSync,writeFileSync,rmSync,mkdirSync,chmodSync,symlinkSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {ROOT} from './rig.mjs';
import {OP_KINDS} from '../src/actuator-types.mjs';
import {REGISTRY} from '../src/actuators/index.mjs';
import {actuatorConfig} from '../src/actuators/config.mjs';
// prefix 'n-' (not 'newop-') so the nested conformance Broker socket
//   <base>/cf-XXXXXX/r-XXXXXX/b.sock  stays under sockaddr_un's 107-byte limit when TMPDIR is already deep.
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'n-'));
{const sock=join(base,'cf-XXXXXX','r-XXXXXX','b.sock'),n=Buffer.byteLength(sock);
  assert.ok(n<=107,'TMPDIR too deep: '+n+' bytes (limit 107)');}
test.after(()=>rmSync(base,{recursive:true,force:true}));
test('OP_KINDS is derived from the registry: the same kinds, no second list',()=>{
  assert.deepEqual([...OP_KINDS],REGISTRY.map(([k])=>k));assert.ok(Object.isFrozen(OP_KINDS));
  assert.ok(!/'discord\.post'|'file\.write'/.test(readFileSync(join(ROOT,'src/actuator-types.mjs'),'utf8')),'actuator-types.mjs names no kind itself');
});
test('the common layer loads actuator-config/<kind>.json for any kind; inline config wins; anything unsafe or unreadable gives null (refused)',()=>{
  const d=mkdtempSync(join(base,'cfg-'));chmodSync(d,0o700);mkdirSync(join(d,'actuator-config'),{mode:0o700});const f=(k)=>join(d,'actuator-config',k+'.json');
  writeFileSync(f('toy.note'),JSON.stringify({dir:'/x'}),{mode:0o600});
  assert.deepEqual(actuatorConfig('toy.note',{},d),{dir:'/x'},'{} in actuators does not hide the file');
  assert.deepEqual(actuatorConfig('toy.note',null,d),{dir:'/x'});
  assert.deepEqual(actuatorConfig('toy.note',{dir:'/inline'},d),{dir:'/inline'},'a non-empty inline config wins');
  assert.deepEqual(actuatorConfig('none.here',{},d),{},'no file: unchanged');
  writeFileSync(f('bad.json'),'{not json',{mode:0o600});assert.equal(actuatorConfig('bad.json',{},d),null);
  writeFileSync(f('arr.list'),'[1]',{mode:0o600});assert.equal(actuatorConfig('arr.list',{},d),null);
  writeFileSync(f('wide.open'),'{"a":1}',{mode:0o666});chmodSync(f('wide.open'),0o666);assert.equal(actuatorConfig('wide.open',{},d),null,'group/other-writable: refused');
  symlinkSync(f('toy.note'),f('sym.link'));assert.equal(actuatorConfig('sym.link',{},d),null,'symlink: refused');
  assert.equal(actuatorConfig('../escape',{},d),null);assert.equal(actuatorConfig('Bad.Kind',{},d),null);
});
test('a toy op added as ONLY its module + 1 registry line passes the whole conformance suite, the real-Broker case included',()=>{
  const T=join(base,'tree');for(const x of ['src','tools','test','config'])cpSync(join(ROOT,x),join(T,x),{recursive:true});
  cpSync(join(ROOT,'test/new-op/toy-note.mjs'),join(T,'src/actuators/toy-note.mjs'));
  cpSync(join(ROOT,'test/new-op/toy.note.fixture.mjs'),join(T,'test/actuator-fixtures/toy.note.mjs'));
  const idx=join(T,'src/actuators/index.mjs');const before=readFileSync(idx,'utf8');
  // The line goes FIRST in the registry: conformance.test.mjs registers each kind's tests after a top-level await, and its root
  // test.after (which removes its base directory) fires once the name-filtered tests registered so far are done, so a filter on a
  // later kind finds the base gone (ENOENT; the same for '[payment.refund]' or '[file.write]' on the unchanged repository).
  const after=before.replace('export const REGISTRY=Object.freeze(([\n',"export const REGISTRY=Object.freeze(([\n  ['toy.note',()=>import('./toy-note.mjs')],\n");writeFileSync(idx,after);
  const a=before.split('\n'),b=after.split('\n');assert.equal(b.length,a.length+1,'exactly one registry line added');
  assert.equal(readFileSync(join(T,'src/actuator-types.mjs'),'utf8'),readFileSync(join(ROOT,'src/actuator-types.mjs'),'utf8'),'no OP_KINDS line');
  const env=Object.fromEntries(Object.entries({...process.env,TMPDIR:base}).filter(([k])=>k!=='NODE_TEST_CONTEXT'&&k!=='DISCORD_TEST_WEBHOOK_URL'));
  const r=spawnSync(process.execPath,['--test','--test-reporter=tap','--test-name-pattern=\\[toy\\.note\\]',join(T,'test/conformance/conformance.test.mjs')],{cwd:T,encoding:'utf8',timeout:300000,env});
  const n=(k)=>Number((r.stdout.match(new RegExp(`^# ${k} (\\d+)`,'m'))??[])[1]);
  assert.equal(r.status,0,r.stdout.split('\n').filter((l)=>/^not ok|Error|expected|actual/.test(l)).slice(0,20).join('\n'));
  assert.deepEqual({fail:n('fail'),skipped:n('skipped'),cancelled:n('cancelled')},{fail:0,skipped:0,cancelled:0});
  assert.ok(n('pass')>=15,'pass '+n('pass'));
  assert.match(r.stdout,/^ok \d+ - \[toy\.note\] Broker: real SIGKILL/m,'the real-Broker case ran and passed');
});
