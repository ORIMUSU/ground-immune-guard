// Built-in tamper check (with Reflect.apply replaced before the Guard loaded, a host function counted as delegated, 30/30 for
// http_send, send_internal and fileActuator, flag absent or false; and 13 replaced built-ins went undetected). The Guard now (1) brands with
// private class fields, which no built-in answers for, and (2) records the built-ins below at load, checks they are native through a fresh
// realm's toString, and refuses to start (DELEGATION_BRAND_TAMPERED) when one is not native at load or was replaced later.
// Out of scope (decision 18): code that runs before the Guard in the same process is inside the trust boundary.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {join,dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {INTRINSIC_LABELS,tamperedIntrinsics} from '../src/intrinsics.mjs';
const CHILD=join(dirname(fileURLToPath(import.meta.url)),'intrinsics-child.mjs');
const run=(mode,label='-')=>{const r=spawnSync(process.execPath,[CHILD,mode,label],{encoding:'utf8',timeout:30000,env:{...process.env,DISCORD_TEST_WEBHOOK_URL:undefined}});
  assert.equal(r.status,0,r.stderr);return JSON.parse(r.stdout.trim().split('\n').pop());};
const GV14=['WeakMap.prototype.has','WeakMap.prototype.delete','WeakSet.prototype.has','WeakSet.prototype.add','Function.prototype.call','Function.prototype.apply','Function.prototype.bind',
  'Reflect.apply','Reflect.get','Object.freeze','Object.isFrozen','Object.getOwnPropertyDescriptor','Map.prototype.get'];
test('the recorded list covers the 13 built-ins replaced in the attack, plus WeakMap get/set and Function.prototype.toString; intact here',()=>{
  for(const l of [...GV14,'WeakMap.prototype.get','WeakMap.prototype.set','Function.prototype.toString'])assert.ok(INTRINSIC_LABELS.includes(l),l);
  assert.deepEqual(tamperedIntrinsics(),[]);
});
test('S4-G control: nothing replaced -> the Guard gets past the check (fails later at the missing Broker, not DELEGATION_BRAND_TAMPERED)',()=>{
  const r=run('none');assert.notEqual(r.code,'DELEGATION_BRAND_TAMPERED');assert.notEqual(r.code,'STARTED');assert.equal(r.calls,0);
});
test('attack: Reflect.apply replaced BEFORE the Guard loads (answers "delegated" for host functions, toString lies) -> start refused, no call, not delegated',()=>{
  const r=run('forge');assert.deepEqual(r,{code:'DELEGATION_BRAND_TAMPERED',calls:0,delegated:false});
});
for(const label of INTRINSIC_LABELS)for(const mode of ['before','after'])
  test(`S4-G ${label} replaced ${mode} the Guard loads -> createGuard refuses (DELEGATION_BRAND_TAMPERED)`,()=>{
    const r=run(mode,label);assert.equal(r.code,'DELEGATION_BRAND_TAMPERED',JSON.stringify(r));assert.equal(r.calls,0);assert.equal(r.delegated,false);
  });
