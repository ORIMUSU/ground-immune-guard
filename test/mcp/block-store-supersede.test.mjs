// a NOT_OBSERVED block may be superseded by UNKNOWN only (same key, same nh). Any loosening is refused.
import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync} from 'node:fs';
import {openBlockStoreCore,STORE_CODES as S,RUNTIME_CODES as R} from '../../src/mcp/block-store-core.mjs';
import {withFx,build,START,BLOCK,hx,mkClock,REAL} from './helpers/store-fx.mjs';
const open=(fx,o={})=>{const clock=o.clock??mkClock();return openBlockStoreCore({path:fx.path,dir:fx.dir,exists:o.exists??existsSync(fx.path)},{ownerUid:REAL,now:clock.now,fs:{fsyncSync:()=>{}},...o.env});};
const must=(r)=>{assert.equal(r.ok,true,JSON.stringify(r));return r.store;};
const B=(s,k,cause,nh=k)=>s.recordBlock({key:hx('k'+k),cause,nh:hx('n'+nh),tool:'git_push'});
const NO='OUTCOME_NOT_OBSERVED',UN='OUTCOME_UNKNOWN';

test('U3b supersede: NOT_OBSERVED -> UNKNOWN (same key, same nh) is the only allowed replacement; the stricter block then needs its new block_sha256 to be cleared',async()=>{await withFx(async(fx)=>{
  const s=must(open(fx));const a=B(s,1,NO);assert.equal(a.ok,true);const b=B(s,1,UN);assert.equal(b.ok,true);assert.notEqual(a.block_sha256,b.block_sha256);
  assert.equal(s.isBlocked(hx('k1')).cause,UN);assert.equal(s.blocks().length,1,'replaced, not added');
  assert.equal(s.recordClear({key:hx('k1'),block_sha256:a.block_sha256,nonce_h:hx('c')}).code,R.TARGET_MISMATCH,'the old (NOT_OBSERVED) sha no longer clears it');
  assert.equal(s.recordClear({key:hx('k1'),block_sha256:b.block_sha256,nonce_h:hx('c')}).ok,true);s.close();
});});
test('U3b supersede: every loosening or no-op replacement is refused, nothing is written, the store is not latched',async()=>{await withFx(async(fx)=>{
  const s=must(open(fx));assert.equal(B(s,1,UN).ok,true);assert.equal(B(s,2,NO).ok,true);
  const size=fx.read().length;
  assert.equal(B(s,1,NO).code,R.DUP_BLOCK,'UNKNOWN -> NOT_OBSERVED (the loosening) is refused');
  assert.equal(B(s,1,UN).code,R.DUP_BLOCK,'UNKNOWN -> UNKNOWN again is refused');
  assert.equal(B(s,2,NO).code,R.DUP_BLOCK,'NOT_OBSERVED -> NOT_OBSERVED again is refused');
  assert.equal(B(s,2,UN,9).code,R.DUP_BLOCK,'NOT_OBSERVED -> UNKNOWN with another nh is refused');
  assert.equal(fx.read().length,size,'nothing written');assert.equal(s.latched(),null);
  assert.equal(s.isBlocked(hx('k1')).cause,UN,'still UNKNOWN');assert.equal(s.isBlocked(hx('k2')).cause,NO,'still NOT_OBSERVED');
  s.close();const s2=must(open(fx));assert.equal(B(s2,1,NO).code,R.DUP_BLOCK,'the loosening is refused after a restart too');assert.equal(s2.isBlocked(hx('k1')).cause,UN);
  assert.equal(B(s2,2,UN).ok,true,'the allowed direction still works after a restart');s2.close();
});});
test('U3b supersede: a stored record that loosens a block (UNKNOWN then NOT_OBSERVED for the same key) is refused at start-up',async()=>{await withFx(async(fx)=>{
  fx.write(build([START(),BLOCK(1,UN),BLOCK(1,NO)]).text);const r=open(fx);assert.deepEqual([r.ok,r.rc,r.code],[false,2,S.STATE_BAD]);
  fx.write(build([START(),BLOCK(1,NO),BLOCK(1,UN)]).text);must(open(fx)).close();                              // the allowed direction opens
  fx.write(build([START(),BLOCK(1,UN),BLOCK(1,UN)]).text);const r2=open(fx);assert.deepEqual([r2.ok,r2.rc,r2.code],[false,2,S.STATE_BAD]);
  fx.write(build([START(),BLOCK(1,NO),BLOCK(1,NO)]).text);const r3=open(fx);assert.deepEqual([r3.ok,r3.rc,r3.code],[false,2,S.STATE_BAD]);
});});
