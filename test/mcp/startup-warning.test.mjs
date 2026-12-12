// the start-up warning. When the events left for normal events fall below 20 % of (cap - reserve), ONE line with counts only goes to stderr.
import test from 'node:test';
import assert from 'node:assert/strict';
import {writeFileSync,readFileSync,existsSync} from 'node:fs';
import {startupUsageWarning,openBlockStore} from '../../src/mcp/block-store.mjs';
import {openBlockStoreCore} from '../../src/mcp/block-store-core.mjs';
import {run as runCfg} from './helpers/config-fx.mjs';
import {build,START,OUTCOME,hx,T0} from './helpers/store-fx.mjs';
const capture=(f)=>{const real=process.stderr.write;let s='';process.stderr.write=(c)=>{s+=String(c);return true;};try{const r=f();return {r,err:s};}finally{process.stderr.write=real;}};
/** a record of exactly n events: one start line and n-1 executed outcomes */
const fill=(n)=>build([START(),...Array.from({length:n-1},(_,i)=>OUTCOME(100000+i,'executed',T0+1000))]).text;

test('U3c warning: the line is built from counts only and appears only when remaining < 20 % of usable',()=>{
  const u=(events,usable=100)=>({events,cap:usable+4,reserve:4,usable});
  assert.equal(startupUsageWarning(u(80)),null,'remaining 20 = exactly 20 %: not below');
  assert.equal(startupUsageWarning(u(79)),null,'remaining 21');
  assert.equal(startupUsageWarning(u(81)),'STARTUP_STORE_EVENTS_LOW events=81 usable=100 remaining=19\n','remaining 19: below');
  assert.equal(startupUsageWarning(u(100)),'STARTUP_STORE_EVENTS_LOW events=100 usable=100 remaining=0\n');
  assert.equal(startupUsageWarning(u(104)),'STARTUP_STORE_EVENTS_LOW events=104 usable=100 remaining=-4\n','inside the reserve: still one line');
  assert.equal(startupUsageWarning(u(0)),null);
  assert.equal(startupUsageWarning({events:13057,cap:16384,reserve:64,usable:16320}),'STARTUP_STORE_EVENTS_LOW events=13057 usable=16320 remaining=3263\n','real numbers: 20 % of 16320 is 3264');
  assert.equal(startupUsageWarning({events:13056,cap:16384,reserve:64,usable:16320}),null,'remaining 3264 = exactly 20 %');
  for(const n of [81,100,104])assert.match(startupUsageWarning(u(n)),/^STARTUP_STORE_EVENTS_LOW events=\d+ usable=\d+ remaining=-?\d+\n$/,'counts only');
});
test('U3c warning: the production entry prints the line once, to stderr, at start-up (real caps); nothing when there is room; a refusal prints no warning',async()=>{await runCfg(async(cfx)=>{
  const cfg=cfx.load();const p=cfg.block_store.path;
  // fresh store: 1 event, plenty of room
  let x=capture(()=>openBlockStore(cfg));assert.equal(x.r.ok,true,JSON.stringify(x.r));assert.equal(x.err,'');x.r.store.close();
  // 13055 stored events + this start = 13056: remaining 3264 = exactly 20 % -> no line
  writeFileSync(p,fill(13055),{mode:0o600});const c1={...cfg,block_store:{...cfg.block_store,exists:true}};
  x=capture(()=>openBlockStore(c1));assert.equal(x.r.ok,true,JSON.stringify(x.r));assert.equal(x.r.store.events(),13056);assert.equal(x.err,'','exactly 20 %');x.r.store.close();
  // 13056 stored + start = 13057: remaining 3263 -> one line
  writeFileSync(p,fill(13056),{mode:0o600});
  x=capture(()=>openBlockStore(c1));assert.equal(x.r.ok,true,JSON.stringify(x.r));assert.equal(x.err,'STARTUP_STORE_EVENTS_LOW events=13057 usable=16320 remaining=3263\n');
  assert.ok(!x.err.includes('/'),'no path');x.r.store.close();
  // a refused start (torn tail) prints no warning
  const keep=readFileSync(p,'utf8');writeFileSync(p,keep.slice(0,-3));
  x=capture(()=>openBlockStore(c1));assert.equal(x.r.ok,false);assert.equal(x.r.code,'STARTUP_STORE_TORN_TAIL');assert.equal(x.err,'','the entry itself prints nothing on refusal (the launcher prints the code)');
  assert.equal(existsSync(cfg.lock_path),false);
  void openBlockStoreCore;
});});
