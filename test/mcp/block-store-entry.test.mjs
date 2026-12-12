// Production entry (src/mcp/block-store.mjs): the single-instance lock first, then the block store, from the config loader. No options.
import test from 'node:test';
import assert from 'node:assert/strict';
import {writeFileSync,readFileSync,chmodSync,existsSync} from 'node:fs';
import {openBlockStore} from '../../src/mcp/block-store.mjs';
import {run as runCfg} from './helpers/config-fx.mjs';
test('production entry: lock first, then the store; a second start is refused (rc 2); a refused store releases the lock; close() removes the lock; no options',async()=>{await runCfg(async(cfx)=>{
  assert.equal(openBlockStore.length,1,'only the config; no env, no seams');
  const cfg=cfx.load();   // the config loader gives {block_store:{path,dir,exists}, lock_path}
  const r=openBlockStore(cfg);assert.equal(r.ok,true,JSON.stringify(r));assert.equal(existsSync(cfg.lock_path),true);assert.equal(existsSync(cfg.block_store.path),true);
  const r2=openBlockStore(cfg);assert.deepEqual([r2.ok,r2.rc,r2.code,r2.stderr],[false,2,'STARTUP_LOCK_HELD','STARTUP_LOCK_HELD\n']);
  assert.equal(r.store.recordBlock({key:'a'.repeat(64),cause:'OUTCOME_UNKNOWN',nh:'b'.repeat(64),tool:'git_push'}).ok,true);
  r.store.close();assert.equal(existsSync(cfg.lock_path),false,'close removes our lock');
  // a torn store: refused, and the lock taken for it is released again
  const keep=readFileSync(cfg.block_store.path,'utf8');writeFileSync(cfg.block_store.path,keep.slice(0,-3));chmodSync(cfg.block_store.path,0o600);
  const cfg2={...cfg,block_store:{...cfg.block_store,exists:true}};
  const r3=openBlockStore(cfg2);assert.deepEqual([r3.ok,r3.rc,r3.code],[false,2,'STARTUP_STORE_TORN_TAIL']);assert.equal(existsSync(cfg.lock_path),false,'the lock was released after the refusal');
  assert.deepEqual(openBlockStore({}).code,'STARTUP_STORE_INTERNAL');assert.deepEqual(openBlockStore(null).code,'STARTUP_STORE_INTERNAL');
});});
