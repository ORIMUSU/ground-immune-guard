// SINK_FAILED is checked first in the outcome map (also with APPROVAL_SCREEN_RECORD_REQUIRED) and is kept as the audit code
// when it is not reasons[0]; "not recorded" only for APPROVAL_SCREEN_RECORD_REQUIRED without SINK_FAILED; openNonceStoreCore closes its fd on every start-up refusal.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,writeFileSync,chmodSync,linkSync,readdirSync,openSync,closeSync,fstatSync,readSync,fsyncSync} from 'node:fs';
import {join} from 'node:path';
import {mapApproveResult,recordApproveOutcome} from '../../src/mcp/outcome-map.mjs';
import {openNonceStoreCore,NONCE_CAP,NONCE_MAX_BYTES,NONCE_STORE_CODES as NS} from '../../src/mcp/nonce-store-core.mjs';
import {openBlockStoreCore} from '../../src/mcp/block-store-core.mjs';
import {build,START,hx} from './helpers/store-fx.mjs';
import {REAL,T0,mkClock,nonceText,nh,withClearFx} from './helpers/clear-fx.mjs';
const SCREEN='APPROVAL_SCREEN_RECORD_REQUIRED';
// ---------- outcome map: SINK_FAILED first, audit code kept ----------
test('follow-up outcome map: SINK_FAILED with APPROVAL_SCREEN_RECORD_REQUIRED (either order, any position) is ALWAYS recorded as unknown with code SINK_FAILED',()=>{
  for(const reasons of [[SCREEN,'SINK_FAILED'],['SINK_FAILED',SCREEN],[SCREEN,'REISSUE_REQUIRED','SINK_FAILED'],[SCREEN,SCREEN,'SINK_FAILED']])
    for(const decision of ['DENY','EXECUTED','SESSION_CLOSED'])
      assert.deepEqual(mapApproveResult({decision,reasons,attempt_ref:'a1'}),{record:true,status:'unknown',code:'SINK_FAILED',attempt_ref:'a1'},decision+' '+reasons.join(','));
  assert.deepEqual(mapApproveResult({reasons:[SCREEN,'SINK_FAILED']}),{record:true,status:'unknown',code:'SINK_FAILED',attempt_ref:'none'},'no decision field: still unknown / SINK_FAILED');
});
test('follow-up outcome map: SINK_FAILED at reasons[1] or later is the recorded audit code (never hidden behind reasons[0])',()=>{
  const NO='NON_OVERRIDABLE';
  for(const reasons of [['EXPIRED','SINK_FAILED'],['REISSUE_REQUIRED','EXPIRED','SINK_FAILED'],[NO,'HIJACK.REPLAY','SINK_FAILED'],['BAD_SIGNATURE','REISSUE_REQUIRED','REISSUE_REQUIRED','SINK_FAILED'],['WHATEVER','SINK_FAILED','EXPIRED']]){
    const x=mapApproveResult({decision:'DENY',reasons,non_overridable:true},{nonOverridable:NO});
    assert.deepEqual(x,{record:true,status:'unknown',code:'SINK_FAILED',attempt_ref:'none'},reasons.join(','));}
  assert.equal(mapApproveResult({decision:'DENY',reasons:['EXPIRED','REISSUE_REQUIRED']}).code,'EXPIRED','without SINK_FAILED the code is still reasons[0]');
  assert.equal(mapApproveResult({decision:'EXECUTED'}).code,'EXECUTED','without reasons the code is the decision');
});
test('follow-up outcome map: "not recorded" ONLY for APPROVAL_SCREEN_RECORD_REQUIRED without SINK_FAILED',()=>{
  assert.deepEqual(mapApproveResult({decision:'DENY',reasons:[SCREEN]}),{record:false});
  assert.deepEqual(mapApproveResult({decision:'DENY',reasons:[SCREEN,'REISSUE_REQUIRED']}),{record:false});
  assert.deepEqual(mapApproveResult({decision:'DENY',reasons:['EXPIRED',SCREEN]}),{record:true,status:'unknown',code:'EXPIRED',attempt_ref:'none'},'SCREEN not first: recorded (unknown)');
  assert.deepEqual(mapApproveResult({reasons:[SCREEN]}),{record:true,status:'unknown',code:SCREEN,attempt_ref:'none'},'a malformed return is recorded, never skipped');
});
test('follow-up record: APPROVAL_SCREEN_RECORD_REQUIRED + SINK_FAILED writes the OUTCOME_UNKNOWN block and an outcome whose code is SINK_FAILED; write-once holds',async()=>{await withClearFx(async(fx)=>{
  fx.writeBlocks(build([START(T0)]).text);const c=mkClock();
  const bs=openBlockStoreCore(fx.cfg().block_store,{ownerUid:REAL,now:c.now}).store;
  const a={key:hx('kA'),nh:hx('nA'),tool:'git_push'},b={key:hx('kB'),nh:hx('nB'),tool:'git_push'};
  assert.deepEqual(recordApproveOutcome(bs,a,{decision:'DENY',reasons:[SCREEN,'SINK_FAILED']}),{ok:true,status:'unknown'});
  assert.deepEqual(recordApproveOutcome(bs,b,{decision:'DENY',reasons:['EXPIRED','REISSUE_REQUIRED','SINK_FAILED']}),{ok:true,status:'unknown'});
  for(const it of [a,b]){assert.equal(bs.isBlocked(it.key).cause,'OUTCOME_UNKNOWN');assert.equal(bs.outcomeOf(it.nh),'unknown');}
  const lines=readFileSync(fx.blockPath,'utf8').split('\n').filter(Boolean).map((l)=>JSON.parse(l)).filter((l)=>l.type==='outcome');
  assert.deepEqual(lines.map((l)=>[l.nh,l.status,l.code]),[[a.nh,'unknown','SINK_FAILED'],[b.nh,'unknown','SINK_FAILED']]);
  assert.equal(recordApproveOutcome(bs,a,{decision:'EXECUTED'}).ok,false,'write-once');assert.equal(recordApproveOutcome(bs,a,{decision:'DENY',reasons:[SCREEN]}).recorded,false);
  assert.equal(bs.outcomeOf(a.nh),'unknown');bs.close();
});});
// ---------- openNonceStoreCore: fd closed on every start-up refusal ----------
const fdCount=()=>readdirSync('/proc/self/fd').length;
/** an fs override that tracks every fd opened through it; o: per-call overrides */
function trackFs(o={}){
  const open=new Set();
  const fs={openSync:(...a)=>{const fd=openSync(...a);open.add(fd);return fd;},closeSync:(fd)=>{closeSync(fd);open.delete(fd);},
    fstatSync:o.fstatSync??fstatSync,readSync:o.readSync??readSync,fsyncSync:o.fsyncSync??fsyncSync};
  return {fs,open};
}
const line=(n)=>nonceText(Array.from({length:n},(_,i)=>({nonce_h:nh(i),at:new Date(T0).toISOString()})));
test('follow-up nonce store: every start-up refusal after the fd was opened closes it (no descriptor leak)',async()=>{
  const good=line(2);const L=good.split('\n');
  const cases=[
    ['bad mode 0644',NS.BAD_MODE,(fx)=>{fx.writeNonces(good);chmodSync(fx.noncePath,0o644);}],
    ['hard link',NS.HARDLINK,(fx)=>{fx.writeNonces(good);linkSync(fx.noncePath,join(fx.nstate,'other'));}],
    ['not owner',NS.NOT_OWNER,(fx)=>{fx.writeNonces(good);},{ownerUid:(p)=>p.endsWith('nonces.jsonl')?REAL+1:REAL}],
    ['too large',NS.TOO_LARGE,(fx)=>{fx.writeNonces('a'.repeat(NONCE_MAX_BYTES+1));}],
    ['torn tail',NS.TORN_TAIL,(fx)=>{fx.writeNonces(good.slice(0,-1));}],
    ['bad line',NS.LINE_BAD,(fx)=>{fx.writeNonces('garbage\n');}],
    ['broken chain',NS.CHAIN_BAD,(fx)=>{const o=JSON.parse(L[1]);o.h='0'.repeat(64);fx.writeNonces(L[0]+'\n'+JSON.stringify(o)+'\n');}],
    ['duplicate',NS.DUP,(fx)=>{fx.writeNonces(nonceText([{nonce_h:nh(1),at:new Date(T0).toISOString()},{nonce_h:nh(1),at:new Date(T0).toISOString()}]));}],
    ['more than the cap',NS.TOO_MANY,(fx)=>{fx.writeNonces(line(NONCE_CAP+1));}],
    ['short read',NS.UNREADABLE,(fx)=>{fx.writeNonces(good);},{fs:{readSync:()=>0}}],
    ['fstat says another file',NS.CHANGED,(fx)=>{fx.writeNonces(good);},{fs:{fstatSync:(fd)=>{const s=fstatSync(fd);return Object.assign(Object.create(Object.getPrototypeOf(s)),s,{ino:s.ino+1});}}}],
    ['created but the directory fsync fails',NS.CREATE_FAILED,()=>{},{exists:false,fs:{fsyncSync:()=>{throw Object.assign(new Error('EIO'),{code:'EIO'});}}}],
    ['fstat throws (internal)',NS.INTERNAL,(fx)=>{fx.writeNonces(good);},{fs:{fstatSync:()=>{throw new Error('boom');}}}],
  ];
  for(const [n,code,prep,o={}] of cases){await withClearFx(async(fx)=>{
    prep(fx);const before=fdCount();const t=trackFs(o.fs);
    const r=openNonceStoreCore({...fx.cfg().nonce_store,exists:o.exists??true},{ownerUid:o.ownerUid??REAL,now:mkClock().now,fs:t.fs});
    assert.deepEqual([r.ok,r.rc,r.code],[false,2,code],n);
    assert.equal(t.open.size,0,n+': every fd opened by the store is closed');assert.equal(fdCount(),before,n+': /proc/self/fd count unchanged');});}
});
test('follow-up nonce store: an accepted store keeps its fd until close(), then closes it',async()=>{await withClearFx(async(fx)=>{
  fx.writeNonces(line(2));const before=fdCount();const t=trackFs();
  const r=openNonceStoreCore({...fx.cfg().nonce_store,exists:true},{ownerUid:REAL,now:mkClock().now,fs:t.fs});assert.equal(r.ok,true);
  assert.equal(t.open.size,1);assert.equal(r.store.record(nh(9)).ok,true);r.store.close();assert.equal(t.open.size,0);assert.equal(fdCount(),before);
});});
