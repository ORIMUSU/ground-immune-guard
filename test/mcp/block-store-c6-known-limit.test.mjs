// PINS of the KNOWN LIMIT C6. These tests fix what the code does TODAY, they do NOT say it is right:
// a block record cut exactly at a line boundary is a valid shorter chain, so start-up cannot see that lines are missing. The fix is a later change (an anchor outside the file
// does not help against the same uid). If a later change makes one of these fail, that is a behaviour change to decide on, not a regression to hide.
import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync} from 'node:fs';
import {openBlockStoreCore,STORE_CODES as S,RUNTIME_CODES as R} from '../../src/mcp/block-store-core.mjs';
import {withFx,build,START,BLOCK,OUTCOME,hx,T0,mkClock,REAL} from './helpers/store-fx.mjs';

const open=(fx)=>openBlockStoreCore({path:fx.path,dir:fx.dir,exists:existsSync(fx.path)},{ownerUid:REAL,now:mkClock().now});
const must=(r)=>{assert.equal(r.ok,true,JSON.stringify(r));return r.store;};
const refuses=(r,code)=>{assert.deepEqual([r.ok,r.rc,r.code,r.stderr],[false,2,code,code+'\n']);};
const key=(n)=>hx('k'+n),nh=(n)=>hx('n'+n);
const cutLines=(b,keep)=>b.lines.slice(0,keep).join('');   // the first `keep` whole lines: a cut exactly at a line boundary

for(const cause of ['OUTCOME_UNKNOWN','OUTCOME_NOT_OBSERVED']){
  test('C6 known limit (a) '+cause+': a block line cut off exactly at a line boundary is not detected at restart: the store opens, the block is GONE, the shell would let the call through again',async()=>{await withFx(async(fx)=>{
    const b=build([START(T0),BLOCK(1,'OUTCOME_UNKNOWN',T0+1000),BLOCK(2,cause,T0+2000)]);          // line 3 is the block under test
    fx.write(b.text);
    let s=must(open(fx));assert.equal(s.isBlocked(key(2))?.cause,cause,'control: intact, the block is there');s.close();
    fx.write(cutLines(b,2));                                                                        // line 3 (the block) removed at the line boundary
    s=must(open(fx));                                                                               // PINNED: no TORN_TAIL, no CHAIN_BAD, no refusal of any kind
    assert.equal(s.isBlocked(key(2)),null,'PINNED C6: the block disappeared and nothing noticed');
    assert.equal(s.isBlocked(key(1))?.cause,'OUTCOME_UNKNOWN','the block on the earlier, still present line is intact');
    assert.equal(s.events(),3,'2 surviving lines + this start line: the store looks like an ordinary store with fewer events');s.close();
  });});
}
test('C6 known limit (a), contrast: a cut ONE BYTE INSIDE the last line (or its LF only) IS detected, so the limit is exactly the line boundary',async()=>{await withFx(async(fx)=>{
  const b=build([START(T0),BLOCK(1,'OUTCOME_UNKNOWN',T0+1000),BLOCK(2,'OUTCOME_UNKNOWN',T0+2000)]);
  fx.write(b.text.slice(0,-1));refuses(open(fx),S.TORN_TAIL);
  fx.write(b.text.slice(0,-b.lines[2].length+1));refuses(open(fx),S.TORN_TAIL);                       // only the first byte of the last line left
  fx.write(cutLines(b,2));assert.equal(open(fx).ok,true,'at the boundary: accepted');
});});
test('C6 known limit (a), live: a block written by a running shell, then the file cut back to the line before it, then a restart: the block is gone',async()=>{await withFx(async(fx)=>{
  let s=must(open(fx));const before=fx.read().length;
  assert.equal(s.recordBlock({key:key(7),cause:'OUTCOME_UNKNOWN',nh:nh(7),tool:'git_push'}).ok,true);s.close();
  assert.equal(must(open(fx)).isBlocked(key(7))?.nh,nh(7),'control: after a normal restart the block is there');
  const text=fx.read();const cut=text.slice(0,before);                                           // the file as it was before the block line, and before the second start line
  assert.ok(cut.endsWith('\n'));fx.write(cut);
  s=must(open(fx));assert.equal(s.isBlocked(key(7)),null,'PINNED C6');assert.deepEqual(s.blocks(),[]);s.close();
});});

test('C6 known limit (b): the unknown outcome line is cut off at a line boundary; after the restart an `executed` outcome for the same call IS written (it would be OUTCOME_CONFLICT on the intact store)',async()=>{await withFx(async(fx)=>{
  const b=build([START(T0),BLOCK(1,'OUTCOME_UNKNOWN',T0+1000),OUTCOME(1,'unknown',T0+2000)]);
  fx.write(b.text);
  let s=must(open(fx));assert.equal(s.outcomeOf(nh(1)),'unknown','control: intact');
  const c=s.recordOutcome({nh:nh(1),status:'executed',code:'EXECUTED',attempt_ref:'late'});
  assert.deepEqual([c.ok,c.code],[false,R.OUTCOME_CONFLICT],'control: on the intact store the write-once rule refuses executed');s.close();
  fx.write(cutLines(b,2));                                                                        // the unknown outcome line removed at the line boundary
  s=must(open(fx));assert.equal(s.outcomeOf(nh(1)),null,'PINNED C6: the unknown outcome is forgotten');
  assert.equal(s.isBlocked(key(1))?.cause,'OUTCOME_UNKNOWN','the unknown BLOCK line is still there (only the outcome line was cut)');
  const w=s.recordOutcome({nh:nh(1),status:'executed',code:'EXECUTED',attempt_ref:'late'});
  assert.equal(w.ok,true,'PINNED C6: executed is accepted over a torn unknown');assert.equal(s.outcomeOf(nh(1)),'executed');
  assert.equal(s.isBlocked(key(1))?.cause,'OUTCOME_UNKNOWN','an executed outcome does not lift an OUTCOME_UNKNOWN block (only a clear does), so the block stays');
  s.close();
  const s2=must(open(fx));assert.equal(s2.outcomeOf(nh(1)),'executed','and the rewritten history replays cleanly: nothing shows that an unknown was ever there');s2.close();
});});
test('C6 known limit (b), both lines of the call cut off (block and unknown outcome): after the restart nothing is known about the call and a fresh block for it is accepted (an unknown outcome still needs its block)',async()=>{await withFx(async(fx)=>{
  const b=build([START(T0),BLOCK(1,'OUTCOME_UNKNOWN',T0+1000),OUTCOME(1,'unknown',T0+2000)]);
  fx.write(cutLines(b,1));const s=must(open(fx));
  assert.equal(s.isBlocked(key(1)),null);assert.equal(s.outcomeOf(nh(1)),null);
  assert.equal(s.recordOutcome({nh:nh(1),status:'unknown',code:'UNKNOWN_DELIVERY',attempt_ref:'x'}).code,R.OUTCOME_NO_BLOCK,'an unknown still needs its block (that rule works)');
  assert.equal(s.recordBlock({key:key(1),cause:'OUTCOME_NOT_OBSERVED',nh:nh(1),tool:'git_push'}).ok,true);s.close();
});});
