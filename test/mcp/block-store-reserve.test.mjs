// U-4 reserve. The last 64 events / 64 KiB are for clear records only; past the exact cap everything is refused.
import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync} from 'node:fs';
import {openBlockStoreCore,STORE_CODES as S,RUNTIME_CODES as R,EVENT_CAP,MAX_BYTES,RESERVE_EVENTS,RESERVE_BYTES} from '../../src/mcp/block-store-core.mjs';
import {withFx,build,START,BLOCK,OUTCOME,CLEAR,hx,iso,T0,mkClock,REAL} from './helpers/store-fx.mjs';
const open=(fx,o={})=>{const clock=o.clock??mkClock();return openBlockStoreCore({path:fx.path,dir:fx.dir,exists:o.exists??existsSync(fx.path)},{ownerUid:REAL,now:clock.now,fs:{fsyncSync:()=>{}},...o.env});};
const must=(r)=>{assert.equal(r.ok,true,JSON.stringify(r));return r.store;};
const refuses=(r,code)=>{assert.deepEqual([r.ok,r.rc,r.code,r.stderr],[false,2,code,code+'\n']);};
const blk=(s,n)=>s.recordBlock({key:hx('k'+n),cause:'OUTCOME_UNKNOWN',nh:hx('n'+n),tool:'git_push'});
const out=(s,n)=>s.recordOutcome({nh:hx('o'+n),status:'executed',code:'EXECUTED',attempt_ref:'a',});
const clr=(s,n,sha)=>s.recordClear({key:hx('k'+n),block_sha256:sha,nonce_h:hx('c'+n)});
const len=(l)=>Buffer.byteLength(l);

test('U3b U-4 constants: 64 events and 64 KiB reserved under 16384 events / 16 MiB',()=>{
  assert.equal(RESERVE_EVENTS,64);assert.equal(RESERVE_BYTES,64*1024);assert.equal(EVENT_CAP,16384);assert.equal(MAX_BYTES,16*1024*1024);
});
test('U3b U-4 events (small caps seam 20/4): a normal event is ok just below the reserve, refused inside it; a clear is ok inside it up to the exact cap; after the cap everything is refused',async()=>{await withFx(async(fx)=>{
  const caps={events:20,reserveEvents:4};const s=must(open(fx,{env:{caps}}));
  const shas=[];for(let i=1;i<=4;i++){const r=blk(s,i);assert.equal(r.ok,true);shas[i]=r.block_sha256;}          // events 2..5
  for(let i=1;i<=10;i++)assert.equal(out(s,i).ok,true,'outcome '+i);assert.equal(s.events(),15);assert.equal(s.full(),false,'15 events: a normal event still fits');
  assert.equal(out(s,11).ok,true,'event 16 = cap minus reserve: the last normal event, just below the boundary');assert.equal(s.events(),16);assert.equal(s.full(),true);
  const size=fx.read().length;
  assert.equal(out(s,12).code,R.EVENT_CAP,'a normal outcome inside the reserve is refused');
  assert.equal(blk(s,5).code,R.EVENT_CAP,'a normal block inside the reserve is refused');
  assert.equal(fx.read().length,size,'nothing written by a refusal');assert.equal(s.latched(),null,'a full record is not an integrity failure');
  assert.equal(clr(s,1,shas[1]).ok,true,'a clear inside the reserve (event 17)');assert.equal(s.events(),17);
  assert.equal(out(s,13).code,R.EVENT_CAP,'still a normal event inside the reserve after a clear');
  assert.equal(clr(s,2,shas[2]).ok,true);assert.equal(clr(s,3,shas[3]).ok,true);
  assert.equal(clr(s,4,shas[4]).ok,true,'event 20 = exactly the cap: a clear is ok');assert.equal(s.events(),20);
  const full=fx.read();
  assert.equal(clr(s,4,shas[4]).code,R.EVENT_CAP,'anything after the cap is refused (a clear)');
  assert.equal(out(s,14).code,R.EVENT_CAP,'(a normal event)');assert.equal(blk(s,6).code,R.EVENT_CAP);
  assert.equal(fx.read(),full,'nothing written past the cap');assert.equal(s.latched(),null);s.close();
  refuses(open(fx,{env:{caps}}),S.EVENT_CAP);                                    // the restart cannot add its start line (a start is a normal event)
});});
test('U3b U-4 events with the REAL caps: 64 clears fill the reserve to exactly 16384, the 65th event is refused',async()=>{await withFx(async(fx)=>{
  const blocks=Array.from({length:64},(_,i)=>BLOCK(i+1,'OUTCOME_UNKNOWN'));
  const base=build([START(),...blocks]);const fillN=EVENT_CAP-RESERVE_EVENTS-1-base.lines.length;      // the start line of the open makes it cap-reserve
  const f=build([START(),...blocks,...Array.from({length:fillN},(_,i)=>OUTCOME(100000+i,'executed'))]);fx.write(f.text);
  const s=must(open(fx));assert.equal(s.events(),EVENT_CAP-RESERVE_EVENTS);assert.equal(s.full(),true);
  assert.equal(s.recordOutcome({nh:hx('zz'),status:'executed',code:'C',attempt_ref:'a'}).code,R.EVENT_CAP,'the 16321st event, normal: refused');
  for(let i=1;i<=64;i++)assert.equal(clr(s,i,f.blockSha[i]).ok,true,'clear '+i);assert.equal(s.events(),EVENT_CAP);assert.equal(s.latched(),null);
  assert.equal(s.recordOutcome({nh:hx('zz'),status:'executed',code:'C',attempt_ref:'a'}).code,R.EVENT_CAP);assert.equal(clr(s,1,f.blockSha[1]).code,R.EVENT_CAP,'the 16385th event: refused');s.close();
});});
test('U3b U-4 bytes (small caps seam): a normal line that ends exactly at cap minus reserve is ok, one byte more is refused; a clear is ok to the exact cap byte; after that everything is refused',async()=>{await withFx(async(fx)=>{
  const L=build([START(),BLOCK(1,'OUTCOME_UNKNOWN'),{...OUTCOME(1,'executed'),attempt_ref:'a'},CLEAR(1,'0'.repeat(64))]).lines.map(len);const [Ls,Lb,Lo,Lc]=L;
  const N=Ls+2*Lb+3*Lo,R2=2*Lc,B=N+R2;                                     // normal lines may reach N bytes in all; two clears fit exactly in the reserve
  const caps={bytes:B,reserveBytes:R2};const s=must(open(fx,{env:{caps}}));
  const sh=[];for(let i=1;i<=2;i++){const r=blk(s,i);assert.equal(r.ok,true);sh[i]=r.block_sha256;}
  for(let i=1;i<=3;i++)assert.equal(out(s,i).ok,true,'normal line '+i+' (the third ends at exactly cap-reserve)');assert.equal(fx.read().length,N);assert.equal(s.full(),true);
  assert.equal(out(s,4).code,R.SIZE_CAP,'one more normal line is refused');assert.equal(blk(s,3).code,R.SIZE_CAP);assert.equal(fx.read().length,N);assert.equal(s.latched(),null);
  assert.equal(clr(s,1,sh[1]).ok,true,'a clear inside the reserve bytes');assert.equal(out(s,5).code,R.SIZE_CAP,'a normal line is still refused');
  assert.equal(clr(s,2,sh[2]).ok,true,'a clear ending at exactly the cap byte');assert.equal(fx.read().length,B);
  assert.equal(clr(s,2,sh[2]).code,R.SIZE_CAP,'past the cap everything is refused');assert.equal(out(s,6).code,R.SIZE_CAP);assert.equal(fx.read().length,B);assert.equal(s.latched(),null);s.close();
  refuses(open(fx,{env:{caps}}),S.TOO_LARGE);                               // restart: the start line is a normal line
});});
test('U3b U-4 bytes: one byte below the boundary the third normal line is refused (the comparison is exact)',async()=>{await withFx(async(fx)=>{
  const [Ls,Lb,Lo,Lc]=build([START(),BLOCK(1,'OUTCOME_UNKNOWN'),{...OUTCOME(1,'executed'),attempt_ref:'a'},CLEAR(1,'0'.repeat(64))]).lines.map(len);
  const N=Ls+2*Lb+3*Lo-1;const caps={bytes:N+2*Lc,reserveBytes:2*Lc};const s=must(open(fx,{env:{caps}}));
  assert.equal(blk(s,1).ok,true);assert.equal(blk(s,2).ok,true);assert.equal(out(s,1).ok,true);assert.equal(out(s,2).ok,true);assert.equal(out(s,3).code,R.SIZE_CAP,'ends 1 byte over cap-reserve');s.close();
});});
test('U3b U-4 caps seam: a bad caps value is refused at open (fail-closed), nothing is created',async()=>{await withFx(async(fx)=>{
  for(const bad of [null,5,'x',{events:'20'},{events:20.5},{events:-1},{events:20,reserveEvents:20},{events:20,reserveEvents:25},{bytes:100,reserveBytes:100},{bytes:100,reserveBytes:101},{reserveBytes:NaN}]){
    refuses(open(fx,{env:{caps:bad}}),S.INTERNAL);assert.equal(existsSync(fx.path),false,JSON.stringify(bad));}
});});
test('U3b U-4 start-up: a stored record whose normal events pass cap-reserve is refused (events and bytes)',async()=>{await withFx(async(fx)=>{
  const caps={events:20,reserveEvents:4};
  fx.write(build([START(),...Array.from({length:16},(_,i)=>OUTCOME(i,'executed'))]).text);refuses(open(fx,{env:{caps}}),S.EVENT_CAP);   // 17 events, the 17th is normal inside the reserve
  fx.write(build([START(),...Array.from({length:14},(_,i)=>OUTCOME(i,'executed'))]).text);must(open(fx,{env:{caps}})).close();        // 15 + the new start = 16: ok
  const L=build([START(),OUTCOME(1,'executed')]).lines.map(len);
  fx.write(build([START(),OUTCOME(1,'executed'),OUTCOME(2,'executed')]).text);
  refuses(open(fx,{env:{caps:{bytes:L[0]+2*L[1],reserveBytes:1}}}),S.TOO_LARGE);   // the file already ends inside the byte reserve
});});
