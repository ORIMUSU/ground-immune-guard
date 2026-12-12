// Durable block record.
// Fake directories only. Lines in the crafted files are built by an independent builder (test/helpers/store-fx.mjs).
import test from 'node:test';
import assert from 'node:assert/strict';
import {writeFileSync,readFileSync,unlinkSync,linkSync,symlinkSync,chmodSync,truncateSync,appendFileSync,mkdirSync,renameSync,existsSync,statSync,openSync,closeSync,writeSync} from 'node:fs';
import {join} from 'node:path';
import {openBlockStoreCore,STORE_CODES as S,RUNTIME_CODES as R,BLOCK_CAP,EVENT_CAP,RESERVE_EVENTS} from '../../src/mcp/block-store-core.mjs';
import {acquireInstanceLock} from '../../src/mcp/instance-lock.mjs';
import {withFx,build,START,BLOCK,OUTCOME,CLEAR,hx,sha,iso,T0,mkClock,REAL,ZERO} from './helpers/store-fx.mjs';

const open=(fx,o={})=>{const clock=o.clock??mkClock();return openBlockStoreCore({path:fx.path,dir:fx.dir,exists:o.exists??existsSync(fx.path)},{ownerUid:REAL,now:clock.now,...o.env});};
const must=(r)=>{assert.equal(r.ok,true,JSON.stringify(r));return r.store;};
const refuses=(r,code)=>{assert.deepEqual([r.ok,r.rc,r.code,r.stderr],[false,2,code,code+'\n']);};
const NOSYNC={fsyncSync:()=>{}};

test('fresh store: created 0600 in its directory, one start line, reopen adds another start, high-water time kept',async()=>{await withFx(async(fx)=>{
  const c=mkClock();const s=must(open(fx,{clock:c}));
  assert.equal(statSync(fx.path).mode&0o7777,0o600);assert.equal(s.events(),1);assert.equal(s.highWater(),T0);assert.equal(s.latched(),null);
  const lines=fx.read().split('\n').filter(Boolean).map((l)=>JSON.parse(l));assert.deepEqual(lines.map((l)=>[l.v,l.seq,l.type,l.at]),[[1,1,'start',iso(T0)]]);
  c.tick();const r=s.recordBlock({key:hx('k1'),cause:'OUTCOME_NOT_OBSERVED',nh:hx('n1'),tool:'git_push'});assert.equal(r.ok,true);
  s.close();c.tick();const s2=must(open(fx,{clock:c}));assert.equal(s2.events(),3);assert.equal(s2.blocks().length,1,'block replayed');assert.equal(s2.highWater(),T0+2000);s2.close();
  assert.equal(readFileSync(fx.path,'utf8').split('\n').filter(Boolean).length,3);
});});
test('independent check: every written line equals the independent builder (canonical form, chain, block_sha256)',async()=>{await withFx(async(fx)=>{
  const c=mkClock();const s=must(open(fx,{clock:c}));
  c.tick();const b=s.recordBlock({key:hx('k1'),cause:'OUTCOME_UNKNOWN',nh:hx('n1'),tool:'git_push'});
  c.tick();assert.equal(s.recordOutcome({nh:hx('n1'),status:'unknown',code:'UNKNOWN_DELIVERY',attempt_ref:'a1'}).ok,true);
  c.tick();const cl=s.recordClear({key:hx('k1'),block_sha256:b.block_sha256,nonce_h:hx('c1')});assert.equal(cl.ok,true);
  const want=build([START(T0),BLOCK(1,'OUTCOME_UNKNOWN',T0+1000),{...OUTCOME(1,'unknown',T0+2000),code:'UNKNOWN_DELIVERY',attempt_ref:'a1'},CLEAR(1,'x',T0+3000)].map((e)=>e.type==='clear'?{...e,block_sha256:b.block_sha256}:e));
  assert.equal(fx.read(),want.text);assert.equal(b.block_sha256,want.blockSha[1],'block_sha256 = sha256 of the line body without h');s.close();
});});
test('event rules: outcomes are write-once, executed/refused remove only a NOT_OBSERVED block, unknown needs an UNKNOWN block and only a clear removes it',async()=>{await withFx(async(fx)=>{
  const s=must(open(fx));const B=(n,cause)=>s.recordBlock({key:hx('k'+n),cause,nh:hx('n'+n),tool:'git_push'});const O=(n,status)=>s.recordOutcome({nh:hx('n'+n),status,code:'CODE',attempt_ref:'a'});
  assert.equal(B(1,'OUTCOME_NOT_OBSERVED').ok,true);assert.equal(O(1,'executed').ok,true);assert.equal(s.isBlocked(hx('k1')),null,'executed removes the NOT_OBSERVED block');
  assert.equal(B(2,'OUTCOME_NOT_OBSERVED').ok,true);assert.equal(O(2,'refused').ok,true);assert.equal(s.isBlocked(hx('k2')),null,'refused too');
  assert.equal(O(1,'refused').code,R.OUTCOME_CONFLICT,'second outcome for the same nh');assert.equal(s.outcomeOf(hx('n1')),'executed');
  assert.equal(O(3,'unknown').code,R.OUTCOME_NO_BLOCK,'unknown with no block');
  assert.equal(B(4,'OUTCOME_NOT_OBSERVED').ok,true);assert.equal(O(4,'unknown').code,R.OUTCOME_NO_BLOCK,'unknown with only a NOT_OBSERVED block');
  const b5=B(5,'OUTCOME_UNKNOWN');assert.equal(b5.ok,true);assert.equal(O(5,'unknown').ok,true);
  assert.equal(O(5,'executed').code,R.OUTCOME_CONFLICT,'unknown is never overwritten by executed');assert.equal(O(5,'refused').code,R.OUTCOME_CONFLICT,'nor by refused');
  assert.equal(s.isBlocked(hx('k5')).cause,'OUTCOME_UNKNOWN');
  // an executed outcome on an UNKNOWN block (no outcome recorded yet) does not remove it
  const b6=B(6,'OUTCOME_UNKNOWN');assert.equal(b6.ok,true);assert.equal(O(6,'executed').ok,true);assert.equal(s.isBlocked(hx('k6')).cause,'OUTCOME_UNKNOWN','only OUTCOME_NOT_OBSERVED is removed by executed/refused');
  // supersede: NOT_OBSERVED -> UNKNOWN with the same key and nh; anything else is a duplicate
  assert.equal(B(7,'OUTCOME_NOT_OBSERVED').ok,true);assert.equal(B(7,'OUTCOME_UNKNOWN').ok,true);assert.equal(s.isBlocked(hx('k7')).cause,'OUTCOME_UNKNOWN');
  assert.equal(B(7,'OUTCOME_UNKNOWN').code,R.DUP_BLOCK,'a second block for the same key');assert.equal(B(7,'OUTCOME_NOT_OBSERVED').code,R.DUP_BLOCK);
  assert.equal(s.recordBlock({key:hx('other'),cause:'OUTCOME_NOT_OBSERVED',nh:hx('n7'),tool:'git_push'}).code,R.DUP_BLOCK,'another key for a nh that already has a block');
  assert.equal(B(1,'OUTCOME_NOT_OBSERVED').code,R.BLOCK_AFTER_OUTCOME,'a block after the outcome of its nh');
  // clear
  assert.equal(s.recordClear({key:hx('nokey'),block_sha256:b5.block_sha256,nonce_h:hx('c')}).code,R.NO_SUCH_BLOCK);
  assert.equal(s.recordClear({key:hx('k5'),block_sha256:hx('wrong'),nonce_h:hx('c')}).code,R.TARGET_MISMATCH);assert.notEqual(s.isBlocked(hx('k5')),null);
  assert.equal(s.recordClear({key:hx('k5'),block_sha256:b5.block_sha256,nonce_h:hx('c')}).ok,true);assert.equal(s.isBlocked(hx('k5')),null);
  assert.equal(s.recordClear({key:hx('k5'),block_sha256:b5.block_sha256,nonce_h:hx('c')}).code,R.NO_SUCH_BLOCK,'cleared once');
  // survive a restart exactly
  const bBefore=JSON.stringify(s.blocks()),eBefore=s.events();s.close();const s2=must(open(fx));assert.equal(JSON.stringify(s2.blocks()),bBefore);assert.equal(s2.events(),eBefore+1,'one new start line');
  assert.equal(s2.isBlocked(hx('k6')).cause,'OUTCOME_UNKNOWN');assert.equal(s2.outcomeOf(hx('n5')),'unknown');
  assert.equal(s2.recordOutcome({nh:hx('n5'),status:'executed',code:'C',attempt_ref:'a'}).code,R.OUTCOME_CONFLICT,'write-once across a restart');s2.close();
});});
test('event shapes: a bad field, a missing field or an extra field is refused and nothing is written',async()=>{await withFx(async(fx)=>{
  const s=must(open(fx));const size=statSync(fx.path).size;
  const good={key:hx('k'),cause:'OUTCOME_UNKNOWN',nh:hx('n'),tool:'git_push'};
  for(const bad of [{...good,key:hx('k').toUpperCase()},{...good,key:'abc'},{...good,cause:'OTHER'},{...good,nh:undefined},{...good,tool:'Git Push'},{...good,tool:''},{...good,tool:'x'.repeat(65)},undefined,null,5])
    assert.equal(s.recordBlock(bad).code,R.BAD_EVENT,JSON.stringify(bad));
  for(const bad of [{nh:hx('n'),status:'ok',code:'C',attempt_ref:'a'},{nh:hx('n'),status:'refused',code:'lower',attempt_ref:'a'},{nh:hx('n'),status:'refused',code:'C',attempt_ref:'has space'},{nh:hx('n'),status:'refused',code:'C'}])
    assert.equal(s.recordOutcome(bad).code,R.BAD_EVENT,JSON.stringify(bad));
  assert.equal(s.recordClear({key:hx('k'),block_sha256:'zz',nonce_h:hx('c')}).code,R.BAD_EVENT);
  assert.equal(statSync(fx.path).size,size,'nothing written');assert.equal(s.latched(),null,'a refused event is not an integrity failure');s.close();
});});
test('caps: 1024 blocks then every new block is refused (full), a store at the events cap refuses appends and a restart',async()=>{await withFx(async(fx)=>{
  const s=must(open(fx,{env:{fs:NOSYNC}}));
  for(let i=0;i<BLOCK_CAP;i++)assert.equal(s.recordBlock({key:hx('k'+i),cause:'OUTCOME_NOT_OBSERVED',nh:hx('n'+i),tool:'git_push'}).ok,true,'block '+i);
  assert.equal(s.full(),true);assert.equal(s.recordBlock({key:hx('kx'),cause:'OUTCOME_NOT_OBSERVED',nh:hx('nx'),tool:'git_push'}).code,R.BLOCK_CAP);
  assert.equal(s.recordBlock({key:hx('k0'),cause:'OUTCOME_UNKNOWN',nh:hx('n0'),tool:'git_push'}).ok,true,'superseding an existing block needs no new slot');
  s.close();const s2=must(open(fx,{env:{fs:NOSYNC}}));assert.equal(s2.blocks().length,BLOCK_CAP,'replay of 1024 blocks');s2.close();
  // events cap
  const fill=(n)=>build([START(),...Array.from({length:n-1},(_,i)=>OUTCOME(100000+i,'executed',T0+1000))]).text;
  fx.write(fill(EVENT_CAP-RESERVE_EVENTS-2));const s3=must(open(fx));assert.equal(s3.events(),EVENT_CAP-RESERVE_EVENTS-1);
  assert.equal(s3.recordOutcome({nh:hx('last'),status:'refused',code:'C',attempt_ref:'a'}).ok,true);assert.equal(s3.events(),EVENT_CAP-RESERVE_EVENTS);assert.equal(s3.full(),true);   // U-4: normal events stop at cap minus the reserve
  assert.equal(s3.recordBlock({key:hx('kk'),cause:'OUTCOME_UNKNOWN',nh:hx('nn'),tool:'git_push'}).code,R.EVENT_CAP);
  assert.equal(s3.recordOutcome({nh:hx('last2'),status:'refused',code:'C',attempt_ref:'a'}).code,R.EVENT_CAP);assert.equal(s3.latched(),null,'a full record is not an integrity failure');s3.close();
  refuses(open(fx),S.EVENT_CAP);                                    // the restart cannot add its start line
  fx.write(fill(EVENT_CAP+1));refuses(open(fx),S.EVENT_CAP);       // more lines than the cap
  fx.write(fill(EVENT_CAP));refuses(open(fx),S.EVENT_CAP);         // exactly the cap: no room for the start line
});});
// ---------------------------------------------------------------- start-up refusals (torn tail, hardlink at start-up)
const GOOD=()=>build([START(),BLOCK(1),BLOCK(2,'OUTCOME_UNKNOWN'),OUTCOME(1,'executed'),CLEAR(2,'0'.repeat(64))]);   // the clear below is fixed per test
const VALID=()=>{const b=build([START(),BLOCK(1),BLOCK(2,'OUTCOME_UNKNOWN')]);return build([START(),BLOCK(1),BLOCK(2,'OUTCOME_UNKNOWN'),OUTCOME(1,'executed'),CLEAR(2,b.blockSha[2])]);};
test('start-up: a valid record opens (the crafted-file builder and the code agree)',async()=>{await withFx(async(fx)=>{
  fx.write(VALID().text);const s=must(open(fx));assert.deepEqual(s.blocks().map((b)=>b.key),[]);assert.equal(s.events(),6);s.close();
  void GOOD;
});});
test('start-up: a torn last line is refused, whether it is cut inside the JSON or only the LF is missing',async()=>{await withFx(async(fx)=>{
  const v=VALID().text;
  fx.write(v.slice(0,-1));refuses(open(fx),S.TORN_TAIL);                         // only the final LF missing
  fx.write(v.slice(0,-20));refuses(open(fx),S.TORN_TAIL);                        // cut inside the last line
  fx.write(v+'{"v":1,"seq":7');refuses(open(fx),S.TORN_TAIL);                    // a partial extra line
  fx.write('{');refuses(open(fx),S.TORN_TAIL);fx.write('\n');refuses(open(fx),S.LINE_BAD);   // a lone newline is an empty line, not a torn one
});});
test('start-up: a bad line, a non-canonical line, a wrong sequence, a broken chain are each refused with their own code',async()=>{await withFx(async(fx)=>{
  const b=VALID();const L=b.lines;const join_=(a)=>a.join('');
  const set=(t,code)=>{fx.write(t);refuses(open(fx),code);};
  set(join_([L[0],'not json\n',...L.slice(2)]),S.LINE_BAD);
  set(join_([L[0],'[]\n']),S.LINE_BAD);
  set(join_([L[0],JSON.stringify({v:2,seq:2,type:'start',at:iso(T0),h:ZERO})+'\n']),S.LINE_BAD);
  set(join_([L[0],JSON.stringify({v:1,seq:2,type:'nope',h:ZERO})+'\n']),S.LINE_BAD);
  const o=JSON.parse(L[1]);
  set(join_([L[0],JSON.stringify({...o,extra:1})+'\n',...L.slice(2)]),S.LINE_BAD);                                   // extra field
  const {h,...rest}=o;set(join_([L[0],JSON.stringify({h,...rest})+'\n',...L.slice(2)]),S.LINE_BAD);                    // reordered fields
  set(join_([L[0],L[1].replace('{"v":1,','{ "v":1,'),...L.slice(2)]),S.LINE_BAD);                                      // whitespace
  set(join_([L[0],L[1].replace(o.key,o.key.toUpperCase()),...L.slice(2)]),S.LINE_BAD);                                // upper-case hex
  set(join_([L[0],L[1].replace('"v":1','"v":1,"v":1'),...L.slice(2)]),S.LINE_BAD);                                    // duplicate key
  set(join_([L[0],JSON.stringify({...o,at:'2026-12-11T01:00:01Z'})+'\n',...L.slice(2)]),S.LINE_BAD);                   // time without .mmm
  set(join_([L[0],JSON.stringify({...o,at:'2026-02-30T01:00:01.000Z'})+'\n',...L.slice(2)]),S.LINE_BAD);              // impossible date
  set(join_([L[0],JSON.stringify({...o,tool:7})+'\n',...L.slice(2)]),S.LINE_BAD);
  set(join_([L[0],'x'.repeat(2000)+'\n']),S.LINE_BAD);                                                                // line too long
  set(join_([L[0],L[2],L[1],...L.slice(3)]),S.SEQ_BAD);                                                                // two lines swapped
  set(join_([L[0],L[1],L[1],...L.slice(3)]),S.SEQ_BAD);                                                                // a line repeated
  set(join_([L[0],...L.slice(2)]),S.SEQ_BAD);                                                                          // a line removed from the middle
  const edited=JSON.stringify({...o,tool:'hg_push'});                                                                  // content changed, h kept (canonical, wrong chain)
  set(join_([L[0],edited+'\n',...L.slice(2)]),S.CHAIN_BAD);
  set(join_([L[0],JSON.stringify({...o,h:hx('other')})+'\n',...L.slice(2)]),S.CHAIN_BAD);
  set(join_(L).replace(L[0].slice(-70),L[0].slice(-70).replace(/[0-9a-f]/,(c)=>c==='0'?'1':'0')),S.CHAIN_BAD);          // first line's h changed
});});
test('start-up: impossible states are refused even when the chain is correct',async()=>{await withFx(async(fx)=>{
  const set=(evs,code)=>{fx.write(build(evs).text);refuses(open(fx),code);};
  set([START(),CLEAR(1,hx('s'))],S.STATE_BAD);                                  // clear with no block
  const b=build([START(),BLOCK(1)]);set([START(),BLOCK(1),CLEAR(1,hx('wrong'))],S.STATE_BAD);                            // clear with the wrong sha
  set([START(),OUTCOME(1,'unknown')],S.STATE_BAD);                              // unknown with no block
  set([START(),BLOCK(1),OUTCOME(1,'unknown')],S.STATE_BAD);                     // unknown with a NOT_OBSERVED block
  set([START(),OUTCOME(1,'executed'),OUTCOME(1,'refused')],S.STATE_BAD);        // two outcomes
  set([START(),BLOCK(1),BLOCK(1)],S.STATE_BAD);                                 // duplicate block
  set([START(),OUTCOME(1,'executed'),BLOCK(1)],S.STATE_BAD);                    // block after the outcome
  set([START(),{...BLOCK(1),cause:'OUTCOME_UNKNOWN'},{...BLOCK(1),key:hx('k1b'),cause:'OUTCOME_UNKNOWN'}],S.STATE_BAD);    // same nh, other key
  set([START(),...Array.from({length:BLOCK_CAP+1},(_,i)=>BLOCK(i))],S.BLOCK_CAP);
  void b;
});});
test('start-up: the place of the file: symlink, wrong type, owner, mode, hard link, missing, size, unreadable are refused',async()=>{await withFx(async(fx)=>{
  const mk=()=>{fx.write(VALID().text);};
  // directory
  mk();chmodSync(fx.dir,0o755);refuses(open(fx),S.BAD_MODE);chmodSync(fx.dir,0o770);refuses(open(fx),S.BAD_MODE);chmodSync(fx.dir,0o700);
  must(open(fx)).close();
  refuses(open(fx,{env:{ownerUid:REAL+1}}),S.NOT_OWNER);                          // the directory is not ours (seam: another expected uid)
  refuses(openBlockStoreCore({path:join(fx.base,'nodir','b.jsonl'),dir:join(fx.base,'nodir'),exists:false},{ownerUid:REAL,now:mkClock().now}),S.INTERNAL);   // directory missing
  const link=join(fx.base,'dlink');symlinkSync(fx.dir,link);refuses(openBlockStoreCore({path:join(link,'blocks.jsonl'),dir:link,exists:true},{ownerUid:REAL,now:mkClock().now}),S.SYMLINK);
  const fileAsDir=join(fx.base,'afile');writeFileSync(fileAsDir,'x',{mode:0o700});refuses(openBlockStoreCore({path:join(fileAsDir,'b'),dir:fileAsDir,exists:false},{ownerUid:REAL,now:mkClock().now}),S.WRONG_TYPE);
  // file
  for(const m of [0o644,0o660,0o400,0o640,0o700,0o666]){fx.write(VALID().text,m);refuses(open(fx),m===0o400?S.UNREADABLE:S.BAD_MODE);}
  fx.write(VALID().text);chmodSync(fx.path,0o000);refuses(open(fx),S.UNREADABLE);chmodSync(fx.path,0o600);
  must(open(fx)).close();
  unlinkSync(fx.path);refuses(open(fx,{exists:true}),S.MISSING);                    // the config said it exists, it is gone: a deleted record is never silently re-created
  must(open(fx,{exists:false})).close();                                              // the first start creates it
  const tgt=join(fx.dir,'real.jsonl');writeFileSync(tgt,VALID().text,{mode:0o600});unlinkSync(fx.path);symlinkSync(tgt,fx.path);refuses(open(fx),S.SYMLINK);unlinkSync(fx.path);
  mkdirSync(fx.path,{mode:0o700});refuses(open(fx),S.WRONG_TYPE);rmDir(fx.path);
  fx.write(VALID().text);linkSync(fx.path,join(fx.dir,'other-name'));refuses(open(fx),S.HARDLINK);unlinkSync(join(fx.dir,'other-name'));   // a second name for the same file
  must(open(fx)).close();
  fx.write(VALID().text);const fd=openSync(fx.path,'r+');truncateSync(fx.path,16*1024*1024+1);closeSync(fd);refuses(open(fx),S.TOO_LARGE);
  fx.write(VALID().text);refuses(open(fx,{env:{ownerUid:REAL+1}}),S.NOT_OWNER);                                // directory check comes first: same code, file or dir
});});
import {rmdirSync} from 'node:fs';
const rmDir=(p)=>rmdirSync(p);
// ---------------------------------------------------------------- a live store: the checks before every write, the latch, write and fsync failures
const BLK=(s,n)=>s.recordBlock({key:hx('k'+n),cause:'OUTCOME_NOT_OBSERVED',nh:hx('n'+n),tool:'git_push'});
const OUT=(s,n,st='refused')=>s.recordOutcome({nh:hx('n'+n),status:st,code:'C',attempt_ref:'a'});
async function liveCase(name,tamper,reason,{op='block',lock=null,env={}}={}){   // open a store with a block in it, tamper, try one write
  await withFx(async(fx)=>{
    const s=must(open(fx,{env:{lock,...env}}));assert.equal(BLK(s,1).ok,true);
    const orig=fx.read();const size=statSync(fx.path).size;
    tamper(fx,s);
    const r=op==='block'?BLK(s,2):op==='outcome'?OUT(s,1):s.recordClear({key:hx('k1'),block_sha256:s.isBlocked(hx('k1')).block_sha256,nonce_h:hx('c')});
    assert.deepEqual([r.ok,r.code],[false,R.INTEGRITY],name);assert.equal(s.latched(),reason,name+' latch reason');
    // latched for good: even with the file put back, nothing more is written, reads still answer
    try{unlinkSync(fx.path);}catch{}try{rmDir(fx.path);}catch{}writeFileSync(fx.path,orig,{mode:0o600});chmodSync(fx.path,0o600);
    assert.equal(BLK(s,3).code,R.INTEGRITY,name+': stays latched');assert.equal(OUT(s,1).code,R.INTEGRITY);assert.equal(s.verify(),reason);assert.notEqual(s.isBlocked(hx('k1')),null,'reads still answer');
    void size;s.close();
  });
}
test('live store: removed, replaced, symlinked, hard-linked, truncated, appended-to, mode changed, directory changed -> latched, nothing written',async()=>{
  await liveCase('removed',(fx)=>unlinkSync(fx.path),'MISSING');
  await liveCase('replaced by a copy (new inode)',(fx)=>{const t=fx.read();renameSync(fx.path,fx.path+'.old');writeFileSync(fx.path,t,{mode:0o600});},'REPLACED');
  await liveCase('replaced by a symlink',(fx)=>{renameSync(fx.path,fx.path+'.old');symlinkSync(fx.path+'.old',fx.path);},'SYMLINK');
  await liveCase('a second name appears (nlink 2)',(fx)=>linkSync(fx.path,join(fx.dir,'alias')),'HARDLINK');
  await liveCase('truncated at a line boundary',(fx)=>{const l=fx.read().split('\n').filter(Boolean);writeFileSync(fx.path,l.slice(0,-1).join('\n')+'\n',{mode:0o600});},'SIZE');
  await liveCase('appended to from outside',(fx)=>appendFileSync(fx.path,'x'),'SIZE');
  await liveCase('mode 0644',(fx)=>chmodSync(fx.path,0o644),'MODE');
  await liveCase('mode 0640',(fx)=>chmodSync(fx.path,0o640),'MODE');
  await liveCase('directory 0755',(fx)=>chmodSync(fx.dir,0o755),'DIR');
  await liveCase('removed, before an outcome',(fx)=>unlinkSync(fx.path),'MISSING',{op:'outcome'});
  await liveCase('removed, before a clear',(fx)=>unlinkSync(fx.path),'MISSING',{op:'clear'});
});
test('live store: the owner changing is seen (fake fstat uid after open)',async()=>{
  let flip=false;const fs={fstatSync:(fd)=>{const s=fstatSync(fd);return flip?Object.assign(Object.create(Object.getPrototypeOf(s)),s,{uid:s.uid+1}):s;}};
  await liveCase('foreign owner',()=>{flip=true;},'OWNER',{env:{fs}});
});
import {fstatSync,lstatSync} from 'node:fs';
test('live store: before an outcome and a clear the whole file is re-read: a same-size edit and a rebuilt chain are found; a block write is not re-read',async()=>{
  // same size, one hex digit of an old block line changed: stat-only checks cannot see it, the re-read before an outcome / a clear does (chain)
  const flipDigit=(fx)=>{const t=fx.read();const i=t.indexOf('"nh":"')+6;const c=t[i]==='0'?'1':'0';writeFileSync(fx.path,t.slice(0,i)+c+t.slice(i+1),{mode:0o600});};
  await liveCase('same-size edit, then an outcome',flipDigit,'CHAIN',{op:'outcome'});
  await liveCase('same-size edit, then a clear',flipDigit,'CHAIN',{op:'clear'});
  // a rebuilt, chain-correct file of the same length whose content differs from memory: the chain passes, the comparison with memory finds it
  const rebuilt=(fx,s)=>{const l=fx.read().split('\n').filter(Boolean).map((x)=>JSON.parse(x));
    const ev=l.map((o)=>{const {v,seq,type,h,...f}=o;return {type,...f};});ev[1]={...ev[1],key:hx('kZ'+'')};fx.write(build(ev).text);};
  await liveCase('rebuilt chain, then an outcome',rebuilt,'MEMORY_MISMATCH',{op:'outcome'});
  await liveCase('rebuilt chain, then a clear',rebuilt,'MEMORY_MISMATCH',{op:'clear'});
  // verify() runs the same checks without writing
  await withFx(async(fx)=>{const s=must(open(fx));BLK(s,1);assert.equal(s.verify(),null);flipDigit(fx);assert.equal(s.verify(),'CHAIN');s.close();});
});
test('live store: a short write and a failed fsync latch; the restart then refuses a torn tail or replays a complete line',async()=>{await withFx(async(fx)=>{
  let mode='ok';
  const fs={writeSync:(fd,buf)=>{if(mode==='short'){const n=Math.floor(buf.length/2);return writeSync(fd,buf.subarray(0,n));}return writeSync(fd,buf);},fsyncSync:(fd)=>{if(mode==='fsync')throw Object.assign(Error('EIO'),{code:'EIO'});}};
  const s=must(open(fx,{env:{fs}}));assert.equal(BLK(s,1).ok,true);
  mode='fsync';assert.deepEqual([BLK(s,2).ok,BLK(s,2).code,s.latched()],[false,R.INTEGRITY,'FSYNC_FAILED']);
  mode='ok';assert.equal(BLK(s,3).code,R.INTEGRITY,'fsync works again, the latch stays');s.close();
  const s2=must(open(fx));assert.equal(s2.isBlocked(hx('k2')).key,hx('k2'),'the line written before the failed fsync is complete, so a restart replays it');s2.close();
  const s3=must(open(fx,{env:{fs}}));mode='short';const r=BLK(s3,9);assert.deepEqual([r.ok,s3.latched()],[false,'WRITE_FAILED']);s3.close();
  refuses(open(fx),S.TORN_TAIL);
});});
test('start-up failures of the machinery: the start line cannot be written / the directory cannot be synced -> refused, no store',async()=>{await withFx(async(fx)=>{
  refuses(open(fx,{env:{fs:{writeSync:()=>{throw Error('ENOSPC');}}}}),S.WRITE_FAILED);
});await withFx(async(fx)=>{
  const calls=[];const fs={fsyncSync:(fd)=>{calls.push(fd);if(calls.length===1)throw Error('EIO');}};   // the first fsync is the directory's, after the create
  refuses(open(fx,{env:{fs}}),S.CREATE_FAILED);
});await withFx(async(fx)=>{
  refuses(open(fx,{env:{fs:{openSync:(p,f,m)=>{throw Object.assign(Error('EACCES'),{code:'EACCES'});}}}}),S.CREATE_FAILED);
  refuses(open(fx,{env:{ownerUid:'nope'}}),S.INTERNAL);refuses(openBlockStoreCore(null,{ownerUid:REAL,now:Date.now}),S.INTERNAL);refuses(openBlockStoreCore({path:fx.path},{ownerUid:REAL}),S.INTERNAL);
});});
test('live store: the single-instance lock being lost latches the store',async()=>{await withFx(async(fx)=>{
  const lock=acquireInstanceLock(fx.lockPath,{ownerUid:REAL,now:Date.now});assert.equal(lock.ok,true);
  const s=must(open(fx,{env:{lock}}));assert.equal(BLK(s,1).ok,true);
  unlinkSync(fx.lockPath);assert.deepEqual([BLK(s,2).code,s.latched()],[R.INTEGRITY,'LOCK_LOST']);s.close();
});});
// ---------------------------------------------------------------- isolating tests: one check at a time (the broad tests above are hit by two checks at once)
test('start-up: the directory owner and the file owner are checked separately (per-path uid seam)',async()=>{await withFx(async(fx)=>{
  fx.write(VALID().text);
  refuses(open(fx,{env:{ownerUid:(p)=>p===fx.dir?REAL+1:REAL}}),S.NOT_OWNER);       // only the directory looks foreign
  refuses(open(fx,{env:{ownerUid:(p)=>p===fx.path?REAL+1:REAL}}),S.NOT_OWNER);      // only the file looks foreign
  must(open(fx,{env:{ownerUid:(p)=>REAL}})).close();
});});
test('start-up: lstat and fstat must describe the same file (a swap between the two is refused)',async()=>{await withFx(async(fx)=>{
  fx.write(VALID().text);
  const fs={lstatSync:(p)=>{const s=lstatSync(p);return p===fx.path?Object.assign(Object.create(Object.getPrototypeOf(s)),s,{ino:s.ino+1}):s;}};
  refuses(open(fx,{env:{fs}}),S.CHANGED);
  const fs2={lstatSync:(p)=>{const s=lstatSync(p);return p===fx.path?Object.assign(Object.create(Object.getPrototypeOf(s)),s,{dev:s.dev+1}):s;}};
  refuses(open(fx,{env:{fs:fs2}}),S.CHANGED);
});});
test('live store (at write time): a link count above 1 is seen by the path check and by the descriptor check, each on its own',async()=>{
  for(const which of ['lstatSync','fstatSync']){
    let flip=false;const real=which==='lstatSync'?lstatSync:fstatSync;
    const fs={[which]:(x)=>{const s=real(x);return flip&&(which==='fstatSync'||x.endsWith('blocks.jsonl'))?Object.assign(Object.create(Object.getPrototypeOf(s)),s,{nlink:2}):s;}};
    await liveCase('nlink 2 seen by '+which,()=>{flip=true;},'HARDLINK',{env:{fs}});
  }
});
test('live store: the latch is sticky even when the thing that tripped it is put back',async()=>{await withFx(async(fx)=>{
  const s=must(open(fx));assert.equal(BLK(s,1).ok,true);
  chmodSync(fx.path,0o644);assert.deepEqual([BLK(s,2).code,s.latched()],[R.INTEGRITY,'MODE']);
  chmodSync(fx.path,0o600);                                           // the mode is right again: every live check passes
  assert.equal(BLK(s,3).code,R.INTEGRITY);assert.equal(OUT(s,1).code,R.INTEGRITY);assert.equal(s.latched(),'MODE');assert.equal(s.recordClear({key:hx('k1'),block_sha256:s.isBlocked(hx('k1')).block_sha256,nonce_h:hx('c')}).code,R.INTEGRITY);
  assert.equal(s.blocks().length,1,'nothing was written after the latch');s.close();
});});
