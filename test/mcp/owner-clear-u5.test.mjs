// owner clear statement, times and clock rollback, nonce store (cap `count >= 4096`, fsync before the clear),
// SINK_FAILED -> unknown, write-once, tamper / missing latch, and the owner admin session with the real ssh-keygen (fake keys; root ownership NOT proved: rootUid = test uid).
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,writeFileSync,unlinkSync,symlinkSync,linkSync,existsSync,chmodSync,appendFileSync,truncateSync,renameSync,openSync,writeSync,fsyncSync,closeSync,constants as FC} from 'node:fs';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import {buildClearStatement,parseClearStatement,parseClearTime,CLEAR_CODES as K,MAX_STATEMENT_BYTES,CLEAR_MAGIC} from '../../src/mcp/clear-statement.mjs';
import {openNonceStoreCore,NONCE_CAP,NONCE_STORE_CODES as NS,NONCE_RUNTIME_CODES as NR} from '../../src/mcp/nonce-store-core.mjs';
import {createClearer,clearCore,crossCheckStores,nonceHash} from '../../src/mcp/owner-clear.mjs';
import {mapApproveResult,recordApproveOutcome,REFUSED_BEFORE_SEND} from '../../src/mcp/outcome-map.mjs';
import {openBlockStoreCore,RUNTIME_CODES as R} from '../../src/mcp/block-store-core.mjs';
import {acquireInstanceLock,LOCK_CODES as L} from '../../src/mcp/instance-lock.mjs';
import {build,START,BLOCK,CLEAR,hx} from './helpers/store-fx.mjs';
import {fakeProc} from './helpers/proc-fx.mjs';
import {REAL,OWNER,OWNER2,KRL_REVOKE_OWNER,sign,PRIN,PRIN2,NS_CLEAR,NS_APPROVE,NS_TASK,NS_TEST,T0,isoS,mkClock,nonceText,nh,withClearFx} from './helpers/clear-fx.mjs';
const sha=(s)=>createHash('sha256').update(s).digest('hex');
const N=(i)=>sha('stmt-nonce-'+i);
const TYPE='clear-rerequest-block';
const fieldsAt=(target,c,o={})=>({type:TYPE,principal:PRIN,target,issued_at:isoS(c.t),expires_at:isoS(c.t+300000),nonce:N(1),...o});
const stmt=(target,c,o={})=>buildClearStatement(fieldsAt(target,c,o));
const BLOCKS=()=>build([START(T0),BLOCK(1,'OUTCOME_UNKNOWN',T0+1000),BLOCK(2,'OUTCOME_UNKNOWN',T0+2000),BLOCK(3,'OUTCOME_NOT_OBSERVED',T0+3000),BLOCK(4,'OUTCOME_UNKNOWN',T0+4000)]);
const nonceLines=(n,at=T0)=>nonceText(Array.from({length:n},(_,i)=>({nonce_h:nh(i),at:new Date(at).toISOString()})));
/** a clearer over real stores in fx. o: {clock, verifier, fs, nonces (text), blockText, keep (reuse the files on disk)} */
function rig(fx,o={}){
  const c=o.clock??mkClock();const b=BLOCKS();
  if(!o.keep){fx.writeBlocks(o.blockText??b.text);if(o.nonces!==undefined)fx.writeNonces(o.nonces);}
  const env={ownerUid:REAL,now:c.now,fs:o.fs};
  const bo=openBlockStoreCore(fx.cfg().block_store,env);assert.equal(bo.ok,true,JSON.stringify(bo));
  const no=openNonceStoreCore({...fx.cfg().nonce_store,exists:existsSync(fx.noncePath)},env);assert.equal(no.ok,true,JSON.stringify(no));
  const calls=[];const verifier='verifier' in o?o.verifier:(async(bytes,sig,opt)=>{calls.push(opt);return sig==='GOOD';});
  const cl=createClearer({blockStore:bo.store,blockDir:fx.state,nonceStore:no.store,verifier,principal:PRIN,now:c.now,mono:c.mono,fs:o.fs});
  return {c,b,bs:bo.store,ns:no.store,cl,calls,T:(i)=>hx('k'+i)+':'+b.blockSha[i],close:()=>{no.store.close();bo.store.close();}};
}
const no=(r,code,n='')=>assert.deepEqual(r,{ok:false,code},n);
const blockLines=(fx)=>readFileSync(fx.blockPath,'utf8').split('\n').filter(Boolean).map((l)=>JSON.parse(l));

// ---------- the 7-line statement ----------
test('statement: the builder makes exactly 7 LF lines; parse is exact and returns the fields; the rebuilt bytes equal the input',()=>{
  const c=mkClock();const f=fieldsAt(hx('k1')+':'+hx('s1'),c);const b=buildClearStatement(f);
  assert.equal(b.toString('latin1'),[CLEAR_MAGIC,'type='+TYPE,'principal='+PRIN,'target='+f.target,'issued_at='+f.issued_at,'expires_at='+f.expires_at,'nonce='+f.nonce].join('\n')+'\n');
  const p=parseClearStatement(b);assert.equal(p.ok,true);assert.deepEqual({...p.fields},f);assert.equal(CLEAR_MAGIC,'IMMUNE-CLEAR-v1');
});
test('statement: every malformation is CLEAR_STATEMENT_BAD; the verifier is never called, no nonce is recorded, the block stays',async()=>{await withClearFx(async(fx)=>{
  const r=rig(fx);const g=stmt(r.T(1),r.c).toString('latin1');const a=g.split('\n');a.pop();
  const j=(x)=>x.join('\n')+'\n';const B=(s,enc='latin1')=>Buffer.from(s,enc);
  const swap=(x,i,k)=>{const y=[...x];[y[i],y[k]]=[y[k],y[i]];return y;};
  const cases=[
    ['missing nonce line',B(j(a.slice(0,6)))],['missing type line',B(j([a[0],...a.slice(2)]))],['an 8th unknown line',B(j([...a,'extra=1']))],
    ['unknown field name',B(j(a.map((x,i)=>i===2?x.replace('principal=','prinicpal='):x)))],['duplicate field',B(j([...a.slice(0,3),a[2],...a.slice(3)]))],
    ['reordered issued/expires',B(j(swap(a,4,5)))],['reordered type/principal',B(j(swap(a,1,2)))],['empty value',B(j(a.map((x,i)=>i===6?'nonce=':x)))],
    ['no final LF',B(j(a).slice(0,-1))],['an extra final LF',B(j(a)+'\n')],['CRLF',B(a.join('\r\n')+'\r\n')],['CR at the end of a line',B(j(a.map((x,i)=>i===1?x+'\r':x)))],
    ['TAB',B(j(a.map((x,i)=>i===1?'type=\t'+TYPE:x)))],['NUL',B(j(a.map((x,i)=>i===2?x+'\0':x)))],['8-bit byte (latin1 e-acute)',B(j(a.map((x,i)=>i===2?x+'\u00e9':x)))],
    ['fullwidth digit in nonce',B(j(a.map((x,i)=>i===6?x.slice(0,-1)+'\uff10':x)),'utf8')],['zero-width space in type',B(j(a.map((x,i)=>i===1?'type=clear-rerequest\u200b-block':x)),'utf8')],
    ['NFKC-equal ligature in principal',B(j(a.map((x,i)=>i===2?x.replace('deploy','deplo\ufb01'):x)),'utf8')],
    ['magic lower case',B(j(['immune-clear-v1',...a.slice(1)]))],['magic v2',B(j(['IMMUNE-CLEAR-v2',...a.slice(1)]))],['magic with a leading space',B(j([' '+a[0],...a.slice(1)]))],
    ['space before =',B(j(a.map((x,i)=>i===1?'type ='+TYPE:x)))],['field name upper case',B(j(a.map((x,i)=>i===1?'TYPE='+TYPE:x)))],
    ['target upper-case hex',B(j(a.map((x,i)=>i===3?x.toUpperCase().replace('TARGET=','target='):x)))],['target without colon',B(j(a.map((x,i)=>i===3?x.replace(':',''):x)))],
    ['target sha truncated',B(j(a.map((x,i)=>i===3?x.slice(0,-1):x)))],['target key prefix only',B(j(a.map((x,i)=>i===3?'target='+hx('k1').slice(0,32)+':'+x.split(':')[1]:x)))],
    ['target leading zero dropped (63 hex key)',B(j(a.map((x,i)=>i===3?'target='+hx('k1').slice(1)+':'+x.split(':')[1]:x)))],['target with a trailing space',B(j(a.map((x,i)=>i===3?x+' ':x)))],
    ['nonce upper case',B(j(a.map((x,i)=>i===6?'nonce='+N(1).toUpperCase():x)))],['nonce 63 hex',B(j(a.map((x,i)=>i===6?x.slice(0,-1):x)))],['nonce 65 hex',B(j(a.map((x,i)=>i===6?x+'0':x)))],
    ['too long (513 bytes, otherwise well-formed)',B(j(a.map((x,i)=>i===2?'principal='+'p'.repeat(PRIN.length+513-g.length):x)))],
    ['empty',Buffer.alloc(0)],['a string, not bytes',g],['JSON instead of lines',B(JSON.stringify({type:TYPE}))],
  ];
  for(const [n,bytes] of cases){if(Buffer.isBuffer(bytes)&&n.startsWith('too long'))assert.equal(bytes.length,MAX_STATEMENT_BYTES+1,n);
    no(await r.cl.clear(bytes,'GOOD'),K.BAD,n);}
  assert.equal(r.calls.length,0,'the verifier is never called for a bad statement');assert.equal(r.ns.count(),0);assert.notEqual(r.bs.isBlocked(hx('k1')),null);
  const at512=B(j(a.map((x,i)=>i===2?'principal='+'p'.repeat(PRIN.length+512-g.length):x)));assert.equal(at512.length,512);
  no(await r.cl.clear(at512,'GOOD'),K.PRINCIPAL,'exactly 512 bytes passes the length check (then the principal does not match)');
  assert.equal((await r.cl.clear(Buffer.from(g,'latin1'),'GOOD')).ok,true,'the unmodified statement is accepted');r.close();
});});
test('statement: type, principal and target are compared byte for byte',async()=>{await withClearFx(async(fx)=>{
  const r=rig(fx);
  for(const t of ['clear-rerequest-blocK','Clear-rerequest-block',' clear-rerequest-block','clear-rerequest-block ','clear-rerequest-blocks','clear-rerequest-bloc','clear_rerequest_block'])
    no(await r.cl.clear(stmt(r.T(1),r.c,{type:t}),'GOOD'),K.TYPE,JSON.stringify(t));
  for(const p of [PRIN2,'founder@orimusu','test-approver@orimusu',PRIN.toUpperCase(),PRIN+' ',' '+PRIN,PRIN.replace('@deploy.invalid','@orimusu')])
    no(await r.cl.clear(stmt(r.T(1),r.c,{principal:p}),'GOOD'),K.PRINCIPAL,JSON.stringify(p));
  no(await r.cl.clear(stmt(hx('k99')+':'+r.b.blockSha[1],r.c),'GOOD'),K.NO_SUCH_BLOCK,'no such key');
  no(await r.cl.clear(stmt(hx('k1')+':'+r.b.blockSha[2],r.c),'GOOD'),K.TARGET,'the sha of another block');
  const s1=r.b.blockSha[1];no(await r.cl.clear(stmt(hx('k1')+':'+s1.slice(0,-1)+(s1.endsWith('0')?'1':'0'),r.c),'GOOD'),K.TARGET,'one hex digit off');
  assert.equal(r.calls.length,0);assert.equal(r.ns.count(),0);r.close();
});});
// ---------- times ----------
test('times: only YYYY-MM-DDTHH:MM:SSZ that survives Date.UTC; every other form is CLEAR_TIME_FORMAT',async()=>{await withClearFx(async(fx)=>{
  const r=rig(fx);const ok=isoS(r.c.t);
  assert.equal(parseClearTime(ok),r.c.t);
  for(const t of [ok.replace('Z','.000Z'),ok.replace('Z','+00:00'),ok.replace('T','t'),ok.replace('Z','z'),ok.replace('T',' '),'2026-02-30T01:00:10Z','2026-12-11T01:00:60Z','2026-12-11T24:00:00Z',
      '0099-12-11T01:00:10Z','2026-13-11T01:00:10Z','2026-12-11T01:00Z','2026-12-11','20261211T010010Z']){
    assert.equal(parseClearTime(t),null,t);
    no(await r.cl.clear(stmt(r.T(1),r.c,{issued_at:t}),'GOOD'),K.TIME_FORMAT,'issued_at '+t);
    no(await r.cl.clear(stmt(r.T(1),r.c,{expires_at:t}),'GOOD'),K.TIME_FORMAT,'expires_at '+t);}
  assert.equal(r.calls.length,0);r.close();
});});
test('times: issued_at now+60 s is allowed, now+61 s is CLEAR_ISSUED_IN_FUTURE',async()=>{await withClearFx(async(fx)=>{
  const r=rig(fx);const t=r.c.t;
  no(await r.cl.clear(stmt(r.T(1),r.c,{issued_at:isoS(t+61000),expires_at:isoS(t+61000+300000)}),'GOOD'),K.FUTURE,'+61 s');
  assert.equal((await r.cl.clear(stmt(r.T(1),r.c,{issued_at:isoS(t+60000),expires_at:isoS(t+60000+300000)}),'GOOD')).ok,true,'+60 s');r.close();
});});
test('times: expires_at exactly now is CLEAR_EXPIRED, one second later passes; expires <= issued is refused; a window of 601 s is CLEAR_TOO_LONG, 600 s passes',async()=>{await withClearFx(async(fx)=>{
  const r=rig(fx);const t=r.c.t;
  no(await r.cl.clear(stmt(r.T(1),r.c,{issued_at:isoS(t-100000),expires_at:isoS(t)}),'GOOD'),K.EXPIRED,'expires exactly now');
  no(await r.cl.clear(stmt(r.T(1),r.c,{issued_at:isoS(t),expires_at:isoS(t)}),'GOOD'),K.EXPIRED,'expires == issued');
  no(await r.cl.clear(stmt(r.T(1),r.c,{issued_at:isoS(t),expires_at:isoS(t-1000)}),'GOOD'),K.EXPIRED,'expires < issued');
  no(await r.cl.clear(stmt(r.T(1),r.c,{issued_at:isoS(t+30000),expires_at:isoS(t+10000)}),'GOOD'),K.EXPIRED,'expires before issued while both are still in the future: only the order rule refuses it');
  no(await r.cl.clear(stmt(r.T(1),r.c,{issued_at:isoS(t),expires_at:isoS(t+601000)}),'GOOD'),K.TOO_LONG,'601 s');
  assert.equal((await r.cl.clear(stmt(r.T(1),r.c,{issued_at:isoS(t-100000),expires_at:isoS(t+1000)}),'GOOD')).ok,true,'expires one second after now');
  assert.equal((await r.cl.clear(stmt(r.T(2),r.c,{issued_at:isoS(t),expires_at:isoS(t+600000),nonce:N(2)}),'GOOD')).ok,true,'600 s');
  assert.equal(r.calls.length,2);r.close();
});});
test('clock rollback: now below the high-water of either store by more than 60 s is CLEAR_CLOCK_ROLLBACK; exactly 60 s is allowed',async()=>{
  const HW=T0+3600*1000;
  const blocksHW=()=>build([START(T0),BLOCK(1,'OUTCOME_UNKNOWN',T0+1000),BLOCK(2,'OUTCOME_UNKNOWN',HW)]);
  await withClearFx(async(fx)=>{const b=blocksHW();const r=rig(fx,{blockText:b.text,clock:mkClock(HW-61000)});
    no(await r.cl.clear(stmt(hx('k1')+':'+b.blockSha[1],r.c),'GOOD'),K.ROLLBACK,'block store high-water - 61 s');assert.equal(r.calls.length,0);r.close();});
  await withClearFx(async(fx)=>{const b=blocksHW();const r=rig(fx,{blockText:b.text,clock:mkClock(HW-60000)});
    assert.equal((await r.cl.clear(stmt(hx('k1')+':'+b.blockSha[1],r.c),'GOOD')).ok,true,'block store high-water - 60 s');r.close();});
  await withClearFx(async(fx)=>{const r=rig(fx,{nonces:nonceLines(1,HW),clock:mkClock(HW-61000)});
    no(await r.cl.clear(stmt(r.T(1),r.c),'GOOD'),K.ROLLBACK,'nonce store high-water - 61 s');r.close();});
});
test('clock rollback: a wall clock that jumps against the monotonic clock by more than 60 s refuses every clear of this process, even after it jumps back; a restart clears again',async()=>{await withClearFx(async(fx)=>{
  let r=rig(fx);r.c.jump(60000);
  assert.equal((await r.cl.clear(stmt(r.T(1),r.c),'GOOD')).ok,true,'a drift of exactly 60 s is allowed');
  r.c.jump(1001);no(await r.cl.clear(stmt(r.T(2),r.c,{nonce:N(2)}),'GOOD'),K.ROLLBACK,'drift 61 s');
  r.c.jump(-61001);no(await r.cl.clear(stmt(r.T(2),r.c,{nonce:N(2)}),'GOOD'),K.ROLLBACK,'latched for this process');assert.equal(r.cl.latched(),'CLOCK');
  const now=r.c.t;r.close();r=rig(fx,{keep:true,clock:mkClock(now)});
  assert.equal((await r.cl.clear(stmt(r.T(2),r.c,{nonce:N(2)}),'GOOD')).ok,true,'a new process (restart) clears');r.close();
});});
test('clock rollback survives a restart: after a clear at T, a new session at T - 120 s is refused because of the stored high-water',async()=>{await withClearFx(async(fx)=>{
  const T=T0+3600*1000;let r=rig(fx,{clock:mkClock(T)});assert.equal((await r.cl.clear(stmt(r.T(1),r.c),'GOOD')).ok,true);r.close();
  r=rig(fx,{keep:true,clock:mkClock(T-120000)});no(await r.cl.clear(stmt(r.T(2),r.c,{nonce:N(2)}),'GOOD'),K.ROLLBACK);r.close();
});});
// ---------- nonce ----------
test('nonce: a used nonce is CLEAR_NONCE_REUSED for another target, after a restart, and one year later (never deleted by time)',async()=>{await withClearFx(async(fx)=>{
  let r=rig(fx);assert.equal((await r.cl.clear(stmt(r.T(1),r.c),'GOOD')).ok,true);
  no(await r.cl.clear(stmt(r.T(1),r.c),'GOOD'),K.NO_SUCH_BLOCK,'the same statement again: the block is gone');
  const nCalls=r.calls.length;no(await r.cl.clear(stmt(r.T(2),r.c),'GOOD'),K.NONCE_REUSED,'the same nonce for another block');assert.equal(r.ns.count(),1);assert.equal(r.calls.length,nCalls,'refused before the signature check (ssh-keygen is not started)');
  const t=r.c.t;r.close();const before=readFileSync(fx.noncePath);
  r=rig(fx,{keep:true,clock:mkClock(t+1000)});no(await r.cl.clear(stmt(r.T(2),r.c),'GOOD'),K.NONCE_REUSED,'after a restart');r.close();
  r=rig(fx,{keep:true,clock:mkClock(t+366*86400*1000)});no(await r.cl.clear(stmt(r.T(2),r.c),'GOOD'),K.NONCE_REUSED,'one year later');
  assert.equal(r.ns.count(),1);assert.deepEqual(readFileSync(fx.noncePath),before,'the nonce record is unchanged (nothing deleted)');
  assert.equal((await r.cl.clear(stmt(r.T(2),r.c,{nonce:N(2)}),'GOOD')).ok,true,'a fresh nonce works');r.close();
});});
test('nonce cap 4096 (`count >= 4096`): 4095 recorded -> the clear passes and makes 4096; then CLEAR_NONCE_STORE_FULL, nothing written, nothing deleted',async()=>{await withClearFx(async(fx)=>{
  assert.equal(NONCE_CAP,4096);
  const r=rig(fx,{nonces:nonceLines(4095)});assert.equal(r.ns.count(),4095);assert.equal(r.ns.full(),false);
  assert.equal((await r.cl.clear(stmt(r.T(1),r.c),'GOOD')).ok,true,'count 4095 -> allowed');assert.equal(r.ns.count(),4096);assert.equal(r.ns.full(),true);
  const before=readFileSync(fx.noncePath);const calls=r.calls.length;
  no(await r.cl.clear(stmt(r.T(2),r.c,{nonce:N(2)}),'GOOD'),K.NONCE_FULL,'count 4096 -> full');
  assert.equal(r.calls.length,calls,'refused before the signature');assert.deepEqual(readFileSync(fx.noncePath),before);assert.notEqual(r.bs.isBlocked(hx('k2')),null);
  assert.deepEqual(r.ns.record(sha('another')),{ok:false,code:NR.FULL},'the store itself refuses the 4097th');assert.deepEqual(readFileSync(fx.noncePath),before);
  assert.equal(r.ns.has(nh(0)),true,'the oldest nonce is still there');
  r.close();
});});
test('nonce store: recording a nonce that is already there is NONCE_DUPLICATE and writes nothing',async()=>{await withClearFx(async(fx)=>{
  const r=rig(fx,{nonces:nonceLines(3)});const before=readFileSync(fx.noncePath);
  assert.deepEqual(r.ns.record(nh(1)),{ok:false,code:NR.DUP});assert.deepEqual(readFileSync(fx.noncePath),before);assert.equal(r.ns.count(),3);
  assert.deepEqual(r.ns.record('xyz'),{ok:false,code:NR.BAD},'a malformed hash is refused');r.close();
});});
test('nonce cap: a store opened with exactly 4096 is full at once; 4097 lines are refused at start-up (STARTUP_NONCE_TOO_MANY)',async()=>{await withClearFx(async(fx)=>{
  let r=rig(fx,{nonces:nonceLines(4096)});no(await r.cl.clear(stmt(r.T(1),r.c),'GOOD'),K.NONCE_FULL);assert.equal(r.calls.length,0);r.close();
  fx.writeNonces(nonceLines(4097));const o=openNonceStoreCore({...fx.cfg().nonce_store,exists:true},{ownerUid:REAL,now:()=>T0});
  assert.deepEqual([o.ok,o.code,o.stderr],[false,NS.TOO_MANY,NS.TOO_MANY+'\n']);
});});
test('signature: false, a throw, or a non-true value is CLEAR_VERIFY_FAILED and NO nonce is recorded; the verifier gets NS_CLEAR and the principal',async()=>{await withClearFx(async(fx)=>{
  for(const [n,v] of [['false',async()=>false],['throws',async()=>{throw new Error('ssh-keygen gone');}],['sync throw',()=>{throw new Error('x');}],['"true" string',async()=>'true'],['1',async()=>1],['not a function',null]]){
    const r=rig(fx,{verifier:v});no(await r.cl.clear(stmt(r.T(1),r.c),'GOOD'),K.VERIFY,n);assert.equal(r.ns.count(),0,n);assert.notEqual(r.bs.isBlocked(hx('k1')),null,n);r.close();}
  const r=rig(fx);assert.equal((await r.cl.clear(stmt(r.T(1),r.c),'GOOD')).ok,true);assert.deepEqual(r.calls,[{namespace:NS_CLEAR,principal:PRIN}]);
  no(await r.cl.clear(stmt(r.T(2),r.c,{nonce:N(2)}),'BAD'),K.VERIFY);assert.equal(r.ns.count(),1,'still only the first');r.close();
});});
// ---------- fsync and order ----------
function spyFs(fx,fail){
  const ops=[];const fdPath=new Map();const tag=(p)=>p===fx.noncePath?'nonce':p===fx.nstate?'nonce-dir':p===fx.blockPath?'block':p===fx.state?'block-dir':'other';
  const eio=()=>Object.assign(new Error('EIO'),{code:'EIO'});
  return {ops,fs:{
    openSync:(p,fl,m)=>{const fd=openSync(p,fl,m);fdPath.set(fd,p);return fd;},
    writeSync:(fd,...a)=>{const t=tag(fdPath.get(fd));ops.push('write '+t);if(fail.write===t)return 1;return writeSync(fd,...a);},
    fsyncSync:(fd)=>{const t=tag(fdPath.get(fd));ops.push('fsync '+t);if(fail.fsync===t)throw eio();return fsyncSync(fd);},
    closeSync:(fd)=>{fdPath.delete(fd);return closeSync(fd);}}};
}
test('fsync order: nonce write -> nonce file fsync -> nonce dir fsync -> clear write -> block file fsync -> block dir fsync',async()=>{await withClearFx(async(fx)=>{
  const fail={};const s=spyFs(fx,fail);const r=rig(fx,{fs:s.fs});s.ops.length=0;
  assert.equal((await r.cl.clear(stmt(r.T(1),r.c),'GOOD')).ok,true);
  assert.deepEqual(s.ops,['write nonce','fsync nonce','fsync nonce-dir','write block','fsync block','fsync block-dir']);r.close();
});});
test('fsync failure: nonce file fsync, nonce dir fsync, a short nonce write -> CLEAR_NONCE_FSYNC_FAILED, nothing cleared, and the process stays latched after fsync works again',async()=>{
  for(const f of [{fsync:'nonce'},{fsync:'nonce-dir'},{write:'nonce'}]){await withClearFx(async(fx)=>{
    const fail={};const s=spyFs(fx,fail);const r=rig(fx,{fs:s.fs});const n=JSON.stringify(f);Object.assign(fail,f);s.ops.length=0;
    no(await r.cl.clear(stmt(r.T(1),r.c),'GOOD'),K.NONCE_FSYNC,n);
    assert.notEqual(r.bs.isBlocked(hx('k1')),null,n+': the block stays');assert.equal(blockLines(fx).some((l)=>l.type==='clear'),false,n+': no clear event');
    assert.equal(s.ops.includes('write block'),false,n+': the block store was not written');
    delete fail.fsync;delete fail.write;
    no(await r.cl.clear(stmt(r.T(2),r.c,{nonce:N(2)}),'GOOD'),K.LATCHED,n+': latched although fsync works now');
    assert.notEqual(r.cl.latched(),null);r.close();
    const r2=rig(fx,{keep:true,clock:mkClock(r.c.t)});assert.notEqual(r2.bs.isBlocked(hx('k1')),null,n+': still blocked after a restart');r2.close();
  });}
});
test('fsync failure on the clear: block file fsync or block dir fsync -> CLEAR_STORE_WRITE_FAILED, the nonce is already durable (safe state), latched ',async()=>{
  for(const f of [{fsync:'block'},{fsync:'block-dir'}]){await withClearFx(async(fx)=>{
    const fail={};const s=spyFs(fx,fail);const r=rig(fx,{fs:s.fs});const n=JSON.stringify(f);Object.assign(fail,f);
    no(await r.cl.clear(stmt(r.T(1),r.c),'GOOD'),K.STORE_WRITE,n);assert.equal(r.ns.count(),1,n+': the nonce is recorded');
    delete fail.fsync;no(await r.cl.clear(stmt(r.T(2),r.c,{nonce:N(2)}),'GOOD'),K.LATCHED,n);r.close();
  });}
});
// ---------- tamper / missing latch ----------
test('latch: the nonce record deleted / replaced / appended to / truncated / hard-linked / symlinked / chmod-ed while open -> CLEAR_LATCHED, and it stays',async()=>{
  const tampers=[
    ['deleted',(fx)=>unlinkSync(fx.noncePath)],
    ['replaced (same bytes, new inode)',(fx)=>{const t=readFileSync(fx.noncePath);writeFileSync(fx.noncePath+'.n',t,{mode:0o600});renameSync(fx.noncePath+'.n',fx.noncePath);}],
    ['appended to',(fx)=>appendFileSync(fx.noncePath,nonceLines(2).split('\n')[1]+'\n')],
    ['truncated to zero',(fx)=>truncateSync(fx.noncePath,0)],
    ['a line edited (same size)',(fx)=>{const t=readFileSync(fx.noncePath,'latin1');const i=t.indexOf('"nonce_h":"')+11;writeFileSync(fx.noncePath,t.slice(0,i)+(t[i]==='0'?'1':'0')+t.slice(i+1),'latin1');}],
    ['a second hard link',(fx)=>linkSync(fx.noncePath,join(fx.nstate,'alias'))],
    ['replaced by a symlink',(fx)=>{const t=readFileSync(fx.noncePath);writeFileSync(join(fx.base,'n2'),t,{mode:0o600});unlinkSync(fx.noncePath);symlinkSync(join(fx.base,'n2'),fx.noncePath);}],
    ['chmod 0644',(fx)=>chmodSync(fx.noncePath,0o644)],['chmod 0400',(fx)=>chmodSync(fx.noncePath,0o400)],['dir chmod 0755',(fx)=>chmodSync(fx.nstate,0o755)],
  ];
  for(const [n,t] of tampers){await withClearFx(async(fx)=>{
    const r=rig(fx,{nonces:nonceLines(1)});t(fx);
    no(await r.cl.clear(stmt(r.T(1),r.c),'GOOD'),K.LATCHED,n);assert.notEqual(r.bs.isBlocked(hx('k1')),null,n);assert.equal(r.calls.length,0,n);
    no(await r.cl.clear(stmt(r.T(2),r.c,{nonce:N(2)}),'GOOD'),K.LATCHED,n+' (sticky)');r.close();
  });}
});
test('latch: the block record appended to / truncated / deleted / a line edited / replaced while open -> CLEAR_LATCHED',async()=>{
  const tampers=[
    ['appended to',(fx)=>appendFileSync(fx.blockPath,'{"x":1}\n')],['truncated by one line',(fx)=>{const t=readFileSync(fx.blockPath,'utf8').split('\n');t.splice(-2,1);writeFileSync(fx.blockPath,t.join('\n'));}],
    ['deleted',(fx)=>unlinkSync(fx.blockPath)],
    ['the unknown cause rewritten (same size)',(fx)=>{const t=readFileSync(fx.blockPath,'latin1');const i=t.indexOf(hx('k1'));writeFileSync(fx.blockPath,t.slice(0,i)+(t[i]==='0'?'1':'0')+t.slice(i+1),'latin1');}],
    ['replaced (same bytes, new inode)',(fx)=>{const t=readFileSync(fx.blockPath);writeFileSync(fx.blockPath+'.n',t,{mode:0o600});renameSync(fx.blockPath+'.n',fx.blockPath);}],
  ];
  for(const [n,t] of tampers){await withClearFx(async(fx)=>{
    const r=rig(fx);t(fx);no(await r.cl.clear(stmt(r.T(1),r.c),'GOOD'),K.LATCHED,n);assert.equal(r.ns.count(),0,n+': no nonce recorded');
    no(await r.cl.clear(stmt(r.T(2),r.c,{nonce:N(2)}),'GOOD'),K.LATCHED,n+' (sticky)');r.close();
  });}
});
// ---------- nonce store start-up ----------
test('nonce store start-up refusals (rc 2, one code): missing when configured as existing, symlink, hard link, mode, dir mode, torn tail, broken chain, duplicate, bad line, foreign owner',async()=>{
  const cases=[
    ['missing',NS.MISSING,(fx)=>{}],
    ['symlink',NS.SYMLINK,(fx)=>{writeFileSync(join(fx.base,'n'),'',{mode:0o600});symlinkSync(join(fx.base,'n'),fx.noncePath);}],
    ['hard link',NS.HARDLINK,(fx)=>{fx.writeNonces(nonceLines(1));linkSync(fx.noncePath,join(fx.nstate,'b'));}],
    ['mode 0644',NS.BAD_MODE,(fx)=>{fx.writeNonces(nonceLines(1));chmodSync(fx.noncePath,0o644);}],
    ['dir mode 0755',NS.BAD_MODE,(fx)=>{fx.writeNonces(nonceLines(1));chmodSync(fx.nstate,0o755);}],
    ['torn tail',NS.TORN_TAIL,(fx)=>fx.writeNonces(nonceLines(2).slice(0,-1))],
    ['broken chain',NS.CHAIN_BAD,(fx)=>{const t=nonceLines(2);const i=t.lastIndexOf('"h":"')+5;fx.writeNonces(t.slice(0,i)+(t[i]==='0'?'1':'0')+t.slice(i+1));}],
    ['duplicate nonce',NS.DUP,(fx)=>fx.writeNonces(nonceText([{nonce_h:nh(1),at:new Date(T0).toISOString()},{nonce_h:nh(1),at:new Date(T0).toISOString()}]))],
    ['not JSON',NS.LINE_BAD,(fx)=>fx.writeNonces('nope\n')],
    ['foreign owner',NS.NOT_OWNER,(fx)=>fx.writeNonces(nonceLines(1))],
  ];
  for(const [n,code,setup] of cases){await withClearFx(async(fx)=>{setup(fx);
    const o=openNonceStoreCore({...fx.cfg().nonce_store,exists:true},{ownerUid:n==='foreign owner'?(p)=>p===fx.noncePath?REAL+1:REAL:REAL,now:()=>T0});
    assert.deepEqual([o.ok,o.rc,o.code,o.stderr],[false,2,code,code+'\n'],n);});}
  await withClearFx(async(fx)=>{const o=openNonceStoreCore(fx.cfg().nonce_store,{ownerUid:REAL,now:()=>T0});assert.equal(o.ok,true,'missing + exists:false -> created');
    assert.equal(o.store.count(),0);o.store.close();assert.equal((readFileSync(fx.noncePath).length),0);});
});
// ---------- SINK_FAILED -> unknown, write-once ----------
test('outcome map: SINK_FAILED is always unknown; refused only for the before-send allow-list or the Guard NON_OVERRIDABLE; everything else unknown',()=>{
  const NO='NON_OVERRIDABLE';const m=(ret)=>{const x=mapApproveResult(ret,{nonOverridable:NO});return x.record?x.status:'not-recorded';};
  assert.equal(m({decision:'EXECUTED'}),'executed');assert.equal(m({decision:'SESSION_CLOSED',reasons:['SESSION_CLOSED']}),'refused');
  for(const r0 of REFUSED_BEFORE_SEND)assert.equal(m({decision:'DENY',reasons:[r0,'REISSUE_REQUIRED']}),'refused',r0);
  assert.equal(m({decision:'DENY',reasons:[NO,'HIJACK.REPLAY'],non_overridable:true}),'refused');
  for(const [n,ret] of [['SINK_FAILED',{decision:'DENY',reasons:['SINK_FAILED'],detail:'secret'}],['SINK_FAILED after an allow-listed first reason',{decision:'DENY',reasons:['EXPIRED','SINK_FAILED']}],
      ['SINK_FAILED with EXECUTED decision',{decision:'EXECUTED',reasons:['SINK_FAILED']}],['SINK_FAILED + non_overridable',{decision:'DENY',reasons:[NO,'SINK_FAILED'],non_overridable:true}],
      ['NO_PENDING',{decision:'DENY',reasons:['NO_PENDING']}],['UNKNOWN_DELIVERY',{decision:'UNKNOWN_DELIVERY',attempt_ref:'a1'}],['SENT_SEAL_INCOMPLETE',{decision:'SENT_SEAL_INCOMPLETE'}],
      ['OBSERVED',{decision:'OBSERVED'}],['unknown reason',{decision:'DENY',reasons:['WHATEVER']}],['allow-listed + another reason',{decision:'DENY',reasons:['EXPIRED','OTHER']}],
      ['NON_OVERRIDABLE without the flag',{decision:'DENY',reasons:[NO]}],['BAD_REQUEST TABLE_RELEASE_OFF (U-2)',{decision:'DENY',reasons:['BAD_REQUEST','TABLE_RELEASE_OFF']}],
      ['reasons not an array',{decision:'DENY',reasons:'EXPIRED'}],['non-string reason',{decision:'DENY',reasons:['EXPIRED',5]}],['null',null],['string','EXECUTED'],['no decision',{}],['lower-case executed',{decision:'executed'}]])
    assert.equal(m(ret),'unknown',n);
  assert.equal(mapApproveResult({decision:'DENY',reasons:[NO,'X'],non_overridable:true}).status,'unknown','without the Guard identifier path (A) never matches');
  assert.equal(m({decision:'DENY',reasons:['APPROVAL_SCREEN_RECORD_REQUIRED']}),'not-recorded');
  const x=mapApproveResult({decision:'DENY',reasons:['SINK_FAILED'],detail:'secret https://example.invalid/x'});assert.deepEqual(x,{record:true,status:'unknown',code:'SINK_FAILED',attempt_ref:'none'},'the detail is never recorded');
  assert.equal(mapApproveResult({get decision(){throw new Error('boom');}}).status,'unknown');
});
test('SINK_FAILED: recorded as unknown with an OUTCOME_UNKNOWN block; a later EXECUTED for the same nonce is refused (write-once); only a signed clear removes the block',async()=>{await withClearFx(async(fx)=>{
  fx.writeBlocks(build([START(T0)]).text);const c=mkClock();
  let o=openBlockStoreCore(fx.cfg().block_store,{ownerUid:REAL,now:c.now});const bs=o.store;
  const item={key:hx('kS'),nh:hx('nS'),tool:'git_push'};
  assert.deepEqual(recordApproveOutcome(bs,item,{decision:'DENY',reasons:['SINK_FAILED'],detail:'x'}),{ok:true,status:'unknown'});
  const blk=bs.isBlocked(item.key);assert.equal(blk.cause,'OUTCOME_UNKNOWN');assert.equal(bs.outcomeOf(item.nh),'unknown');
  for(const later of [{decision:'EXECUTED'},{decision:'DENY',reasons:['EXPIRED','REISSUE_REQUIRED']},{decision:'DENY',reasons:['SINK_FAILED']}]){
    const r=recordApproveOutcome(bs,item,later);assert.equal(r.ok,false,JSON.stringify(later));assert.ok([R.OUTCOME_CONFLICT,R.BLOCK_AFTER_OUTCOME].includes(r.code),r.code);}
  assert.equal(bs.outcomeOf(item.nh),'unknown','never overwritten');assert.notEqual(bs.isBlocked(item.key),null,'still blocked');bs.close();
  const r=rig(fx,{keep:true,clock:c});const target=item.key+':'+blk.block_sha256;
  no(await r.cl.clear(stmt(target,r.c),'BAD'),K.VERIFY,'an unsigned clear does not remove it');
  assert.equal((await r.cl.clear(stmt(target,r.c),'GOOD')).ok,true,'the signed clear does');assert.equal(r.bs.isBlocked(item.key),null);r.close();
  const reopened=openBlockStoreCore(fx.cfg().block_store,{ownerUid:REAL,now:c.now});assert.equal(reopened.store.isBlocked(item.key),null,'and it stays cleared after a restart');
  assert.equal(reopened.store.outcomeOf(item.nh),'unknown','the unknown outcome itself is still recorded');reopened.store.close();
});});
test('outcome: an EXECUTED / refused outcome removes only an OUTCOME_NOT_OBSERVED block; an unknown supersedes NOT_OBSERVED of the same nh; APPROVAL_SCREEN_RECORD_REQUIRED writes nothing',async()=>{await withClearFx(async(fx)=>{
  const b=build([START(T0),BLOCK(1,'OUTCOME_NOT_OBSERVED',T0+1000),BLOCK(2,'OUTCOME_NOT_OBSERVED',T0+2000)]);fx.writeBlocks(b.text);
  const o=openBlockStoreCore(fx.cfg().block_store,{ownerUid:REAL,now:mkClock().now});const bs=o.store;
  assert.deepEqual(recordApproveOutcome(bs,{key:hx('k1'),nh:hx('n1'),tool:'git_push'},{decision:'EXECUTED'}),{ok:true,status:'executed'});assert.equal(bs.isBlocked(hx('k1')),null);
  assert.deepEqual(recordApproveOutcome(bs,{key:hx('k2'),nh:hx('n2'),tool:'git_push'},{decision:'DENY',reasons:['SINK_FAILED']}),{ok:true,status:'unknown'});assert.equal(bs.isBlocked(hx('k2')).cause,'OUTCOME_UNKNOWN');
  const sz=readFileSync(fx.blockPath).length;
  assert.deepEqual(recordApproveOutcome(bs,{key:hx('k3'),nh:hx('n3'),tool:'git_push'},{decision:'DENY',reasons:['APPROVAL_SCREEN_RECORD_REQUIRED']}),{ok:true,recorded:false});
  assert.equal(readFileSync(fx.blockPath).length,sz,'nothing written');bs.close();
});});
// ---------- cross-check and the owner admin session (real ssh-keygen, fake keys) ----------
test('start-up cross-check: a clear event whose nonce is not in the nonce store is STARTUP_CLEAR_WITHOUT_NONCE ',async()=>{await withClearFx(async(fx)=>{
  const b=build([START(T0),BLOCK(1,'OUTCOME_UNKNOWN',T0+1000)]);const withClear=build([START(T0),BLOCK(1,'OUTCOME_UNKNOWN',T0+1000),CLEAR(1,b.blockSha[1],T0+5000)]);
  fx.writeBlocks(withClear.text);const c=mkClock();
  const env={ownerUid:REAL,now:c.now,mono:c.mono,rootUid:REAL,sigDir:fx.sig,proc:fakeProc()};
  const r=await clearCore(fx.cfg(),{statement:Buffer.from('x'),signature:'x'},env);assert.deepEqual([r.ok,r.rc,r.code],[false,2,K.WITHOUT_NONCE]);
  assert.equal(existsSync(fx.lockPath),false,'the lock is released');
  fx.writeNonces(nonceText([{nonce_h:hx('c1'),at:new Date(T0).toISOString()}]));
  const bo=openBlockStoreCore(fx.cfg().block_store,{ownerUid:REAL,now:c.now}),no2=openNonceStoreCore({...fx.cfg().nonce_store,exists:true},{ownerUid:REAL,now:c.now});
  assert.equal(crossCheckStores(bo.store,no2.store),null,'with the nonce present the stores agree');no2.store.close();bo.store.close();
});});
const sessionEnv=(fx,c,o={})=>({ownerUid:REAL,now:c.now,mono:c.mono,rootUid:REAL,sigDir:fx.sig,proc:fakeProc(),...o});
test('owner admin session (real ssh-keygen): a statement signed by the owner key in NS_CLEAR clears the block; the shell sees it at its next start; no lock is left',async()=>{await withClearFx(async(fx)=>{
  const b=BLOCKS();fx.writeBlocks(b.text);const c=mkClock();const s=stmt(hx('k1')+':'+b.blockSha[1],c);
  const r=await clearCore(fx.cfg(),{statement:s,signature:sign(OWNER,NS_CLEAR,s)},sessionEnv(fx,c));assert.deepEqual(r,{ok:true,rc:0,key:hx('k1')});
  assert.equal(existsSync(fx.lockPath),false);
  const o=openBlockStoreCore(fx.cfg().block_store,{ownerUid:REAL,now:c.now});assert.equal(o.store.isBlocked(hx('k1')),null);assert.notEqual(o.store.isBlocked(hx('k2')),null);
  assert.deepEqual(o.store.clearNonces(),[nonceHash(N(1))]);o.store.close();
  const n=openNonceStoreCore({...fx.cfg().nonce_store,exists:true},{ownerUid:REAL,now:c.now});assert.equal(n.store.count(),1);assert.equal(n.store.has(nonceHash(N(1))),true);n.store.close();
  assert.equal(readFileSync(fx.noncePath,'utf8').includes(N(1)),false,'the nonce itself is never written, only its hash');
});});
test('owner admin session (real ssh-keygen): other namespaces, another key, a revoked key, changed bytes -> CLEAR_VERIFY_FAILED and no nonce recorded',async()=>{
  const cases=[
    ['approve namespace',(s)=>sign(OWNER,NS_APPROVE,s)],['task namespace',(s)=>sign(OWNER,NS_TASK,s)],['test namespace',(s)=>sign(OWNER,NS_TEST,s)],
    ['a key not in allowed_signers',(s)=>sign(OWNER2,NS_CLEAR,s)],['signature of other bytes',(s)=>sign(OWNER,NS_CLEAR,Buffer.from(s.toString('latin1').replace('nonce='+N(1),'nonce='+N(9)),'latin1'))],
    ['garbage',()=>'-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n'],['not a signature',()=>'hello'],
  ];
  for(const [n,sig] of cases){await withClearFx(async(fx)=>{
    const b=BLOCKS();fx.writeBlocks(b.text);const c=mkClock();const s=stmt(hx('k1')+':'+b.blockSha[1],c);
    const r=await clearCore(fx.cfg(),{statement:s,signature:sig(s)},sessionEnv(fx,c));assert.deepEqual([r.ok,r.code],[false,K.VERIFY],n);
    assert.equal(readFileSync(fx.noncePath).length,0,n+': no nonce');assert.equal(blockLines(fx).some((l)=>l.type==='clear'),false,n);});}
  await withClearFx({krl:KRL_REVOKE_OWNER},async(fx)=>{const b=BLOCKS();fx.writeBlocks(b.text);const c=mkClock();const s=stmt(hx('k1')+':'+b.blockSha[1],c);
    const r=await clearCore(fx.cfg(),{statement:s,signature:sign(OWNER,NS_CLEAR,s)},sessionEnv(fx,c));assert.deepEqual([r.ok,r.code],[false,K.VERIFY],'the owner key is revoked in the KRL');});
});
test('owner admin session: refused while the shell holds the lock (STARTUP_LOCK_HELD), nothing written; verifier set-up failures are one code (rc 2)',async()=>{await withClearFx(async(fx)=>{
  const b=BLOCKS();fx.writeBlocks(b.text);const c=mkClock();const s=stmt(hx('k1')+':'+b.blockSha[1],c);const sig=sign(OWNER,NS_CLEAR,s);
  const held=acquireInstanceLock(fx.lockPath,{ownerUid:REAL,now:c.now,proc:fakeProc()});assert.equal(held.ok,true);const before=readFileSync(fx.blockPath);
  const r=await clearCore(fx.cfg(),{statement:s,signature:sig},sessionEnv(fx,c));assert.deepEqual([r.ok,r.rc,r.code,r.stderr],[false,2,L.HELD,L.HELD+'\n']);
  assert.deepEqual(readFileSync(fx.blockPath),before);assert.equal(existsSync(fx.noncePath),false);held.release();
  for(const [n,cfg,env,code] of [['principal differs from the profile',fx.cfg({oc:{principal:PRIN2}}),{},'PROFILE_PRINCIPAL_MISMATCH'],['namespace not NS_CLEAR',fx.cfg({oc:{namespace:'immune-guard-mcp-clear-v2'}}),{},'CLEAR_NAMESPACE_MISMATCH'],
      ['ssh-keygen missing',fx.cfg(),{sshKeygen:'/nonexistent/ssh-keygen'},'SSH_KEYGEN_MISSING'],['signer files not root-owned (production rootUid 0)',fx.cfg(),{rootUid:0},'NOT_ROOT_OWNED']]){
    const x=await clearCore(cfg,{statement:s,signature:sig},sessionEnv(fx,c,env));assert.deepEqual([x.ok,x.rc,x.code,x.stderr],[false,2,code,code+'\n'],n);assert.equal(existsSync(fx.lockPath),false,n+': lock released');}
  const ok=await clearCore(fx.cfg(),{statement:s,signature:sig},sessionEnv(fx,c));assert.equal(ok.ok,true,'the same inputs pass once the lock is free and the set-up is right');
});});
