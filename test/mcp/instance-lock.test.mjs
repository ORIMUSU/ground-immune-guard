// Single-instance lock.
import test from 'node:test';
import assert from 'node:assert/strict';
import {writeFileSync,readFileSync,unlinkSync,symlinkSync,chmodSync,existsSync,statSync,linkSync,lstatSync} from 'node:fs';
import {join} from 'node:path';
import {acquireInstanceLock,LOCK_CODES as L} from '../../src/mcp/instance-lock.mjs';
import {withFx,build,START,BLOCK,T0,REAL} from './helpers/store-fx.mjs';
const env=(o={})=>({ownerUid:REAL,now:()=>T0,...o});
test('lock: created O_EXCL 0600 with pid and start time; a second taker (a second shell or the admin command) is refused and leaves the lock alone',async()=>{await withFx(async(fx)=>{
  const a=acquireInstanceLock(fx.lockPath,env());assert.equal(a.ok,true);
  const st=statSync(fx.lockPath);assert.equal(st.mode&0o7777,0o600);assert.equal(st.nlink,1);
  {const own=readFileSync('/proc/self/stat','utf8');const ps=own.slice(own.lastIndexOf(')')+2).split(' ')[19];const boot=readFileSync('/proc/sys/kernel/random/boot_id','utf8').trim();
   assert.deepEqual(JSON.parse(readFileSync(fx.lockPath,'utf8')),{pid:process.pid,started_at:new Date(T0).toISOString(),proc_start:ps,boot_id:boot},'pid, start time (field 22 of /proc/<pid>/stat) and boot_id are recorded');}
  const ino=st.ino;const b=acquireInstanceLock(fx.lockPath,env());assert.deepEqual(b,{ok:false,code:L.HELD});
  assert.equal(statSync(fx.lockPath).ino,ino,'the refused taker did not remove or replace the holder\'s lock');assert.equal(a.stillHeld(),true);
  assert.equal(a.release(),true);assert.equal(existsSync(fx.lockPath),false);assert.equal(a.stillHeld(),false);assert.equal(a.release(),false,'release is once');
  const c=acquireInstanceLock(fx.lockPath,env());assert.equal(c.ok,true,'free again');c.release();
});});
test('lock: a stale lock is never reclaimed by the code (U-6 stale handling is open): it stays and the taker is refused',async()=>{await withFx(async(fx)=>{
  writeFileSync(fx.lockPath,JSON.stringify({pid:999999,started_at:'2020-01-01T00:00:00.000Z'})+'\n',{mode:0o600});
  assert.deepEqual(acquireInstanceLock(fx.lockPath,env()),{ok:false,code:L.HELD});assert.equal(existsSync(fx.lockPath),true);
  writeFileSync(fx.lockPath+'.x','x');unlinkSync(fx.lockPath);symlinkSync(fx.lockPath+'.x',fx.lockPath);   // a symlink (even to a real file) at the lock path: O_EXCL|O_NOFOLLOW -> held, target untouched
  assert.deepEqual(acquireInstanceLock(fx.lockPath,env()),{ok:false,code:L.HELD});assert.equal(readFileSync(fx.lockPath+'.x','utf8'),'x');
  unlinkSync(fx.lockPath);symlinkSync(join(fx.lockDir,'dangling'),fx.lockPath);assert.deepEqual(acquireInstanceLock(fx.lockPath,env()),{ok:false,code:L.HELD});assert.equal(existsSync(join(fx.lockDir,'dangling')),false,'a dangling symlink is not followed to create the target');
});});
test('lock: the parent directory is checked again (symlink, wrong type, foreign owner, group/other writable); a release never removes a lock that is not ours',async()=>{await withFx(async(fx)=>{
  const lp=(d)=>join(d,'shell.lock');
  chmodSync(fx.lockDir,0o770);assert.deepEqual(acquireInstanceLock(fx.lockPath,env()),{ok:false,code:L.PARENT});chmodSync(fx.lockDir,0o707);assert.deepEqual(acquireInstanceLock(fx.lockPath,env()),{ok:false,code:L.PARENT});chmodSync(fx.lockDir,0o700);
  assert.deepEqual(acquireInstanceLock(fx.lockPath,env({ownerUid:REAL+1})),{ok:false,code:L.PARENT});
  const link=join(fx.base,'llink');symlinkSync(fx.lockDir,link);assert.deepEqual(acquireInstanceLock(lp(link),env()),{ok:false,code:L.PARENT});
  const f=join(fx.base,'afile');writeFileSync(f,'x',{mode:0o700});assert.deepEqual(acquireInstanceLock(lp(f),env()),{ok:false,code:L.PARENT});
  assert.equal(existsSync(fx.lockPath),false,'no lock was left behind by any refusal');
  const a=acquireInstanceLock(fx.lockPath,env());unlinkSync(fx.lockPath);writeFileSync(fx.lockPath,'someone else',{mode:0o600});
  assert.equal(a.stillHeld(),false,'replaced');assert.equal(a.release(),false);assert.equal(readFileSync(fx.lockPath,'utf8'),'someone else','not removed');
  unlinkSync(fx.lockPath);const b=acquireInstanceLock(fx.lockPath,env());linkSync(fx.lockPath,join(fx.lockDir,'alias'));assert.equal(b.stillHeld(),false,'a second name: not held');assert.equal(b.release(),false);
});});
test('lock: a bad created file (nlink, owner, mode), a failed write, a failed create leave no lock behind',async()=>{
  await withFx(async(fx)=>{
    const {fstatSync}=await import('node:fs');
    const fake=(o)=>({fstatSync:(fd)=>{const s=fstatSync(fd);return Object.assign(Object.create(Object.getPrototypeOf(s)),s,o);}});
    for(const [n,o] of [['nlink',{nlink:2}],['mode',{mode:0o100644}],['owner',{uid:REAL+1}],['not a file',{isFile:()=>false}]]){
      const r=acquireInstanceLock(fx.lockPath,env({fs:fake(o)}));assert.deepEqual(r,{ok:false,code:L.BAD},n);assert.equal(existsSync(fx.lockPath),false,n+': removed');}
    assert.deepEqual(acquireInstanceLock(fx.lockPath,env({fs:{writeSync:()=>0}})),{ok:false,code:L.WRITE_FAILED});assert.equal(existsSync(fx.lockPath),false);
    assert.deepEqual(acquireInstanceLock(fx.lockPath,env({fs:{openSync:()=>{throw Object.assign(Error('x'),{code:'EACCES'});}}})),{ok:false,code:L.CREATE_FAILED});
    assert.deepEqual(acquireInstanceLock(fx.lockPath,env({fs:{fsyncSync:()=>{throw Error('EIO');}}})),{ok:false,code:L.CREATE_FAILED});assert.equal(existsSync(fx.lockPath),false);
    {let n=0;assert.deepEqual(acquireInstanceLock(fx.lockPath,env({fs:{fsyncSync:()=>{if(++n===2)throw Error('EIO');}}})),{ok:false,code:L.CREATE_FAILED},'only the directory fsync (the second) fails');assert.equal(n,2);assert.equal(existsSync(fx.lockPath),false);}
  });
});
