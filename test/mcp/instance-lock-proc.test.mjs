// what the lock records (pid, start time from /proc/<pid>/stat field 22, boot_id) and the shared removal function.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,writeFileSync,unlinkSync,symlinkSync,linkSync,existsSync,chmodSync} from 'node:fs';
import {join} from 'node:path';
import {acquireInstanceLock,removeLockIfSame,parseProcStart,LOCK_CODES as L} from '../../src/mcp/instance-lock.mjs';
import {withFx,T0,REAL} from './helpers/store-fx.mjs';
import {lstatSync} from 'node:fs';
import {BOOT,statText} from './helpers/proc-fx.mjs';
const env=(o={})=>({ownerUid:REAL,now:()=>T0,...o});
const okProc=(start='4242',boot=BOOT)=>({readStat:(pid)=>statText(pid,start),readBootId:()=>boot});

test('U3b lock: parseProcStart takes field 22 counted after the LAST ")" (a comm with spaces and parentheses cannot shift it); garbage gives null',()=>{
  assert.equal(parseProcStart(statText(5,'123456')),'123456');
  assert.equal(parseProcStart(statText(5,'777','a b) S 1 (c')),'777','comm "a b) S 1 (c"');
  assert.equal(parseProcStart(statText(5,'8','x)')),'8');
  for(const bad of [undefined,null,5,'',' ','5 (x S 1','5 (x) S 1 2 3',statText(5,'12a'),statText(5,''),statText(5,'-1'),statText(5,'1'.repeat(21)),'no paren at all 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2'])
    assert.equal(parseProcStart(bad),null,JSON.stringify(bad));
  const own=readFileSync('/proc/self/stat','utf8');const want=own.slice(own.lastIndexOf(')')+2).split(' ')[19];
  assert.equal(parseProcStart(own),want,'the real /proc/self/stat, parsed independently here');
});
test('U3b lock: the lock file records pid, started_at, proc_start (field 22) and boot_id, in that order, from /proc (real read, independent check)',async()=>{await withFx(async(fx)=>{
  const a=acquireInstanceLock(fx.lockPath,env());assert.equal(a.ok,true);
  const own=readFileSync('/proc/self/stat','utf8');const start=own.slice(own.lastIndexOf(')')+2).split(' ')[19];const boot=readFileSync('/proc/sys/kernel/random/boot_id','utf8').trim();
  const raw=readFileSync(fx.lockPath,'utf8');assert.equal(raw,JSON.stringify({pid:process.pid,started_at:new Date(T0).toISOString(),proc_start:start,boot_id:boot})+'\n');
  a.release();
  const b=acquireInstanceLock(fx.lockPath,env({pid:31337,proc:okProc('99')}));assert.equal(b.ok,true);
  assert.deepEqual(JSON.parse(readFileSync(fx.lockPath,'utf8')),{pid:31337,started_at:new Date(T0).toISOString(),proc_start:'99',boot_id:BOOT},'values come from the proc seam for the pid given');b.release();
});});
test('U3b lock: if the start time or the boot_id cannot be read the lock is NOT taken (fail-closed), and no file is left',async()=>{await withFx(async(fx)=>{
  const thr=()=>{throw Object.assign(Error('x'),{code:'EACCES'});};
  for(const [n,proc] of [['stat throws',{readStat:thr,readBootId:()=>BOOT}],['boot throws',{readStat:(p)=>statText(p,'1'),readBootId:thr}],['stat garbage',{readStat:()=>'garbage',readBootId:()=>BOOT}],
    ['boot garbage',{readStat:(p)=>statText(p,'1'),readBootId:()=>'not-a-uuid'}],['boot not a string',{readStat:(p)=>statText(p,'1'),readBootId:()=>5}],['start not digits',{readStat:(p)=>statText(p,'12x'),readBootId:()=>BOOT}]]){
    assert.deepEqual(acquireInstanceLock(fx.lockPath,env({proc})),{ok:false,code:L.PROC},n);assert.equal(existsSync(fx.lockPath),false,n+': nothing created');}
});});
test('U3b lock: removeLockIfSame removes only the very file it was given (replaced file, symlink, extra hard link are left alone)',async()=>{await withFx(async(fx)=>{
  const fs={lstatSync,unlinkSync};
  const a=acquireInstanceLock(fx.lockPath,env({proc:okProc()}));const st=lstatSync(fx.lockPath);const mine={ino:st.ino,dev:st.dev};
  assert.equal(removeLockIfSame(fs,fx.lockPath,{ino:st.ino+1,dev:st.dev}),false,'another inode');assert.equal(existsSync(fx.lockPath),true);
  assert.equal(removeLockIfSame(fs,fx.lockPath,{ino:st.ino,dev:st.dev+1}),false,'another device');assert.equal(existsSync(fx.lockPath),true);
  linkSync(fx.lockPath,join(fx.lockDir,'alias'));assert.equal(removeLockIfSame(fs,fx.lockPath,mine),false,'two names');assert.equal(existsSync(fx.lockPath),true);unlinkSync(join(fx.lockDir,'alias'));
  unlinkSync(fx.lockPath);symlinkSync(join(fx.lockDir,'t'),fx.lockPath);assert.equal(removeLockIfSame(fs,fx.lockPath,mine),false,'symlink');assert.equal(lstatSync(fx.lockPath).isSymbolicLink(),true);unlinkSync(fx.lockPath);
  writeFileSync(fx.lockPath,'x',{mode:0o600});assert.equal(removeLockIfSame(fs,fx.lockPath,mine),false,'a different file at the path');assert.equal(readFileSync(fx.lockPath,'utf8'),'x');
  const s2=lstatSync(fx.lockPath);assert.equal(removeLockIfSame(fs,fx.lockPath,{ino:s2.ino,dev:s2.dev}),true,'the same file: removed');assert.equal(existsSync(fx.lockPath),false);
  assert.equal(removeLockIfSame(fs,fx.lockPath,mine),false,'nothing there');void a;
});});
