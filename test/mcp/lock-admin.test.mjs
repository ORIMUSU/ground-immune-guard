// `mcp-shell-admin release-stale-lock` — manual release of a stale lock, refusals, the one logged line.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,writeFileSync,unlinkSync,symlinkSync,linkSync,existsSync,chmodSync,fstatSync,lstatSync,readdirSync,openSync,readSync,constants as FC} from 'node:fs';
import {join,dirname} from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {releaseStaleLockCore,ADMIN_CODES as A} from '../../src/mcp/lock-admin.mjs';
import {releaseStaleLock} from '../../src/mcp/lock-admin-prod.mjs';
import {runAdmin} from '../../src/mcp/admin.mjs';
import {acquireInstanceLock,LOCK_CODES as L} from '../../src/mcp/instance-lock.mjs';
import {openBlockStoreCore,STORE_CODES as S,RUNTIME_CODES as R,ADMIN_LOG_BYTES} from '../../src/mcp/block-store-core.mjs';
import {withFx,build,START,BLOCK,CLEAR,iso,T0,mkClock,REAL} from './helpers/store-fx.mjs';
import {BOOT,BOOT2,fakeProc} from './helpers/proc-fx.mjs';
const ROOT=join(dirname(fileURLToPath(import.meta.url)),'..','..');
const OLD_PID=4242,OLD_START='777777';
const rec=(o={})=>({pid:OLD_PID,started_at:iso(T0-5000),proc_start:OLD_START,boot_id:BOOT,...o});
const writeLock=(fx,r,{mode=0o600,raw}={})=>{try{chmodSync(fx.lockPath,0o600);}catch{}writeFileSync(fx.lockPath,raw??JSON.stringify(r)+'\n',{mode});chmodSync(fx.lockPath,mode);};
const cfgOf=(fx,exists=false)=>({lock_path:fx.lockPath,block_store:{path:fx.path,dir:fx.dir,exists}});
const envOf=(fx,o={})=>({ownerUid:REAL,now:mkClock().now,proc:fakeProc(),...o});
const refused=(r,code,n='')=>assert.deepEqual([r.ok,r.rc,r.code,r.stderr],[false,2,code,code+'\n'],n);
const lockBytes=(fx)=>readFileSync(fx.lockPath,'utf8');
const lines=(fx)=>readFileSync(fx.path,'utf8').split('\n').filter(Boolean).map((l)=>JSON.parse(l));

test('U3b admin: a lock whose pid is alive with the same start time and the same boot_id is REFUSED; the lock and the store are untouched',async()=>{await withFx(async(fx)=>{
  writeLock(fx,rec());const before=lockBytes(fx);
  refused(releaseStaleLockCore(cfgOf(fx),envOf(fx,{proc:fakeProc({alive:{[OLD_PID]:OLD_START}})})),A.ALIVE);
  assert.equal(lockBytes(fx),before);assert.equal(existsSync(fx.path),false,'no store opened, nothing logged');
  assert.deepEqual(acquireInstanceLock(fx.lockPath,{ownerUid:REAL,now:()=>T0,proc:fakeProc()}),{ok:false,code:L.HELD},'and the shell still cannot take it');
});});
test('U3b admin: a dead pid (no /proc entry) is released, ONE lock_release line is appended, and no lock is left behind',async()=>{await withFx(async(fx)=>{
  writeLock(fx,rec());
  const r=releaseStaleLockCore(cfgOf(fx),envOf(fx));assert.deepEqual(r,{ok:true,reason:'DEAD'});
  assert.equal(existsSync(fx.lockPath),false,'released, and the admin removed its own lock');
  const want=build([START(T0),{type:'lock_release',pid:OLD_PID,proc_start:OLD_START,boot_id:BOOT,reason:'DEAD',at:iso(T0)}]).text;
  assert.equal(readFileSync(fx.path,'utf8'),want,'exactly: the admin session start line and ONE lock_release line (independent builder)');
  const a=acquireInstanceLock(fx.lockPath,{ownerUid:REAL,now:()=>T0,proc:fakeProc()});assert.equal(a.ok,true,'a shell can start again');a.release();
});});
test('U3b admin: a reused pid (alive with ANOTHER start time) is released and logged as START_TIME',async()=>{await withFx(async(fx)=>{
  writeLock(fx,rec());const r=releaseStaleLockCore(cfgOf(fx),envOf(fx,{proc:fakeProc({alive:{[OLD_PID]:'888888'}})}));assert.deepEqual(r,{ok:true,reason:'START_TIME'});
  assert.equal(existsSync(fx.lockPath),false);const l=lines(fx);
  assert.deepEqual(l.map((x)=>x.type),['start','lock_release']);assert.equal(l[1].reason,'START_TIME');assert.equal(l[1].proc_start,OLD_START,'the RECORDED start time, not the new one');
});});
test('U3b admin: a different boot_id is released and logged as BOOT, even when the recorded pid happens to be alive with the same start time',async()=>{await withFx(async(fx)=>{
  writeLock(fx,rec());const r=releaseStaleLockCore(cfgOf(fx),envOf(fx,{proc:fakeProc({alive:{[OLD_PID]:OLD_START},boot:BOOT2})}));assert.deepEqual(r,{ok:true,reason:'BOOT'});
  assert.equal(existsSync(fx.lockPath),false);const l=lines(fx);
  assert.equal(l[1].type,'lock_release');assert.equal(l[1].reason,'BOOT');assert.equal(l[1].boot_id,BOOT,'the RECORDED boot_id');
});});
test('U3b admin: a malformed lock is REFUSED and left alone (old format, extra / missing / reordered keys, wrong types, duplicate key, not JSON, empty, too big)',async()=>{await withFx(async(fx)=>{
  const good=rec();const bad=[
    ['old format (pid, started_at only)',{pid:OLD_PID,started_at:good.started_at}],['extra key',{...good,x:1}],['missing proc_start',{pid:good.pid,started_at:good.started_at,boot_id:good.boot_id}],
    ['reordered',{boot_id:good.boot_id,pid:good.pid,started_at:good.started_at,proc_start:good.proc_start}],
    ['pid string',{...good,pid:'4242'}],['pid 0',{...good,pid:0}],['pid negative',{...good,pid:-5}],['pid float',{...good,pid:4.5}],['pid too big',{...good,pid:4194305}],
    ['started_at not iso',{...good,started_at:'yesterday'}],['proc_start not digits',{...good,proc_start:'12a'}],['proc_start number',{...good,proc_start:777}],['proc_start empty',{...good,proc_start:''}],
    ['boot_id bad',{...good,boot_id:'nope'}],['boot_id upper case',{...good,boot_id:BOOT.replace(/1/g,'A')}],['array',[1,2,3,4]],['null',null],['string','x']];
  for(const [n,r] of bad){writeLock(fx,r);const b=lockBytes(fx);refused(releaseStaleLockCore(cfgOf(fx),envOf(fx)),A.MALFORMED,n);assert.equal(lockBytes(fx),b,n+': untouched');assert.equal(existsSync(fx.path),false,n+': nothing logged');}
  for(const [n,raw] of [['not JSON','pid=4242\n'],['duplicate key','{"pid":4242,"pid":1,"started_at":"'+good.started_at+'","proc_start":"7","boot_id":"'+BOOT+'"}\n'],['empty',''],['truncated','{"pid":4242,"started_at"'],['too big (valid keys, 600 blanks)',JSON.stringify(good)+' '.repeat(600)+'\n']]){
    writeLock(fx,null,{raw});refused(releaseStaleLockCore(cfgOf(fx),envOf(fx)),A.MALFORMED,n);assert.equal(lockBytes(fx),raw,n+': untouched');assert.equal(existsSync(fx.path),false);}
});});
test('U3b admin: no lock, a symlink, a wrong mode, a foreign owner, a second hard link, a bad parent directory: each refused with its own code, nothing removed',async()=>{await withFx(async(fx)=>{
  refused(releaseStaleLockCore(cfgOf(fx),envOf(fx)),A.NO_LOCK,'no lock');
  writeFileSync(fx.lockPath+'.t',JSON.stringify(rec())+'\n',{mode:0o600});symlinkSync(fx.lockPath+'.t',fx.lockPath);refused(releaseStaleLockCore(cfgOf(fx),envOf(fx)),A.BAD,'symlink');assert.equal(existsSync(fx.lockPath+'.t'),true);unlinkSync(fx.lockPath);
  writeLock(fx,rec(),{mode:0o644});refused(releaseStaleLockCore(cfgOf(fx),envOf(fx)),A.BAD,'mode 0644');assert.equal(existsSync(fx.lockPath),true);
  writeLock(fx,rec());refused(releaseStaleLockCore(cfgOf(fx),envOf(fx,{ownerUid:(p)=>p===fx.lockPath?REAL+1:REAL})),A.BAD,'foreign owner of the lock file');assert.equal(existsSync(fx.lockPath),true);
  linkSync(fx.lockPath,join(fx.lockDir,'alias'));refused(releaseStaleLockCore(cfgOf(fx),envOf(fx)),A.BAD,'second hard link');unlinkSync(join(fx.lockDir,'alias'));
  {const fake=(o)=>({fstatSync:(fd)=>{const s=fstatSync(fd);return Object.assign(Object.create(Object.getPrototypeOf(s)),s,o);}});
   refused(releaseStaleLockCore(cfgOf(fx),envOf(fx,{fs:fake({ino:lstatSync(fx.lockPath).ino+1})})),A.BAD,'lstat and fstat describe different files');assert.equal(existsSync(fx.lockPath),true);}
  refused(releaseStaleLockCore(cfgOf(fx),envOf(fx,{ownerUid:(p)=>p===fx.lockDir?REAL+1:REAL})),A.PARENT,'foreign owner of the directory');
  chmodSync(fx.lockDir,0o770);refused(releaseStaleLockCore(cfgOf(fx),envOf(fx)),A.PARENT,'group writable directory');chmodSync(fx.lockDir,0o707);refused(releaseStaleLockCore(cfgOf(fx),envOf(fx)),A.PARENT,'other writable directory');chmodSync(fx.lockDir,0o700);
  const link=join(fx.base,'dlink');symlinkSync(fx.lockDir,link);refused(releaseStaleLockCore({...cfgOf(fx),lock_path:join(link,'shell.lock')},envOf(fx)),A.PARENT,'symlinked directory');
  {const fakeAt=(target,o)=>({lstatSync:(p)=>{const s0=lstatSync(p);return p===target?Object.assign(Object.create(Object.getPrototypeOf(s0)),s0,o):s0;}});
   refused(releaseStaleLockCore(cfgOf(fx),envOf(fx,{fs:fakeAt(fx.lockDir,{isSymbolicLink:()=>true})})),A.PARENT,'directory is a symlink (fake lstat, mode 0700)');
   refused(releaseStaleLockCore(cfgOf(fx),envOf(fx,{fs:fakeAt(fx.lockDir,{isDirectory:()=>false})})),A.PARENT,'directory is not a directory (fake lstat, mode 0700)');
   refused(releaseStaleLockCore(cfgOf(fx),envOf(fx,{fs:fakeAt(fx.lockPath,{isSymbolicLink:()=>true})})),A.BAD,'lock is a symlink (fake lstat)');
   refused(releaseStaleLockCore(cfgOf(fx),envOf(fx,{fs:fakeAt(fx.lockPath,{isFile:()=>false})})),A.BAD,'lock is not a file (fake lstat)');}
  assert.equal(existsSync(fx.lockPath),true,'the lock was never removed');assert.equal(existsSync(fx.path),false,'nothing logged');
});});
test('U3b admin: when /proc cannot be read (boot_id, stat, garbage) the answer is a refusal, never a release (fail-closed); the lock stays',async()=>{await withFx(async(fx)=>{
  writeLock(fx,rec());const b=lockBytes(fx);
  for(const [n,proc] of [['boot_id throws',fakeProc({bootErr:true})],['stat EACCES',fakeProc({statErr:Object.assign(new Error('x'),{code:'EACCES'})})],['stat garbage',fakeProc({alive:{[OLD_PID]:'1'},garbageFor:OLD_PID})],
      ['boot_id not a uuid',{readStat:fakeProc().readStat,readBootId:()=>'nope'}],['stat start not digits',{readStat:(pid)=>pid===OLD_PID?'4242 (x) S 1 '+'0 '.repeat(17)+'zz 1 2':fakeProc().readStat(pid),readBootId:()=>BOOT}]]){
    refused(releaseStaleLockCore(cfgOf(fx),envOf(fx,{proc})),A.PROC,n);assert.equal(lockBytes(fx),b,n+': untouched');assert.equal(existsSync(fx.path),false);}
});});
test('a store configured as existing but missing, and an admin that cannot read its own /proc entry, are REFUSED before the lock is touched (before: lock removed, ADMIN_RELEASED_NOT_LOGGED)',async()=>{await withFx(async(fx)=>{
  const id=()=>{const s=lstatSync(fx.lockPath);return [s.ino,s.dev,s.size,s.mtimeMs].join(':');};
  writeLock(fx,rec());const lb=lockBytes(fx),li=id();
  refused(releaseStaleLockCore(cfgOf(fx,true),envOf(fx)),A.STORE_UNREADABLE,'the store was configured as existing but is missing');
  assert.equal(lockBytes(fx),lb);assert.equal(id(),li,'the stale lock is untouched');assert.equal(existsSync(fx.path),false,'nothing created');
  refused(releaseStaleLockCore(cfgOf(fx),envOf(fx,{proc:fakeProc({ownErr:true})})),A.PROC,'the admin could not take its own lock');
  assert.equal(lockBytes(fx),lb);assert.equal(id(),li);assert.equal(existsSync(fx.path),false);
  assert.deepEqual(readdirSync(fx.lockDir),['shell.lock'],'no admin lock left or created');
});});
test('U3b admin (U-6 N1 rest): the REMAINING window is pinned: an I/O failure AFTER the checks (the store passes inspection and the append probe, then cannot be opened read-write) still ends in ADMIN_RELEASED_NOT_LOGGED',async()=>{await withFx(async(fx)=>{
  fx.write(build([START(T0)]).text);writeLock(fx,rec());
  const fs={openSync:(p,fl,m)=>{if(p===fx.path&&(fl&FC.O_RDWR))throw Object.assign(new Error('EIO'),{code:'EIO'});return openSync(p,fl,m);}};
  refused(releaseStaleLockCore(cfgOf(fx,true),envOf(fx,{fs})),A.NOT_LOGGED,'known limit: between the check and the log');
  assert.equal(existsSync(fx.lockPath),false,'stale lock gone, the admin released its own');
});});
// ---- U-6 N1: no room to log the release (inside the reserve) -> REFUSED before the lock is touched
const SMALL={events:20,reserveEvents:4};                                  // usable events 16; the admin needs 2 (its start line and the lock_release line)
const unknownBlocks=(n)=>Array.from({length:n},(_,i)=>BLOCK(i+1,'OUTCOME_UNKNOWN',T0+1000+i));
const lockIno=(fx)=>{const s=lstatSync(fx.lockPath);return [s.ino,s.dev,s.size,s.mtimeMs].join(':');};
const dirNames=(d)=>readdirSync(d).sort().join(',');
test('U3b admin N1: events boundary (small caps 20/4): 14 events -> released and logged (ends at the last usable event 16); 15 events -> REFUSED ADMIN_LOCK_STORE_FULL, lock and store untouched',async()=>{
  await withFx(async(fx)=>{
    fx.write(build([START(T0),...unknownBlocks(13)]).text);writeLock(fx,rec());      // 14 events
    assert.deepEqual(releaseStaleLockCore(cfgOf(fx,true),envOf(fx,{caps:SMALL})),{ok:true,reason:'DEAD'},'14 + start + lock_release = 16 = cap - reserve: it still fits');
    const l=lines(fx);assert.equal(l.length,16);assert.equal(l[15].type,'lock_release');assert.equal(existsSync(fx.lockPath),false);});
  await withFx(async(fx)=>{
    fx.write(build([START(T0),...unknownBlocks(14)]).text);writeLock(fx,rec());      // 15 events
    const sb=fx.read(),lb=lockBytes(fx),li=lockIno(fx),names=dirNames(fx.lockDir);
    refused(releaseStaleLockCore(cfgOf(fx,true),envOf(fx,{caps:SMALL})),A.STORE_FULL,'15 events: the start line fits but the lock_release line would not');
    assert.equal(A.STORE_FULL,'ADMIN_LOCK_STORE_FULL');assert.equal(lockBytes(fx),lb,'the stale lock is untouched (bytes)');assert.equal(lockIno(fx),li,'the stale lock is untouched (same inode, size, mtime)');
    assert.equal(dirNames(fx.lockDir),names,'no admin lock left or created');assert.equal(fx.read(),sb,'nothing was logged, the store is byte-for-byte the same');
  });
});
test('U3b admin N1: a store already INSIDE the reserve (17 events, small caps 20/4) -> REFUSED; before the fix the lock was removed and ADMIN_RELEASED_NOT_LOGGED came back',async()=>{await withFx(async(fx)=>{
  const b=build([START(T0),...unknownBlocks(15)]);                                  // 16 events = cap - reserve
  const full=build([START(T0),...unknownBlocks(15),CLEAR(1,b.blockSha[1],T0+5000)]);   // + one clear (allowed inside the reserve) = 17
  fx.write(full.text);writeLock(fx,rec());const sb=fx.read(),lb=lockBytes(fx),li=lockIno(fx);
  const r=releaseStaleLockCore(cfgOf(fx,true),envOf(fx,{caps:SMALL}));refused(r,A.STORE_FULL);assert.notEqual(r.code,A.NOT_LOGGED);
  assert.equal(existsSync(fx.lockPath),true,'the lock file is still there');assert.equal(lockBytes(fx),lb);assert.equal(lockIno(fx),li);assert.equal(fx.read(),sb);
  const sh=acquireInstanceLock(fx.lockPath,{ownerUid:REAL,now:()=>T0,proc:fakeProc()});assert.deepEqual(sh,{ok:false,code:L.HELD},'and a shell still cannot start: the stale lock is still the stale lock');
});});
test('U3b admin N1: bytes boundary (small caps seam): room for the 1024-byte margin -> released (the two real lines fit in the margin); one byte less -> REFUSED, untouched',async()=>{
  const base=build([START(T0),...unknownBlocks(3)]).text;const R2=4096;
  await withFx(async(fx)=>{
    fx.write(base);writeLock(fx,rec());const caps={bytes:base.length+ADMIN_LOG_BYTES+R2,reserveBytes:R2};
    assert.deepEqual(releaseStaleLockCore(cfgOf(fx,true),envOf(fx,{caps})),{ok:true,reason:'DEAD'});
    const grown=fx.read().length-base.length;assert.ok(grown>0&&grown<=ADMIN_LOG_BYTES,'the two real lines ('+grown+' bytes) fit in the margin '+ADMIN_LOG_BYTES);});
  await withFx(async(fx)=>{
    fx.write(base);writeLock(fx,rec());const caps={bytes:base.length+ADMIN_LOG_BYTES+R2-1,reserveBytes:R2};const lb=lockBytes(fx),li=lockIno(fx);
    refused(releaseStaleLockCore(cfgOf(fx,true),envOf(fx,{caps})),A.STORE_FULL,'one byte short of the margin');
    assert.equal(lockBytes(fx),lb);assert.equal(lockIno(fx),li);assert.equal(fx.read(),base);assert.equal(dirNames(fx.lockDir),'shell.lock');});
});
test('U3b admin N1: with the real caps and a roomy store the release still works; a live holder is still ALIVE (checked before the room); a store that cannot be inspected is now REFUSED',async()=>{await withFx(async(fx)=>{
  fx.write(build([START(T0),BLOCK(1,'OUTCOME_UNKNOWN',T0+1000)]).text);writeLock(fx,rec());
  assert.deepEqual(releaseStaleLockCore(cfgOf(fx,true),envOf(fx)),{ok:true,reason:'DEAD'});assert.equal(existsSync(fx.lockPath),false);
  fx.write(build([START(T0),...unknownBlocks(14)]).text);writeLock(fx,rec());
  refused(releaseStaleLockCore(cfgOf(fx,true),envOf(fx,{caps:SMALL,proc:fakeProc({alive:{[OLD_PID]:OLD_START}})})),A.ALIVE,'a full store and a live holder: the answer is ALIVE');
  writeLock(fx,rec());fx.write('not a store\n');
  const lb=lockBytes(fx),li=lockIno(fx);
  refused(releaseStaleLockCore(cfgOf(fx,true),envOf(fx)),A.STORE_UNREADABLE,'a store that cannot be inspected: refused, the lock untouched');
  assert.equal(lockBytes(fx),lb);assert.equal(lockIno(fx),li);assert.equal(fx.read(),'not a store\n');
});});
test('U3b admin N1: the command prints exactly ADMIN_LOCK_STORE_FULL, nothing on stdout, rc 2 (non-zero)',async()=>{await withFx(async(fx)=>{
  fx.write(build([START(T0),...unknownBlocks(14)]).text);writeLock(fx,rec());
  const r=runAdmin(['release-stale-lock','/c'],{load:()=>({ok:true,config:cfgOf(fx,true)}),release:(c)=>releaseStaleLockCore(c,envOf(fx,{caps:SMALL}))});
  assert.deepEqual(r,{rc:2,stdout:'',stderr:'ADMIN_LOCK_STORE_FULL\n'});assert.equal(existsSync(fx.lockPath),true);
});});
test('U3b admin: the logged store replays (start-up opens it), a lock_release changes no block, a bad lock_release field is refused',async()=>{await withFx(async(fx)=>{
  const b=build([START(T0),BLOCK(1,'OUTCOME_UNKNOWN',T0+1000)]);fx.write(b.text);writeLock(fx,rec());
  assert.deepEqual(releaseStaleLockCore(cfgOf(fx,true),envOf(fx)),{ok:true,reason:'DEAD'});
  const o=openBlockStoreCore({path:fx.path,dir:fx.dir,exists:true},{ownerUid:REAL,now:mkClock().now});assert.equal(o.ok,true,JSON.stringify(o));
  assert.equal(o.store.blocks().length,1,'the block is still there');assert.equal(o.store.events(),5,'start, block, admin start, lock_release, this start');
  const sz=readFileSync(fx.path,'utf8').length;const good={pid:5,proc_start:'9',boot_id:BOOT,reason:'DEAD'};
  for(const bad of [{...good,pid:0},{...good,pid:'5'},{...good,pid:4194305},{...good,proc_start:'x'},{...good,boot_id:'nope'},{...good,reason:'ALIVE'},{...good,reason:undefined},{pid:5},undefined,null])
    assert.equal(o.store.recordLockRelease(bad).code,R.BAD_EVENT,JSON.stringify(bad));
  assert.equal(readFileSync(fx.path,'utf8').length,sz,'nothing written');assert.equal(o.store.recordLockRelease(good).ok,true);o.store.close();
  const l=readFileSync(fx.path,'utf8').split('\n').filter(Boolean);const tampered=l.map((x)=>x.includes('"type":"lock_release"')&&x.includes('"pid":5')?x.replace('"reason":"DEAD"','"reason":"ALIVE"'):x).join('\n')+'\n';
  fx.write(tampered);const r=openBlockStoreCore({path:fx.path,dir:fx.dir,exists:true},{ownerUid:REAL,now:mkClock().now});assert.deepEqual([r.ok,r.code],[false,S.LINE_BAD],'a stored lock_release with a bad reason is refused at start-up');
});});
test('U3b admin dispatch: only `release-stale-lock <config-path>` is accepted; every failure is one code line on stderr and nothing on stdout; success is one stdout line',()=>{
  const ok={load:(p)=>({ok:true,config:{p}}),release:()=>({ok:true,reason:'DEAD'})};
  assert.deepEqual(runAdmin(['release-stale-lock','/c.json'],ok),{rc:0,stdout:'LOCK_RELEASED DEAD\n',stderr:''});
  for(const argv of [[],['release-stale-lock'],['release-stale-lock','/c','extra'],['release','/c'],['RELEASE-STALE-LOCK','/c'],['--help'],['release-stale-lock',''],['release-stale-lock',5],'release-stale-lock',null,undefined,['clear','/c']])
    assert.deepEqual(runAdmin(argv,ok),{rc:2,stdout:'',stderr:'ADMIN_USAGE\n'},JSON.stringify(argv));
  assert.deepEqual(runAdmin(['release-stale-lock','/c'],{...ok,load:()=>({ok:false,rc:2,stderr:'CONFIG_WHATEVER\n'})}),{rc:2,stdout:'',stderr:'CONFIG_WHATEVER\n'},'a loader refusal passes its code line');
  assert.deepEqual(runAdmin(['release-stale-lock','/c'],{...ok,release:()=>({ok:false,rc:2,stderr:'ADMIN_LOCK_ALIVE\n'})}),{rc:2,stdout:'',stderr:'ADMIN_LOCK_ALIVE\n'});
  for(const evil of ['secret text with spaces\n','CODE\nSECOND\n',undefined])
    assert.deepEqual(runAdmin(['release-stale-lock','/c'],{...ok,load:()=>({ok:false,rc:2,stderr:evil})}),{rc:2,stdout:'',stderr:'ADMIN_INTERNAL\n'},'a loader line that is not one CODE line is never printed: '+JSON.stringify(evil));
  for(const evil of ['secret text with spaces\n','CODE\nSECOND\n','lower\n','CODE',undefined,5])
    assert.deepEqual(runAdmin(['release-stale-lock','/c'],{...ok,release:()=>({ok:false,rc:2,stderr:evil})}),{rc:2,stdout:'',stderr:'ADMIN_INTERNAL\n'},'only a single CODE line is ever printed: '+JSON.stringify(evil));
  assert.deepEqual(runAdmin(['release-stale-lock','/c'],{...ok,load:()=>{throw new Error('boom /secret');}}),{rc:2,stdout:'',stderr:'ADMIN_INTERNAL\n'});
  assert.deepEqual(runAdmin(['release-stale-lock','/c'],{...ok,release:()=>null}),{rc:2,stdout:'',stderr:'ADMIN_INTERNAL\n'});
  assert.deepEqual(runAdmin(['release-stale-lock','/c'],{}),{rc:2,stdout:'',stderr:'ADMIN_INTERNAL\n'},'no deps');
});
test('U3b admin entry: bin/mcp-shell-admin.mjs refuses a bad command line (rc 2, one code line, empty stdout); the production release takes no options and refuses a bad config',()=>{
  const run=(args)=>spawnSync(process.execPath,[join(ROOT,'bin','mcp-shell-admin.mjs'),...args],{encoding:'utf8',cwd:ROOT});
  for(const args of [[],['nope'],['release-stale-lock'],['release-stale-lock','a','b']]){const r=run(args);assert.deepEqual([r.status,r.stdout,r.stderr],[2,'','ADMIN_USAGE\n'],JSON.stringify(args));}
  const r=run(['release-stale-lock','/nonexistent/config.json']);assert.equal(r.status,2);assert.equal(r.stdout,'');assert.match(r.stderr,/^[A-Z0-9_]+\n$/,'the loader refused: one code line');
  assert.equal(releaseStaleLock.length,1,'only the config; no env, no seams');
  assert.deepEqual(releaseStaleLock(null),{ok:false,rc:2,code:A.INTERNAL,stderr:A.INTERNAL+'\n'});assert.equal(releaseStaleLock({lock_path:'/nonexistent/x/lock',block_store:{path:'/nonexistent/x/b',dir:'/nonexistent/x',exists:false}}).ok,false);
});
// ---- U-6 N1 rest: a store that cannot be read or logged to -> REFUSED with a dedicated code BEFORE the lock is touched
const untouched=(fx,snap,n)=>{assert.equal(lockBytes(fx),snap.lb,n+': lock bytes');assert.equal(lockIno(fx),snap.li,n+': lock inode/size/mtime');
  assert.equal(dirNames(fx.lockDir),'shell.lock',n+': no admin lock');assert.equal(existsSync(fx.path)?readFileSync(fx.path,'latin1'):null,snap.sb,n+': store bytes');
  assert.deepEqual(acquireInstanceLock(fx.lockPath,{ownerUid:REAL,now:()=>T0,proc:fakeProc()}),{ok:false,code:L.HELD},n+': a shell still cannot start');};
const snapOf=(fx)=>({lb:lockBytes(fx),li:lockIno(fx),sb:existsSync(fx.path)?readFileSync(fx.path,'latin1'):null});
test('U3b admin N1 rest: unreadable / corrupt / wrongly owned stores are each REFUSED with ADMIN_LOCK_STORE_UNREADABLE (rc 2), the stale lock and the store untouched',async()=>{
  const good=build([START(T0),BLOCK(1,'OUTCOME_UNKNOWN',T0+1000)]);
  const brokenChain=good.lines[0]+good.lines[1].replace(/"h":"(.)/,(m,c)=>'"h":"'+(c==='0'?'1':'0'));
  const cases=[
    ['not a store',(fx)=>fx.write('not a store\n')],
    ['torn last line (no LF)',(fx)=>fx.write(good.text.slice(0,-1))],
    ['cut inside the last line',(fx)=>fx.write(good.text.slice(0,-20))],
    ['broken chain',(fx)=>fx.write(brokenChain)],
    ['not utf-8',(fx)=>{writeFileSync(fx.path,Buffer.from([0xff,0xfe,0x0a]),{mode:0o600});chmodSync(fx.path,0o600);}],
    ['store mode 0644',(fx)=>fx.write(good.text,0o644)],
    ['store mode 0400 (no write for the owner)',(fx)=>fx.write(good.text,0o400)],
    ['store mode 0000 (no read)',(fx)=>fx.write(good.text,0o000)],
    ['store dir mode 0755',(fx)=>{fx.write(good.text);chmodSync(fx.dir,0o755);}],
    ['store is a symlink',(fx)=>{const t=join(fx.base,'real.jsonl');writeFileSync(t,good.text,{mode:0o600});symlinkSync(t,fx.path);}],
    ['store has a second hard link',(fx)=>{fx.write(good.text);linkSync(fx.path,join(fx.dir,'alias'));}],
    ['store is a directory',(fx)=>{}],
  ];
  for(const [n,setup] of cases){await withFx(async(fx)=>{
    if(n==='store is a directory'){const {mkdirSync}=await import('node:fs');mkdirSync(fx.path,{mode:0o700});}else setup(fx);
    writeLock(fx,rec());const snap={lb:lockBytes(fx),li:lockIno(fx),sb:(()=>{try{return readFileSync(fx.path,'latin1');}catch{return null;}})()};
    const r=releaseStaleLockCore(cfgOf(fx,true),envOf(fx));refused(r,A.STORE_UNREADABLE,n);assert.notEqual(r.code,A.NOT_LOGGED,n);
    assert.equal(lockBytes(fx),snap.lb,n);assert.equal(lockIno(fx),snap.li,n);assert.equal(dirNames(fx.lockDir),'shell.lock',n);
    assert.equal((()=>{try{return readFileSync(fx.path,'latin1');}catch{return null;}})(),snap.sb,n+': store bytes untouched');
    assert.deepEqual(acquireInstanceLock(fx.lockPath,{ownerUid:REAL,now:()=>T0,proc:fakeProc()}),{ok:false,code:L.HELD},n+': a shell still cannot start');
  });}
});
test('U3b admin N1 rest: a foreign owner of the store / its directory, an open that fails (EACCES), a short read -> ADMIN_LOCK_STORE_UNREADABLE, untouched',async()=>{await withFx(async(fx)=>{
  fx.write(build([START(T0)]).text);writeLock(fx,rec());const snap=snapOf(fx);
  refused(releaseStaleLockCore(cfgOf(fx,true),envOf(fx,{ownerUid:(p)=>p===fx.path?REAL+1:REAL})),A.STORE_UNREADABLE,'foreign owner of the store');untouched(fx,snap,'foreign owner of the store');
  refused(releaseStaleLockCore(cfgOf(fx,true),envOf(fx,{ownerUid:(p)=>p===fx.dir?REAL+1:REAL})),A.STORE_UNREADABLE,'foreign owner of the store dir');untouched(fx,snap,'foreign owner of the store dir');
  const eacces={openSync:(p,fl,m)=>{if(p===fx.path)throw Object.assign(new Error('EACCES'),{code:'EACCES'});return openSync(p,fl,m);}};
  refused(releaseStaleLockCore(cfgOf(fx,true),envOf(fx,{fs:eacces})),A.STORE_UNREADABLE,'open EACCES');untouched(fx,snap,'open EACCES');
  const lst={lstatSync:(p)=>{if(p===fx.path)throw Object.assign(new Error('EACCES'),{code:'EACCES'});return lstatSync(p);}};
  refused(releaseStaleLockCore(cfgOf(fx,true),envOf(fx,{fs:lst})),A.STORE_UNREADABLE,'lstat EACCES');untouched(fx,snap,'lstat EACCES');
  let storeFd=null;const shortRead={openSync:(p,fl,m)=>{const fd=openSync(p,fl,m);if(p===fx.path)storeFd=fd;return fd;},readSync:(fd,...a)=>fd===storeFd?0:readSync(fd,...a)};
  refused(releaseStaleLockCore(cfgOf(fx,true),envOf(fx,{fs:shortRead})),A.STORE_UNREADABLE,'short read');untouched(fx,snap,'short read');
});});
test('U3b admin N1 rest: a store that passes inspection but cannot be opened for append -> ADMIN_LOCK_STORE_UNWRITABLE, untouched; the probe writes nothing',async()=>{await withFx(async(fx)=>{
  fx.write(build([START(T0)]).text);writeLock(fx,rec());const snap=snapOf(fx);
  const noAppend={openSync:(p,fl,m)=>{if(p===fx.path&&(fl&FC.O_WRONLY))throw Object.assign(new Error('EROFS'),{code:'EROFS'});return openSync(p,fl,m);}};
  const r=releaseStaleLockCore(cfgOf(fx,true),envOf(fx,{fs:noAppend}));refused(r,A.STORE_UNWRITABLE,'append refused');assert.equal(A.STORE_UNWRITABLE,'ADMIN_LOCK_STORE_UNWRITABLE');untouched(fx,snap,'append refused');
  const m0=lstatSync(fx.path).mtimeMs;
  assert.deepEqual(releaseStaleLockCore(cfgOf(fx,true),envOf(fx)),{ok:true,reason:'DEAD'},'the same store with a working append is released');
  assert.ok(lstatSync(fx.path).mtimeMs>=m0);assert.deepEqual(lines(fx).map((x)=>x.type),['start','start','lock_release']);
});});
test('U3b admin N1 rest: a store that does not exist yet (config exists:false) is still released and created; the same with exists:true is refused',async()=>{
  await withFx(async(fx)=>{writeLock(fx,rec());assert.deepEqual(releaseStaleLockCore(cfgOf(fx,false),envOf(fx)),{ok:true,reason:'DEAD'});assert.deepEqual(lines(fx).map((x)=>x.type),['start','lock_release']);});
  await withFx(async(fx)=>{writeLock(fx,rec());const snap=snapOf(fx);refused(releaseStaleLockCore(cfgOf(fx,true),envOf(fx)),A.STORE_UNREADABLE);untouched(fx,snap,'exists:true, missing');});
});
test('U3b admin N1 rest: the command prints exactly ADMIN_LOCK_STORE_UNREADABLE / ADMIN_LOCK_STORE_UNWRITABLE, nothing on stdout, rc 2',async()=>{await withFx(async(fx)=>{
  fx.write('not a store\n');writeLock(fx,rec());
  assert.deepEqual(runAdmin(['release-stale-lock','/c'],{load:()=>({ok:true,config:cfgOf(fx,true)}),release:(c)=>releaseStaleLockCore(c,envOf(fx))}),{rc:2,stdout:'',stderr:'ADMIN_LOCK_STORE_UNREADABLE\n'});
  fx.write(build([START(T0)]).text);
  const noAppend={openSync:(p,fl,m)=>{if(p===fx.path&&(fl&FC.O_WRONLY))throw Object.assign(new Error('EROFS'),{code:'EROFS'});return openSync(p,fl,m);}};
  assert.deepEqual(runAdmin(['release-stale-lock','/c'],{load:()=>({ok:true,config:cfgOf(fx,true)}),release:(c)=>releaseStaleLockCore(c,envOf(fx,{fs:noAppend}))}),{rc:2,stdout:'',stderr:'ADMIN_LOCK_STORE_UNWRITABLE\n'});
  assert.equal(existsSync(fx.lockPath),true);
});});
