// `mcp-shell-admin store-usage <config-path>` only prints the current event count and the cap. Read-only: nothing is written, created or locked.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,writeFileSync,existsSync,chmodSync,symlinkSync,linkSync,statSync,lstatSync,fstatSync,mkdirSync,renameSync} from 'node:fs';
import {join,dirname} from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {inspectBlockStoreCore,openBlockStoreCore,STORE_CODES as S} from '../../src/mcp/block-store-core.mjs';
import {storeUsage} from '../../src/mcp/store-usage-prod.mjs';
import {runAdmin} from '../../src/mcp/admin.mjs';
import {withFx,build,START,BLOCK,OUTCOME,hx,mkClock,REAL} from './helpers/store-fx.mjs';
const ROOT=join(dirname(fileURLToPath(import.meta.url)),'..','..');
const inspect=(fx,o={})=>inspectBlockStoreCore({path:fx.path,dir:fx.dir,exists:true},{ownerUid:REAL,...o});
const refused=(r,code,n='')=>assert.deepEqual([r.ok,r.rc,r.code,r.stderr],[false,2,code,code+'\n'],n);

test('U3c store-usage: the counts are the events in the file and the cap; reading changes nothing (bytes, size, no lock, no new file)',async()=>{await withFx(async(fx)=>{
  refused(inspect(fx),S.MISSING,'no file: refused, not invented');assert.equal(existsSync(fx.path),false,'nothing created');
  const s=openBlockStoreCore({path:fx.path,dir:fx.dir,exists:false},{ownerUid:REAL,now:mkClock().now});assert.equal(s.ok,true);
  assert.equal(s.store.recordBlock({key:hx('k1'),cause:'OUTCOME_UNKNOWN',nh:hx('n1'),tool:'git_push'}).ok,true);
  assert.equal(s.store.recordOutcome({nh:hx('n1'),status:'unknown',code:'C',attempt_ref:'a'}).ok,true);s.store.close();
  const before=readFileSync(fx.path,'utf8');const st=statSync(fx.path);
  const r=inspect(fx);assert.deepEqual(r,{ok:true,usage:{events:3,cap:16384,reserve:64,usable:16320}});
  assert.equal(readFileSync(fx.path,'utf8'),before,'bytes unchanged');assert.equal(statSync(fx.path).mtimeMs,st.mtimeMs,'not rewritten');assert.equal(existsSync(fx.lockPath),false,'no lock taken');
  assert.deepEqual(inspect(fx,{caps:{events:50,reserveEvents:5}}).usage,{events:3,cap:50,reserve:5,usable:45},'the caps seam is honoured');
  refused(inspect(fx,{caps:{events:5,reserveEvents:5}}),S.INTERNAL,'bad caps refused');
});});
test('U3c store-usage: a store that start-up would refuse is refused with the same code (torn tail, symlink, mode, hard link, wrong directory mode); nothing is repaired',async()=>{await withFx(async(fx)=>{
  fx.write(build([START(),BLOCK(1),OUTCOME(1,'executed')]).text);
  const good=readFileSync(fx.path,'utf8');
  fx.write(good.slice(0,-3));refused(inspect(fx),S.TORN_TAIL);assert.equal(readFileSync(fx.path,'utf8'),good.slice(0,-3),'left as is');
  fx.write(good);chmodSync(fx.path,0o644);refused(inspect(fx),S.BAD_MODE);chmodSync(fx.path,0o600);
  linkSync(fx.path,join(fx.dir,'alias'));refused(inspect(fx),S.HARDLINK);
  chmodSync(fx.dir,0o750);refused(inspect(fx),S.BAD_MODE,'directory not 0700');chmodSync(fx.dir,0o700);
  refused(inspectBlockStoreCore({path:fx.path,dir:fx.dir,exists:true},{ownerUid:REAL+1}),S.NOT_OWNER,'another owner');
  symlinkSync(fx.path,join(fx.dir,'lnk'));refused(inspectBlockStoreCore({path:join(fx.dir,'lnk'),dir:fx.dir,exists:true},{ownerUid:REAL}),S.SYMLINK);
  assert.equal(inspect(fx).ok,false,'the alias is still there');
});});
const fake=(o)=>Object.assign(Object.create(Object.getPrototypeOf(o.s)),o.s,o.x);
test('U3c store-usage: each remaining place check on its own (fake lstat/fstat, and a directory or a fifo at the store path)',async()=>{await withFx(async(fx)=>{
  fx.write(build([START(),BLOCK(1)]).text);
  const at=(target,x,which='lstat')=>({[which+'Sync']:(p,...a)=>{const s0=(which==='lstat'?lstatSync:fstatSync)(p,...a);return p===target||which==='fstat'?fake({s:s0,x}):s0;}});
  refused(inspect(fx,{fs:at(fx.dir,{isSymbolicLink:()=>true})}),S.SYMLINK,'directory is a symlink (fake lstat, 0700)');
  refused(inspect(fx,{fs:at(fx.dir,{isDirectory:()=>false})}),S.WRONG_TYPE,'directory is not a directory (fake lstat, 0700)');
  refused(inspect(fx,{fs:at(fx.path,{isFile:()=>false})}),S.WRONG_TYPE,'store is not a regular file (fake lstat)');
  refused(inspect(fx,{fs:{fstatSync:(fd)=>{const s0=fstatSync(fd);return fake({s:s0,x:{ino:s0.ino+1}});}}}),S.CHANGED,'lstat and fstat describe different files');
  refused(inspect(fx,{fs:{fstatSync:(fd)=>{const s0=fstatSync(fd);return fake({s:s0,x:{isFile:()=>false}});}}}),S.WRONG_TYPE,'the opened file is not regular (fake fstat)');
  refused(inspect(fx,{caps:{bytes:10,reserveBytes:2}}),S.TOO_LARGE,'larger than the byte cap');
  refused(inspectBlockStoreCore({path:fx.path,dir:fx.dir,exists:true},{ownerUid:(p)=>p===fx.path?REAL+1:REAL}),S.NOT_OWNER,'the file alone has another owner (the directory check passes)');
  refused(inspectBlockStoreCore({path:fx.path,dir:fx.dir,exists:true},{ownerUid:(p)=>p===fx.dir?REAL+1:REAL}),S.NOT_OWNER,'the directory alone has another owner');
  // a directory at the store path
  const d=join(fx.dir,'sub');mkdirSync(d,{mode:0o700});refused(inspectBlockStoreCore({path:d,dir:fx.dir,exists:true},{ownerUid:REAL}),S.WRONG_TYPE,'a directory at the store path');
  assert.equal(inspect(fx).ok,true);
});});
test('U3c store-usage dispatch: prints exactly the count and the cap; failures are one code line; usage errors refused; release-stale-lock still works',()=>{
  const ok={load:(p)=>({ok:true,config:{p}}),release:()=>({ok:true,reason:'DEAD'}),usage:()=>({ok:true,usage:{events:12,cap:16384,reserve:64,usable:16320}})};
  assert.deepEqual(runAdmin(['store-usage','/c'],ok),{rc:0,stdout:'STORE_USAGE events=12 cap=16384\n',stderr:''});
  assert.deepEqual(runAdmin(['release-stale-lock','/c'],ok),{rc:0,stdout:'LOCK_RELEASED DEAD\n',stderr:''},'the other subcommand is unchanged');
  for(const argv of [['store-usage'],['store-usage','/c','x'],['store-usage',''],['store-usage',5],['STORE-USAGE','/c'],['store_usage','/c']])
    assert.deepEqual(runAdmin(argv,ok),{rc:2,stdout:'',stderr:'ADMIN_USAGE\n'},JSON.stringify(argv));
  assert.deepEqual(runAdmin(['store-usage','/c'],{...ok,usage:()=>({ok:false,rc:2,code:S.MISSING,stderr:S.MISSING+'\n'})}),{rc:2,stdout:'',stderr:S.MISSING+'\n'});
  for(const evil of ['text with spaces\n','A\nB\n',undefined])assert.deepEqual(runAdmin(['store-usage','/c'],{...ok,usage:()=>({ok:false,rc:2,stderr:evil})}),{rc:2,stdout:'',stderr:'ADMIN_INTERNAL\n'});
  for(const bad of [{events:'1',cap:2},{events:1},{events:1.5,cap:2},undefined])assert.deepEqual(runAdmin(['store-usage','/c'],{...ok,usage:()=>({ok:true,usage:bad})}),{rc:2,stdout:'',stderr:'ADMIN_INTERNAL\n'},JSON.stringify(bad));
  assert.deepEqual(runAdmin(['store-usage','/c'],{...ok,usage:()=>{throw new Error('boom');}}),{rc:2,stdout:'',stderr:'ADMIN_INTERNAL\n'});
  assert.deepEqual(runAdmin(['store-usage','/c'],{...ok,load:()=>({ok:false,rc:2,stderr:'STARTUP_CONFIG_NOT_OWNER\n'})}),{rc:2,stdout:'',stderr:'STARTUP_CONFIG_NOT_OWNER\n'});
  assert.deepEqual(runAdmin(['store-usage','/c'],{load:ok.load,release:ok.release}),{rc:2,stdout:'',stderr:'ADMIN_INTERNAL\n'},'no usage dep');
});
test('U3c store-usage entry: the production entry takes no options; the bin refuses bad command lines as before',async()=>{await withFx(async(fx)=>{
  assert.equal(storeUsage.length,1);
  assert.deepEqual(storeUsage(null),{ok:false,rc:2,code:S.INTERNAL,stderr:S.INTERNAL+'\n'});
  fx.write(build([START(),BLOCK(1)]).text);
  assert.deepEqual(storeUsage({block_store:{path:fx.path,dir:fx.dir,exists:true}}),{ok:true,usage:{events:2,cap:16384,reserve:64,usable:16320}},'the real uid, the real file calls');
  const run=(args)=>spawnSync(process.execPath,[join(ROOT,'bin','mcp-shell-admin.mjs'),...args],{encoding:'utf8',cwd:ROOT});
  for(const args of [[],['store-usage'],['store-usage','a','b']]){const r=run(args);assert.deepEqual([r.status,r.stdout,r.stderr],[2,'','ADMIN_USAGE\n'],JSON.stringify(args));}
  const r=run(['store-usage','/nonexistent/config.json']);assert.equal(r.status,2);assert.equal(r.stdout,'');assert.match(r.stderr,/^[A-Z0-9_]+\n$/);
});});
