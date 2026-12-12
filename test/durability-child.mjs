// helper for test/durability.test.mjs: watches EVERY fs.writeSync in this process (fs patched and
// syncBuiltinESMExports() BEFORE any src module is imported, so named imports see the watcher), then runs one admitted request per
// registered operation through the common layer. Only writes made by product code (a src/ or tools/ frame on the stack) count. A file written and then closed, renamed, or left open across an answer without an
// fsync in between is not durable. Prints one JSON line per kind.
import fs from 'node:fs';
import {syncBuiltinESMExports} from 'node:module';
Error.stackTraceLimit=50;
const base=process.argv[2];const dirty=new Map(),bad=[];let writes=0,syncs=0;
const path=(fd)=>{try{return fs.readlinkSync(`/proc/self/fd/${fd}`);}catch{return '';}};
const ignore=new Set();   // the fixture's test-only fault-injection file (test_fault_file) is bookkeeping, not a record
const SRC=new URL('../src/',import.meta.url).pathname,TOOLS=new URL('../tools/',import.meta.url).pathname;
const product=()=>{const st=new Error().stack??'';return st.includes(SRC)||st.includes(TOOLS);};   // written by product code (any module), not by a test counterparty
const mine=(p)=>p.startsWith(base+'/')&&!ignore.has(p);
const o={writeSync:fs.writeSync,fsyncSync:fs.fsyncSync,fdatasyncSync:fs.fdatasyncSync,closeSync:fs.closeSync,renameSync:fs.renameSync};
fs.writeSync=function(fd,...a){const r=o.writeSync.call(this,fd,...a);const p=path(fd);if(mine(p)&&product()){dirty.set(fd,p);writes++;}return r;};
fs.fsyncSync=function(fd){const r=o.fsyncSync.call(this,fd);if(dirty.delete(fd))syncs++;return r;};
fs.fdatasyncSync=function(fd){const r=o.fdatasyncSync.call(this,fd);if(dirty.delete(fd))syncs++;return r;};
fs.closeSync=function(fd){if(dirty.has(fd)){bad.push('closed without fsync: '+dirty.get(fd).slice(base.length+1));dirty.delete(fd);}return o.closeSync.call(this,fd);};
fs.renameSync=function(a,b){for(const [,p] of dirty)if(p===a)bad.push('renamed without fsync: '+a.slice(base.length+1));return o.renameSync.call(this,a,b);};
syncBuiltinESMExports();
const {REGISTRY}=await import('../src/actuators/index.mjs');
const {loadActuators}=await import('../src/actuators/load.mjs');
const {loadFixture,delegationSet,life,newDir}=await import('./conformance/harness.mjs');
const {randomBytes}=await import('node:crypto');
const stops=[];const stopAll=()=>{for(const f of stops.splice(0))try{f();}catch{}};   // counterparties are stopped even when a kind throws
process.on('uncaughtException',(e)=>{stopAll();process.stderr.write(String(e&&e.stack||e)+'\n');process.exit(1);});
process.on('unhandledRejection',(e)=>{stopAll();process.stderr.write(String(e&&e.stack||e)+'\n');process.exit(1);});
const acts=await loadActuators(REGISTRY);const EXP=new Date(Date.now()+3600000).toISOString();
for(const [kind] of REGISTRY){
  const fx=await loadFixture(kind);const act=acts.get(kind);const dels=delegationSet(kind,fx,EXP);
  const cp=await fx.counterparty(base,['ok']);if(typeof cp.stop==='function')stops.push(()=>cp.stop());const dir=newDir(base);
  {let c=null;try{c=cp.ctxFor?.(dir)?.config;}catch{}if(c&&typeof c.test_fault_file==='string')ignore.add(fs.realpathSync(c.test_fault_file));}
  writes=0;syncs=0;bad.length=0;
  const L=life({kind,act,fx,cp,dir,key:randomBytes(32),dels});const r=await L.ask(dels.valid,'durable '+kind);
  const open=[...dirty.values()].map((p)=>'open across the answer without fsync: '+p.slice(base.length+1));
  process.stdout.write(JSON.stringify({kind,verdict:r.verdict,outcome:r.outcome,writes,syncs,bad:[...bad,...open]})+'\n');
  stopAll();
}
process.exit(0);
