// guard_host_uids check. Hand-built configs plus fake-file fixtures.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {chmodSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {guardHostSkipsOwnerSignature as skips,checkShellHostUidsCore as check,hostUidsStartup,HostUidsError,HOST_UIDS_CODES as H} from '../../src/mcp/host-uids.mjs';
import {loadConfigWithSeams} from './helpers/config-seams.mjs';   // root stand-in (rootUid = test uid)
import {CODE_RE} from '../../src/mcp/result.mjs';
import {TESTDIR,REAL,mkFx,run} from './helpers/config-fx.mjs';
const cfg=(o={})=>({guard_host_uids:[2001,2002],guard_uid_enabled:false,...o});
const uid=(n)=>()=>n;
const refuses=(fn,code)=>assert.throws(fn,(e)=>{assert.ok(e instanceof HostUidsError,'HostUidsError expected, got '+e);assert.equal(e.code,code);assert.equal(e.message,code);return true;});
const BADLISTS=[[5,5],[-1],[1.5],[4294967295],[NaN],[Infinity],['1'],[null],[{}],[true],[[1]],'5',5,null,{},{includes:()=>true,length:1}];

test('H00 good config: a uid not in the list passes; summary; codes are well-formed',()=>{
  for(const c of Object.values(H))assert.match(c,CODE_RE);
  const r=check(cfg(),uid(1000));assert.deepEqual({...r},{shellUid:1000,guardUidEnabled:false,hostUidCount:2});assert.ok(Object.isFrozen(r));
  assert.equal(check(cfg({guard_uid_enabled:true}),uid(1000)).guardUidEnabled,true);
  assert.equal(check(cfg({guard_host_uids:[]}),uid(0)).shellUid,0,'empty list: nobody is a guard host');
  assert.equal(check(cfg({guard_host_uids:[0]}),uid(4294967294)).shellUid,4294967294);
});
test('a missing or non-object config is refused (UNREADABLE)',()=>{
  for(const c of [undefined,null,'x',42,[],true])refuses(()=>check(c,uid(1000)),H.UNREADABLE);
});
test('guard_host_uids missing or not an array is refused (BAD)',()=>{
  const m=cfg();delete m.guard_host_uids;refuses(()=>check(m,uid(1000)),H.BAD);
  for(const v of [null,'5',5,{},{includes:()=>true,length:1},true])refuses(()=>check(cfg({guard_host_uids:v}),uid(1000)),H.BAD);
});
test('a non-number entry is refused (BAD)',()=>{
  for(const v of [['1'],[null],[{}],[true],[[1]],[1000,'x'],[undefined]])refuses(()=>check(cfg({guard_host_uids:v}),uid(1000)),H.BAD);
});
test('a non-integer or out-of-range entry is refused (BAD)',()=>{
  for(const v of [[-1],[1.5],[4294967295],[NaN],[Infinity],[2**53]])refuses(()=>check(cfg({guard_host_uids:v}),uid(1000)),H.BAD);
});
test('a duplicate entry is refused (BAD)',()=>{
  refuses(()=>check(cfg({guard_host_uids:[5,5]}),uid(1000)),H.BAD);refuses(()=>check(cfg({guard_host_uids:[1,2,1]}),uid(1000)),H.BAD);
});
test('guard_uid_enabled must be a boolean (absent, string, number, null are refused: BAD)',()=>{
  const m=cfg();delete m.guard_uid_enabled;refuses(()=>check(m,uid(1000)),H.BAD);
  for(const v of ['true','false',1,0,null,[],{},undefined])refuses(()=>check(cfg({guard_uid_enabled:v}),uid(1000)),H.BAD);
});
test('an unreadable uid (getuid throws or is not a function) is refused (UID_UNKNOWN)',()=>{
  refuses(()=>check(cfg(),()=>{throw new Error('no uid');}),H.UID_UNKNOWN);
  for(const f of [undefined,null,'x',42,{}])refuses(()=>check(cfg(),f),H.UID_UNKNOWN);
});
test('a uid that is not an integer in range is refused (UID_UNKNOWN)',()=>{
  for(const v of ['1000',1.5,-1,4294967295,NaN,Infinity,undefined,null,{},[1000]])refuses(()=>check(cfg(),uid(v)),H.UID_UNKNOWN);
});
test('the shell uid in guard_host_uids is refused, whatever guard_uid_enabled says; a uid not in the list passes',()=>{
  for(const en of [false,true]){
    refuses(()=>check(cfg({guard_host_uids:[1000,2002],guard_uid_enabled:en}),uid(1000)),H.IS_GUARD_HOST);
    refuses(()=>check(cfg({guard_host_uids:[2001,1000],guard_uid_enabled:en}),uid(1000)),H.IS_GUARD_HOST);
    refuses(()=>check(cfg({guard_host_uids:[0],guard_uid_enabled:en}),uid(0)),H.IS_GUARD_HOST);
    assert.equal(check(cfg({guard_host_uids:[1001,1002],guard_uid_enabled:en}),uid(1000)).shellUid,1000);
  }
});
test('the checks run in the documented order (config, list, flag, uid, membership)',()=>{
  refuses(()=>check(null,uid('x')),H.UNREADABLE);
  refuses(()=>check(cfg({guard_host_uids:'x',guard_uid_enabled:'x'}),uid('x')),H.BAD);
  refuses(()=>check(cfg({guard_uid_enabled:'x',guard_host_uids:[1000]}),uid('x')),H.BAD);
  refuses(()=>check(cfg({guard_host_uids:[1000]}),uid('x')),H.UID_UNKNOWN);
});

// ---- the skip decision (mirror of the Broker rule) ----------------------------------------------------------------------
test('skip only for a uid in the list (strict equality), only when enabled',()=>{
  assert.equal(skips(cfg({guard_uid_enabled:true,guard_host_uids:[5,6]}),5),true);
  assert.equal(skips(cfg({guard_uid_enabled:true,guard_host_uids:[5,6]}),6),true);
  assert.equal(skips(cfg({guard_uid_enabled:true,guard_host_uids:[5,6]}),7),false);
  assert.equal(skips(cfg({guard_uid_enabled:true,guard_host_uids:[]}),5),false);
  for(const p of ['5',5.0001,NaN,undefined,null,[5],{},true,-1,4294967295])assert.equal(skips(cfg({guard_uid_enabled:true,guard_host_uids:[5,6]}),p),false,'unknown / odd uid never skips: '+String(p));
  assert.equal(skips(cfg({guard_uid_enabled:true,guard_host_uids:[0]}),0),true);
});
test('the owner-signature skip needs guard_uid_enabled to be exactly boolean true (default off)',()=>{
  for(const v of [false,'true',1,'yes',null,undefined,{},[],'false',0])assert.equal(skips(cfg({guard_uid_enabled:v,guard_host_uids:[5]}),5),false,'flag '+String(v));
  const m={guard_host_uids:[5]};assert.equal(skips(m,5),false,'flag absent = off');
  assert.equal(skips(cfg({guard_uid_enabled:true,guard_host_uids:[5]}),5),true);
});
test('a malformed list never skips, even when it mentions the uid',()=>{
  for(const v of [[5,5],[5,-1],[5,1.5],[5,'5'],[5,null],'5',{includes:()=>true,length:1},null,undefined,5,[5,4294967295]])assert.equal(skips(cfg({guard_uid_enabled:true,guard_host_uids:v}),5),false,'list '+JSON.stringify(v));
});
test('a missing or non-object config never skips',()=>{
  for(const c of [undefined,null,'x',42,true])assert.equal(skips(c,5),false);
  const arr=Object.assign([],{guard_uid_enabled:true,guard_host_uids:[5]});assert.equal(skips(arr,5),false,'an array carrying the fields is not a config');
});
test('a config whose properties throw never skips (and never throws)',()=>{
  const evil={get guard_uid_enabled(){throw new Error('x');},guard_host_uids:[5]};assert.equal(skips(evil,5),false);
  const evil2={guard_uid_enabled:true,get guard_host_uids(){throw new Error('y');}};assert.equal(skips(evil2,5),false);
});

// ---- production entry + process level -----------------------------------------------------------------------------------
test('hostUidsStartup takes one argument: an extra argument cannot change the uid it checks',()=>{
  assert.equal(hostUidsStartup.length,1);
  const r=hostUidsStartup(cfg({guard_host_uids:[REAL]}),()=>99999);   // a "uid" argument must be ignored
  assert.deepEqual([r.ok,r.rc,r.code],[false,2,H.IS_GUARD_HOST]);
  const ok=hostUidsStartup(cfg({guard_host_uids:[REAL+1]}),()=>REAL+1);   // and cannot make a refusal out of a pass
  assert.equal(ok.ok,true);assert.equal(ok.shellUid,REAL);
});
test('every refusal is rc 2 with exactly one code line and no value; a pass is rc 0',()=>{
  const ok=hostUidsStartup(cfg());assert.deepEqual([ok.ok,ok.rc,ok.shellUid],[true,0,REAL]);
  for(const [c,code] of [[null,H.UNREADABLE],[cfg({guard_host_uids:'x'}),H.BAD],[cfg({guard_uid_enabled:'x'}),H.BAD],[cfg({guard_host_uids:[REAL]}),H.IS_GUARD_HOST]]){
    const r=hostUidsStartup(c);assert.deepEqual([r.ok,r.rc,r.code,r.stderr],[false,2,code,code+'\n']);
  }
});
test('an unexpected error (a throwing getter) also refuses with rc 2; never throws',()=>{
  const evil={get guard_host_uids(){throw new Error('boom with /secret/path');},guard_uid_enabled:false};
  const r=hostUidsStartup(evil);assert.deepEqual([r.ok,r.rc,r.code,r.stderr],[false,2,H.INTERNAL,H.INTERNAL+'\n']);
});
test('process level (config, then the host-uid check): a uid in the list exits 2, stdout empty, stderr exactly the code; a good config exits 0 silently',()=>run((fx)=>{
  const env={PATH:process.env.PATH??''};
  const go=()=>spawnSync(process.execPath,[join(TESTDIR,'helpers','host-uids-run.mjs'),fx.cfgPath],{env,encoding:'utf8'});
  let r=go();assert.deepEqual([r.status,r.stdout,r.stderr],[0,'','']);
  for(const en of [false,true]){fx.with((c)=>{c.guard_host_uids=[2001,REAL];c.guard_uid_enabled=en;});r=go();assert.deepEqual([r.status,r.stdout,r.stderr],[2,'',H.IS_GUARD_HOST+'\n']);}
  fx.with((c)=>{c.guard_host_uids=[2001];c.guard_uid_enabled=true;});r=go();assert.deepEqual([r.status,r.stdout,r.stderr],[0,'','']);
  fx.put(fx.good(),0o644);r=go();assert.deepEqual([r.status,r.stdout,r.stderr],[2,'','STARTUP_CONFIG_BAD_MODE\n'],'a config refusal still stops first');
}));
test('a loaded config feeds the check: in-list refused, not-in-list passes, enabled flag does not matter',()=>run((fx)=>{
  fx.with((c)=>{c.guard_host_uids=[REAL];c.guard_uid_enabled=false;});refuses(()=>check(loadConfigWithSeams(fx.cfgPath,{rootUid:REAL}),uid(REAL)),H.IS_GUARD_HOST);
  assert.equal(skips(loadConfigWithSeams(fx.cfgPath,{rootUid:REAL}),REAL),false,'disabled flag: not a skip');
  fx.with((c)=>{c.guard_host_uids=[REAL];c.guard_uid_enabled=true;});assert.equal(skips(loadConfigWithSeams(fx.cfgPath,{rootUid:REAL}),REAL),true,'enabled + in list: the Broker would skip the signature');
  refuses(()=>check(loadConfigWithSeams(fx.cfgPath,{rootUid:REAL}),uid(REAL)),H.IS_GUARD_HOST);
  fx.with((c)=>{c.guard_host_uids=[REAL+1];c.guard_uid_enabled=true;});assert.equal(check(loadConfigWithSeams(fx.cfgPath,{rootUid:REAL}),uid(REAL)).shellUid,REAL);
}));
