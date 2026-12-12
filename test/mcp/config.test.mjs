// Launcher config loader. Fake files only (see helpers/config-fx.mjs). Nothing here reads a real key or touches the Guard / Broker.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {writeFileSync,chmodSync,symlinkSync,renameSync,rmSync,mkdirSync,readFileSync,readdirSync} from 'node:fs';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {loadConfig,loadConfigForStartup,ConfigError,CONFIG_CODES,CONFIG_MAX_BYTES} from '../../src/mcp/config.mjs';
import {startupWithSeams} from './helpers/config-seams.mjs';
const startupSeam=startupWithSeams;
import {CODE_RE} from '../../src/mcp/result.mjs';
import {HERE,TESTDIR,REAL,E,PLACEHOLDER,GOOD_PRINCIPAL,mkFx,run,refuses} from './helpers/config-fx.mjs';
const refusesField=(fn,code,field)=>assert.throws(fn,(e)=>{assert.ok(e instanceof ConfigError);assert.equal(e.code,code);assert.equal(e.field,field,'error detail names the field');return true;});
test('C00 good config loads: fields, defaults, frozen, store existence flags, code format',()=>run((fx)=>{
  for(const k of Object.values(E))assert.match(k,CODE_RE);
  let c=fx.load();
  assert.equal(c.version,1);assert.deepEqual([...c.expose],['git_push']);assert.equal(c.tool_table_pin,'ab'.repeat(32));
  assert.deepEqual([...c.guard_host_uids],[2001,2002]);assert.equal(c.guard_uid_enabled,false);
  assert.equal(c.block_store.path,fx.blockPath);assert.equal(c.block_store.dir,fx.state);assert.equal(c.block_store.exists,false);assert.equal(c.nonce_store.exists,false);
  assert.deepEqual({...c.owner_clear},{namespace:'immune-guard-mcp-clear-v1',principal:GOOD_PRINCIPAL,allowed_signers:fx.signersPath,profile:fx.profilePath,krl:fx.krlPath});
  assert.equal(c.lock_path,fx.lockPath);
  assert.ok(Object.isFrozen(c)&&Object.isFrozen(c.expose)&&Object.isFrozen(c.guard_host_uids)&&Object.isFrozen(c.block_store)&&Object.isFrozen(c.owner_clear));
  assert.ok(!JSON.stringify(c).includes(PLACEHOLDER.trim()),'allowed_signers content is never read into the result');
  writeFileSync(fx.blockPath,'',{mode:0o600});chmodSync(fx.blockPath,0o600);writeFileSync(fx.noncePath,'',{mode:0o600});chmodSync(fx.noncePath,0o600);
  c=fx.load();assert.equal(c.block_store.exists,true);assert.equal(c.nonce_store.exists,true);
  fx.with((x)=>{delete x.guard_uid_enabled;});assert.equal(fx.load().guard_uid_enabled,false);                       // default false
  fx.with((x)=>{x.guard_uid_enabled=true;});assert.equal(fx.load().guard_uid_enabled,true);
  fx.with((x)=>{x.guard_host_uids=[];});assert.deepEqual([...fx.load().guard_host_uids],[]);                         // empty list + disabled is accepted here
  chmodSync(fx.etc,0o755);assert.equal(fx.load().version,1,'the config directory itself need not be 0700 (owner-owned, not g/o writable)');
}));

// ---- paths -------------------------------------------------------------------------------------------------------------
test('relative path is refused (config argument and every path field)',()=>run((fx)=>{
  refuses(()=>loadConfig('cfg.json'),E.PATH_NOT_ABSOLUTE);refuses(()=>loadConfig('etc/cfg.json'),E.PATH_NOT_ABSOLUTE);
  for(const k of ['block_store_path','nonce_store_path']){fx.with((c)=>{c[k]='state/x.jsonl';});refuses(()=>fx.load(),E.PATH_NOT_ABSOLUTE);}
  fx.with((c)=>{c.owner_clear.allowed_signers='keys/allowed_signers';});refuses(()=>fx.load(),E.PATH_NOT_ABSOLUTE);
}));
test('empty, NUL, dot segments, double slash, trailing slash, overlong',()=>run((fx)=>{
  refuses(()=>loadConfig(''),E.PATH_BAD);refuses(()=>loadConfig(fx.cfgPath+'\0x'),E.PATH_BAD);
  refuses(()=>loadConfig(fx.base+'/etc/../etc/cfg.json'),E.PATH_BAD);
  refuses(()=>loadConfig(fx.etc+'/./cfg.json'),E.PATH_BAD);refuses(()=>loadConfig(fx.etc+'//cfg.json'),E.PATH_BAD);
  refuses(()=>loadConfig(fx.cfgPath+'/'),E.PATH_BAD);refuses(()=>loadConfig('/'+'a'.repeat(5000)),E.PATH_BAD);
  fx.with((c)=>{c.block_store_path=fx.state+'/../state/b.jsonl';});refuses(()=>fx.load(),E.PATH_BAD);
  fx.with((c)=>{c.nonce_store_path=fx.state+'/n.jsonl/';});refuses(()=>fx.load(),E.PATH_BAD);
}));
test('non-string path is refused (BAD_TYPE)',()=>run((fx)=>{
  refuses(()=>loadConfig(42),E.BAD_TYPE);refuses(()=>loadConfig(null),E.BAD_TYPE);refuses(()=>loadConfig(undefined),E.BAD_TYPE);
  fx.with((c)=>{c.block_store_path=7;});refuses(()=>fx.load(),E.BAD_TYPE);
  fx.with((c)=>{c.owner_clear.allowed_signers=['x'];});refuses(()=>fx.load(),E.BAD_TYPE);
}));
test('a symlink in a directory path is refused (ancestor, store directory itself)',()=>run((fx)=>{
  const real=join(fx.base,'real');mkdirSync(real,{mode:0o700});chmodSync(real,0o700);mkdirSync(join(real,'etc'),{mode:0o700});
  writeFileSync(join(real,'etc','cfg.json'),JSON.stringify(fx.good()),{mode:0o600});chmodSync(join(real,'etc','cfg.json'),0o600);
  symlinkSync(real,join(fx.base,'link'));
  refuses(()=>loadConfig(join(fx.base,'link','etc','cfg.json')),E.SYMLINK);                                           // symlink as an ancestor of the config
  const realState=join(fx.base,'realstate');mkdirSync(realState,{mode:0o700});chmodSync(realState,0o700);symlinkSync(realState,join(fx.base,'statelink'));
  fx.with((c)=>{c.block_store_path=join(fx.base,'statelink','b.jsonl');});refuses(()=>fx.load(),E.SYMLINK);           // symlink as the store directory
  fx.with((c)=>{c.nonce_store_path=join(fx.base,'link','n.jsonl');});refuses(()=>fx.load(),E.SYMLINK);
  fx.with((c)=>{c.owner_clear.allowed_signers=join(fx.base,'link','s');});refuses(()=>fx.load(),E.SYMLINK);
}));
test('a symlink as the config file, a store file (also dangling) or the allowed-signers file is refused',()=>run((fx)=>{
  const real=join(fx.etc,'real.json');writeFileSync(real,JSON.stringify(fx.good()),{mode:0o600});chmodSync(real,0o600);
  const link=join(fx.etc,'link.json');symlinkSync(real,link);refuses(()=>loadConfig(link),E.SYMLINK);
  symlinkSync(join(fx.state,'nowhere'),fx.blockPath);refuses(()=>fx.load(),E.SYMLINK);                                  // dangling link at the store file
  rmSync(fx.blockPath);const tgt=join(fx.state,'t.jsonl');writeFileSync(tgt,'',{mode:0o600});chmodSync(tgt,0o600);symlinkSync(tgt,fx.noncePath);refuses(()=>fx.load(),E.SYMLINK);
  rmSync(fx.noncePath);rmSync(fx.signersPath);const s2=join(fx.keys,'s2');writeFileSync(s2,PLACEHOLDER,{mode:0o600});chmodSync(s2,0o600);symlinkSync(s2,fx.signersPath);refuses(()=>fx.load(),E.SYMLINK);
}));
test('an ancestor that is not a directory is refused',()=>run((fx)=>{
  const f=join(fx.base,'afile');writeFileSync(f,'x',{mode:0o600});
  refuses(()=>loadConfig(join(f,'cfg.json')),E.WRONG_TYPE);
  fx.with((c)=>{c.block_store_path=join(f,'b.jsonl');});refuses(()=>fx.load(),E.WRONG_TYPE);
}));
test('a directory (or other non-regular file) where a file is expected is refused',()=>run((fx)=>{
  const dir=join(fx.etc,'cfgdir');mkdirSync(dir,{mode:0o700});chmodSync(dir,0o700);refuses(()=>loadConfig(dir),E.WRONG_TYPE);
  const sd=join(fx.state,'isdir');mkdirSync(sd,{mode:0o700});chmodSync(sd,0o700);
  fx.with((c)=>{c.block_store_path=sd;});refuses(()=>fx.load(),E.WRONG_TYPE);
  fx.with((c)=>{c.owner_clear.allowed_signers=join(fx.keys);});refuses(()=>fx.load(),E.WRONG_TYPE);                    // a directory as the signers file
}));
test('missing or unsearchable directories are refused',()=>run((fx)=>{
  fx.with((c)=>{c.block_store_path=join(fx.base,'no-such-dir','b.jsonl');});refuses(()=>fx.load(),E.UNREADABLE);
  fx.with((c)=>{c.nonce_store_path=join(fx.base,'no-such-dir','n.jsonl');});refuses(()=>fx.load(),E.UNREADABLE);
  refuses(()=>loadConfig(join(fx.base,'no-such-dir','cfg.json')),E.UNREADABLE);
  const mid=join(fx.base,'mid');mkdirSync(mid,{mode:0o700});mkdirSync(join(mid,'etc'),{mode:0o700});chmodSync(mid,0o000);
  try{refuses(()=>loadConfig(join(mid,'etc','cfg.json')),E.UNREADABLE);}finally{chmodSync(mid,0o700);}
}));
test('a missing config file or a missing allowed-signers file is refused (a missing store file is a fresh start)',()=>run((fx)=>{
  refuses(()=>loadConfig(join(fx.etc,'absent.json')),E.UNREADABLE);
  rmSync(fx.signersPath);refuses(()=>fx.load(),E.UNREADABLE);
}));

// ---- owner / permissions -----------------------------------------------------------------------------------------------
test('a directory not owned by the owner is refused',()=>run((fx)=>{
  refuses(()=>fx.load({ownerUid:REAL+1,fileOwnerUid:REAL,ancestorUids:[REAL,0]}),E.NOT_OWNER);   // only the directory owner differs
}));
test('a file not owned by the owner is refused (config, store file, signers file)',()=>run((fx)=>{
  refuses(()=>fx.load({fileOwnerUid:REAL+1}),E.NOT_OWNER);
  writeFileSync(fx.blockPath,'',{mode:0o600});chmodSync(fx.blockPath,0o600);
  refuses(()=>fx.load({fileOwnerUid:REAL+1}),E.NOT_OWNER);
}));
test('an ancestor owned by neither the owner nor root is refused',()=>run((fx)=>{
  refuses(()=>fx.load({ancestorUids:[REAL+7]}),E.ANCESTOR_NOT_TRUSTED);
  refuses(()=>fx.load({ancestorUids:[]}),E.ANCESTOR_NOT_TRUSTED);
}));
test('a group- or other-writable ancestor is refused',()=>run((fx)=>{
  for(const m of [0o770,0o707,0o777]){chmodSync(fx.base,m);refuses(()=>fx.load(),E.WRITABLE_BY_OTHERS);}
  chmodSync(fx.base,0o700);fx.load();
  chmodSync(fx.base,0o720);refuses(()=>fx.load(),E.WRITABLE_BY_OTHERS);chmodSync(fx.base,0o700);
}));
test('a group- or other-writable config / store / signers directory is refused',()=>run((fx)=>{
  for(const m of [0o770,0o707,0o777,0o720]){chmodSync(fx.etc,m);refuses(()=>fx.load(),E.WRITABLE_BY_OTHERS);}
  chmodSync(fx.etc,0o700);
  for(const m of [0o770,0o707,0o777,0o720]){chmodSync(fx.state,m);refuses(()=>fx.load(),E.WRITABLE_BY_OTHERS);}
  chmodSync(fx.state,0o700);
  for(const m of [0o770,0o707]){chmodSync(fx.keys,m);refuses(()=>fx.load(),E.WRITABLE_BY_OTHERS);}
}));
test('a store directory that is not exactly 0700 is refused',()=>run((fx)=>{
  for(const m of [0o755,0o750,0o701,0o500,0o710,0o1700]){chmodSync(fx.state,m);refuses(()=>fx.load(),E.BAD_MODE);}
  chmodSync(fx.state,0o700);fx.load();
  fx.with((c)=>{c.nonce_store_path=join(fx.keys,'n.jsonl');});chmodSync(fx.keys,0o755);refuses(()=>fx.load(),E.BAD_MODE);   // the nonce store directory too
}));
test('a group- or other-writable config / store / signers file is refused',()=>run((fx)=>{
  for(const m of [0o660,0o602,0o666,0o620]){fx.put(fx.good(),m);refuses(()=>fx.load(),E.WRITABLE_BY_OTHERS);}
  fx.put(fx.good());fx.load();
  writeFileSync(fx.blockPath,'',{mode:0o600});for(const m of [0o620,0o602]){chmodSync(fx.blockPath,m);refuses(()=>fx.load(),E.WRITABLE_BY_OTHERS);}
  chmodSync(fx.blockPath,0o600);writeFileSync(fx.noncePath,'',{mode:0o600});chmodSync(fx.noncePath,0o666);refuses(()=>fx.load(),E.WRITABLE_BY_OTHERS);chmodSync(fx.noncePath,0o600);
  chmodSync(fx.signersPath,0o666);refuses(()=>fx.load(),E.WRITABLE_BY_OTHERS);
}));
test('a config / store / signers file that is not exactly 0600 is refused',()=>run((fx)=>{
  for(const m of [0o644,0o640,0o400,0o604,0o700,0o000,0o4600]){fx.put(fx.good(),m);refuses(()=>fx.load(),E.BAD_MODE);}
  fx.put(fx.good());
  writeFileSync(fx.blockPath,'',{mode:0o600});chmodSync(fx.blockPath,0o644);refuses(()=>fx.load(),E.BAD_MODE);chmodSync(fx.blockPath,0o400);refuses(()=>fx.load(),E.BAD_MODE);chmodSync(fx.blockPath,0o600);
  writeFileSync(fx.noncePath,'',{mode:0o600});chmodSync(fx.noncePath,0o640);refuses(()=>fx.load(),E.BAD_MODE);chmodSync(fx.noncePath,0o600);
  // The signer files are root-owned and only need to be NOT group/other writable.
  // No exact-0600 rule: the non-root shell must be able to read a root-owned file, and a root-owned 0600 file would be unreadable.
  for(const p of [fx.signersPath,fx.profilePath,fx.krlPath])for(const m of [0o644,0o600,0o400,0o444,0o640]){chmodSync(p,m);assert.equal(fx.load().version,1,'signer mode '+m.toString(8)+' accepted');}
  for(const p of [fx.signersPath,fx.profilePath,fx.krlPath]){chmodSync(p,0o644);}
}));
test('a config file swapped between the check and the open is refused',()=>run((fx)=>{
  const hook=(p)=>{const t=join(fx.etc,'swap.tmp');writeFileSync(t,JSON.stringify(fx.good()),{mode:0o600});chmodSync(t,0o600);renameSync(t,p);};
  refuses(()=>fx.load({afterLstat:hook}),E.CHANGED);
}));

// ---- content -----------------------------------------------------------------------------------------------------------
test('a config over the size cap is refused; exactly the cap is accepted',()=>run((fx)=>{
  const pad=(n)=>{const body=JSON.stringify(fx.good());return body+' '.repeat(n-body.length);};
  fx.put(pad(CONFIG_MAX_BYTES));assert.equal(fx.load().version,1);
  fx.put(pad(CONFIG_MAX_BYTES+1));refuses(()=>fx.load(),E.TOO_LARGE);
  fx.put(pad(CONFIG_MAX_BYTES*2));refuses(()=>fx.load(),E.TOO_LARGE);
}));
test('broken JSON, duplicate keys, trailing text, empty file, invalid UTF-8, non-JSON are refused',()=>run((fx)=>{
  const g=JSON.stringify(fx.good());
  for(const bad of ['','{',g+'x',g+g,'{"version":1,"version":1}',g.replace('{"version":1','{"version":1,"version":1'),'not json','{"a":1,}','\u0000']){fx.put(bad);refuses(()=>fx.load(),E.JSON);}
  fx.put(Buffer.concat([Buffer.from('{"version":1,"x":"'),Buffer.from([0xff,0xfe]),Buffer.from('"}')]));refuses(()=>fx.load(),E.JSON);
}));
test('a config that is not an object is refused',()=>run((fx)=>{
  for(const v of ['[]','null','"x"','1','true','[{"version":1}]']){fx.put(v);refuses(()=>fx.load(),E.BAD_TYPE);}
}));
test('an unknown top-level key is refused (incl. a socket path and the legacy guard_uids)',()=>run((fx)=>{
  for(const k of ['socket_path','m8_socket','guard_uids','extra','__proto__','Version']){const c=fx.good();Object.defineProperty(c,k,{value:1,enumerable:true,configurable:true,writable:true});fx.put(JSON.stringify(c));refuses(()=>fx.load(),E.UNKNOWN_KEY);}
}));
test('each required top-level field is required (guard_uid_enabled alone is optional)',()=>run((fx)=>{
  for(const k of ['version','expose','tool_table_pin','guard_host_uids','block_store_path','nonce_store_path','owner_clear','lock_path']){fx.with((c)=>{delete c[k];});refuses(()=>fx.load(),E.MISSING_FIELD);}
  fx.put('{}');refuses(()=>fx.load(),E.MISSING_FIELD);
  fx.with((c)=>{delete c.guard_uid_enabled;});assert.equal(fx.load().guard_uid_enabled,false);
}));
test('version must be a number',()=>run((fx)=>{
  for(const v of ['1',null,[1],{},true]){fx.with((c)=>{c.version=v;});refuses(()=>fx.load(),E.BAD_TYPE);}
}));
test('version must be exactly 1',()=>run((fx)=>{
  for(const v of [0,2,1.5,-1]){fx.with((c)=>{c.version=v;});refuses(()=>fx.load(),E.BAD_VALUE);}
}));
test('expose must be an array of strings',()=>run((fx)=>{
  for(const v of ['git_push',null,{},[1],['git_push',null]]){fx.with((c)=>{c.expose=v;});refuses(()=>fx.load(),E.BAD_TYPE);}
}));
test('expose must be a non-empty, duplicate-free subset of the fixed gated tools (RC: all seven); anything else is refused',()=>run((fx)=>{
  for(const v of [[],['git_push','git_push'],['http_send'],['guard_status'],['file_write'],['git_push','approve'],[''],['GIT_PUSH']]){fx.with((c)=>{c.expose=v;});refuses(()=>fx.load(),E.BAD_VALUE);}
  for(const v of [['mail_send'],['git_push','mail_send'],['discord_post','http_request','file_delete','github_release','payment_refund']]){fx.with((c)=>{c.expose=v;});assert.deepEqual([...fx.load().expose],v);}
}));
test('tool_table_pin must be a string',()=>run((fx)=>{
  for(const v of [1,null,[],{}]){fx.with((c)=>{c.tool_table_pin=v;});refuses(()=>fx.load(),E.BAD_TYPE);}
}));
test('tool_table_pin must be 64 lowercase hex',()=>run((fx)=>{
  for(const v of ['','AB'.repeat(32),'ab'.repeat(31),'ab'.repeat(33),'g'.repeat(64),'ab'.repeat(32)+'\n']){fx.with((c)=>{c.tool_table_pin=v;});refuses(()=>fx.load(),E.BAD_VALUE);}
}));
test('guard_host_uids must be an array of numbers',()=>run((fx)=>{
  for(const v of ['1000',1000,null,{},['1000'],[null],[1000,'x'],[[1]]]){fx.with((c)=>{c.guard_host_uids=v;});refuses(()=>fx.load(),E.BAD_TYPE);}
}));
test('guard_host_uids entries must be unique integers in 0..4294967294',()=>run((fx)=>{
  for(const v of [[-1],[1.5],[4294967295],[5,5],[2**53]]){fx.with((c)=>{c.guard_host_uids=v;});refuses(()=>fx.load(),E.BAD_VALUE);}
}));
test('guard_uid_enabled must be a boolean when present',()=>run((fx)=>{
  for(const v of ['false',0,1,null,[],{}]){fx.with((c)=>{c.guard_uid_enabled=v;});refuses(()=>fx.load(),E.BAD_TYPE);}
}));
test('guard_uid_enabled:true with an empty guard_host_uids is refused',()=>run((fx)=>{
  fx.with((c)=>{c.guard_uid_enabled=true;c.guard_host_uids=[];});refuses(()=>fx.load(),E.BAD_VALUE);
}));
test('owner_clear must be an object',()=>run((fx)=>{
  for(const v of [null,[],'x',1,true]){fx.with((c)=>{c.owner_clear=v;});refuses(()=>fx.load(),E.BAD_TYPE);}
}));
test('an unknown owner_clear key is refused (e.g. a private-key path)',()=>run((fx)=>{
  for(const k of ['private_key','key_path','ssh_agent','extra']){fx.with((c)=>{c.owner_clear[k]='x';});refuses(()=>fx.load(),E.UNKNOWN_KEY);}
}));
test('each owner_clear field is required',()=>run((fx)=>{
  for(const k of ['namespace','principal','allowed_signers','profile','krl']){fx.with((c)=>{delete c.owner_clear[k];});refuses(()=>fx.load(),E.MISSING_FIELD);}
  fx.with((c)=>{c.owner_clear={};});refuses(()=>fx.load(),E.MISSING_FIELD);
}));
test('owner_clear.namespace and principal must be strings',()=>run((fx)=>{
  for(const [k,v] of [['namespace',1],['namespace',null],['principal',null],['principal',['a']],['principal',{}]]){fx.with((c)=>{c.owner_clear[k]=v;});refuses(()=>fx.load(),E.BAD_TYPE);}
}));
test('owner_clear.namespace must be exactly immune-guard-mcp-clear-v1',()=>run((fx)=>{
  fx.with((c)=>{c.owner_clear.namespace='immune-guard-mcp-clear-v1';});assert.equal(fx.load().owner_clear.namespace,'immune-guard-mcp-clear-v1');
  for(const v of ['immune-guard-mcp-clear-v2','immune-guard-mcp-clear-v0','immune-guard-mcp-clear-v01','immune-guard-mcp-clear-v999',' immune-guard-mcp-clear-v1']){fx.with((c)=>{c.owner_clear.namespace=v;});refuses(()=>fx.load(),E.BAD_VALUE);}
}));
test('owner_clear.namespace must be the clear namespace family (never the task / approval ones)',()=>run((fx)=>{
  for(const v of ['','immune-guard-task-v1','immune-guard-test-v1','immune-guard-mcp-clear-v','Immune-guard-mcp-clear-v1','immune-guard-mcp-clear-v1\n','immune-guard-mcp-clear-v1x','immune-guard-mcp-clear-v1234','git']){fx.with((c)=>{c.owner_clear.namespace=v;});refuses(()=>fx.load(),E.BAD_VALUE);}
}));
const HEX32='3f9a1c7e5b2d8046a1e9c3b7d5f20846';
test('owner_clear.principal must match owner-<32 lowercase hex>@deploy.invalid',()=>run((fx)=>{
  for(const v of [GOOD_PRINCIPAL,'owner-'+'0123456789abcdef'.repeat(2)+'@deploy.invalid']){fx.with((c)=>{c.owner_clear.principal=v;});assert.equal(fx.load().owner_clear.principal,v);}
  for(const v of ['owner-'+HEX32.toUpperCase()+'@deploy.invalid','owner-'+HEX32.slice(1)+'@deploy.invalid','owner-'+HEX32+'0@deploy.invalid','Owner-'+HEX32+'@deploy.invalid',
    'owner-'+HEX32+'@deploy.invalid ',' owner-'+HEX32+'@deploy.invalid','owner-'+HEX32+'@example.invalid','owner'+HEX32+'@deploy.invalid','owner-'+HEX32.slice(0,31)+'g@deploy.invalid','eval-owner@example.invalid','owner-'+HEX32+'@deploy.invalid\n']){
    fx.with((c)=>{c.owner_clear.principal=v;});refuses(()=>fx.load(),E.BAD_VALUE);}
}));
test('founder@orimusu, test-approver@orimusu and anything ending in @orimusu are refused (explicit double guard)',()=>run((fx)=>{
  for(const v of ['founder@orimusu','test-approver@orimusu','owner-'+HEX32+'@orimusu','x@orimusu']){fx.with((c)=>{c.owner_clear.principal=v;});refuses(()=>fx.load(),E.BAD_VALUE);}
}));
test('owner_clear.principal must be a plain principal name',()=>run((fx)=>{
  for(const v of ['','-x','a b','a\nb','a,b','x'.repeat(129),'a"b']){fx.with((c)=>{c.owner_clear.principal=v;});refuses(()=>fx.load(),E.BAD_VALUE);}
}));
test('the config, the two stores and the signers file must be four different files',()=>run((fx)=>{
  fx.with((c)=>{c.nonce_store_path=c.block_store_path;});refuses(()=>fx.load(),E.STORE_COLLISION);
  fx.with((c)=>{c.block_store_path=fx.cfgPath;});refuses(()=>fx.load(),E.STORE_COLLISION);                              // store file = the config file (dir 0700 here)
  fx.with((c)=>{c.nonce_store_path=fx.cfgPath;});refuses(()=>fx.load(),E.STORE_COLLISION);
  fx.with((c)=>{c.nonce_store_path=fx.signersPath;});refuses(()=>fx.load(),E.STORE_COLLISION);
  fx.with((c)=>{c.block_store_path=fx.signersPath;});refuses(()=>fx.load(),E.STORE_COLLISION);
  fx.with((c)=>{c.owner_clear.allowed_signers=fx.cfgPath;});refuses(()=>fx.load(),E.STORE_COLLISION);
}));

// ---- startup wrapper ---------------------------------------------------------------------------------------------------
test('bad loader options are refused, not guessed',()=>run((fx)=>{
  refuses(()=>fx.load({ownerUid:'1000'}),E.INTERNAL);refuses(()=>fx.load({ownerUid:1.5}),E.INTERNAL);refuses(()=>fx.load({ancestorUids:'x'}),E.INTERNAL);
}));
test('loadConfigForStartup: ok -> rc 0; any refusal -> rc 2 with exactly one code line and no path or value in it',()=>run((fx)=>{
  const ok=startupSeam(fx.cfgPath,{ownerUid:REAL,fileOwnerUid:REAL,ancestorUids:[REAL,0],afterLstat:null,rootUid:REAL});assert.equal(ok.ok,true);assert.equal(ok.rc,0);assert.equal(ok.config.version,1);   // root stand-in via the test seam
  fx.put(fx.good(),0o644);const r=loadConfigForStartup(fx.cfgPath);
  assert.deepEqual([r.ok,r.rc,r.code,r.stderr],[false,2,E.BAD_MODE,E.BAD_MODE+'\n']);assert.ok(!r.stderr.includes(fx.base));
}));
test('an unexpected error also refuses with rc 2 (fail-closed), never throws out of the startup wrapper',()=>run((fx)=>{
  const opts={get ownerUid(){throw new Error('boom with /secret/path');}};
  const r=startupWithSeams(fx.cfgPath,opts);
  assert.deepEqual([r.ok,r.rc,r.code,r.stderr],[false,2,E.INTERNAL,E.INTERNAL+'\n']);
}));
test('process level: a refusal exits 2, stdout empty, stderr exactly the code; a good config exits 0 silently',()=>run((fx)=>{
  const env={PATH:process.env.PATH??''};
  const go=()=>spawnSync(process.execPath,[join(TESTDIR,'helpers','config-run.mjs'),fx.cfgPath],{env,encoding:'utf8'});
  let r=go();assert.deepEqual([r.status,r.stdout,r.stderr],[0,'','']);
  fx.put(fx.good(),0o666);r=go();assert.deepEqual([r.status,r.stdout,r.stderr],[2,'',E.WRITABLE_BY_OTHERS+'\n']);
  fx.put('{"version":1');r=go();assert.deepEqual([r.status,r.stdout,r.stderr],[2,'',E.JSON+'\n']);
  rmSync(fx.cfgPath);r=go();assert.deepEqual([r.status,r.stdout,r.stderr],[2,'',E.UNREADABLE+'\n']);
}));
// ---- the production entry points take no options (the former test-only options are gone from config.mjs) ----------------
const HOSTILE={ownerUid:REAL+5,fileOwnerUid:REAL+5,ancestorUids:[REAL+5],_fileOwnerUid:REAL+5,_afterLstat:()=>{throw new Error('hook');},afterLstat:()=>{throw new Error('hook');}};
test('loadConfig takes one argument: option-like extra arguments (owner uid, ancestors, hooks) are ignored',()=>run((fx)=>{
  assert.equal(loadConfig.length,1);assert.equal(loadConfigForStartup.length,1);
  // under the production entry the fake signer files are not root-owned, so the result is the root refusal; it must be the SAME with
  // or without the hostile extra argument (which also carries rootUid: the production entry must not take it).
  const prod=(o)=>o===undefined?loadConfig(fx.cfgPath):loadConfig(fx.cfgPath,o);
  refuses(()=>prod(),E.NOT_OWNER);refuses(()=>prod({...HOSTILE,rootUid:REAL}),E.NOT_OWNER);
  assert.equal(fx.load().version,1,'with the test seam (rootUid = test uid) the same config loads');
  fx.put(fx.good(),0o644);
  refuses(()=>loadConfig(fx.cfgPath,{...HOSTILE,ownerUid:REAL,fileOwnerUid:REAL}),E.BAD_MODE);
  fx.put(fx.good(),0o600);
  for(const o of [HOSTILE,{ownerUid:'x'},{ancestorUids:'x'},{rootUid:REAL},null,7,()=>{}])refuses(()=>prod(o),E.NOT_OWNER);
}));
test('loadConfigForStartup ignores extra arguments too (same result as without)',()=>run((fx)=>{
  for(const o of [undefined,HOSTILE,{ownerUid:'x'},{rootUid:REAL},null]){const r=o===undefined?loadConfigForStartup(fx.cfgPath):loadConfigForStartup(fx.cfgPath,o);assert.deepEqual([r.ok,r.rc,r.code],[false,2,E.NOT_OWNER],'extra argument ignored: '+JSON.stringify(o??null));}
  const ok=startupWithSeams(fx.cfgPath,{ownerUid:REAL,fileOwnerUid:REAL,ancestorUids:[REAL,0],afterLstat:null,rootUid:REAL});assert.deepEqual([ok.ok,ok.rc,ok.config.version],[true,0,1]);
  fx.put(fx.good(),0o644);
  const bad=loadConfigForStartup(fx.cfgPath,{...HOSTILE,ownerUid:REAL,fileOwnerUid:REAL});assert.deepEqual([bad.ok,bad.rc,bad.code],[false,2,E.BAD_MODE]);
}));
test('production source never mentions the test-only options and nothing in src/ imports a test helper',()=>{
  const SRC=join(TESTDIR,'..','..','src','mcp');
  const entry=readFileSync(join(SRC,'config.mjs'),'utf8');
  for(const w of ['_fileOwnerUid','_afterLstat','ancestorUids','ownerUid','afterLstat','fileOwnerUid','rootUid'])assert.ok(!entry.includes(w),'config.mjs must not mention '+w);
  for(const f of readdirSync(SRC).filter((n)=>n.endsWith('.mjs'))){
    const t=readFileSync(join(SRC,f),'utf8');
    assert.ok(!/config-seams|helpers\/|test\//.test(t.replace(/^\s*\/\/.*$/gm,'')),f+' must not import test code');
  }
});

// ---- signer paths (root-owned), lock_path, production root ---------------------------------------------------------
const SIGNERS=(fx)=>[['owner_clear.allowed_signers',fx.signersPath],['owner_clear.profile',fx.profilePath],['owner_clear.krl',fx.krlPath]];
const setOc=(fx,field,v)=>fx.with((c)=>{if(field==='lock_path')c.lock_path=v;else c.owner_clear[field.split('.')[1]]=v;});
test('a signer file (allowed_signers, profile, krl) not owned by root is refused; production rootUid is 0',()=>run((fx)=>{
  assert.equal(fx.load().version,1);
  // per-path seam: ONLY this one signer file gets a foreign expected root uid; its parent dir and the other signer files keep root = REAL
  for(const [f,p] of SIGNERS(fx)){
    const foreign=new Map([[p,REAL+1]]);
    refusesField(()=>fx.load({rootUid:(q)=>foreign.has(q)?foreign.get(q):REAL}),E.NOT_OWNER,f);
  }
  refuses(()=>fx.loadProd(),E.NOT_OWNER);                     // production entry: rootUid 0, files owned by the test uid
  const r=loadConfigForStartup(fx.cfgPath);assert.deepEqual([r.ok,r.rc,r.code],[false,2,E.NOT_OWNER]);
}));
test('a group- or other-writable signer file is refused (0664, 0646, 0666)',()=>run((fx)=>{
  for(const [,p] of SIGNERS(fx)){for(const m of [0o664,0o646,0o666,0o622]){chmodSync(p,m);refuses(()=>fx.load(),E.WRITABLE_BY_OTHERS);}chmodSync(p,0o644);}
  assert.equal(fx.load().version,1);
}));
test('a symlink as a signer file is refused (allowed_signers, profile, krl)',()=>run((fx)=>{
  for(const [f,p] of SIGNERS(fx)){
    const t=p+'.real';renameSync(p,t);symlinkSync(t,p);refuses(()=>fx.load(),E.SYMLINK);rmSync(p);renameSync(t,p);
  }
  assert.equal(fx.load().version,1);
}));
test('a signer path that is a directory is refused; a missing signer file is refused',()=>run((fx)=>{
  for(const f of ['owner_clear.profile','owner_clear.krl']){setOc(fx,f,fx.keys);refuses(()=>fx.load(),E.WRONG_TYPE);}
  fx.put(fx.good());
  for(const [,p] of SIGNERS(fx)){rmSync(p);refuses(()=>fx.load(),E.UNREADABLE);writeFileSync(p,PLACEHOLDER,{mode:0o644});chmodSync(p,0o644);}
}));
test('the parent directory of a signer file must be root-owned',()=>run((fx)=>{
  // per-path seam: ONLY the signer parent dir (fx.keys) gets a foreign expected root uid; the signer files keep root = REAL
  refusesField(()=>fx.load({rootUid:(q)=>q===fx.keys?REAL+3:REAL}),E.NOT_OWNER,'owner_clear.allowed_signers');
  assert.equal(fx.load().version,1);
}));
test('a group- or other-writable parent directory of a signer file is refused',()=>run((fx)=>{
  for(const m of [0o770,0o707,0o777]){chmodSync(fx.keys,m);refuses(()=>fx.load(),E.WRITABLE_BY_OTHERS);}
  chmodSync(fx.keys,0o700);assert.equal(fx.load().version,1);
}));
test('a symlink as the parent directory (or an ancestor) of a signer file is refused',()=>run((fx)=>{
  const real=join(fx.base,'realkeys');mkdirSync(real,{mode:0o700});chmodSync(real,0o700);
  for(const n of ['allowed_signers','profile','krl']){writeFileSync(join(real,n),PLACEHOLDER,{mode:0o644});chmodSync(join(real,n),0o644);}
  symlinkSync(real,join(fx.base,'keyslink'));
  for(const f of ['owner_clear.allowed_signers','owner_clear.profile','owner_clear.krl']){setOc(fx,f,join(fx.base,'keyslink',f.split('.')[1]));refuses(()=>fx.load(),E.SYMLINK);}
}));
test('relative signer paths and signer paths containing .. are refused',()=>run((fx)=>{
  for(const f of ['owner_clear.allowed_signers','owner_clear.profile','owner_clear.krl']){
    setOc(fx,f,'keys/x');refuses(()=>fx.load(),E.PATH_NOT_ABSOLUTE);
    setOc(fx,f,fx.keys+'/../keys/x');refuses(()=>fx.load(),E.PATH_BAD);
  }
}));
test('lock_path must be absolute and must not contain ..',()=>run((fx)=>{
  setOc(fx,'lock_path','state/instance.lock');refuses(()=>fx.load(),E.PATH_NOT_ABSOLUTE);
  setOc(fx,'lock_path',fx.state+'/../state/instance.lock');refuses(()=>fx.load(),E.PATH_BAD);
  fx.with((c)=>{delete c.lock_path;});refuses(()=>fx.load(),E.MISSING_FIELD);
}));
test('lock_path parent must exist and not be a symlink; the lock file itself is not checked',()=>run((fx)=>{
  const realState=join(fx.base,'rs');mkdirSync(realState,{mode:0o700});chmodSync(realState,0o700);symlinkSync(realState,join(fx.base,'lstate'));
  setOc(fx,'lock_path',join(fx.base,'lstate','instance.lock'));refuses(()=>fx.load(),E.SYMLINK);
  setOc(fx,'lock_path',join(fx.base,'no-such','instance.lock'));refuses(()=>fx.load(),E.UNREADABLE);
  setOc(fx,'lock_path',join(fx.lockDir,'does-not-exist.lock'));assert.equal(fx.load().lock_path,join(fx.lockDir,'does-not-exist.lock'),'missing lock file is fine');
}));
test('lock_path parent that is not a directory is refused',()=>run((fx)=>{
  const f=join(fx.base,'afile');writeFileSync(f,'x',{mode:0o600});
  setOc(fx,'lock_path',join(f,'instance.lock'));refuses(()=>fx.load(),E.WRONG_TYPE);
}));
test('lock_path parent owned by another uid is refused; owned by the shell uid passes',()=>run((fx)=>{
  assert.equal(fx.load().version,1);
  // per-path seam: ONLY lock_path's parent (fx.lockDir) gets a foreign expected shell uid; config dir, store dirs and files keep owner = REAL
  refusesField(()=>fx.load({ownerUid:(q)=>q===fx.lockDir?REAL+1:REAL}),E.NOT_OWNER,'lock_path');
  // production entry: ownerUid = process.getuid() = REAL = owner of fx.lockDir -> passes the lock-parent owner check
  const r=startupWithSeams(fx.cfgPath,{ownerUid:REAL,fileOwnerUid:REAL,ancestorUids:[REAL,0],afterLstat:null,rootUid:REAL});assert.equal(r.ok,true);
}));
test('a group-writable or other-writable lock_path parent is refused',()=>run((fx)=>{
  chmodSync(fx.lockDir,0o770);refuses(()=>fx.load(),E.WRITABLE_BY_OTHERS);   // group-writable
  chmodSync(fx.lockDir,0o707);refuses(()=>fx.load(),E.WRITABLE_BY_OTHERS);   // other-writable
  chmodSync(fx.lockDir,0o700);assert.equal(fx.load().version,1);
}));
test('unknown keys stay refused: testSigners and a second signer object are not accepted',()=>run((fx)=>{
  for(const k of ['testSigners','test_signers','signer','lock']){fx.with((c)=>{c[k]='/x';});refuses(()=>fx.load(),E.UNKNOWN_KEY);}
  fx.with((c)=>{c.owner_clear.testSigners='/x';});refuses(()=>fx.load(),E.UNKNOWN_KEY);
}));
