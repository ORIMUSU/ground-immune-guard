// S4 uid split prep (no sudo, box user only). The git.push https token file must be owned by the Broker uid: a token file of
// ANOTHER uid is refused (GIT_TOKEN_BAD_PERMS) before anything is sent. The harness overrides the token path per case
// (test/uid-split/token-probe.mjs; the product has no default token path and src/ is not changed) and, to isolate the owner
// check, makes process.getuid() answer another uid only inside openTok (test/uid-split/fake-owner-uid.mjs). The probe asks for
// a ref that is not configured, so an accepted token ends at GIT_UNKNOWN_REF with no git process and no connection.
// Self-check: a copy of src/ with the owner condition removed accepts the "other uid" token (the mutant is caught).
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,rmSync,writeFileSync,chmodSync,cpSync,readFileSync,symlinkSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {randomBytes} from 'node:crypto';
import {ROOT} from './rig.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'to-'));
test.after(()=>rmSync(base,{recursive:true,force:true}));
const PROBE=join(ROOT,'test/uid-split/token-probe.mjs'),FAKE=join(ROOT,'test/uid-split/fake-owner-uid.mjs');
const ENV={PATH:'/usr/bin:/bin'};   // no GIT_* (GIT_ENV_UNSAFE), no inherited secrets
const tok=(name,mode)=>{const f=join(base,name);writeFileSync(f,'dummy-'+randomBytes(16).toString('hex')+'\n',{mode:0o600});chmodSync(f,mode);return f;};
const probe=(root,cases,fake=false)=>{const r=spawnSync(process.execPath,[...(fake?['--import',FAKE]:[]),PROBE,root,join(base,'work.git'),...cases.map(([n,p])=>n+'='+p)],{env:ENV,encoding:'utf8'});
  assert.equal(r.status,0,r.stderr);return Object.fromEntries(r.stdout.trim().split('\n').map((l)=>JSON.parse(l)).map((o)=>[o.case,o.code]));};
test('[S4 uid-split prep] token file attributes: own 0600/0400 accepted; other uid, wrong mode, symlink, missing refused before any send',()=>{
  const own=tok('own',0o600),ro=tok('ro',0o400),wide=tok('wide',0o640),lnk=join(base,'lnk');symlinkSync(own,lnk);
  assert.deepEqual(probe(ROOT,[['own',own],['ro',ro],['wide',wide],['lnk',lnk],['missing',join(base,'nope')]]),
    {own:'GIT_UNKNOWN_REF',ro:'GIT_UNKNOWN_REF',wide:'GIT_TOKEN_BAD_PERMS',lnk:'GIT_TOKEN_PATH_BAD',missing:'GIT_TOKEN_UNREADABLE'});
  // the same 0600 / 0400 files, seen as owned by another uid (only the owner check sees the other uid)
  assert.deepEqual(probe(ROOT,[['other-0600',own],['other-0400',ro]],true),{'other-0600':'GIT_TOKEN_BAD_PERMS','other-0400':'GIT_TOKEN_BAD_PERMS'});
});
test('[S4 uid-split prep selfcheck] a product copy without the owner condition accepts the other-uid token (mutant caught)',()=>{
  const m=mkdtempSync(join(base,'mut-'));cpSync(join(ROOT,'src'),join(m,'src'),{recursive:true});
  const f=join(m,'src/actuators/git-push.mjs');const s=readFileSync(f,'utf8');const anchor='if(st.uid!==process.getuid()||(m!==0o600&&m!==0o400))';
  assert.ok(s.includes(anchor),'mutant anchor present');writeFileSync(f,s.split(anchor).join('if((m!==0o600&&m!==0o400))'));
  chmodSync(join(m,'src/actuators/git-credential-fd.sh'),0o755);
  const own=tok('own-m',0o600);
  assert.equal(probe(ROOT,[['x',own]],true).x,'GIT_TOKEN_BAD_PERMS','product refuses');
  assert.equal(probe(m,[['x',own]],true).x,'GIT_UNKNOWN_REF','mutant accepts -> the test detects the missing owner check');
});
