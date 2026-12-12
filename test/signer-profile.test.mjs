// deployment signer profile for the prod verifier. No root, no sudo: root ownership is tried with a fake stat (checkRootOwned's
// 2nd argument), with the real lstat (user-owned files are refused), and with a private copy of src/ in which the one uid check is removed
// (test/helpers/src-copy.mjs) — that copy proves everything EXCEPT root ownership; real root ownership is checked in the (not yet run) install rehearsal.
// Fake keys only (throwaway ssh-keygen keys inside TMPDIR). Without a profile the prod verifier is the old one: see the "no profile" section.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,mkdirSync,writeFileSync,readFileSync,copyFileSync,chmodSync,symlinkSync,existsSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {srcCopy,NOROOT,cut,swap,ROOT} from './helpers/src-copy.mjs';
import {NS,PRINCIPAL} from '../src/approval.mjs';
import * as REAL from '../src/sshsig.mjs';
const KG='/usr/bin/ssh-keygen';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'sp-'));
test.after(()=>rmSync(base,{recursive:true,force:true}));
let seq=0;const sub=(n)=>{const d=join(base,`${n}-${seq++}`);mkdirSync(d,{mode:0o700});return d;};
const genKey=(type='ed25519',bits)=>{const f=join(sub('k'),'key');
  assert.equal(spawnSync(KG,['-q','-t',type,...(bits?['-b',String(bits)]:[]),'-N','','-C','t','-f',f]).status,0);
  const [kt,blob]=readFileSync(f+'.pub','utf8').trim().split(' ');return {f,kt,blob,fp:'SHA256:'+createHash('sha256').update(Buffer.from(blob,'base64')).digest('base64').replace(/=+$/,'')};};
const OWNER=genKey(),OWNER2=genKey(),TESTK=genKey(),FOUNDERK=genKey(),STRANGER=genKey(),RSA=genKey('rsa',2048),ECDSA=genKey('ecdsa',256);
const KRL=join(sub('krl'),'krl');assert.equal(spawnSync(KG,['-q','-k','-f',KRL]).status,0);
const PRIN='owner-0123456789abcdef0123456789abcdef@deploy.invalid',PRIN2='owner-fedcba9876543210fedcba9876543210@deploy.invalid';
const NSL=`${NS.APPROVE},${NS.TASK},${NS.CLEAR}`;
const sign=(key,ns,bytes)=>{const r=spawnSync(KG,['-Y','sign','-f',key.f,'-n',ns,'-q'],{input:Buffer.from(bytes)});assert.equal(r.status,0);return r.stdout.toString();};
const sline=(p,key,ns=NSL)=>`${p} ${ns===null?'':`namespaces="${ns}" `}${key.kt} ${key.blob}\n`;
const ptext=({principal=PRIN,pins=[OWNER.fp],head='profile v1'}={})=>`${head}\n${principal===null?'':`principal ${principal}\n`}${pins.map((p)=>`pin ${p}\n`).join('')}`;
/** one file per directory (dir 0700): so a check on ONE file can be told apart from the same check on another */
function fx(o={}){
  const put=(n,text,mode=0o644)=>{const d=sub(n);const p=join(d,n);if(text===null)return p;writeFileSync(p,text,{mode});chmodSync(p,mode);return p;};
  const krl=join(sub('krl'),'krl');copyFileSync(KRL,krl);chmodSync(krl,0o644);
  const opts={mode:'prod',allowedSigners:put('signers',o.signers??sline(PRIN,OWNER)),krl,testSigners:put('testsigners',o.testSigners??sline(PRINCIPAL.TEST,TESTK,NS.TEST)),
    deploymentProfile:put('profile',o.profile??ptext(o.p)),sigDir:sub('sig'),...(o.extra??{})};
  return opts;
}
const code=(f)=>{try{const r=f();return r&&typeof r.then==='function'?r.then(()=>null,(e)=>e.code??'X:'+e.message):null;}catch(e){return e.code??'X:'+e.message;}};
const real=(opts)=>code(()=>REAL.createSshVerifier(opts));
const noroot=(extra=[])=>srcCopy(base,[NOROOT,...extra]);
const mk=async(opts,extra=[])=>(await noroot(extra).load('sshsig.mjs')).createSshVerifier(opts);
const codeIn=async(opts,extra=[])=>{const m=await noroot(extra).load('sshsig.mjs');return code(()=>m.createSshVerifier(opts));};
const BYTES=Buffer.from('statement bytes');

test('U2b CLEAR is a new NS value; the other six are unchanged and the object stays frozen',()=>{
  assert.deepEqual(Object.entries(NS).sort(),[['ADMIN','immune-guard-admin-v1'],['APPROVE','immune-guard-approve-v1'],['CLEAR','immune-guard-mcp-clear-v1'],['REGISTRY','immune-guard-registry-v1'],['RESEND','immune-guard-resend-v1'],['TASK','immune-guard-task-v1'],['TEST','immune-guard-test-v1']]);
  assert.ok(Object.isFrozen(NS));
});
test('U2b P1: deploymentProfile present but empty / not a string -> PROFILE_INVALID (never "absent")',async()=>{
  for(const v of ['',undefined,null,0,123,{},[],true,()=>1])assert.equal(await real({...fx(),deploymentProfile:v}),'PROFILE_INVALID',String(v));
});
test('U2b P2: deploymentProfile together with founderPin -> PROFILE_AMBIGUOUS',async()=>{
  for(const fp of [fx().deploymentProfile,'',undefined,null,'/x'])assert.equal(await real({...fx(),founderPin:fp}),'PROFILE_AMBIGUOUS',String(fp));
});
test('U2b PMODE: a profile is prod only (test mode / no mode -> MODE_REQUIRED)',async()=>{
  for(const mode of ['test',undefined,'x'])assert.equal(await real({...fx(),mode}),'MODE_REQUIRED',String(mode));
});
test('U2b P3: a missing / empty / non-string profile, allowed_signers, krl or testSigners -> VERIFY_CONFIG_MISSING',async()=>{
  for(const v of [join(base,'no-such-file'),join(base,'sub','no-such-file')])assert.equal(await real({...fx(),deploymentProfile:v}),'VERIFY_CONFIG_MISSING',v);
  for(const k of ['allowedSigners','krl','testSigners'])for(const v of [join(base,'no-such-file'),'',undefined,7])assert.equal(await real({...fx(),[k]:v}),'VERIFY_CONFIG_MISSING',`${k}=${String(v)}`);
});
const BAD=[['empty',''],['comments only','# x\n\n'],['wrong header','profile v2\nprincipal %P\npin %F\n'],['header not first','principal %P\nprofile v1\npin %F\n'],['no header','principal %P\npin %F\n'],
  ['no principal','profile v1\npin %F\n'],['two principals','profile v1\nprincipal %P\nprincipal %P2\npin %F\n'],['same principal twice','profile v1\nprincipal %P\nprincipal %P\npin %F\n'],
  ['no pin','profile v1\nprincipal %P\n'],['five pins','profile v1\nprincipal %P\n'+[1,2,3,4,5].map((i)=>`pin SHA256:${String(i).repeat(43)}\n`).join('')],['duplicate pin','profile v1\nprincipal %P\npin %F\npin %F\n'],
  ['unknown line','profile v1\nprincipal %P\npin %F\nextra x\n'],['pin shape (42)','profile v1\nprincipal %P\npin SHA256:'+'a'.repeat(42)+'\n'],['pin shape (no prefix)','profile v1\nprincipal %P\npin '+'a'.repeat(43)+'\n'],
  ['pin with comment tail','profile v1\nprincipal %P\npin %F trailing\n'],['principal with tail','profile v1\nprincipal %P tail\npin %F\n'],['two spaces','profile v1\nprincipal  %P\npin %F\n']];
test('U2b P4: bad profile shapes -> BAD_PROFILE (parseProfile and createSshVerifier)',async()=>{
  for(const [n,t] of BAD){const text=t.replaceAll('%P2',PRIN2).replaceAll('%P',PRIN).replaceAll('%F',OWNER.fp);
    assert.equal(code(()=>REAL.parseProfile(text)),'BAD_PROFILE',n);assert.equal(await real({...fx({profile:text})}),'BAD_PROFILE',n+' (verifier)');}
});
test('U2b P4 ok-shapes: comments, blank lines, CRLF, 1 and 4 pins parse',()=>{
  const p4=[1,2,3,4].map((i)=>`SHA256:${String(i).repeat(43)}`);
  assert.deepEqual([...REAL.parseProfile(`# c\n\nprofile v1\r\nprincipal ${PRIN}\r\n# x\npin ${OWNER.fp}\r\n`).pins],[OWNER.fp]);
  const r=REAL.parseProfile(ptext({pins:p4}));assert.equal(r.principal,PRIN);assert.deepEqual([...r.pins],p4);
});
test('U2b P5: principal format / FOUNDER / TEST / @orimusu -> BAD_PROFILE_PRINCIPAL; U-14: a low-variety principal is accepted (rule off)',()=>{
  const bad=['alice@example.com','owner-0123456789abcdef0123456789abcdeF@deploy.invalid','owner-0123456789abcdef0123456789abcde@deploy.invalid','owner-0123456789abcdef0123456789abcdef0@deploy.invalid',
    'owner-0123456789abcdef0123456789abcdef@deploy.invalid.x','owner-0123456789abcdef0123456789abcdef@Deploy.invalid','owner-0123456789abcdef0123456789abcdef@orimusu',PRINCIPAL.FOUNDER,PRINCIPAL.TEST,'x@orimusu','owner-0123456789abcdef0123456789abcdef@deploy.invalid,founder@orimusu'];
  for(const p of bad)assert.equal(code(()=>REAL.parseProfile(ptext({principal:p}))),'BAD_PROFILE_PRINCIPAL',p);
  assert.equal(REAL.parseProfile(ptext({principal:'owner-00000000000000000000000000000000@deploy.invalid'})).principal,'owner-00000000000000000000000000000000@deploy.invalid');
});
test('U2b P5 isolated: FOUNDER / TEST and any @orimusu are refused by their OWN checks, with the format check (and the other one) taken away',async()=>{
  const FMT=cut("if(!PROFILE_PRINCIPAL_RE.test(principal))throw err('BAD_PROFILE_PRINCIPAL');"),RES=cut("if(principal===PRINCIPAL.FOUNDER||principal===PRINCIPAL.TEST)throw err('BAD_PROFILE_PRINCIPAL');"),ORI=cut("if(principal.endsWith('@orimusu'))throw err('BAD_PROFILE_PRINCIPAL');");
  const ld=async(e)=>(await srcCopy(base,e).load('sshsig.mjs'));
  const onlyReserved=await ld([FMT,ORI]);
  for(const p of [PRINCIPAL.FOUNDER,PRINCIPAL.TEST])assert.equal(code(()=>onlyReserved.parseProfile(ptext({principal:p}))),'BAD_PROFILE_PRINCIPAL',p);
  const onlyOri=await ld([FMT,RES]);
  for(const p of ['someone@orimusu','owner-0123456789abcdef0123456789abcdef@orimusu'])assert.equal(code(()=>onlyOri.parseProfile(ptext({principal:p}))),'BAD_PROFILE_PRINCIPAL',p);
  const none=await ld([FMT,RES,ORI]);
  for(const p of [PRINCIPAL.FOUNDER,PRINCIPAL.TEST,'someone@orimusu'])assert.equal(none.parseProfile(ptext({principal:p})).principal,p,'with all three removed the value gets through: the checks above are what stop it');
});
test('U2b P9: an allowed_signers line whose principal is not the profile principal (or lists two) -> TEST_KEY_IN_PROD',async()=>{
  for(const s of [sline(PRINCIPAL.FOUNDER,OWNER),sline(PRINCIPAL.TEST,OWNER),sline(PRIN2,OWNER),sline(`${PRIN},${PRIN2}`,OWNER),sline(`${PRIN},${PRINCIPAL.FOUNDER}`,OWNER),sline(PRIN,OWNER)+sline(PRIN2,OWNER2)])
    assert.equal(await real(fx({signers:s,p:{pins:[OWNER.fp,OWNER2.fp]}})),'TEST_KEY_IN_PROD',s);
});
test('U2b P10: a key that is not pinned -> SIGNER_KEY_NOT_PINNED (a test key -> TEST_KEY_IN_PROD)',async()=>{
  assert.equal(await real(fx({signers:sline(PRIN,STRANGER)})),'SIGNER_KEY_NOT_PINNED');
  assert.equal(await real(fx({signers:sline(PRIN,OWNER)+sline(PRIN,STRANGER)})),'SIGNER_KEY_NOT_PINNED');
  assert.equal(await real(fx({signers:sline(PRIN,TESTK)})),'TEST_KEY_IN_PROD');
});
test('U2b P11: a test key in the pin list -> TEST_KEY_IN_PROD',async()=>{
  assert.equal(await real(fx({p:{pins:[OWNER.fp,TESTK.fp]}})),'TEST_KEY_IN_PROD');
});
test('U2b P12: namespaces missing -> NAMESPACES_REQUIRED; outside {TASK,APPROVE,CLEAR} (ADMIN/REGISTRY/RESEND/TEST/empty/unknown) -> TEST_KEY_IN_PROD; other options refused',async()=>{
  assert.equal(await real(fx({signers:sline(PRIN,OWNER,null)})),'NAMESPACES_REQUIRED');
  for(const ns of [NS.ADMIN,NS.REGISTRY,NS.RESEND,NS.TEST,'',`${NS.APPROVE},${NS.ADMIN}`,`${NS.CLEAR},${NS.RESEND}`,'immune-other-v1'])assert.equal(await real(fx({signers:sline(PRIN,OWNER,ns)})),'TEST_KEY_IN_PROD',ns);
  assert.equal(await real(fx({signers:`${PRIN} cert-authority,namespaces="${NSL}" ${OWNER.kt} ${OWNER.blob}\n`})),'SIGNERS_OPTION_REFUSED');
  assert.equal(await real(fx({signers:`${PRIN} namespaces="${NSL}",valid-after="20200101" ${OWNER.kt} ${OWNER.blob}\n`})),'NOT_ROOT_OWNED','valid-after/valid-before stay allowed (the failure is the later ownership check)');
});
test('U2b P13: only ed25519 / sk-ed25519 keys (rsa, ecdsa -> BAD_KEY_TYPE; sk-ssh-ed25519@openssh.com is accepted by the key-type rule)',async()=>{
  for(const k of [RSA,ECDSA])assert.equal(await real(fx({signers:sline(PRIN,k),p:{pins:[k.fp]}})),'BAD_KEY_TYPE',k.kt);
  const sk={kt:'sk-ssh-ed25519@openssh.com',blob:OWNER.blob,fp:OWNER.fp};   // same blob: only the declared type differs; creation never parses the blob as a key
  assert.equal(await real(fx({signers:sline(PRIN,sk)})),'NOT_ROOT_OWNED','accepted up to the ownership check');
});
test('U2b P15: testSigners without the test principal / empty -> TEST_SIGNERS_INVALID',async()=>{
  for(const t of [sline(PRIN,TESTK,NS.TEST),sline(PRINCIPAL.FOUNDER,TESTK,NS.TEST),'# nothing\n'])assert.equal(await real(fx({testSigners:t})),'TEST_SIGNERS_INVALID');
});
// ---- ownership (no sudo): fake stat, real lstat, a copy without the uid check
const fst=(o)=>()=>({isSymbolicLink:()=>!!o.link,isDirectory:()=>!!o.dir&&!o.link,isFile:()=>!o.dir&&!o.link&&!o.notfile,uid:o.uid??0,mode:o.mode??0o100644});
const RO=(file,dir)=>(p)=>p==='/a/b'?fst(file)():fst({dir:true,...dir})();
const refused=(file,dir)=>code(()=>REAL.checkRootOwned('/a/b',RO(file,dir)));
test('U2b checkRootOwned (fake stat): uid 0, mode 0644 file and 0755 parent are accepted; a missing path is VERIFY_CONFIG_MISSING',()=>{
  assert.equal(REAL.checkRootOwned('/a/b',RO({},{mode:0o40755})),true);
  assert.equal(code(()=>REAL.checkRootOwned('/a/b',()=>{throw Error('ENOENT');})),'VERIFY_CONFIG_MISSING');
});
test('U2b P6 fake stat: group- or other-writable file or parent -> NOT_ROOT_OWNED',()=>{
  for(const [n,file,dir] of [['g-write file',{mode:0o100664},{}],['o-write file',{mode:0o100646},{}],['g-write parent',{},{mode:0o40775}],['o-write parent',{},{mode:0o40757}]])assert.equal(refused(file,dir),'NOT_ROOT_OWNED',n);
});
test('U2b P7 symlink fake stat: a symlink file or parent (lstat: not a regular file / directory) -> NOT_ROOT_OWNED',()=>{
  assert.equal(refused({link:true},{}),'NOT_ROOT_OWNED','symlink file');assert.equal(refused({},{link:true}),'NOT_ROOT_OWNED','symlink parent');
});
test('U2b P7 kind fake stat: a directory where the file should be, a file where the parent should be -> NOT_ROOT_OWNED',()=>{
  assert.equal(refused({dir:true},{}),'NOT_ROOT_OWNED','file is a dir');assert.equal(refused({},{dir:false,notfile:true}),'NOT_ROOT_OWNED','parent is a file');
});
test('U2b P8 uid fake stat: a file or parent not owned by uid 0 -> NOT_ROOT_OWNED',()=>{
  assert.equal(refused({uid:1000},{}),'NOT_ROOT_OWNED','file');assert.equal(refused({},{uid:1000}),'NOT_ROOT_OWNED','parent');
});
test('U2b P8 real lstat: files this user owns are refused (the real check runs; sshsig has no stat injection)',async(t)=>{
  if(process.getuid()===0)return t.skip('running as root: user-owned files do not exist here');
  assert.equal(await real(fx()),'NOT_ROOT_OWNED');
  assert.equal(code(()=>REAL.createSshVerifier({...fx(),stat:()=>({})})),'STAT_INJECTION_REFUSED');
});
test('U2b ROOT wiring: each of profile / allowed_signers / krl / testSigners is checked on its own (group-writable file, writable parent, symlink each refused)',async()=>{
  const f0=fx();assert.equal(typeof await mk(f0),'function','a fully valid set is accepted once the uid check is out of the way (all other checks pass)');
  for(const k of ['deploymentProfile','allowedSigners','krl','testSigners']){
    const a=fx();chmodSync(a[k],0o666);assert.equal(await codeIn(a),'NOT_ROOT_OWNED',k+' file g/o-writable');
    const b=fx();chmodSync(join(b[k],'..'),0o777);assert.equal(await codeIn(b),'NOT_ROOT_OWNED',k+' parent dir writable');
    const c=fx();const t=join(sub('tgt'),'real');writeFileSync(t,readFileSync(c[k]),{mode:0o644});rmSync(c[k]);symlinkSync(t,c[k]);assert.equal(await codeIn(c),'NOT_ROOT_OWNED',k+' is a symlink');
    const d=fx();const real_=join(d[k],'..');const lnk=join(sub('lnk'),'dirlink');rmSync(lnk,{force:true});symlinkSync(real_,lnk);assert.equal(await codeIn({...d,[k]:join(lnk,k==='deploymentProfile'?'profile':k==='allowedSigners'?'signers':k==='krl'?'krl':'testsigners')}),'NOT_ROOT_OWNED',k+' parent is a symlink');
  }
});
test('U2b P14: ssh-keygen missing or not executable at creation -> SSH_KEYGEN_MISSING',async()=>{
  for(const p of ['/nonexistent/ssh-keygen','/etc/hostname'])assert.equal(await codeIn(fx(),[swap("export const SSH_KEYGEN='/usr/bin/ssh-keygen';",`export const SSH_KEYGEN='${p}';`)]),'SSH_KEYGEN_MISSING',p);
});
// ---- the verifier
const owner=async(extra=[],o={})=>{const opts=fx(o);return {opts,v:await mk(opts,extra)};};
test('U2b profile verifier: brand {prod, profile, principal}, frozen, verifierPrincipal reads it; no stat / no mode from outside',async()=>{
  const m=await noroot().load('sshsig.mjs');const {v}=await owner();
  assert.equal(v.mode,'prod');assert.equal(v.ownershipMocked,false);assert.ok(Object.isFrozen(v));
  assert.deepEqual(m.verifierInfo(v),{mode:'prod',ownershipMocked:false,profile:true,principal:PRIN});assert.equal(m.verifierPrincipal(v),PRIN);
  assert.equal(REAL.verifierInfo(v),null,'a verifier of another module copy is not genuine here (the brand map is module-private)');
});
test('U2b verify: owner signature under TASK / APPROVE / CLEAR is true; backup key too; wrong principal / wrong namespace / wrong key / tampered / malformed are false',async()=>{
  const {v}=await owner([],{signers:sline(PRIN,OWNER)+sline(PRIN,OWNER2),p:{pins:[OWNER.fp,OWNER2.fp]}});
  for(const ns of [NS.TASK,NS.APPROVE,NS.CLEAR])for(const k of [OWNER,OWNER2])assert.equal(await v(BYTES,sign(k,ns,BYTES),{namespace:ns,principal:PRIN}),true,ns);
  const sg=sign(OWNER,NS.APPROVE,BYTES);
  for(const principal of [PRINCIPAL.FOUNDER,PRINCIPAL.TEST,PRIN2,'x@y',undefined,''])assert.equal(await v(BYTES,sg,{namespace:NS.APPROVE,principal}),false,String(principal));
  for(const namespace of [NS.ADMIN,NS.REGISTRY,NS.RESEND,NS.TEST,'x',undefined])assert.equal(await v(BYTES,sign(OWNER,namespace??'x',BYTES),{namespace,principal:PRIN}),false,String(namespace));
  assert.equal(await v(BYTES,sign(OWNER,NS.TASK,BYTES),{namespace:NS.APPROVE,principal:PRIN}),false,'signed for TASK, offered as APPROVE');
  assert.equal(await v(BYTES,sign(STRANGER,NS.APPROVE,BYTES),{namespace:NS.APPROVE,principal:PRIN}),false);
  assert.equal(await v(BYTES,sign(TESTK,NS.APPROVE,BYTES),{namespace:NS.APPROVE,principal:PRIN}),false);
  assert.equal(await v(Buffer.from('other'),sg,{namespace:NS.APPROVE,principal:PRIN}),false);
  for(const s of ['',null,undefined,5,'garbage','-----BEGIN SSH SIGNATURE-----\n!!\n-----END SSH SIGNATURE-----\n'])assert.equal(await v(BYTES,s,{namespace:NS.APPROVE,principal:PRIN}),false);
});
test('U2b P16 unmasked: with the allowed_signers rules taken away, the verifier\'s OWN principal / namespace / length checks still refuse',async()=>{
  const P9=cut("if(l.principals.length!==1||l.principals[0]!==principal)throw err('TEST_KEY_IN_PROD');"),REQ=cut("\n    if(typeof l.options.namespaces!=='string')throw err('NAMESPACES_REQUIRED');"),SET=cut("const nss=l.options.namespaces.split(',');if(!nss.length||nss.some(n=>!PROFILE_NS.has(n)))throw err('TEST_KEY_IN_PROD');");
  // principal: the key is ALSO listed for founder@orimusu / TEST / another owner, so ssh-keygen alone would say yes
  const o1=fx({signers:sline(`${PRIN},${PRINCIPAL.FOUNDER},${PRINCIPAL.TEST},${PRIN2}`,OWNER)});const v1=await mk(o1,[P9]);const sg=sign(OWNER,NS.APPROVE,BYTES);
  const sf=join(sub('sf'),'sig');writeFileSync(sf,sg);
  assert.equal(spawnSync(KG,['-Y','verify','-f',o1.allowedSigners,'-I',PRINCIPAL.FOUNDER,'-n',NS.APPROVE,'-r',o1.krl,'-s',sf],{input:BYTES}).status,0,'ssh-keygen alone WOULD accept founder@orimusu here');
  assert.equal(await v1(BYTES,sg,{namespace:NS.APPROVE,principal:PRIN}),true);
  for(const principal of [PRINCIPAL.FOUNDER,PRINCIPAL.TEST,PRIN2])assert.equal(await v1(BYTES,sg,{namespace:NS.APPROVE,principal}),false,principal);
  // namespace: no namespaces option at all, so ssh-keygen alone accepts any namespace
  const o2=fx({signers:sline(PRIN,OWNER,null)});const v2=await mk(o2,[REQ,SET]);
  for(const ns of [NS.ADMIN,NS.REGISTRY,NS.RESEND,NS.TEST,'x']){const s=sign(OWNER,ns,BYTES);const f2=join(sub('sf'),'sig');writeFileSync(f2,s);
    assert.equal(spawnSync(KG,['-Y','verify','-f',o2.allowedSigners,'-I',PRIN,'-n',ns,'-r',o2.krl,'-s',f2],{input:BYTES}).status,0,'ssh-keygen alone WOULD accept '+ns);
    assert.equal(await v2(BYTES,s,{namespace:ns,principal:PRIN}),false,ns);}
  assert.equal(await v2(BYTES,sign(OWNER,NS.CLEAR,BYTES),{namespace:NS.CLEAR,principal:PRIN}),true);
});
test('U2b length / shape of the signature is checked before ssh-keygen (a padded but otherwise valid signature is refused)',async()=>{
  const {v}=await owner();const s=sign(OWNER,NS.APPROVE,BYTES);const pad=(n)=>s.replace('-----BEGIN SSH SIGNATURE-----\n','-----BEGIN SSH SIGNATURE-----\n'+'\n'.repeat(n));
  assert.equal(await v(BYTES,pad(50),{namespace:NS.APPROVE,principal:PRIN}),true,'padding itself is harmless to ssh-keygen');
  assert.equal(await v(BYTES,pad(5000),{namespace:NS.APPROVE,principal:PRIN}),false);
});
test('U2b P18: a failed profile never yields a verifier, even when a valid FOUNDER (profile-less) configuration sits next to it',async()=>{
  const founderOpts=()=>{const d=sub('f');const w=(n,t)=>{const p=join(d,n);writeFileSync(p,t,{mode:0o644});return p;};const cp=(n)=>{const p=join(d,n);copyFileSync(KRL,p);chmodSync(p,0o644);return p;};
    return {mode:'prod',allowedSigners:w('as',sline(PRINCIPAL.FOUNDER,FOUNDERK,`${NS.APPROVE},${NS.TASK}`)),krl:cp('krl'),testSigners:w('ts',sline(PRINCIPAL.TEST,TESTK,NS.TEST)),founderPin:w('pin',FOUNDERK.fp+'\n'),sigDir:sub('sig')};};
  assert.equal(typeof await mk(founderOpts()),'function','sanity: that FOUNDER configuration is valid on its own (uid check out)');
  const fo=founderOpts();
  const bads=[{deploymentProfile:''},{deploymentProfile:join(base,'none')},{deploymentProfile:fx({profile:'junk\n'}).deploymentProfile},{deploymentProfile:fx({p:{principal:PRINCIPAL.FOUNDER}}).deploymentProfile},{deploymentProfile:fx({p:{pins:[TESTK.fp]}}).deploymentProfile}];
  for(const b of bads){const o={mode:'prod',allowedSigners:fo.allowedSigners,krl:fo.krl,testSigners:fo.testSigners,sigDir:fo.sigDir,...b};   // (no founderPin key: the only thing wrong is the profile)
    const m=await noroot().load('sshsig.mjs');let got=null,thrown=null;try{got=m.createSshVerifier(o);}catch(e){thrown=e.code;}
    assert.equal(got,null,JSON.stringify(b));assert.ok(thrown,JSON.stringify(b));}
  for(const b of bads){const m=await noroot().load('sshsig.mjs');let got=null,thrown=null;try{got=m.createSshVerifier({...fo,...b});}catch(e){thrown=e.code;}assert.equal(got,null);assert.ok(thrown);}
});
// ---- no profile: the old verifier, byte for byte
const orig=()=>srcCopy(base,[NOROOT],join(ROOT,'test/fixtures/u2b-before'));
test('U2b no profile: the saved pre-U2b sshsig.mjs / approval.mjs fixtures are exactly the 2ba0cdff files',()=>{
  const h=(p)=>createHash('sha256').update(readFileSync(join(ROOT,p))).digest('hex');
  assert.equal(h('test/fixtures/u2b-before/sshsig.mjs'),'6490a1dbc497449d3dcbccb6876412137d1964875f79b64cf917f52ebce0b51e');
  assert.equal(h('test/fixtures/u2b-before/approval.mjs'),'df89c86ba603c3b0c94be6198e887231d489b608d5bb419ea93b5af0fe917332');
});
function founderFx(){const d=sub('fo');const w=(n,t)=>{const p=join(d,n);writeFileSync(p,t,{mode:0o644});return p;};const cp=(n)=>{const p=join(d,n);copyFileSync(KRL,p);chmodSync(p,0o644);return p;};
  return {mode:'prod',allowedSigners:w('as',sline(PRINCIPAL.FOUNDER,FOUNDERK,`${NS.APPROVE},${NS.TASK},${NS.ADMIN},${NS.REGISTRY},${NS.RESEND}`)),krl:cp('krl'),testSigners:w('ts',sline(PRINCIPAL.TEST,TESTK,NS.TEST)),founderPin:w('pin',FOUNDERK.fp+'\n'),sigDir:sub('sig')};}
test('U2b no profile (equivalence table): old and new profile-less prod verifiers answer every (namespace x principal x signature) cell alike',async()=>{
  const o=founderFx();const O=await (await orig().load('sshsig.mjs')).createSshVerifier(o),N=await (await noroot().load('sshsig.mjs')).createSshVerifier(o);
  const nss=[...Object.values(NS),'immune-x-v1','',undefined,null],prs=[PRINCIPAL.FOUNDER,PRINCIPAL.TEST,PRIN,'x@y','',undefined,'founder@orimusu\n'];
  const sigs=[];for(const ns of [...Object.values(NS)])sigs.push(sign(FOUNDERK,ns,BYTES));sigs.push(sign(TESTK,NS.TEST,BYTES),sign(STRANGER,NS.APPROVE,BYTES),'garbage',null,undefined,5,'x'.repeat(5000));
  let cells=0,yes=0;
  for(const namespace of nss)for(const principal of prs)for(const sg of sigs){const a=await O(BYTES,sg,{namespace,principal}),b=await N(BYTES,sg,{namespace,principal});cells++;if(a)yes++;assert.equal(b,a,`${namespace}|${principal}|${String(sg).slice(0,20)}`);}
  assert.ok(yes>=5&&cells>1000,`table is not vacuous: ${yes} accepted of ${cells}`);
  assert.equal(await N(BYTES,sign(FOUNDERK,NS.CLEAR,BYTES),{namespace:NS.CLEAR,principal:PRINCIPAL.FOUNDER}),false,'CLEAR is never accepted without a profile');
  assert.equal(await code(()=>O(BYTES,'x')),await code(()=>N(BYTES,'x')),'a missing 3rd argument fails alike');
  assert.deepEqual((await noroot().load('sshsig.mjs')).verifierInfo(N),{mode:'prod',ownershipMocked:false},'brand has the OLD shape (no profile key)');
  assert.deepEqual((await orig().load('sshsig.mjs')).verifierInfo(O),{mode:'prod',ownershipMocked:false});
  assert.equal((await noroot().load('sshsig.mjs')).verifierPrincipal(N),PRINCIPAL.FOUNDER);
});
test('U2b no profile: CLEAR stays refused by the profile-less verifier itself (unmasked: allowed_signers rules for namespaces taken away, so ssh-keygen alone would accept it)',async()=>{
  const SETC=cut("const nss=l.options.namespaces.split(',');if(!nss.length||nss.some(n=>!PROD_NS.has(n)))throw err('TEST_KEY_IN_PROD');");
  const o=founderFx();writeFileSync(o.allowedSigners,sline(PRINCIPAL.FOUNDER,FOUNDERK,`${NS.APPROVE},${NS.CLEAR}`));
  assert.equal(await codeIn(o),'TEST_KEY_IN_PROD','as shipped, a profile-less allowed_signers cannot even list CLEAR');
  const N=await noroot([SETC]).load('sshsig.mjs');const v=N.createSshVerifier(o);const s=sign(FOUNDERK,NS.CLEAR,BYTES);const f=join(sub('sf'),'sig');writeFileSync(f,s);
  assert.equal(spawnSync(KG,['-Y','verify','-f',o.allowedSigners,'-I',PRINCIPAL.FOUNDER,'-n',NS.CLEAR,'-r',o.krl,'-s',f],{input:BYTES}).status,0,'ssh-keygen alone WOULD accept CLEAR here');
  assert.equal(await v(BYTES,s,{namespace:NS.CLEAR,principal:PRINCIPAL.FOUNDER}),false);
  assert.equal(await v(BYTES,sign(FOUNDERK,NS.APPROVE,BYTES),{namespace:NS.APPROVE,principal:PRINCIPAL.FOUNDER}),true,'sanity: the same verifier accepts APPROVE');
});
test('U2b no profile (configuration table): old and new createSshVerifier throw the same codes / build the same kind of verifier',async()=>{
  const O=await orig().load('sshsig.mjs'),N=await noroot().load('sshsig.mjs');const ok=founderFx();const tst={mode:'test',allowedSigners:fx({signers:sline(PRINCIPAL.TEST,TESTK,NS.TEST)}).allowedSigners,krl:ok.krl,sigDir:ok.sigDir};
  const cfgs=[ok,{...ok,mode:undefined},{...ok,mode:'x'},{...ok,stat:()=>1},{...ok,founderPin:undefined},{...ok,founderPin:join(base,'none')},{...ok,krl:''},{...ok,allowedSigners:7},{...ok,testSigners:undefined},{...ok,testSigners:ok.allowedSigners},
    {...ok,founderPin:fx().deploymentProfile},{...ok,allowedSigners:fx({signers:sline(PRINCIPAL.FOUNDER,STRANGER)}).allowedSigners},{...ok,allowedSigners:fx({signers:sline(PRIN,FOUNDERK)}).allowedSigners},
    {...ok,allowedSigners:fx({signers:sline(PRINCIPAL.FOUNDER,FOUNDERK,NS.CLEAR)}).allowedSigners},{...ok,allowedSigners:fx({signers:sline(PRINCIPAL.FOUNDER,FOUNDERK,NS.TEST)}).allowedSigners},
    {...ok,allowedSigners:fx({signers:sline(PRINCIPAL.FOUNDER,FOUNDERK,null)}).allowedSigners},tst,{...tst,mode:'prod'},null,undefined,{}];
  for(const [i,c] of cfgs.entries()){let a,b;try{a=typeof O.createSshVerifier(c);}catch(e){a=e.code;}try{b=typeof N.createSshVerifier(c);}catch(e){b=e.code;}assert.equal(b,a,'cfg #'+i);}
  const a=O.createSshVerifier(tst),b=N.createSshVerifier(tst);assert.deepEqual([a.mode,b.mode,O.verifierInfo(a),N.verifierInfo(b)],['test','test',{mode:'test',ownershipMocked:false},{mode:'test',ownershipMocked:false}]);
  assert.equal(await b(BYTES,sign(TESTK,NS.TEST,BYTES),{namespace:NS.TEST,principal:PRINCIPAL.TEST}),true);assert.equal(await b(BYTES,sign(TESTK,NS.TEST,BYTES),{namespace:NS.CLEAR,principal:PRINCIPAL.TEST}),false);
  assert.equal(code(()=>N.verifierPrincipal(b)),'VERIFIER_NOT_GENUINE','a test verifier has no prod principal');
});
test('U2b verifierPrincipal: no brand / hand-made (even one that copies every field of a genuine brand) / test mode -> VERIFIER_NOT_GENUINE; a profile brand with a bad principal too',async()=>{
  const N=await noroot().load('sshsig.mjs');const {v}=await owner();
  const forged=Object.assign(async()=>true,{mode:'prod',ownershipMocked:false,profile:true,principal:PRIN});
  const wrap=Object.assign((...a)=>v(...a),{mode:'prod',ownershipMocked:false});
  for(const x of [null,undefined,0,{},forged,wrap,Object.assign({},v)])assert.equal(code(()=>N.verifierPrincipal(x)),'VERIFIER_NOT_GENUINE');assert.equal(N.verifierInfo(forged),null);
  const bad=await srcCopy(base,[NOROOT,swap('profile:true,principal})',"profile:true,principal:'founder@orimusu'})")]).load('sshsig.mjs');
  const o=fx();const w=bad.createSshVerifier(o);assert.deepEqual(bad.verifierInfo(w).principal,'founder@orimusu');assert.equal(code(()=>bad.verifierPrincipal(w)),'VERIFIER_NOT_GENUINE','a branded principal outside the profile format never becomes the principal');
});
