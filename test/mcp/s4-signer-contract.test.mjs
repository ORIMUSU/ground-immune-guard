// mcp-shell side of the s4 <-> mcp-shell signer-profile CONTRACT. The two repos keep separate histories; what they
// share is a small contract: the clear namespace NS.CLEAR, the owner principal form, ONE root-owned signer profile file (`profile v1`), allowed_signers, a
// krl, the owner_clear config object, and failure codes. The canonical SPEC is written down in BOTH test files (here and in s4 test/mcp-shell-signer-contract.test.mjs).
// Part 1 (always runs, mcp-shell alone): src/mcp/clear-verifier.mjs, clear-statement.mjs and config-core.mjs against SPEC, with real ssh-keygen and throwaway keys.
// Root ownership itself is NOT proved (rootUid = the test uid; the production value 0 is only pinned as a constant). Part 2 (needs the s4 checkout, read-only):
// the SPEC copy is compared with s4's SPEC text, and s4's own parseProfile / checkProfileSigners are run against the same corpora as mcp-shell. Part 2 is skipped,
// with a visible reason, when the s4 checkout is absent (env MCP_S4_DIR = another checkout; MCP_S4_SKIP=1 = skip on purpose). s4 is never written.
// Not covered (未確認): real root ownership; s4's own tests (they run in s4); a TEST signer set (mcp-shell has none: U1').
import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync,readFileSync,writeFileSync,chmodSync,mkdirSync,symlinkSync,rmSync,mkdtempSync} from 'node:fs';
import {join,dirname} from 'node:path';
import {pathToFileURL,fileURLToPath} from 'node:url';
import {createClearVerifier,parseProfile,checkProfileSigners,isClearVerifier,clearVerifierPrincipal,PROFILE_NS,PROFILE_KEYTYPES,PROFILE_PRINCIPAL_RE,RESERVED_PRINCIPALS,VERIFIER_CODES} from '../../src/mcp/clear-verifier.mjs';
import {NS_CLEAR,CLEAR_MAGIC,CLEAR_TYPE,parseClearStatement,buildClearStatement} from '../../src/mcp/clear-statement.mjs';
import {run as withConfig,E as CE,refuses,GOOD_PRINCIPAL,REAL as CFG_UID} from './helpers/config-fx.mjs';
import {withClearFx,genKey,OWNER,OWNER2,KRL_EMPTY,KRL_REVOKE_OWNER,sign,sline,ptext,PRIN,PRIN2,REAL,NS_APPROVE,NS_TASK,NS_TEST,NS_ADMIN,KG} from './helpers/clear-fx.mjs';

// ---------- the contract (canonical, written once here and once in s4) ----------
const SPEC=Object.freeze({
  NS_CLEAR:'immune-guard-mcp-clear-v1',
  NS_ALL:Object.freeze({APPROVE:'immune-guard-approve-v1',TASK:'immune-guard-task-v1',ADMIN:'immune-guard-admin-v1',REGISTRY:'immune-guard-registry-v1',RESEND:'immune-guard-resend-v1',CLEAR:'immune-guard-mcp-clear-v1',TEST:'immune-guard-test-v1'}),
  PROFILE_NS:Object.freeze(['immune-guard-approve-v1','immune-guard-mcp-clear-v1','immune-guard-task-v1']),   // sorted
  PRINCIPAL_RE_SRC:'^owner-[0-9a-f]{32}@deploy\\.invalid$',
  RESERVED:Object.freeze(['founder@orimusu','test-approver@orimusu']),RESERVED_SUFFIX:'@orimusu',
  PROFILE_HEAD:'profile v1',PINS_MIN:1,PINS_MAX:4,
  KEYTYPES:Object.freeze(['sk-ssh-ed25519@openssh.com','ssh-ed25519']),
  OC_KEYS:Object.freeze(['allowed_signers','krl','namespace','principal','profile']),   // mcp-shell config owner_clear (sorted)
  PATH_MAX:4096,
  CODES:Object.freeze(['BAD_KEY_TYPE','BAD_PROFILE','BAD_PROFILE_PRINCIPAL','BAD_SIGNERS_LINE','MODE_REQUIRED','NAMESPACES_REQUIRED','NOT_ROOT_OWNED','NO_SIGNERS','PROFILE_AMBIGUOUS','PROFILE_INVALID','PROFILE_PATH_BAD','SIGNERS_OPTION_REFUSED','SIGNER_KEY_NOT_PINNED','TEST_KEY_IN_PROD','VERIFIER_NOT_GENUINE','VERIFY_CONFIG_MISSING']),
});
// codes only mcp-shell's clear verifier has (s4 has no owner_clear config to mismatch, and its keygen check is a different code path)
const MCP_ONLY=Object.freeze(['CLEAR_NAMESPACE_MISMATCH','PROFILE_PRINCIPAL_MISMATCH','SSH_KEYGEN_MISSING']);
const SPEC_PRINCIPAL_RE=new RegExp(SPEC.PRINCIPAL_RE_SRC);
const specPrincipalOk=(p)=>typeof p==='string'&&SPEC_PRINCIPAL_RE.test(p)&&!SPEC.RESERVED.includes(p)&&!p.endsWith(SPEC.RESERVED_SUFFIX);

const seen=new Set();   // every code mcp-shell's verifier actually threw in this file
const code=(f)=>{try{f();return null;}catch(e){const c=e.code??'X:'+e.message;seen.add(c);assert.equal(e.message,c,'the error text is the code only');return c;}};
const BYTES=Buffer.from('signer contract statement bytes');
const NSL=`${NS_APPROVE},${NS_TASK},${NS_CLEAR}`;
const RSA=genKey('rsa',2048),ECDSA=genKey('ecdsa',256),TESTK=genKey();
const FP=(k)=>k.fp;
const kt=(k)=>k.kt;

// ---------- part 1: mcp-shell against SPEC (standalone) ----------
test('contract constants: NS_CLEAR, the profile namespace set, key types, principal form and reserved principals have the exact spec values',()=>{
  assert.equal(NS_CLEAR,SPEC.NS_CLEAR);assert.equal(NS_CLEAR,SPEC.NS_ALL.CLEAR);
  assert.deepEqual([...PROFILE_NS].sort(),[...SPEC.PROFILE_NS]);
  assert.deepEqual([...PROFILE_KEYTYPES].sort(),[...SPEC.KEYTYPES]);
  assert.equal(PROFILE_PRINCIPAL_RE.source.replace(/\\\//g,'/'),SPEC.PRINCIPAL_RE_SRC.replace(/\\\\/g,'\\'));
  assert.deepEqual([...RESERVED_PRINCIPALS].sort(),[...SPEC.RESERVED].sort());
  assert.equal(new Set(Object.values(SPEC.NS_ALL)).size,7,'no two namespaces share a value');
  assert.ok(Object.isFrozen(PROFILE_NS)&&Object.isFrozen(PROFILE_KEYTYPES)&&Object.isFrozen(RESERVED_PRINCIPALS)&&Object.isFrozen(VERIFIER_CODES));
  assert.equal(NS_APPROVE,SPEC.NS_ALL.APPROVE);assert.equal(NS_TASK,SPEC.NS_ALL.TASK);
});
const PCORPUS=[
  [PRIN,true],[PRIN2,true],['owner-'+'0'.repeat(32)+'@deploy.invalid',true],['owner-'+'f'.repeat(32)+'@deploy.invalid',true],
  ['founder@orimusu',false],['test-approver@orimusu',false],['owner-0123456789abcdef0123456789abcdef@orimusu',false],
  ['owner-0123456789ABCDEF0123456789abcdef@deploy.invalid',false],['owner-0123456789abcdef0123456789abcde@deploy.invalid',false],
  ['owner-0123456789abcdef0123456789abcdef0@deploy.invalid',false],['owner-0123456789abcdef0123456789abcdef@deploy.invalid.',false],
  ['owner-0123456789abcdef0123456789abcdef@deploy-invalid',false],['owner-0123456789abcdef0123456789abcdef@xdeploy.invalid',false],
  ['xowner-0123456789abcdef0123456789abcdef@deploy.invalid',false],['owner-0123456789abcdef0123456789abcdef@deploy.invalid\n',false],
  [' owner-0123456789abcdef0123456789abcdef@deploy.invalid',false],['owner-0123456789abcdef0123456789abcdef@deploy.invalid,founder@orimusu',false],
  ['owner-0123456789abcdef0123456789abcdef@deploy.invalid*',false],['*@deploy.invalid',false],['',false],['owner-@deploy.invalid',false],
];
test('contract principal: profile parser and owner_clear config both accept exactly the spec principal form (corpus), never FOUNDER / TEST / *@orimusu',()=>withConfig((fx)=>{
  for(const [p,want] of PCORPUS){
    assert.equal(specPrincipalOk(p),want,'spec self-check '+JSON.stringify(p));
    const viaProfile=(()=>{if(/[\r\n]/.test(p))return false;try{parseProfile(ptext({principal:p}));return true;}catch(e){seen.add(e.code);assert.equal(e.code,(/\s/.test(p)||p==='')?'BAD_PROFILE':'BAD_PROFILE_PRINCIPAL',JSON.stringify(p));return false;}})();
    assert.equal(viaProfile,want&&!/[\r\n]/.test(p),'profile parser '+JSON.stringify(p));
    fx.with((c)=>{c.owner_clear.principal=p;});
    if(want)assert.equal(fx.load().owner_clear.principal,p,'config accepts '+JSON.stringify(p));else refuses(()=>fx.load(),CE.BAD_VALUE);
  }
  for(const p of [null,7,['x'],{}]){fx.with((c)=>{c.owner_clear.principal=p;});refuses(()=>fx.load(),CE.BAD_TYPE);}
  assert.equal(GOOD_PRINCIPAL,'owner-3f9a1c7e5b2d8046a1e9c3b7d5f20846@deploy.invalid');assert.ok(specPrincipalOk(GOOD_PRINCIPAL));
}));
test('contract owner_clear config: exactly {namespace, principal, allowed_signers, profile, krl}; all required; unknown keys (also testSigners) refused; namespace is an exact match',()=>withConfig((fx)=>{
  assert.deepEqual(Object.keys(fx.load().owner_clear).sort(),[...SPEC.OC_KEYS]);
  for(const k of SPEC.OC_KEYS){fx.with((c)=>{delete c.owner_clear[k];});refuses(()=>fx.load(),CE.MISSING_FIELD);}
  for(const k of ['testSigners','test_signers','founder_pin','extra']){fx.with((c)=>{c.owner_clear[k]='/x';});refuses(()=>fx.load(),CE.UNKNOWN_KEY);}
  for(const ns of [NS_APPROVE,NS_TASK,NS_ADMIN,NS_TEST,'immune-guard-mcp-clear-v2','immune-guard-mcp-clear-v1 ',NS_CLEAR.toUpperCase(),'']){fx.with((c)=>{c.owner_clear.namespace=ns;});refuses(()=>fx.load(),CE.BAD_VALUE);}
  fx.with((c)=>{c.owner_clear.namespace=NS_CLEAR;});assert.equal(fx.load().owner_clear.namespace,SPEC.NS_CLEAR);
  fx.with((c)=>{c.owner_clear.namespace=7;});refuses(()=>fx.load(),CE.BAD_TYPE);
}));
test('contract signer paths: absolute, normalised, no "..", <= 4096 characters, and each file root-owned, not group/other writable (rootUid 0 in production)',()=>withConfig((fx)=>{
  for(const k of ['allowed_signers','profile','krl'])for(const p of ['relative/profile','./profile','/a/../b','/a//b','/a/b/','/a/./b','','/x\0y','/'+'a'.repeat(4096)]){
    fx.with((c)=>{c.owner_clear[k]=p;});assert.throws(()=>fx.load(),(e)=>{assert.ok([CE.PATH_NOT_ABSOLUTE,CE.PATH_BAD].includes(e.code),k+' '+JSON.stringify(p.slice(0,20))+' '+e.code);return true;});}
  for(const k of ['allowed_signers','profile','krl']){fx.with((c)=>{});const p=fx[k==='allowed_signers'?'signersPath':k==='profile'?'profilePath':'krlPath'];chmodSync(p,0o664);refuses(()=>fx.load(),CE.WRITABLE_BY_OTHERS);chmodSync(p,0o644);}
  fx.with((c)=>{});chmodSync(fx.keys,0o770);refuses(()=>fx.load(),CE.WRITABLE_BY_OTHERS);chmodSync(fx.keys,0o707);refuses(()=>fx.load(),CE.WRITABLE_BY_OTHERS);chmodSync(fx.keys,0o700);   // the parent directory of the signer files
  // the owner rule per path (test-only seam: ONE path gets a foreign expected uid, the rest keep the right one): the file itself, and its parent directory
  for(const f of [fx.signersPath,fx.profilePath,fx.krlPath]){
    refuses(()=>fx.load({rootUid:(x)=>x===f?REAL+1:REAL}),CE.NOT_OWNER);
    refuses(()=>fx.load({rootUid:(x)=>x===join(f,'..')?REAL+1:REAL}),CE.NOT_OWNER);}
  assert.ok(fx.load());
  if(CFG_UID!==0)refuses(()=>fx.loadProd(),CE.NOT_OWNER);   // production env: rootUid 0 and the test uid is not root
}));
const PROFILES=[   // [name, text, expected code or null]
  ['minimal',ptext(),null],['four pins',ptext({pins:[OWNER.fp,OWNER2.fp,RSA.fp,ECDSA.fp]}),null],
  ['comments, blanks, CRLF',`# c\r\n\r\nprofile v1\r\n  principal ${PRIN}  \r\n# x\r\npin ${OWNER.fp}  \r\n`,null],['pin before principal',`profile v1\npin ${OWNER.fp}\nprincipal ${PRIN}\n`,null],
  ['no final newline',`profile v1\nprincipal ${PRIN}\npin ${OWNER.fp}`,null],
  ['head missing',`principal ${PRIN}\npin ${OWNER.fp}\n`,'BAD_PROFILE'],['head v2',ptext({head:'profile v2'}),'BAD_PROFILE'],['head with a trailing token',ptext({head:'profile v1 x'}),'BAD_PROFILE'],
  ['head twice',`profile v1\nprofile v1\nprincipal ${PRIN}\npin ${OWNER.fp}\n`,'BAD_PROFILE'],['empty file','','BAD_PROFILE'],['only comments','# nothing\n','BAD_PROFILE'],
  ['no principal',ptext({principal:null}),'BAD_PROFILE'],['two principals',ptext()+`principal ${PRIN2}\n`,'BAD_PROFILE'],['principal with two values',`profile v1\nprincipal ${PRIN} ${PRIN2}\npin ${OWNER.fp}\n`,'BAD_PROFILE'],
  ['no pin',ptext({pins:[]}),'BAD_PROFILE'],['five pins',ptext({pins:[OWNER.fp,OWNER2.fp,RSA.fp,ECDSA.fp,TESTK.fp]}),'BAD_PROFILE'],['duplicate pin',ptext({pins:[OWNER.fp,OWNER.fp]}),'BAD_PROFILE'],
  ['pin too short',ptext({pins:[OWNER.fp.slice(0,-1)]}),'BAD_PROFILE'],['pin too long',ptext({pins:[OWNER.fp+'A']}),'BAD_PROFILE'],['pin without SHA256:',ptext({pins:[OWNER.fp.slice(7)]}),'BAD_PROFILE'],
  ['pin md5 form',ptext({pins:['MD5:'+'a'.repeat(43)]}),'BAD_PROFILE'],['pin with =',ptext({pins:['SHA256:'+'A'.repeat(42)+'=']}),'BAD_PROFILE'],
  ['unknown directive',ptext()+'key x\n','BAD_PROFILE'],['directive without value',ptext()+'pin\n','BAD_PROFILE'],['tab separator',`profile v1\nprincipal\t${PRIN}\npin ${OWNER.fp}\n`,'BAD_PROFILE'],
  ['founder principal',ptext({principal:'founder@orimusu'}),'BAD_PROFILE_PRINCIPAL'],['test principal',ptext({principal:'test-approver@orimusu'}),'BAD_PROFILE_PRINCIPAL'],
  ['uppercase hex',ptext({principal:'owner-0123456789ABCDEF0123456789abcdef@deploy.invalid'}),'BAD_PROFILE_PRINCIPAL'],['@orimusu suffix',ptext({principal:'owner-0123456789abcdef0123456789abcdef@orimusu'}),'BAD_PROFILE_PRINCIPAL'],
  ['wildcard principal',ptext({principal:'*@deploy.invalid'}),'BAD_PROFILE_PRINCIPAL'],['principal then bad pin: shape first',ptext({principal:'x@y',pins:['nope']}),'BAD_PROFILE'],
];
test('contract profile v1 line format: parseProfile accepts / refuses exactly the spec corpus with the spec codes',()=>{
  for(const [name,text,want] of PROFILES){
    if(want===null){const r=parseProfile(text);assert.ok(r.pins instanceof Set&&r.pins.size>=SPEC.PINS_MIN&&r.pins.size<=SPEC.PINS_MAX,name);assert.ok(specPrincipalOk(r.principal),name);}
    else assert.equal(code(()=>parseProfile(text)),want,name);
  }
  assert.equal(SPEC.PROFILE_HEAD,'profile v1');
  const r=parseProfile(ptext({pins:[OWNER.fp,OWNER2.fp]}));assert.deepEqual([...r.pins].sort(),[OWNER.fp,OWNER2.fp].sort());assert.equal(r.principal,PRIN);
});
const SIGNERS=(P=PRIN)=>[   // [name, signers text, pins, expected code or null]   (the profile principal is PRIN)
  ['plain',sline(PRIN,OWNER),[OWNER.fp],null],['CLEAR only',sline(PRIN,OWNER,NS_CLEAR),[OWNER.fp],null],['APPROVE only',sline(PRIN,OWNER,NS_APPROVE),[OWNER.fp],null],['TASK only',sline(PRIN,OWNER,NS_TASK),[OWNER.fp],null],
  ['valid-before option',sline(PRIN,OWNER,NSL,',valid-before="20991231"'),[OWNER.fp],null],['valid-after option',sline(PRIN,OWNER,NSL,',valid-after="20200101"'),[OWNER.fp],null],
  ['two pinned keys, one principal',sline(PRIN,OWNER)+sline(PRIN,OWNER2),[OWNER.fp,OWNER2.fp],null],['comments and blanks around',`# c\n\n${sline(PRIN,OWNER)}\n# d\n`,[OWNER.fp],null],
  ['key not pinned',sline(PRIN,OWNER2),[OWNER.fp],'SIGNER_KEY_NOT_PINNED'],['second key not pinned',sline(PRIN,OWNER)+sline(PRIN,OWNER2),[OWNER.fp],'SIGNER_KEY_NOT_PINNED'],
  ['another owner principal',sline(PRIN2,OWNER),[OWNER.fp],'TEST_KEY_IN_PROD'],['FOUNDER line',sline('founder@orimusu',OWNER),[OWNER.fp],'TEST_KEY_IN_PROD'],['test principal line',sline('test-approver@orimusu',OWNER),[OWNER.fp],'TEST_KEY_IN_PROD'],
  ['two principals on one line',sline(`${PRIN},${PRIN2}`,OWNER),[OWNER.fp],'TEST_KEY_IN_PROD'],['second principal line, key pinned',sline(PRIN,OWNER)+sline(PRIN2,OWNER2),[OWNER.fp,OWNER2.fp],'TEST_KEY_IN_PROD'],
  ['wildcard principal',sline('*',OWNER),[OWNER.fp],'TEST_KEY_IN_PROD'],
  ['rsa key pinned',sline(PRIN,RSA),[RSA.fp],'BAD_KEY_TYPE'],['ecdsa key pinned',sline(PRIN,ECDSA),[ECDSA.fp],'BAD_KEY_TYPE'],
  ['no namespaces',sline(PRIN,OWNER,null),[OWNER.fp],'NAMESPACES_REQUIRED'],
  ...[NS_ADMIN,SPEC.NS_ALL.REGISTRY,SPEC.NS_ALL.RESEND,NS_TEST,'immune-guard-other-v1',`${NS_CLEAR},${NS_ADMIN}`,'*',`${NS_CLEAR},`].map((n)=>[`namespace ${JSON.stringify(n)}`,sline(PRIN,OWNER,n),[OWNER.fp],'TEST_KEY_IN_PROD']),
  ['cert-authority option',sline(PRIN,OWNER,NSL,',cert-authority'),[OWNER.fp],'SIGNERS_OPTION_REFUSED'],['no-touch-required option',sline(PRIN,OWNER,NSL,',no-touch-required'),[OWNER.fp],'SIGNERS_OPTION_REFUSED'],
  ['nothing but comments','# nothing here\n',[OWNER.fp],'NO_SIGNERS'],['empty','',[OWNER.fp],'NO_SIGNERS'],
  ['garbage line','garbage line\n',[OWNER.fp],'BAD_SIGNERS_LINE'],['unterminated quote',`${PRIN} namespaces="${NSL} ${OWNER.kt} ${OWNER.blob}\n`,[OWNER.fp],'BAD_SIGNERS_LINE'],['bad base64',`${PRIN} ${OWNER.kt} ***\n`,[OWNER.fp],'BAD_SIGNERS_LINE'],
];
test('contract allowed_signers: pinned ed25519 keys only, exactly the profile principal, options limited, namespaces required and inside {TASK, APPROVE, CLEAR}',()=>{
  for(const [name,text,pins,want] of SIGNERS()){
    const got=code(()=>checkProfileSigners(text,{principal:PRIN,pins:new Set(pins)}));
    assert.equal(got,want,name);
  }
  for(const k of [OWNER,{...OWNER,kt:'sk-ssh-ed25519@openssh.com'}])assert.ok(SPEC.KEYTYPES.includes(k.kt));
});
// real files: the verifier built from the profile / allowed_signers / krl files of one fixture
const mk=(fx,over={},env={})=>createClearVerifier(fx.cfg({oc:over}).owner_clear,{rootUid:REAL,sigDir:fx.sig,...env});
test('contract principal x allowed_signers x verifier: the verifier answers for the profile principal only, reports it, and every refusal is a spec code',()=>withClearFx(async(fx)=>{
  const v=mk(fx);assert.ok(isClearVerifier(v));assert.equal(clearVerifierPrincipal(v),PRIN);
  const sig=sign(OWNER,NS_CLEAR,BYTES);assert.equal(await v(BYTES,sig,{namespace:NS_CLEAR,principal:PRIN}),true);
  for(const who of [PRIN2,'founder@orimusu','test-approver@orimusu','',undefined,null,'*',PRIN+' ',PRIN+'\n'])assert.equal(await v(BYTES,sig,{namespace:NS_CLEAR,principal:who}),false,String(who));
  assert.equal(await v(BYTES,sig,undefined),false);assert.equal(await v(BYTES,sig,null),false);
  assert.equal(code(()=>clearVerifierPrincipal(async()=>true)),'VERIFIER_NOT_GENUINE','a hand-made function never reports a principal');
  assert.equal(isClearVerifier(Object.assign(async()=>true,{principal:PRIN})),false);
  // the configured principal must equal the profile principal
  assert.equal(code(()=>mk(fx,{principal:PRIN2})),'PROFILE_PRINCIPAL_MISMATCH');
  assert.equal(code(()=>mk(fx,{principal:'founder@orimusu'})),'PROFILE_PRINCIPAL_MISMATCH');
  assert.equal(code(()=>mk(fx,{namespace:NS_APPROVE})),'CLEAR_NAMESPACE_MISMATCH');
  assert.equal(code(()=>mk(fx,{namespace:NS_TASK})),'CLEAR_NAMESPACE_MISMATCH');
  assert.equal(code(()=>mk(fx,{namespace:undefined})),'CLEAR_NAMESPACE_MISMATCH');
  // a wrong-principal line in the file is refused at creation (the same codes as s4)
  for(const [name,text,pins,want] of SIGNERS()){if(want===null)continue;
    writeFileSync(fx.signers,text);chmodSync(fx.signers,0o644);writeFileSync(fx.profile,ptext({pins}));chmodSync(fx.profile,0o644);
    assert.equal(code(()=>mk(fx)),want,'creation: '+name);}
  writeFileSync(fx.signers,sline(PRIN,OWNER));writeFileSync(fx.profile,ptext());
  for(const [name,text,want] of PROFILES){if(want===null)continue;writeFileSync(fx.profile,text);assert.equal(code(()=>mk(fx)),want==='BAD_PROFILE_PRINCIPAL'?want:want,'creation: '+name);}
}));
test('contract NS.CLEAR isolation: a signature is valid only in the namespace it was made in, and the clear verifier answers true for CLEAR only (all 7 x 7 pairs)',()=>withClearFx(async(fx)=>{
  const v=mk(fx);
  for(const [sname,signedNs] of Object.entries(SPEC.NS_ALL)){const sig=sign(OWNER,signedNs,BYTES);
    for(const [vname,verNs] of Object.entries(SPEC.NS_ALL))assert.equal(await v(BYTES,sig,{namespace:verNs,principal:PRIN}),signedNs===NS_CLEAR&&verNs===NS_CLEAR,`signed ${sname} verified as ${vname}`);}
  // the line's own namespaces are enforced by ssh-keygen: a key that may only approve cannot clear, a clear-only key cannot approve
  const only=async(ns)=>{writeFileSync(fx.signers,sline(PRIN,OWNER,ns));return mk(fx);};
  assert.equal(await (await only(`${NS_APPROVE},${NS_TASK}`))(BYTES,sign(OWNER,NS_CLEAR,BYTES),{namespace:NS_CLEAR,principal:PRIN}),false,'an approve/task-only line cannot clear');
  assert.equal(await (await only(NS_CLEAR))(BYTES,sign(OWNER,NS_CLEAR,BYTES),{namespace:NS_CLEAR,principal:PRIN}),true);
  assert.equal(await (await only(NS_APPROVE))(BYTES,sign(OWNER,NS_APPROVE,BYTES),{namespace:NS_CLEAR,principal:PRIN}),false,'an approval signature never clears');
  // the statement bytes do not matter, only the namespace: the same bytes signed for approval are refused as a clear
  const clr=buildClearStatement({type:CLEAR_TYPE,principal:PRIN,target:'a'.repeat(64)+':'+'c'.repeat(64),nonce:'b'.repeat(64),issued_at:'2026-12-11T01:00:00Z',expires_at:'2026-12-11T01:05:00Z'});
  writeFileSync(fx.signers,sline(PRIN,OWNER));const v2=mk(fx);
  assert.equal(await v2(clr,sign(OWNER,NS_APPROVE,clr),{namespace:NS_CLEAR,principal:PRIN}),false);
  assert.equal(await v2(clr,sign(OWNER,NS_CLEAR,clr),{namespace:NS_CLEAR,principal:PRIN}),true);
  assert.equal(await v2(clr,sign(OWNER2,NS_CLEAR,clr),{namespace:NS_CLEAR,principal:PRIN}),false,'an unpinned key is not an owner');
  // anything that is not a Buffer plus a well-formed signature is false, never a throw
  assert.equal(await v2(clr.toString('latin1'),sign(OWNER,NS_CLEAR,clr),{namespace:NS_CLEAR,principal:PRIN}),false);
  for(const bad of ['',null,undefined,7,'-----BEGIN SSH SIGNATURE-----\n-----END SSH SIGNATURE-----\n','x'.repeat(5000),sign(OWNER,NS_CLEAR,clr)+'junk'])assert.equal(await v2(clr,bad,{namespace:NS_CLEAR,principal:PRIN}),false);
}));
test('contract krl: a revoked key is refused, an unrevoked pinned key verifies, an unusable krl never verifies, a missing krl is VERIFY_CONFIG_MISSING',()=>withClearFx(async(fx)=>{
  const sig=sign(OWNER,NS_CLEAR,BYTES),sig2=sign(OWNER2,NS_CLEAR,BYTES);
  const ok=mk(fx);assert.equal(await ok(BYTES,sig,{namespace:NS_CLEAR,principal:PRIN}),true);
  writeFileSync(fx.krl,readFileSync(KRL_REVOKE_OWNER));chmodSync(fx.krl,0o644);
  const rev=mk(fx);assert.equal(await rev(BYTES,sig,{namespace:NS_CLEAR,principal:PRIN}),false,'revoked key');
  writeFileSync(fx.signers,sline(PRIN,OWNER)+sline(PRIN,OWNER2));writeFileSync(fx.profile,ptext({pins:[OWNER.fp,OWNER2.fp]}));
  const rev2=mk(fx);assert.equal(await rev2(BYTES,sig,{namespace:NS_CLEAR,principal:PRIN}),false,'revoked key still pinned');
  assert.equal(await rev2(BYTES,sig2,{namespace:NS_CLEAR,principal:PRIN}),true,'the other pinned key is not revoked');
  writeFileSync(fx.krl,'not a krl\n');const bad=mk(fx);assert.equal(await bad(BYTES,sig2,{namespace:NS_CLEAR,principal:PRIN}),false,'an unusable krl never verifies');
  rmSync(fx.krl);assert.equal(code(()=>mk(fx)),'VERIFY_CONFIG_MISSING');
  writeFileSync(fx.krl,readFileSync(KRL_EMPTY));chmodSync(fx.krl,0o644);
  assert.equal(code(()=>mk(fx,{krl:'krl'})),'VERIFY_CONFIG_MISSING','a relative krl path');
  assert.equal(code(()=>mk(fx,{krl:''})),'VERIFY_CONFIG_MISSING');assert.equal(code(()=>mk(fx,{profile:7})),'VERIFY_CONFIG_MISSING');
  assert.equal(code(()=>createClearVerifier(fx.cfg().owner_clear,{rootUid:REAL})),'VERIFY_CONFIG_MISSING','no sigDir');
  assert.equal(code(()=>createClearVerifier(null,{rootUid:REAL,sigDir:fx.sig})),'VERIFY_CONFIG_MISSING');
}));
test('contract ownership: profile, allowed_signers and krl and each parent directory must be root-owned (rootUid), not a symlink, a regular file, not group/other writable',()=>withClearFx(async(fx)=>{
  assert.ok(mk(fx));
  assert.equal(code(()=>mk(fx,{},{rootUid:REAL+1})),'NOT_ROOT_OWNED','owner is not rootUid (the production value is 0)');
  assert.equal(code(()=>mk(fx,{},{rootUid:0}))===(REAL===0?null:'NOT_ROOT_OWNED'),true);
  for(const k of ['profile','allowed_signers','krl']){const p=fx[k==='allowed_signers'?'signers':k];
    for(const m of [0o664,0o646,0o666,0o622]){chmodSync(p,m);assert.equal(code(()=>mk(fx)),'NOT_ROOT_OWNED',`${k} mode ${m.toString(8)}`);}chmodSync(p,0o644);
    chmodSync(join(p,'..'),0o770);assert.equal(code(()=>mk(fx)),'NOT_ROOT_OWNED',k+' parent directory group-writable');chmodSync(join(p,'..'),0o700);
    chmodSync(join(p,'..'),0o707);assert.equal(code(()=>mk(fx)),'NOT_ROOT_OWNED',k+' parent directory other-writable');chmodSync(join(p,'..'),0o700);
    const keep=readFileSync(p);rmSync(p);symlinkSync(join(fx.base,'elsewhere'),p);writeFileSync(join(fx.base,'elsewhere'),keep);
    assert.equal(code(()=>mk(fx)),'NOT_ROOT_OWNED',k+' as a symlink');rmSync(p);writeFileSync(p,keep,{mode:0o644});chmodSync(p,0o644);
    rmSync(p);mkdirSync(p,{mode:0o755});assert.equal(code(()=>mk(fx)),'NOT_ROOT_OWNED',k+' as a directory');rmSync(p,{recursive:true});writeFileSync(p,keep,{mode:0o644});chmodSync(p,0o644);
  }
  assert.ok(mk(fx),'restored');
  assert.equal(code(()=>mk(fx,{},{sshKeygen:join(fx.base,'no-such-ssh-keygen')})),'SSH_KEYGEN_MISSING');
  assert.equal(code(()=>mk(fx,{},{sshKeygen:fx.profile})),'SSH_KEYGEN_MISSING','not executable');
  assert.ok(mk(fx,{},{sshKeygen:KG}));
}));
test('contract clear statement vs the approval card: an s4 approval statement (IMMUNE-APPROVAL-v1) is never a clear statement, and the magic lines differ',()=>{
  assert.equal(CLEAR_MAGIC,'IMMUNE-CLEAR-v1');
  const approval=Buffer.from('IMMUNE-APPROVAL-v1\n{"v":1,"kind":"approve","guard":"g1","epoch":1}');
  assert.deepEqual(parseClearStatement(approval),{ok:false});
  assert.notEqual(CLEAR_MAGIC,'IMMUNE-APPROVAL-v1');
  const clr=buildClearStatement({type:CLEAR_TYPE,principal:PRIN,target:'a'.repeat(64)+':'+'c'.repeat(64),nonce:'b'.repeat(64),issued_at:'2026-12-11T01:00:00Z',expires_at:'2026-12-11T01:05:00Z'});
  assert.equal(parseClearStatement(clr).ok,true);assert.ok(clr.toString('latin1').startsWith(CLEAR_MAGIC+'\n'));
});
test('contract failure codes: every code mcp-shell threw is a spec code or one of its own three; its code table has no other code',()=>{
  const all=[...SPEC.CODES,...MCP_ONLY];
  for(const c of seen)assert.ok(all.includes(c),'unexpected code '+c);
  for(const c of Object.values(VERIFIER_CODES))assert.ok(all.includes(c),'VERIFIER_CODES has a code outside the contract: '+c);
  for(const c of MCP_ONLY)assert.ok(Object.values(VERIFIER_CODES).includes(c),c);
  for(const c of ['BAD_PROFILE','BAD_PROFILE_PRINCIPAL','NOT_ROOT_OWNED','VERIFY_CONFIG_MISSING','NO_SIGNERS','BAD_SIGNERS_LINE','SIGNER_KEY_NOT_PINNED','TEST_KEY_IN_PROD','BAD_KEY_TYPE','SIGNERS_OPTION_REFUSED','NAMESPACES_REQUIRED']){
    assert.ok(Object.values(VERIFIER_CODES).includes(c),'the contract code mcp-shell must be able to give: '+c);assert.ok(seen.has(c),'never provoked in this file: '+c);}
  for(const c of MCP_ONLY)assert.ok(seen.has(c),'never provoked: '+c);
  assert.equal(Object.values(VERIFIER_CODES).some((c)=>/^(PROFILE_AMBIGUOUS|PROFILE_INVALID|PROFILE_PATH_BAD|MODE_REQUIRED)$/.test(c)),false,'s4-only codes belong to s4 (profile-less prod / path form / mode)');
});

// ---------- part 2: against the s4 checkout (read-only; skipped when it is absent) ----------
const S4=process.env.MCP_S4_DIR||join(dirname(fileURLToPath(import.meta.url)),'..','..');
const SKIP=process.env.MCP_S4_SKIP?'MCP_S4_SKIP is set (s4 checks skipped on purpose; the mcp-shell side above still ran)':existsSync(join(S4,'src','sshsig.mjs'))&&existsSync(join(S4,'src','approval.mjs'))?false:`s4 checkout not found at ${S4} (s4 checks skipped; the mcp-shell side above still ran)`;
const s4=(name,fn)=>test('cross-check s4: '+name,{skip:SKIP},fn);
const s4text=(rel)=>readFileSync(join(S4,rel),'utf8');
const s4mod=async(rel)=>import(pathToFileURL(join(S4,rel)).href);
s4('s4 src/approval.mjs has the same namespace values, magic and reserved principals as SPEC',async()=>{
  const A=await s4mod('src/approval.mjs');
  assert.deepEqual({...A.NS},SPEC.NS_ALL);assert.equal(A.NS.CLEAR,NS_CLEAR);assert.deepEqual(Object.values(A.PRINCIPAL).sort(),[...SPEC.RESERVED].sort());
  assert.equal(A.MAGIC,'IMMUNE-APPROVAL-v1\n');assert.notEqual(A.MAGIC.trimEnd(),CLEAR_MAGIC);
  assert.equal(NS_APPROVE,A.NS.APPROVE);assert.equal(NS_TASK,A.NS.TASK);assert.equal(NS_TEST,A.NS.TEST);assert.equal(NS_ADMIN,A.NS.ADMIN);
});
s4('s4 sshsig.mjs profile constants (namespaces, key types, principal form) equal mcp-shell clear-verifier',()=>{
  const t=s4text('src/sshsig.mjs');
  assert.ok(t.includes('const PROFILE_NS=new Set([NS.TASK,NS.APPROVE,NS.CLEAR]);'),'s4 PROFILE_NS drifted: update SPEC and this test together');
  assert.ok(t.includes("const PROFILE_KEYTYPES=new Set(['ssh-ed25519','sk-ssh-ed25519@openssh.com']);"),'s4 PROFILE_KEYTYPES drifted');
  assert.ok(t.includes('const PROFILE_PRINCIPAL_RE='+String(PROFILE_PRINCIPAL_RE)+';'),'s4 PROFILE_PRINCIPAL_RE drifted');
  assert.ok(t.includes("if(l!=='profile v1')throw err('BAD_PROFILE');"));
  assert.ok(t.includes("if(pins.length>4)throw err('BAD_PROFILE');")&&t.includes("if(pins.length<1)throw err('BAD_PROFILE');"));
  assert.ok(t.includes("if(st.uid!==0)throw err('NOT_ROOT_OWNED');")&&t.includes("if(st.mode&0o022)throw err('NOT_ROOT_OWNED');"),'s4 root-ownership rule drifted');
});
s4('the SPEC copied in s4 test/mcp-shell-signer-contract.test.mjs equals the SPEC in this file',()=>{
  const t=s4text('test/mcp-shell-signer-contract.test.mjs');const list=(re)=>{const m=re.exec(t);assert.ok(m,String(re));return [...m[1].matchAll(/'([^']*)'/g)].map((x)=>x[1]);};
  assert.equal(/NS_CLEAR:'([^']*)'/.exec(t)?.[1],SPEC.NS_CLEAR);
  assert.deepEqual(list(/PROFILE_NS:Object\.freeze\(\[([^\]]*)\]\)/),[...SPEC.PROFILE_NS]);
  assert.deepEqual(list(/RESERVED:Object\.freeze\(\[([^\]]*)\]\)/),[...SPEC.RESERVED]);
  assert.deepEqual(list(/KEYTYPES:Object\.freeze\(\[([^\]]*)\]\)/),[...SPEC.KEYTYPES]);
  assert.deepEqual(list(/OC_KEYS:Object\.freeze\(\[([^\]]*)\]\)/),[...SPEC.OC_KEYS]);
  assert.deepEqual(list(/CODES:Object\.freeze\(\[([^\]]*)\]\)/),[...SPEC.CODES]);
  assert.equal(/PRINCIPAL_RE_SRC:'([^']*)'/.exec(t)?.[1],SPEC.PRINCIPAL_RE_SRC.replace(/\\/g,'\\\\'));
  assert.equal(/PROFILE_HEAD:'([^']*)',PINS_MIN:(\d+),PINS_MAX:(\d+)/.exec(t)?.slice(1).join('|'),[SPEC.PROFILE_HEAD,SPEC.PINS_MIN,SPEC.PINS_MAX].join('|'));
  assert.equal(/RESERVED_SUFFIX:'([^']*)'/.exec(t)?.[1],SPEC.RESERVED_SUFFIX);assert.equal(/PATH_MAX:(\d+)/.exec(t)?.[1],String(SPEC.PATH_MAX));
});
s4('differential: s4 parseProfile and mcp-shell parseProfile agree on the whole profile corpus (accept / code)',async()=>{
  const S=await s4mod('src/sshsig.mjs');
  for(const [name,text,want] of PROFILES){
    const a=(()=>{try{const r=S.parseProfile(text);return {principal:r.principal,pins:[...r.pins].sort()};}catch(e){return e.code;}})();
    const b=(()=>{try{const r=parseProfile(text);return {principal:r.principal,pins:[...r.pins].sort()};}catch(e){return e.code;}})();
    assert.deepEqual(b,a,'s4 vs mcp-shell on: '+name);assert.equal(typeof a==='string'?a:null,want,'spec on: '+name);
  }
  for(const [p] of PCORPUS){if(/[\r\n]/.test(p))continue;
    const a=(()=>{try{S.parseProfile(ptext({principal:p}));return true;}catch(e){return e.code;}})(),b=(()=>{try{parseProfile(ptext({principal:p}));return true;}catch(e){return e.code;}})();
    assert.equal(b,a,'principal '+JSON.stringify(p));}
});
s4('differential: s4 checkProfileSigners and mcp-shell checkProfileSigners agree on the whole allowed_signers corpus (accept / code)',()=>withClearFx(async(fx)=>{
  const S=await s4mod('src/sshsig.mjs');
  const tsPath=join(fx.base,'testsigners');writeFileSync(tsPath,sline('test-approver@orimusu',TESTK,NS_TEST));
  for(const [name,text,pins,want] of SIGNERS()){
    const p=join(fx.base,'s-'+Math.abs([...name].reduce((h,c)=>(h*31+c.charCodeAt(0))|0,7)));writeFileSync(p,text);
    const a=(()=>{try{return S.checkProfileSigners(p,{principal:PRIN,pins:new Set(pins),testSigners:tsPath});}catch(e){return e.code;}})();
    const b=(()=>{try{return checkProfileSigners(text,{principal:PRIN,pins:new Set(pins)});}catch(e){return e.code;}})();
    assert.equal(b,a,'s4 vs mcp-shell on: '+name);assert.equal(a===true?null:a,want,'spec on: '+name);
  }
  // known, accepted divergence: s4 also refuses a TEST key anywhere (it has a test signer set); mcp-shell has none, so an unpinned test key is SIGNER_KEY_NOT_PINNED there
  const p=join(fx.base,'tk');writeFileSync(p,sline(PRIN,TESTK));
  assert.equal((()=>{try{S.checkProfileSigners(p,{principal:PRIN,pins:new Set([OWNER.fp]),testSigners:tsPath});}catch(e){return e.code;}})(),'TEST_KEY_IN_PROD');
  assert.equal(code(()=>checkProfileSigners(sline(PRIN,TESTK),{principal:PRIN,pins:new Set([OWNER.fp])})),'SIGNER_KEY_NOT_PINNED');
}));
s4('s4 approval statements are not clear statements, and an s4 CLEAR / APPROVE signature is judged by mcp-shell exactly as the spec says',()=>withClearFx(async(fx)=>{
  const A=await s4mod('src/approval.mjs');
  const st=A.buildStatement({kind:'approve',guard:'g1',epoch:1,op:'s#1',nonce:'ab'.repeat(32),fp:'f'.repeat(64),labels:{c:'confidential',i:'high'},recipient:{id:'discord:trial',kind:'partner'},
    purpose:{task:'t',text:'reply'},reasons:[],issued_at:'2026-12-11T00:00:00.000Z',expires_at:'2026-12-11T01:00:00.000Z',policy:'p'.repeat(64),env:'E-C',preview:{text:'hi',files:[]}}).bytes;
  assert.deepEqual(parseClearStatement(st),{ok:false});
  const v=mk(fx);
  assert.equal(await v(st,sign(OWNER,A.NS.APPROVE,st),{namespace:A.NS.CLEAR,principal:PRIN}),false,'an approval signature over the approval card is not a clear');
  assert.equal(await v(st,sign(OWNER,A.NS.CLEAR,st),{namespace:A.NS.CLEAR,principal:PRIN}),true,'namespace, not content, separates the two uses (mcp-shell then refuses the bytes as a clear statement)');
}));
