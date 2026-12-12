// S4 side of the s4 <-> mcp-shell signer-profile CONTRACT. The two repos keep separate histories; what they
// share is a small contract: the clear namespace NS.CLEAR, the owner principal form, ONE root-owned signer profile file, allowed_signers, a krl, and
// the failure codes. The canonical spec is written down HERE (SPEC). Part 1 checks the s4 code against SPEC (standalone: no mcp-shell needed, real
// ssh-keygen, fake keys, no root: the uid check is removed in a private copy of src/, test/helpers/src-copy.mjs, so root ownership itself is NOT proved
// here). Part 2 reads mcp-shell's src/mcp/config-core.mjs AS TEXT (never imported, never written; env MCP_SHELL_CONFIG_CORE can point at another copy)
// and fails loudly if its constants drifted from SPEC. If that file is absent the cross-check tests are skipped with a visible reason.
// Not covered (未確認): the owner-clear statement ("IMMUNE-CLEAR-v1", 7 lines) does not exist in mcp-shell yet; real root ownership; mcp-shell's own tests.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,mkdirSync,writeFileSync,readFileSync,existsSync,chmodSync} from 'node:fs';
import {join,isAbsolute,normalize} from 'node:path';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {srcCopy,NOROOT} from './helpers/src-copy.mjs';
import {NS,PRINCIPAL,MAGIC,buildStatement} from '../src/approval.mjs';
import * as REAL from '../src/sshsig.mjs';

// ---------- the contract (canonical, written once) ----------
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
const SPEC_PRINCIPAL_RE=new RegExp(SPEC.PRINCIPAL_RE_SRC);
const specPrincipalOk=(p)=>typeof p==='string'&&SPEC_PRINCIPAL_RE.test(p)&&!SPEC.RESERVED.includes(p)&&!p.endsWith(SPEC.RESERVED_SUFFIX);
const specPathOk=(p)=>typeof p==='string'&&p!==''&&p.length<=SPEC.PATH_MAX&&!p.includes('\0')&&isAbsolute(p)&&normalize(p)===p&&!p.endsWith('/')&&!p.split('/').includes('..');

// ---------- fixtures (fake keys only, inside TMPDIR) ----------
const KG='/usr/bin/ssh-keygen';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'msc-'));
test.after(()=>rmSync(base,{recursive:true,force:true}));
let seq=0;const sub=(n)=>{const d=join(base,`${n}-${seq++}`);mkdirSync(d,{mode:0o700});return d;};
const genKey=(type='ed25519',bits)=>{const f=join(sub('k'),'key');
  assert.equal(spawnSync(KG,['-q','-t',type,...(bits?['-b',String(bits)]:[]),'-N','','-C','t','-f',f]).status,0);
  const [kt,blob]=readFileSync(f+'.pub','utf8').trim().split(' ');return {f,kt,blob,fp:'SHA256:'+createHash('sha256').update(Buffer.from(blob,'base64')).digest('base64').replace(/=+$/,'')};};
const OWNER=genKey(),OWNER2=genKey(),TESTK=genKey(),FOUNDERK=genKey(),RSA=genKey('rsa',2048),ECDSA=genKey('ecdsa',256);
const KRL_EMPTY=join(sub('krl'),'krl');assert.equal(spawnSync(KG,['-q','-k','-f',KRL_EMPTY]).status,0);
const KRL_REVOKE_OWNER=join(sub('krl'),'krl');assert.equal(spawnSync(KG,['-q','-k','-f',KRL_REVOKE_OWNER,OWNER.f+'.pub']).status,0);
const PRIN='owner-0123456789abcdef0123456789abcdef@deploy.invalid',PRIN2='owner-fedcba9876543210fedcba9876543210@deploy.invalid';
const NSL=`${NS.APPROVE},${NS.TASK},${NS.CLEAR}`;
const sign=(key,ns,bytes)=>{const r=spawnSync(KG,['-Y','sign','-f',key.f,'-n',ns,'-q'],{input:Buffer.from(bytes)});assert.equal(r.status,0);return r.stdout.toString();};
const sline=(p,key,ns=NSL,extra='')=>`${p} ${ns===null?'':`namespaces="${ns}"`}${extra} ${key.kt} ${key.blob}\n`;
const ptext=({principal=PRIN,pins=[OWNER.fp],head=SPEC.PROFILE_HEAD}={})=>`${head}\n${principal===null?'':`principal ${principal}\n`}${pins.map((p)=>`pin ${p}\n`).join('')}`;
const put=(n,text,mode=0o644)=>{const d=sub(n);const p=join(d,n);writeFileSync(p,text,{mode});chmodSync(p,mode);return p;};
/** one file per directory; a prod profile configuration */
const fx=(o={})=>({mode:'prod',allowedSigners:put('signers',o.signers??sline(PRIN,OWNER)),krl:o.krl??put('krl',readFileSync(KRL_EMPTY)),
  testSigners:put('testsigners',sline(PRINCIPAL.TEST,TESTK,NS.TEST)),deploymentProfile:put('profile',o.profile??ptext(o.p)),sigDir:sub('sig'),...(o.extra??{})});
/** profile-less prod (FOUNDER) configuration */
const fxFounder=(o={})=>({mode:'prod',allowedSigners:put('signers',o.signers??sline(PRINCIPAL.FOUNDER,FOUNDERK,`${NS.APPROVE},${NS.TASK}`)),krl:put('krl',readFileSync(KRL_EMPTY)),
  testSigners:put('testsigners',sline(PRINCIPAL.TEST,TESTK,NS.TEST)),founderPin:put('pin',FOUNDERK.fp+'\n'),sigDir:sub('sig')});
const seen=new Set();   // every failure code this file actually provoked
const code=(f)=>{try{const r=f();return r&&typeof r.then==='function'?r.then(()=>null,(e)=>note(e)):null;}catch(e){return note(e);}};
const note=(e)=>{const c=e.code??'X:'+e.message;seen.add(c);assert.equal(e.message,c,'the error text is the code only');return c;};
const noroot=()=>srcCopy(base,[NOROOT]);
const mk=async(opts)=>(await noroot().load('sshsig.mjs')).createSshVerifier(opts);
const codeOf=async(opts)=>{const m=await noroot().load('sshsig.mjs');return code(()=>m.createSshVerifier(opts));};
const BYTES=Buffer.from('signer contract statement bytes');

// ---------- part 1: the s4 side against SPEC ----------
test('contract: NS.CLEAR and the other namespaces have the exact spec values; NS and PRINCIPAL are frozen',()=>{
  assert.equal(NS.CLEAR,SPEC.NS_CLEAR);
  assert.deepEqual({...NS},SPEC.NS_ALL);assert.ok(Object.isFrozen(NS));assert.ok(Object.isFrozen(PRINCIPAL));
  assert.equal(new Set(Object.values(NS)).size,7,'no two namespaces share a value');
  assert.deepEqual(Object.values(PRINCIPAL).sort(),[...SPEC.RESERVED].sort(),'the two reserved principals are exactly founder / test approver');
});
const PCORPUS=[
  [PRIN,true],[PRIN2,true],['owner-'+'0'.repeat(32)+'@deploy.invalid',true],['owner-'+'f'.repeat(32)+'@deploy.invalid',true],
  ['founder@orimusu',false],['test-approver@orimusu',false],['owner-0123456789abcdef0123456789abcdef@orimusu',false],
  ['owner-0123456789ABCDEF0123456789abcdef@deploy.invalid',false],['owner-0123456789abcdef0123456789abcde@deploy.invalid',false],
  ['owner-0123456789abcdef0123456789abcdef0@deploy.invalid',false],['owner-0123456789abcdef0123456789abcdef@deploy.invalid.',false],
  ['owner-0123456789abcdef0123456789abcdef@deploy-invalid',false],['owner-0123456789abcdef0123456789abcdef@xdeploy.invalid',false],
  ['xowner-0123456789abcdef0123456789abcdef@deploy.invalid',false],['owner-0123456789abcdef0123456789abcdef@deploy.invalid\n',false],
  [' owner-0123456789abcdef0123456789abcdef@deploy.invalid',false],['owner-0123456789abcdef0123456789abcdef@deploy.invalid,founder@orimusu',false],
  ['owner-0123456789abcdef0123456789abcdef@deploy.invalid*',false],['*@deploy.invalid',false],['',false],['owner-@deploy.invalid',false],[null,false],[7,false],
];
test('contract principal: the form owner-<32 lower hex>@deploy.invalid, never FOUNDER / TEST / *@orimusu (s4 parseProfile = SPEC on a corpus)',()=>{
  const sp=(p)=>{if(/[\r\n]/.test(p))return false;try{REAL.parseProfile(ptext({principal:p}));return true;}catch(e){seen.add(e.code);return false;}};
  for(const [p,want] of PCORPUS){assert.equal(specPrincipalOk(p),want,'spec self-check '+JSON.stringify(p));assert.equal(sp(typeof p==='string'?p:String(p)),want&&typeof p==='string',JSON.stringify(p));}
  for(const p of ['founder@orimusu','test-approver@orimusu','owner-0123456789abcdef0123456789abcdef@orimusu','owner-0123456789ABCDEF0123456789abcdef@deploy.invalid','x@deploy.invalid'])
    assert.equal(code(()=>REAL.parseProfile(ptext({principal:p}))),'BAD_PROFILE_PRINCIPAL',p);
});
test('contract principal x allowed_signers: every line is exactly the profile principal; a verifier answers for that principal only and reports it',async()=>{
  assert.equal(await codeOf(fx({signers:sline(PRIN2,OWNER)})),'TEST_KEY_IN_PROD','a line for another owner principal');
  assert.equal(await codeOf(fx({signers:sline(PRINCIPAL.FOUNDER,OWNER)})),'TEST_KEY_IN_PROD','a FOUNDER line next to a profile');
  assert.equal(await codeOf(fx({signers:sline(`${PRIN},${PRIN2}`,OWNER)})),'TEST_KEY_IN_PROD','two principals on one line');
  assert.equal(await codeOf(fx({signers:sline(PRIN,OWNER)+sline(PRIN2,OWNER2),p:{pins:[OWNER.fp,OWNER2.fp]}})),'TEST_KEY_IN_PROD','a second principal line even with its key pinned');
  const m=await noroot().load('sshsig.mjs');const v=m.createSshVerifier(fx());
  assert.equal(m.verifierPrincipal(v),PRIN);assert.deepEqual(m.verifierInfo(v),{mode:'prod',ownershipMocked:false,profile:true,principal:PRIN});
  const sig=sign(OWNER,NS.CLEAR,BYTES);
  assert.equal(await v(BYTES,sig,{namespace:NS.CLEAR,principal:PRIN}),true);
  for(const who of [PRIN2,PRINCIPAL.FOUNDER,PRINCIPAL.TEST,'',undefined,null])assert.equal(await v(BYTES,sig,{namespace:NS.CLEAR,principal:who}),false,String(who));
  assert.equal(code(()=>m.verifierPrincipal(Object.assign(async()=>true,{mode:'prod',ownershipMocked:false,profile:true,principal:PRIN}))),'VERIFIER_NOT_GENUINE','a hand-made function never reports a principal');
});
test('contract allowed_signers format: pinned ed25519 keys only, options limited, namespaces required and inside {TASK, APPROVE, CLEAR}',async()=>{
  const rsa={signers:sline(PRIN,RSA),p:{pins:[RSA.fp]}},ec={signers:sline(PRIN,ECDSA),p:{pins:[ECDSA.fp]}};
  assert.equal(await codeOf(fx(rsa)),'BAD_KEY_TYPE');assert.equal(await codeOf(fx(ec)),'BAD_KEY_TYPE');
  assert.equal(await codeOf(fx({signers:sline(PRIN,OWNER2)})),'SIGNER_KEY_NOT_PINNED','a key that is not in the profile pins');
  assert.equal(await codeOf(fx({p:{pins:[TESTK.fp]},signers:sline(PRIN,TESTK)})),'TEST_KEY_IN_PROD','a test key can never be a pin');
  assert.equal(await codeOf(fx({signers:sline(PRIN,OWNER,null)})),'NAMESPACES_REQUIRED');
  for(const bad of [NS.ADMIN,NS.REGISTRY,NS.RESEND,NS.TEST,'immune-guard-other-v1',`${NS.CLEAR},${NS.ADMIN}`,'*'])assert.equal(await codeOf(fx({signers:sline(PRIN,OWNER,bad)})),'TEST_KEY_IN_PROD',bad);
  assert.equal(await codeOf(fx({signers:sline(PRIN,OWNER,NSL,',cert-authority')})),'SIGNERS_OPTION_REFUSED');
  assert.equal(await codeOf(fx({signers:'# nothing here\n'})),'NO_SIGNERS');
  assert.equal(await codeOf(fx({signers:'garbage line\n'})),'BAD_SIGNERS_LINE');
  assert.equal(await codeOf(fx({signers:`${PRIN} namespaces="${NSL} ${OWNER.kt} ${OWNER.blob}\n`})),'BAD_SIGNERS_LINE','an unterminated quote');
  // the accepted shapes: each single allowed namespace, the whole set, valid-after / valid-before (the failure is then only the real ownership check)
  for(const ns of [NS.CLEAR,NS.APPROVE,NS.TASK,NSL])assert.equal(await codeOf(fx({signers:sline(PRIN,OWNER,ns)})),null,ns);
  for(const k of [OWNER,{...OWNER,kt:'sk-ssh-ed25519@openssh.com'}])assert.ok(SPEC.KEYTYPES.includes(k.kt));
  assert.equal(await code(()=>REAL.createSshVerifier(fx())),'NOT_ROOT_OWNED','with the real lstat a user-owned configuration is refused (root ownership is the install rehearsal, not this test)');
});
test('contract NS.CLEAR isolation: a signature is valid only in the namespace it was made in; the profile verifier answers true for TASK / APPROVE / CLEAR only',async()=>{
  const m=await noroot().load('sshsig.mjs');const v=m.createSshVerifier(fx());
  for(const [name,signedNs] of Object.entries(NS)){const sig=sign(OWNER,signedNs,BYTES);
    for(const [vname,verNs] of Object.entries(NS))
      assert.equal(await v(BYTES,sig,{namespace:verNs,principal:PRIN}),signedNs===verNs&&SPEC.PROFILE_NS.includes(verNs),`signed ${name} verified as ${vname}`);}
  // an allowed_signers line that lists only APPROVE / TASK does not let the key clear (ssh-keygen enforces the line's namespaces)
  const noClear=m.createSshVerifier(fx({signers:sline(PRIN,OWNER,`${NS.APPROVE},${NS.TASK}`)}));
  assert.equal(await noClear(BYTES,sign(OWNER,NS.CLEAR,BYTES),{namespace:NS.CLEAR,principal:PRIN}),false);
  assert.equal(await noClear(BYTES,sign(OWNER,NS.APPROVE,BYTES),{namespace:NS.APPROVE,principal:PRIN}),true);
  const onlyClear=m.createSshVerifier(fx({signers:sline(PRIN,OWNER,NS.CLEAR)}));
  assert.equal(await onlyClear(BYTES,sign(OWNER,NS.APPROVE,BYTES),{namespace:NS.APPROVE,principal:PRIN}),false,'a CLEAR-only key is not an approver');
  // the profile-less prod verifier (FOUNDER) never accepts CLEAR, and its allowed_signers cannot list it
  const f=m.createSshVerifier(fxFounder());
  assert.equal(await f(BYTES,sign(FOUNDERK,NS.CLEAR,BYTES),{namespace:NS.CLEAR,principal:PRINCIPAL.FOUNDER}),false);
  assert.equal(await f(BYTES,sign(FOUNDERK,NS.APPROVE,BYTES),{namespace:NS.APPROVE,principal:PRINCIPAL.FOUNDER}),true);
  assert.equal(await codeOf(fxFounder({signers:sline(PRINCIPAL.FOUNDER,FOUNDERK,`${NS.APPROVE},${NS.CLEAR}`)})),'TEST_KEY_IN_PROD');
});
test('contract NS.CLEAR vs the approval card: a CLEAR signature is not an approval and an approval signature is not a clear (actuate proof path)',async()=>{
  const c=noroot();const m=await c.load('sshsig.mjs'),A=await c.load('actuate-approval.mjs');const v=m.createSshVerifier(fx());
  const EXP=new Date(Date.now()+3600e3).toISOString();
  const st=buildStatement({kind:'approve',guard:'g1',epoch:1,op:'s#1',nonce:'ab'.repeat(32),fp:'f'.repeat(64),labels:{c:'confidential',i:'high'},recipient:{id:'discord:trial',kind:'partner'},
    purpose:{task:'t',text:'reply'},reasons:[],issued_at:'2026-12-11T00:00:00.000Z',expires_at:EXP,policy:'p'.repeat(64),env:'E-C',preview:{text:'hi',files:[]}}).bytes;
  assert.ok(Buffer.from(st).toString().startsWith(MAGIC));
  const pre=(sig)=>A.preCheckGuardProof({statement:Buffer.from(st).toString('utf8'),sig},{verifier:v,mode:'prod',now:()=>Date.now()});
  assert.equal((await pre(sign(OWNER,NS.APPROVE,st))).ok,true);
  for(const ns of [NS.CLEAR,NS.TASK,NS.ADMIN,NS.TEST])assert.deepEqual(await pre(sign(OWNER,ns,st)),{ok:false,reason:'IFC_PROOF_BAD_SIGNATURE'},ns);
  assert.equal(A.nsForMode('prod'),NS.APPROVE);assert.notEqual(A.nsForMode('prod'),NS.CLEAR);
  // and the other way: an approval signature over the very same bytes is refused as a CLEAR
  assert.equal(await v(st,sign(OWNER,NS.APPROVE,st),{namespace:NS.CLEAR,principal:PRIN}),false);
  assert.equal(await v(st,sign(OWNER,NS.CLEAR,st),{namespace:NS.CLEAR,principal:PRIN}),true,'namespace, not content, separates the two uses');
});
test('contract krl: a revoked key is refused in every namespace, an unrevoked pinned key still verifies, an unusable krl never verifies',async()=>{
  const m=await noroot().load('sshsig.mjs');
  const two={signers:sline(PRIN,OWNER)+sline(PRIN,OWNER2),p:{pins:[OWNER.fp,OWNER2.fp]}};
  const ok=m.createSshVerifier(fx(two));
  for(const ns of SPEC.PROFILE_NS){assert.equal(await ok(BYTES,sign(OWNER,ns,BYTES),{namespace:ns,principal:PRIN}),true,'before revocation '+ns);}
  const rev=m.createSshVerifier(fx({...two,krl:put('krl',readFileSync(KRL_REVOKE_OWNER))}));
  for(const ns of SPEC.PROFILE_NS){assert.equal(await rev(BYTES,sign(OWNER,ns,BYTES),{namespace:ns,principal:PRIN}),false,'revoked '+ns);
    assert.equal(await rev(BYTES,sign(OWNER2,ns,BYTES),{namespace:ns,principal:PRIN}),true,'the other pinned key '+ns);}
  const junk=m.createSshVerifier(fx({krl:put('krl','not a krl at all\n')}));
  for(const ns of SPEC.PROFILE_NS)assert.equal(await junk(BYTES,sign(OWNER,ns,BYTES),{namespace:ns,principal:PRIN}),false,'garbage krl, '+ns);
  for(const k of [join(base,'no-such-krl'),'',undefined,null,7])assert.equal(await codeOf({...fx(),krl:k}),'VERIFY_CONFIG_MISSING','krl='+String(k));
});
test('contract profile file schema: exact lines only (profile v1 / principal x1 / pin x1..4), anything else is BAD_PROFILE',()=>{
  const P=(t)=>REAL.parseProfile(t);const pin=(c)=>'SHA256:'+c.repeat(43);
  const okT=`# comment\n\nprofile v1\nprincipal ${PRIN}\n# c\npin ${pin('A')}\r\n`;
  assert.deepEqual([P(okT).principal,[...P(okT).pins]],[PRIN,[pin('A')]]);
  assert.equal(P(ptext({pins:['a','b','c','d'].map(pin)})).pins.size,4);
  const bad={'no text':'','no head':`principal ${PRIN}\npin ${pin('A')}\n`,'head v2':ptext({head:'profile v2'}),'head case':ptext({head:'Profile v1'}),'head twice':ptext()+'profile v1\n',
    'no principal':ptext({principal:null}),'two principals':ptext()+`principal ${PRIN2}\n`,'no pin':ptext({pins:[]}),'five pins':ptext({pins:['a','b','c','d','e'].map(pin)}),'dup pin':ptext({pins:[pin('A'),pin('A')]}),
    'pin 42 chars':ptext({pins:['SHA256:'+'A'.repeat(42)]}),'pin 44 chars':ptext({pins:['SHA256:'+'A'.repeat(44)]}),'pin lowercase label':ptext({pins:['sha256:'+'A'.repeat(43)]}),'pin hex':ptext({pins:['f'.repeat(64)]}),
    'unknown line':ptext()+'extra value\n','unknown key=value':ptext()+'namespace immune-guard-mcp-clear-v1\n','principal two tokens':`profile v1\nprincipal ${PRIN} x\npin ${pin('A')}\n`,
    'pin trailing token':`profile v1\nprincipal ${PRIN}\npin ${pin('A')} x\n`,'json':JSON.stringify({principal:PRIN,pins:[pin('A')]}),'json with head':`profile v1\n{"principal":"${PRIN}"}\n`};
  for(const [n,t] of Object.entries(bad))assert.equal(code(()=>P(t)),'BAD_PROFILE',n);
  assert.ok(SPEC.PINS_MIN===1&&SPEC.PINS_MAX===4);
});
test('contract profile via the verifier / the approval config: PROFILE_INVALID, PROFILE_AMBIGUOUS, MODE_REQUIRED, VERIFY_CONFIG_MISSING, PROFILE_PATH_BAD, bad profile bytes refuse (never a FOUNDER verifier)',async()=>{
  const c=noroot();const m=await c.load('sshsig.mjs'),AC=await c.load('approval-config.mjs');
  for(const v of ['',undefined,null,0,{},[],true])assert.equal(await codeOf({...fx(),deploymentProfile:v}),'PROFILE_INVALID',String(v));
  assert.equal(await codeOf({...fx(),founderPin:fx().deploymentProfile}),'PROFILE_AMBIGUOUS');
  for(const mode of ['test',undefined,'x'])assert.equal(await codeOf({...fx(),mode}),'MODE_REQUIRED',String(mode));
  assert.equal(await codeOf({...fx(),deploymentProfile:join(base,'no-such-profile')}),'VERIFY_CONFIG_MISSING');
  for(const bad of [ptext({principal:'founder@orimusu'}),ptext({principal:null}),'',ptext({pins:[]}),'{}'])assert.ok(['BAD_PROFILE','BAD_PROFILE_PRINCIPAL'].includes(await codeOf(fx({profile:bad}))),JSON.stringify(bad));
  // the approval object (Broker config.approval): the same key the mcp-shell owner_clear.profile points at
  const a=fx();const approval={mode:'prod',allowed_signers:a.allowedSigners,krl:a.krl,test_signers:a.testSigners,deployment_profile:a.deploymentProfile,sigDir:a.sigDir};
  assert.equal(m.verifierPrincipal(AC.buildApprovalVerifier(approval,a.sigDir)),PRIN);
  assert.equal(code(()=>AC.buildApprovalVerifier({...approval,founder_pin:a.deploymentProfile},a.sigDir)),'PROFILE_AMBIGUOUS');
  const pcorpus=[a.deploymentProfile,'relative/profile','./profile','/a/../b','/a//b','/a/b/','/a/./b','',null,undefined,7,'/x\0y','/'+'a'.repeat(4096),'/'];
  for(const p of pcorpus){assert.equal(AC.profilePathOk(p),specPathOk(p),JSON.stringify(String(p).slice(0,40)));
    if(!specPathOk(p))assert.equal(code(()=>AC.buildApprovalVerifier({...approval,deployment_profile:p},a.sigDir)),'PROFILE_PATH_BAD',JSON.stringify(String(p).slice(0,40)));}
  assert.equal(AC.profilePathOk('/'+'a'.repeat(4095)),true,'4096 characters is the longest accepted');
  assert.equal(AC.profilePathOk('/'+'a'.repeat(4096)),false);
});
test('contract failure codes: every code of the spec was provoked above, nothing else is thrown (no code is a success; no profile failure yields a verifier)',()=>{
  assert.deepEqual([...seen].sort(),[...SPEC.CODES].sort(),'seen vs SPEC.CODES');
});

// ---------- part 2: mcp-shell's constants, read as TEXT (read-only), against SPEC ----------
// default: this repository's own MCP shell (src/mcp/config-core.mjs, relative to this file); MCP_SHELL_CONFIG_CORE may point at another copy
const MCP=process.env.MCP_SHELL_CONFIG_CORE||fileURLToPath(new URL('../src/mcp/config-core.mjs',import.meta.url));
const have=existsSync(MCP);
const cross=(name,fn)=>test('cross-check mcp-shell: '+name,{skip:have?false:`mcp-shell config-core.mjs not found at ${MCP} (cross-check skipped; the s4 side above still ran)`},fn);
const mcpText=()=>readFileSync(MCP,'utf8');
const grab=(re,what)=>{const m=re.exec(mcpText());assert.ok(m,`mcp-shell config-core.mjs: cannot find ${what} (contract drift or refactor: update SPEC and this extractor together)`);return m[1];};
const lineOf=(anchor)=>{const l=mcpText().split('\n').filter((x)=>x.includes(anchor));assert.equal(l.length,1,'mcp-shell anchor '+anchor+' must occur once, found '+l.length);return l[0];};
const lineAfter=(anchor)=>{const a=mcpText().split('\n');lineOf(anchor);return a[a.findIndex((x)=>x.includes(anchor))+1];};
cross('owner_clear.namespace is exactly NS.CLEAR and is checked with an exact match that fails BAD_VALUE',()=>{
  assert.equal(grab(/const NS_CLEAR='([^']*)'/,'NS_CLEAR'),SPEC.NS_CLEAR);assert.equal(SPEC.NS_CLEAR,NS.CLEAR);
  const l=lineOf('oc.namespace!==NS_CLEAR');assert.ok(l.includes('oc.namespace!==NS_CLEAR')&&l.includes('fail(E.BAD_VALUE,'),l);
});
cross('owner_clear.principal: same regex, same reserved values, same @orimusu rule as s4 (differential over a corpus)',()=>{
  const src=grab(/const PRINCIPAL_RE=\/(.*)\/;/,'PRINCIPAL_RE');assert.equal(src,SPEC.PRINCIPAL_RE_SRC);
  const reserved=[...grab(/const PRINCIPAL_RESERVED=\[([^\]]*)\]/,'PRINCIPAL_RESERVED').matchAll(/'([^']*)'/g)].map((x)=>x[1]);
  assert.deepEqual([...reserved].sort(),[...SPEC.RESERVED].sort());
  const l1=lineOf('!PRINCIPAL_RE.test(oc.principal)'),l2=lineOf('PRINCIPAL_RESERVED.includes(oc.principal)');
  assert.ok(l1.includes('!PRINCIPAL_RE.test(oc.principal)')&&l1.includes('E.BAD_VALUE'),l1);
  assert.ok(l2.includes('PRINCIPAL_RESERVED.includes(oc.principal)')&&l2.includes(`endsWith('${SPEC.RESERVED_SUFFIX}')`)&&l2.includes('E.BAD_VALUE'),l2);
  const mcpOk=(p)=>typeof p==='string'&&new RegExp(src).test(p)&&!reserved.includes(p)&&!p.endsWith(SPEC.RESERVED_SUFFIX);
  for(const [p] of PCORPUS){const s4=(()=>{if(/[\r\n]/.test(String(p)))return false;try{REAL.parseProfile(ptext({principal:String(p)}));return typeof p==='string';}catch{return false;}})();
    assert.equal(mcpOk(p),s4,'mcp-shell and s4 disagree on '+JSON.stringify(p));}
});
cross('owner_clear keys: exactly {namespace, principal, allowed_signers, profile, krl}, all required, unknown refused',()=>{
  const keys=[...grab(/const OC_KEYS=\[([^\]]*)\]/,'OC_KEYS').matchAll(/'([^']*)'/g)].map((x)=>x[1]);
  assert.deepEqual([...keys].sort(),[...SPEC.OC_KEYS]);
  assert.ok(lineOf('!OC_KEYS.includes(k)').includes('E.UNKNOWN_KEY')&&lineOf('!Object.hasOwn(oc,k)').includes('E.MISSING_FIELD'));
});
cross('mcp-shell failure codes the contract names, and its signer-path rule equals s4 profilePathOk',()=>{
  const t=mcpText();
  for(const c of ['STARTUP_CONFIG_BAD_VALUE','STARTUP_CONFIG_UNKNOWN_KEY','STARTUP_CONFIG_MISSING_FIELD','STARTUP_CONFIG_BAD_TYPE','STARTUP_CONFIG_PATH_BAD','STARTUP_CONFIG_PATH_NOT_ABSOLUTE'])assert.ok(t.includes(`'${c}'`),c);
  const l=lineOf("p===''||p.includes");for(const part of ["p===''","p.includes('\\0')",'p.length>4096','normalize(p)!==p',"p.endsWith('/')"])assert.ok(l.includes(part),`path rule part ${part} in: ${l}`);
  assert.ok(lineOf("['allowed_signers','profile','krl']").includes("['allowed_signers','profile','krl']"));
});
cross('mcp-shell treats the signer files as root-owned and not group/other writable (the same rule as s4 checkRootOwned)',()=>{
  const l=lineOf('st.uid!==uidFor(rootUid,filePath)');assert.ok(l.includes('uidFor(rootUid,filePath)'),l);assert.ok(lineAfter('st.uid!==uidFor(rootUid,filePath)').includes('0o022'));
  assert.ok(lineOf('st.uid!==uidFor(rootUid,cur)').includes('uidFor(rootUid,cur)'));assert.ok(lineOf('export function productionEnv').includes('rootUid:0'));
  const s4=readFileSync(new URL('../src/sshsig.mjs',import.meta.url),'utf8');assert.ok(s4.includes("if(st.uid!==0)throw err('NOT_ROOT_OWNED');")&&s4.includes('if(st.mode&0o022)throw err(\'NOT_ROOT_OWNED\');'));
});
