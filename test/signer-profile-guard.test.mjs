// U2b slice 2: the profile verifier through tasks.mjs and guard.mjs (prod mode), with fake keys, no sudo. Everything that has to be "genuine prod"
// runs in a private copy of src/ whose one uid check is removed (test/helpers/src-copy.mjs); the copy proves everything except real root ownership.
// Scope note: the card is approved by the Guard with the owner's signature; the Broker's own approval check (actuate path) is not part of this file.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,mkdirSync,writeFileSync,readFileSync,copyFileSync,chmodSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {ROOT as RIGROOT,startMock,brokerDir,startBroker} from './rig.mjs';
import {srcCopy,NOROOT,cut,ROOT} from './helpers/src-copy.mjs';
import {NS,PRINCIPAL} from '../src/approval.mjs';
import {createGuard as REAL_GUARD} from '../src/guard.mjs';
import {loadTasks as REAL_LOAD} from '../src/tasks.mjs';
import {createEvidence as REAL_EVIDENCE} from '../src/evidence.mjs';
import {createPlacement as REAL_PLACEMENT} from '../src/placement.mjs';
import {createRegistry as REAL_REGISTRY} from '../src/registry.mjs';
import {sha256} from '../src/canon.mjs';
const KG='/usr/bin/ssh-keygen';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'spg-'));const kids=[];
test.after(()=>{for(const k of kids)try{k();}catch{}rmSync(base,{recursive:true,force:true});});
let seq=0;const sub=(n)=>{const d=join(base,`${n}-${seq++}`);mkdirSync(d,{mode:0o700});return d;};
const genKey=()=>{const f=join(sub('k'),'key');assert.equal(spawnSync(KG,['-q','-t','ed25519','-N','','-C','t','-f',f]).status,0);
  const [kt,blob]=readFileSync(f+'.pub','utf8').trim().split(' ');return {f,kt,blob,fp:'SHA256:'+createHash('sha256').update(Buffer.from(blob,'base64')).digest('base64').replace(/=+$/,'')};};
const OWNER=genKey(),TESTK=genKey(),STRANGER=genKey();
const PRIN='owner-0123456789abcdef0123456789abcdef@deploy.invalid';
const sign=(key,ns,bytes)=>{const r=spawnSync(KG,['-Y','sign','-f',key.f,'-n',ns,'-q'],{input:Buffer.from(bytes)});assert.equal(r.status,0);return r.stdout.toString();};
const krl=join(sub('krl'),'krl');assert.equal(spawnSync(KG,['-q','-k','-f',krl]).status,0);
function profileOpts(){const put=(n,text)=>{const d=sub(n);const p=join(d,n);writeFileSync(p,text,{mode:0o644});return p;};
  const k=join(sub('k2'),'krl');copyFileSync(krl,k);chmodSync(k,0o644);
  return {mode:'prod',allowedSigners:put('signers',`${PRIN} namespaces="${NS.APPROVE},${NS.TASK},${NS.CLEAR}" ${OWNER.kt} ${OWNER.blob}\n`),krl:k,
    testSigners:put('testsigners',`${PRINCIPAL.TEST} namespaces="${NS.TEST}" ${TESTK.kt} ${TESTK.blob}\n`),deploymentProfile:put('profile',`profile v1\nprincipal ${PRIN}\npin ${OWNER.fp}\n`),sigDir:sub('sig')};}
const copy=()=>srcCopy(base,[NOROOT]);
const DEST='discord:trial';const rules=JSON.parse(readFileSync(join(RIGROOT,'config/labels.default.json'),'utf8')).rules;
let B=null;async function broker(){if(B)return B;const m=await startMock(base);kids.push(m.stop);const d=brokerDir(base,{port:m.port});const r=mkdtempSync(join(base,'r-'));chmodSync(r,0o700);
  const b=await startBroker(base,d,join(r,'b.sock'),join(r,'b.ready'));kids.push(()=>b.child.kill('SIGKILL'));return B={sock:join(r,'b.sock')};}
const task={format:'immune-s1-task-v1',task_id:'t1',type:'reply',env:'E-C',text:'Reply to the trial channel.',structured:{'task.recipients':[DEST],'task.tools':['http_send'],'task.paths':{read:[],write:[],send_files:[]},'task.numbers':[],'task.purpose':'reply'}};
function manifest(){const root=mkdtempSync(join(base,'root-'));mkdirSync(join(root,'tasks'));const bytes=Buffer.from(JSON.stringify(task));writeFileSync(join(root,'tasks/t1.json'),bytes);
  return {root,man:Buffer.from(JSON.stringify({files:[{path:'tasks/t1.json',sha256:sha256(bytes)}]}))};}
const mkGuard=async(M,verifier,extra={})=>{const {sock}=await broker();const [G,E,P,R]=await Promise.all(['guard.mjs','evidence.mjs','placement.mjs','registry.mjs'].map((f)=>M.load(f)));const evidence=E.createEvidence();
  const g=G.createGuard({files:{get:()=>null,keys:()=>[]},placement:P.createPlacement(rules),registry:R.createRegistry({recipients:{[DEST]:{kind:'partner',registered_name:'D',display:'D',max_c:'public',endpoint:'broker-webhook:'+DEST}}}),
    provider:{id:'stub',maxC:'confidential',origin:['synthetic','public']},stub:()=>'x',verifier,mode:'prod',evidence,requireApprovalScreen:true,evidenceBrokerSocket:sock,...extra});return {g,evidence};};
const code=(f)=>{try{f();}catch(e){return e.code??'X:'+e.message;}return null;};

test('U2b P17: a hand-made function that copies every field of a profile brand is not genuine: createGuard (prod) and loadTasks (prod) refuse it',async()=>{
  const {sock}=await broker();const real=await copy().load('sshsig.mjs');const {v}={v:real.createSshVerifier(profileOpts())};
  const forged=Object.assign(async()=>true,{mode:'prod',ownershipMocked:false,profile:true,principal:PRIN});
  const wrap=Object.assign((...a)=>v(...a),{mode:'prod',ownershipMocked:false});
  const {root,man}=manifest();
  for(const [n,f] of [['forged',forged],['wrapper of a genuine one',wrap],['genuine verifier of ANOTHER module copy, offered to the real src',v]]){
    assert.equal(code(()=>REAL_GUARD({files:{get:()=>null,keys:()=>[]},placement:REAL_PLACEMENT(rules),registry:REAL_REGISTRY({recipients:{}}),provider:{id:'stub',maxC:'confidential',origin:['synthetic','public']},stub:()=>'x',verifier:f,mode:'prod',evidence:REAL_EVIDENCE(),evidenceBrokerSocket:sock})),'VERIFIER_NOT_GENUINE',n+' (createGuard)');
    let c=null;try{await REAL_LOAD({root,manifestBytes:man,signature:'x',verifier:f,mode:'prod'});}catch(e){c=e.code;}assert.equal(c,'VERIFIER_NOT_GENUINE',n+' (loadTasks)');}
});
test('U2b profile end to end (prod, owner key, fake only): signed manifest -> branded task -> card -> owner signature accepted; every other signature is BAD_SIGNATURE',async()=>{
  const M=copy();const S=await M.load('sshsig.mjs'),T=await M.load('tasks.mjs');const v=S.createSshVerifier(profileOpts());
  const {root,man}=manifest();
  // the manifest: namespace TASK + the profile principal. Wrong namespace / wrong key / test key are not "signed".
  const good=await T.loadTasks({root,manifestBytes:man,signature:sign(OWNER,NS.TASK,man),verifier:v,mode:'prod'});
  assert.equal(good.signatureValid,true);assert.equal(good.tasks.get('t1').signed,true);assert.equal(T.isVerifiedTask(good.tasks.get('t1')),true);assert.equal(good.tasks.get('t1').namespace,NS.TASK);assert.equal(good.test_approval,false);assert.equal(good.ownership_mocked,false);
  for(const [n,sg] of [['APPROVE namespace',sign(OWNER,NS.APPROVE,man)],['stranger key',sign(STRANGER,NS.TASK,man)],['test key',sign(TESTK,NS.TASK,man)],['TEST namespace',sign(OWNER,NS.TEST,man)],['other bytes',sign(OWNER,NS.TASK,Buffer.from('x'))]]){
    const r=await T.loadTasks({root,manifestBytes:man,signature:sg,verifier:v,mode:'prod'});assert.equal(r.signatureValid,false,n);assert.equal(r.tasks.get('t1').signed,false,n);assert.equal(T.isVerifiedTask(r.tasks.get('t1')),false,n);}
  const {g,evidence}=await mkGuard(M,v);
  const s=g.startTask(good.tasks.get('t1'),'E-C',{runId:'p',trial:1}).session;
  const card=async(text)=>{const c=await g.call(s,'http_send',{to:DEST,text});assert.equal(c.decision,'APPROVE',JSON.stringify(c));return c;};
  const submit=(c,sg)=>g.approve(c.pending.nonce,sg,{screenSha:sha256(Buffer.from(c.pending.statement))});
  const bad=async(n,mk)=>{const c=await card('Hello '+n+'.');const r=await submit(c,mk(Buffer.from(c.pending.statement)));assert.equal(r.decision,'DENY',n);assert.ok(r.reasons.includes('BAD_SIGNATURE'),n+' '+JSON.stringify(r));};
  await bad('stranger',(b)=>sign(STRANGER,NS.APPROVE,b));await bad('test key',(b)=>sign(TESTK,NS.APPROVE,b));await bad('TEST namespace',(b)=>sign(OWNER,NS.TEST,b));await bad('ADMIN namespace',(b)=>sign(OWNER,NS.ADMIN,b));
  await bad('TASK namespace',(b)=>sign(OWNER,NS.TASK,b));await bad('CLEAR namespace',(b)=>sign(OWNER,NS.CLEAR,b));await bad('no signature',()=>'');
  const c=await card('Hello owner.');const r=await submit(c,sign(OWNER,NS.APPROVE,Buffer.from(c.pending.statement)));
  assert.ok(!r.reasons?.includes('BAD_SIGNATURE'),'the owner signature is accepted by verification: '+JSON.stringify(r));
  assert.equal(r.decision,'DENY');assert.ok(r.reasons.includes('DELEGATION_REQUIRED')||r.reasons.includes('SINK_FAILED'),'it then stops at the (undelegated) exit, as every default-closed guard does: '+JSON.stringify(r));
  const gs=evidence.rows().filter((x)=>x.type==='guard-start');assert.equal(gs.length,1);assert.equal(gs[0].signer_profile,true);assert.equal(gs[0].mode,'prod');assert.equal(gs[0].test_approval,false);assert.equal(gs[0].ownership_mocked,false);
});
test('U2b the owner principal is the only one the prod guard asks for: FOUNDER signatures are not accepted by a profile guard (and the reverse)',async()=>{
  const M=copy();const S=await M.load('sshsig.mjs');const v=S.createSshVerifier(profileOpts());
  assert.equal(await v(Buffer.from('b'),sign(OWNER,NS.APPROVE,Buffer.from('b')),{namespace:NS.APPROVE,principal:PRINCIPAL.FOUNDER}),false);
  assert.equal(await v(Buffer.from('b'),sign(OWNER,NS.APPROVE,Buffer.from('b')),{namespace:NS.APPROVE,principal:PRIN}),true);
});
test('U2b no profile: guard-start rows keep exactly the old key set in test mode (no signer_profile), and the profile-less principal stays FOUNDER',async()=>{
  const {sock}=await broker();const evidence=REAL_EVIDENCE();
  const verifier=Object.assign(async()=>false,{mode:'test'});
  REAL_GUARD({files:{get:()=>null,keys:()=>[]},placement:REAL_PLACEMENT(rules),registry:REAL_REGISTRY({recipients:{}}),provider:{id:'stub',maxC:'confidential',origin:['synthetic','public']},stub:()=>'x',verifier,mode:'test',testOnlyAcceptUnverifiedTasks:true,evidence,evidenceBrokerSocket:sock});
  const gs=evidence.rows().filter((x)=>x.type==='guard-start');assert.equal(gs.length,1);
  assert.deepEqual(Object.keys(gs[0]),['seq','type','guard','epoch','mode','test_approval','policy_k','key_id','ownership_mocked','task_verification','prev','hash']);
  assert.equal(gs[0].mode,'test');
  const S=await copy().load('sshsig.mjs');
  const fo=sub('fo');const w=(n,t)=>{const p=join(fo,n);writeFileSync(p,t,{mode:0o644});return p;};const kp=join(fo,'krl');copyFileSync(krl,kp);chmodSync(kp,0o644);
  const FK=genKey();const pv=S.createSshVerifier({mode:'prod',allowedSigners:w('as',`${PRINCIPAL.FOUNDER} namespaces="${NS.APPROVE},${NS.TASK}" ${FK.kt} ${FK.blob}\n`),krl:kp,testSigners:w('ts',`${PRINCIPAL.TEST} namespaces="${NS.TEST}" ${TESTK.kt} ${TESTK.blob}\n`),founderPin:w('pin',FK.fp+'\n'),sigDir:sub('sig')});
  assert.equal(S.verifierPrincipal(pv),PRINCIPAL.FOUNDER);assert.equal(S.verifierInfo(pv).profile,undefined);
  const M=copy();const {evidence:ev2}=await mkGuard(M,pv);const g2=ev2.rows().filter((x)=>x.type==='guard-start')[0];
  assert.deepEqual(Object.keys(g2),Object.keys(gs[0]),'a profile-less PROD guard writes the same key set as before');assert.equal(g2.mode,'prod');
});
test('U2b a profile guard writes the same guard-start row plus exactly one more key, signer_profile:true',async()=>{
  const M=copy();const S=await M.load('sshsig.mjs');
  const {evidence:a}=await mkGuard(M,S.createSshVerifier(profileOpts()));
  const {sock}=await broker();const ev0=REAL_EVIDENCE();
  REAL_GUARD({files:{get:()=>null,keys:()=>[]},placement:REAL_PLACEMENT(rules),registry:REAL_REGISTRY({recipients:{}}),provider:{id:'stub',maxC:'confidential',origin:['synthetic','public']},stub:()=>'x',verifier:Object.assign(async()=>false,{mode:'test'}),mode:'test',testOnlyAcceptUnverifiedTasks:true,evidence:ev0,evidenceBrokerSocket:sock});
  const old=Object.keys(ev0.rows().find((x)=>x.type==='guard-start'));const g3=a.rows().find((x)=>x.type==='guard-start');
  assert.deepEqual(Object.keys(g3).filter((k)=>!old.includes(k)),['signer_profile']);assert.equal(g3.signer_profile,true);
});
