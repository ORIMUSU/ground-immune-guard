// U2c slice B: approval.deployment_profile - ONE absolute path to the signer profile file - read by the Broker (tools/guard-broker.mjs) and by the
// receiving-side record check (tools/verify-actuate-record.mjs) through the same builder (src/approval-config.mjs).
// Prod material here is owned by this user, not root, so the positive paths run against a private copy of src/ and tools/ whose one uid check is removed
// (NOROOT, test/helpers): everything but real root ownership is really executed. The negative path of root ownership runs against the REAL code (a
// user-owned file is refused). The rehearsal with a really root-owned install is NOT run here. Fake keys only.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,writeFileSync,readFileSync,chmodSync,mkdirSync,symlinkSync} from 'node:fs';
import {join,dirname} from 'node:path';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
import {createHash,randomBytes} from 'node:crypto';
import {srcCopy,NOROOT} from './helpers/src-copy.mjs';
import {repoCopy,startBrokerFrom,rpcClient,ROOT} from './helpers/repo-copy.mjs';
import {createFx,PRIN} from './helpers/signer-fx.mjs';
import {startMock,brokerDir} from './rig.mjs';
import {guardStatement} from './conformance/harness.mjs';
import {delegationSha} from '../src/delegation.mjs';
import {NS,PRINCIPAL} from '../src/approval.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'ac-'));const kids=[];
test.after(()=>{for(const k of kids)try{k();}catch{}rmSync(base,{recursive:true,force:true});});
const fx=createFx(base);const {OWNER,STRANGER,TESTK,FOUNDERK,sign}=fx;
const M=srcCopy(base,[NOROOT]);const RC=repoCopy(base,[NOROOT]);const sha=(s)=>createHash('sha256').update(s).digest('hex');
const code=async(f)=>{try{await f();}catch(e){return e.code??'X:'+e.message;}return null;};
// snake_case `approval` objects as they appear in guard-broker.json / on the record check's stdin
const snake=(o)=>({mode:o.mode,allowed_signers:o.allowedSigners,krl:o.krl,test_signers:o.testSigners,...(o.deploymentProfile!==undefined?{deployment_profile:o.deploymentProfile}:{}),...(o.founderPin!==undefined?{founder_pin:o.founderPin}:{}),sig_dir:o.sigDir});
const cfgP=(o)=>snake(fx.profileOpts(o));const cfgF=()=>snake(fx.founderOpts());
const build=async(a,mod=M)=>(await mod.load('approval-config.mjs')).buildApprovalVerifier(a,a.sig_dir);
const SIGNERS=[['owner',OWNER],['founder key',FOUNDERK],['stranger',STRANGER],['test key',TESTK]];
const ok1=async(v,key,ns=NS.APPROVE,principal=PRIN)=>{const b=Buffer.from('x'+Math.random());return (await v(b,sign(key,ns,b),{namespace:ns,principal}))===true;};

test('U2c config without a profile: the same FOUNDER verifier as before (the key set and the arguments are unchanged)',async()=>{
  const S=await M.load('sshsig.mjs');const a=cfgF();const v=await build(a);
  assert.equal(S.verifierPrincipal(v),PRINCIPAL.FOUNDER);assert.equal(S.verifierInfo(v).profile,undefined);
  const b=Buffer.from('f');assert.equal(await v(b,sign(FOUNDERK,NS.APPROVE,b),{namespace:NS.APPROVE,principal:PRINCIPAL.FOUNDER}),true);
  assert.equal(await v(b,sign(OWNER,NS.APPROVE,b),{namespace:NS.APPROVE,principal:PRINCIPAL.FOUNDER}),false);
  const direct=S.createSshVerifier({mode:a.mode,allowedSigners:a.allowed_signers,krl:a.krl,testSigners:a.test_signers,founderPin:a.founder_pin,sigDir:a.sig_dir});
  assert.deepEqual(S.verifierInfo(v),S.verifierInfo(direct));
  // test mode (no profile) as before, and 'deployment_profile' stays out of it
  const t=await build({mode:'test',allowed_signers:fx.put('t',`${PRINCIPAL.TEST} namespaces="${NS.TEST}" ${TESTK.kt} ${TESTK.blob}\n`),krl:fx.profileOpts().krl,sig_dir:fx.sub('s')});
  assert.equal(S.verifierInfo(t).mode,'test');
});
test('U2c config with a profile: the verifier is the profile verifier (owner principal); FOUNDER, stranger and test keys are refused',async()=>{
  const S=await M.load('sshsig.mjs');const v=await build(cfgP());
  assert.equal(S.verifierPrincipal(v),PRIN);assert.equal(S.verifierInfo(v).profile,true);
  const got=[];for(const [n,k] of SIGNERS)got.push([n,await ok1(v,k)]);
  assert.deepEqual(got,[['owner',true],['founder key',false],['stranger',false],['test key',false]]);
  assert.equal(await ok1(v,OWNER,NS.TEST),false,'test namespace never');assert.equal(await ok1(v,OWNER,NS.APPROVE,PRINCIPAL.FOUNDER),false,'FOUNDER principal never');
});
test('U2c rule 3: founder_pin and deployment_profile together refuse (whatever the founder_pin value is)',async()=>{
  for(const fp of [fx.founderOpts().founderPin,null,'',0,false])
    assert.equal(await code(()=>build({...cfgP(),founder_pin:fp})),'PROFILE_AMBIGUOUS',JSON.stringify(fp));
});
test('U2c rule 2: the profile path is absolute and normalised (no .., ., //, trailing /, NUL, relative, non-string)',async()=>{
  const a=cfgP();const p=a.deployment_profile;const d=dirname(p);mkdirSync(join(d,'x'));const n=p.slice(d.length+1);
  const rel=(await import('node:path')).relative(process.cwd(),p);
  const bad=[[`${d}/x/../${n}`,'dotdot to the real file'],[`${d}/./${n}`,'dot to the real file'],[`${d}//${n}`,'double slash to the real file'],[rel,'relative path to the real file'],[n,'bare name'],
    [p+'/','trailing slash'],[p+'\0','NUL'],['','empty'],[null,'null'],[5,'number'],[['a'],'array'],[{},'object'],[true,'true'],['/'+'a'.repeat(5000),'too long']];
  for(const [v,why] of bad)assert.equal(await code(()=>build({...a,deployment_profile:v})),'PROFILE_PATH_BAD',why);
  assert.equal(await code(()=>build({...a,deployment_profile:`${d}/nope`})),'VERIFY_CONFIG_MISSING','absolute and normalised but missing');
  assert.equal(await code(()=>build(a)),null,'the plain path itself is fine');
});
test('U2c rule 2: the profile file and its directory must be root-owned, not a symlink, not group/other writable; any failure refuses',async()=>{
  const a=cfgP();const p=a.deployment_profile;
  const sym=join(fx.sub('sym'),'profile');symlinkSync(p,sym);
  assert.equal(await code(()=>build({...a,deployment_profile:sym})),'NOT_ROOT_OWNED','symlink to a valid profile');
  const w=cfgP();chmodSync(w.deployment_profile,0o664);assert.equal(await code(()=>build(w)),'NOT_ROOT_OWNED','group-writable file');
  const o=cfgP();chmodSync(o.deployment_profile,0o646);assert.equal(await code(()=>build(o)),'NOT_ROOT_OWNED','other-writable file');
  const pd=cfgP();chmodSync(dirname(pd.deployment_profile),0o775);assert.equal(await code(()=>build(pd)),'NOT_ROOT_OWNED','group-writable parent directory');
  const pd2=cfgP();chmodSync(dirname(pd2.deployment_profile),0o757);assert.equal(await code(()=>build(pd2)),'NOT_ROOT_OWNED','other-writable parent directory');
  const dir=fx.sub('isdir');assert.notEqual(await code(()=>build({...a,deployment_profile:dir})),null,'a directory');
  // the real code (no uid edit): a valid profile owned by this user is refused
  const real=await code(async()=>(await import('../src/approval-config.mjs')).buildApprovalVerifier(cfgP(),undefined));
  assert.equal(real,process.getuid()===0?null:'NOT_ROOT_OWNED','real src: user-owned material is refused');
});
test('U2c rule 4: a profile that is malformed, mismatched or unverifiable refuses (never a verifier, never FOUNDER)',async()=>{
  const cases=[['empty file',cfgP({profile:''})],['no header',cfgP({profile:`principal ${PRIN}\npin ${OWNER.fp}\n`})],['garbage',cfgP({profile:'hello\n'})],
    ['no pin',cfgP({profile:`profile v1\nprincipal ${PRIN}\n`})],['FOUNDER principal',cfgP({profile:`profile v1\nprincipal ${PRINCIPAL.FOUNDER}\npin ${OWNER.fp}\n`})],
    ['pin of another key',cfgP({profile:`profile v1\nprincipal ${PRIN}\npin ${STRANGER.fp}\n`})],
    ['test mode with a profile',{...cfgP(),mode:'test'}]];
  const bin=cfgP();writeFileSync(bin.deployment_profile,Buffer.from([0xff,0xfe,0,1,2]));cases.push(['binary',bin]);
  for(const [n,a] of cases){let v=null,c=null;try{v=await build(a);}catch(e){c=e.code??'X';}assert.equal(v,null,n+': a verifier was returned');assert.notEqual(c,null,n);}
  const sg=cfgP();writeFileSync(sg.allowed_signers,`${PRIN} namespaces="${NS.APPROVE}" ${STRANGER.kt} ${STRANGER.blob}\n`);   // signers file whose key is not the pinned one
  assert.notEqual(await code(()=>build(sg)),null,'signers that do not match the pin');
});
// ---------------------------------------------------------------- the real Broker and the real record check, against the copy
const EXP=new Date(Date.now()+3600000).toISOString();
const D=(o={})=>({v:1,delegator:'owner:s',agent:'agent:a1',op_kind:'discord.post',target:{kind:'discord_dest',id:'discord:trial'},conditions:[{fact:'chars',cmp:'le',value:500}],expires_at:EXP,approval:'pre',...o});
const DELS=[D(),D({approval:'card'})];
async function broker(approval,{root=RC.root}={}){
  const m=await startMock(base,Array(40).fill('ok'));kids.push(m.stop);const d=brokerDir(base,{port:m.port});
  const cfg=JSON.parse(readFileSync(join(d,'guard-broker.json'),'utf8'));
  Object.assign(cfg,{delegations_path:join(d,'delegations.json'),agents:{'agent:a1':[process.getuid()]},actuators:{'discord.post':{}},guard_uid_enabled:false,approval});
  writeFileSync(join(d,'guard-broker.json'),JSON.stringify(cfg),{mode:0o600});writeFileSync(join(d,'delegations.json'),JSON.stringify(DELS),{mode:0o600});
  const r=mkdtempSync(join(base,'r-'));chmodSync(r,0o700);const sock=join(r,'b.sock');
  const b=await startBrokerFrom(root,base,d,sock,join(r,'b.ready'));kids.push(()=>b.child.kill('SIGKILL'));
  const cl=rpcClient(sock);return {m,d,b,cl,stop:async()=>{cl.close();b.child.kill('SIGTERM');await b.exited;}};
}
const refused=async(approval,root=RC.root)=>{try{const x=await broker(approval,{root});await x.stop();return {started:true};}catch(e){return {started:false,rc:e.code,err:(e.stderr??e.message).trim()};}};
const RID=()=>randomBytes(16).toString('hex');
const act=(X,key,content,{del=DELS[0],ns=NS.APPROVE}={})=>{const st=guardStatement('discord:trial',content);
  return X.cl.call({op:'actuate',request_id:RID(),agent:'agent:a1',op_kind:'discord.post',delegation_sha:delegationSha(del),args:{dest_id:'discord:trial',content},proof:{statement:st,sig:sign(key,ns,Buffer.from(st))}});};
const delivered=(r)=>r.ok===true&&r.verdict==='ADMITTED'&&r.outcome==='DELIVERED';
test('U2c Broker (prod, with a profile): the owner signature admits, FOUNDER / stranger / test key / other namespace do not; the owner card is approved only by the owner',async()=>{
  const X=await broker(cfgP());
  const got=[];for(const [n,k] of SIGNERS)got.push([n,delivered(await act(X,k,'msg '+n))]);
  assert.deepEqual(got,[['owner',true],['founder key',false],['stranger',false],['test key',false]]);
  assert.equal(delivered(await act(X,OWNER,'task ns',{ns:NS.TASK})),false);assert.equal(X.m.lines().length,1,'only the owner-signed message reached the counterparty');
  // card
  const q=(content)=>act(X,OWNER,content,{del:DELS[1]});const r1=RID();
  const c1=await q('card one');assert.equal(c1.reason,'CARD_PENDING');const c2=await q('card two');assert.equal(c2.reason,'CARD_PENDING');
  const cards=(await X.cl.call({op:'actuate_pending'})).cards;assert.equal(cards.length,2);
  const bad=await X.cl.call({op:'actuate_approve',request_id:cards[0].request_id,sig:sign(FOUNDERK,NS.APPROVE,Buffer.from(cards[0].statement))});assert.equal(bad.approved,false,JSON.stringify(bad));
  const good=await X.cl.call({op:'actuate_approve',request_id:cards[1].request_id,sig:sign(OWNER,NS.APPROVE,Buffer.from(cards[1].statement))});assert.equal(good.approved,true,JSON.stringify(good));
  void r1;await X.stop();
});
test('U2c Broker (prod, no profile): unchanged - FOUNDER admits, the owner of a profile does not (the umask wrapper keeps the brand)',async()=>{
  const X=await broker(cfgF());
  const got=[];for(const [n,k] of SIGNERS)got.push([n,delivered(await act(X,k,'msg '+n))]);
  assert.deepEqual(got,[['owner',false],['founder key',true],['stranger',false],['test key',false]]);
  await act(X,FOUNDERK,'card one',{del:DELS[1]});await act(X,FOUNDERK,'card two',{del:DELS[1]});const cards=(await X.cl.call({op:'actuate_pending'})).cards;assert.equal(cards.length,2);
  assert.equal((await X.cl.call({op:'actuate_approve',request_id:cards[0].request_id,sig:sign(OWNER,NS.APPROVE,Buffer.from(cards[0].statement))})).approved,false);
  assert.equal((await X.cl.call({op:'actuate_approve',request_id:cards[1].request_id,sig:sign(FOUNDERK,NS.APPROVE,Buffer.from(cards[1].statement))})).approved,true);
  await X.stop();
});
const BROKEN=()=>{const p=cfgP();const bin=cfgP({profile:'garbage\n'});const rel=cfgP();const miss=cfgP();const both={...cfgP(),founder_pin:fx.founderOpts().founderPin};
  return [['both set',both,'PROFILE_AMBIGUOUS'],['relative path',{...rel,deployment_profile:'profile'},'PROFILE_PATH_BAD'],['dotdot',{...p,deployment_profile:dirname(p.deployment_profile)+'/../'+p.deployment_profile.split('/').slice(-2).join('/')},'PROFILE_PATH_BAD'],
    ['missing',{...miss,deployment_profile:miss.deployment_profile+'.gone'},'VERIFY_CONFIG_MISSING'],['malformed',bin,'BAD_PROFILE'],['null path',{...cfgP(),deployment_profile:null},'PROFILE_PATH_BAD'],
    ['test mode',{...cfgP(),mode:'test'},null]];};
test('U2c rule 2/3/4 at startup: the Broker refuses to start (rc 2, BROKER_APPROVAL: <code>), and the real code refuses user-owned material',async()=>{
  for(const [n,a,c] of BROKEN()){const r=await refused(a);assert.equal(r.started,false,n);assert.equal(r.rc,2,n+' '+r.err);
    assert.match(r.err,c?new RegExp('BROKER_APPROVAL: '+c+'\\b'):/BROKER_APPROVAL: /,n+': '+r.err);}
  const real=await refused(cfgP(),ROOT);assert.equal(real.started,false);assert.equal(real.rc,2);assert.match(real.err,/BROKER_APPROVAL: NOT_ROOT_OWNED/,'real tools + real src: a user-owned profile is refused');
  const ok=await refused(cfgP());assert.equal(ok.started,true,'the good configuration does start from the copy');
});
// ---- rule 6: the Broker and the record check never disagree on the principal
const sh=(s)=>createHash('sha256').update(s).digest('hex');
function recordCheck(root,approval,rec,proof){
  const d=mkdtempSync(join(base,'rv-'));chmodSync(d,0o700);const w=(n,t)=>{const p=join(d,n);writeFileSync(p,t,{mode:0o600});return p;};
  const input={journal_path:w('journal',rec.journal),anchor_path:w('anchor',rec.anchor),key_path:rec.keyPath,statement_path:w('stmt',proof.statement),sig_path:w('sig',proof.sig),
    delegation_path:w('del.json',JSON.stringify(DELS[0])),approval,expect:rec.expect};
  const r=spawnSync(process.execPath,[join(root,'tools/verify-actuate-record.mjs')],{input:JSON.stringify(input),encoding:'utf8',cwd:d});
  let out=null;try{out=JSON.parse(r.stdout.trim().split('\n').at(-1));}catch{}return {rc:r.status,out};
}
async function agreement(approval,rightKey,wrongKeys){
  const X=await broker(approval);const content='agree '+RID().slice(0,6);const st=guardStatement('discord:trial',content);
  const r0=await X.cl.call({op:'actuate',request_id:RID(),agent:'agent:a1',op_kind:'discord.post',delegation_sha:delegationSha(DELS[0]),args:{dest_id:'discord:trial',content},proof:{statement:st,sig:sign(rightKey,NS.APPROVE,Buffer.from(st))}});
  assert.equal(delivered(r0),true,JSON.stringify(r0));
  const rows=readFileSync(join(X.d,'actuator-journal.jsonl'),'utf8').split('\n').filter(Boolean).map((l)=>JSON.parse(l));
  const rec={journal:readFileSync(join(X.d,'actuator-journal.jsonl'),'utf8'),anchor:readFileSync(join(X.d,'actuator-journal.jsonl.anchor'),'utf8'),keyPath:join(X.d,'evidence-hmac.key'),
    expect:{attempt_id:rows.find((x)=>x.type==='begin').attempt_id,op_kind:'discord.post',target_kind:'discord_dest',target_id:'discord:trial',content,bind:null,body_digest:sh(content),record_ref:rows.find((x)=>x.type==='end').record_ref,delegation_sha:delegationSha(DELS[0])}};
  const out=[];
  for(const [n,k] of [['right',rightKey],...wrongKeys]){
    const brokerSays=n==='right'?true:delivered(await act(X,k,'try '+n));
    const rc=recordCheck(RC.root,approval,rec,{statement:st,sig:sign(k,NS.APPROVE,Buffer.from(st))});
    out.push([n,brokerSays,rc.rc===0&&rc.out?.ok===true,rc.out?.code??null]);
  }
  await X.stop();return out;
}
test('U2c rule 6: the Broker and tools/verify-actuate-record.mjs give the same answer for the same signer (profile: owner only; no profile: FOUNDER only)',async()=>{
  const wrong=(except)=>SIGNERS.filter(([,k])=>k!==except);
  const P=await agreement(cfgP(),OWNER,wrong(OWNER));
  assert.deepEqual(P.map(([n,b,r])=>[n,b,r]),[['right',true,true],['founder key',false,false],['stranger',false,false],['test key',false,false]],JSON.stringify(P));
  for(const [,,,c] of P.slice(1))assert.equal(c,'APPROVAL_BAD_SIGNATURE');
  const F=await agreement(cfgF(),FOUNDERK,wrong(FOUNDERK));
  assert.deepEqual(F.map(([n,b,r])=>[n,b,r]),[['right',true,true],['owner',false,false],['stranger',false,false],['test key',false,false]],JSON.stringify(F));
});
test('U2c rule 2/3/4: the record check refuses the same configurations with the same codes (rc 2)',async()=>{
  const keyPath=join(base,'dummy.key');writeFileSync(keyPath,randomBytes(32),{mode:0o600});
  const rec={journal:'',anchor:'',keyPath,expect:{}};const proof={statement:'x',sig:'y'};
  for(const [n,a,c] of BROKEN()){const r=recordCheck(RC.root,a,rec,proof);assert.equal(r.rc,2,n+' '+JSON.stringify(r));if(c)assert.equal(r.out?.code,c,n);else assert.ok(r.out?.code,n);}
  const real=recordCheck(ROOT,cfgP(),rec,proof);assert.deepEqual([real.rc,real.out?.code],[2,'NOT_ROOT_OWNED'],'real tool, real src: user-owned profile refused');
});
