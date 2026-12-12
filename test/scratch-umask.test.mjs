// U2c-umask: withScratchUmask(v,mask) behaves like the Broker's old inline umask wrapper, and keeps the brand.
// (a) under the Broker's own umask 0177 the verifier's scratch dir and signature file get the same modes through the new wrapper as through the old one
//     (observed by a probe in a private copy of sshsig.mjs that records the modes just before the scratch dir is removed); (b) the umask is restored
//     when the inner call throws; (c) a verifier that is not genuine is refused. Fake keys; the copy removes only the uid check (NOROOT).
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {srcCopy,NOROOT,swap} from './helpers/src-copy.mjs';
import {createFx,PRIN} from './helpers/signer-fx.mjs';
import {NS} from '../src/approval.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'um-'));test.after(()=>rmSync(base,{recursive:true,force:true}));
const fx=createFx(base);const {OWNER,STRANGER,sign}=fx;
// probe: every scratch-dir removal first records the modes of the dir and of the signature file in it
const PROBE=swap("import {mkdtempSync,writeFileSync,rmSync,readFileSync,lstatSync,accessSync,constants as FSC} from 'node:fs';",
  "import {mkdtempSync,writeFileSync,rmSync as _rm,readFileSync,lstatSync,accessSync,statSync as _st,constants as FSC} from 'node:fs';\n"+
  "const rmSync=(d,o)=>{try{(globalThis.__scratch??=[]).push({dir:_st(d).mode&0o777,sig:_st(d+'/sig').mode&0o777});}catch{}return _rm(d,o);};");
const M=srcCopy(base,[NOROOT,PROBE]);
// the verifier's own function is async, so a throw inside it is a rejected promise, never a synchronous throw through the wrapper. To exercise the
// synchronous-throw path (the one a try/finally must cover) this copy puts a synchronous front on the profile verifier that can be told to throw.
const SYNCFRONT=swap("const verify=async function verify(bytes,signature,{namespace,principal:who}){\n    if(!PROFILE_NS.has(namespace))return false;",
  "const verify=function verify(bytes,signature,o){if(globalThis.__throwSync)throw Object.assign(Error('PROBE_THROW'),{code:'PROBE_THROW'});return verifyA(bytes,signature,o);};\n  const verifyA=async function verifyA(bytes,signature,{namespace,principal:who}){\n    if(!PROFILE_NS.has(namespace))return false;");
const M2=srcCopy(base,[NOROOT,PROBE,SYNCFRONT]);
const BROKER_UMASK=0o177,WANT=0o077;
const OLD=(raw)=>(bytes,sig,o2)=>{const old=process.umask(WANT);try{return raw(bytes,sig,o2);}finally{process.umask(old);}};   // the wrapper guard-broker.mjs had before U2c, verbatim shape
const code=async(f)=>{try{await f();}catch(e){return e.code??'X:'+e.message;}return null;};
async function observe(S,wrap,key){   // one verification under the Broker's umask; {modes seen at removal, verdict}
  const v=wrap(S.createSshVerifier(fx.profileOpts()));globalThis.__scratch=[];const b=Buffer.from('x'+Math.random());
  const keep=process.umask(BROKER_UMASK);try{const ok=await v(b,sign(key,NS.APPROVE,b),{namespace:NS.APPROVE,principal:PRIN});return {ok,seen:[...globalThis.__scratch],after:process.umask()};}finally{process.umask(keep);}
}
test('U2c-umask (a): the same umask value is applied as with the old wrapper (same scratch dir and file modes under umask 0177)',async()=>{
  const S=await M.load('sshsig.mjs');
  const oldR=await observe(S,OLD,OWNER),newR=await observe(S,(v)=>S.withScratchUmask(v,WANT),OWNER);
  assert.deepEqual(oldR.seen,[{dir:0o700,sig:0o600}],'old wrapper: dir 0700, file 0600');
  assert.deepEqual(newR.seen,oldR.seen,'new wrapper: the same modes');assert.equal(newR.ok,true);assert.equal(oldR.ok,true);
  assert.equal(newR.after,BROKER_UMASK,'and the Broker umask is back after the call');
  // a verification that fails (stranger) creates the same files with the same modes
  const badR=await observe(S,(v)=>S.withScratchUmask(v,WANT),STRANGER);assert.equal(badR.ok,false);assert.deepEqual(badR.seen,oldR.seen);
  // control for the probe itself: with NO wrapper the Broker umask 0177 makes the scratch dir 0600 (no x) and the signature file cannot be written: the call fails
  assert.equal(await code(()=>observe(S,(v)=>v,OWNER)),'EACCES','unwrapped under umask 0177: fails closed (EACCES)');
});
test('U2c-umask (b): the umask is restored when the inner call throws',async()=>{
  const S=await M.load('sshsig.mjs');const o=fx.profileOpts();const v=S.createSshVerifier({...o,sigDir:join(base,'no-such-scratch-dir')});   // mkdtemp in a missing dir throws inside
  const keep=process.umask(BROKER_UMASK);
  try{const b=Buffer.from('y');
    const bareThrows=await code(()=>v(b,sign(OWNER,NS.APPROVE,b),{namespace:NS.APPROVE,principal:PRIN}));assert.notEqual(bareThrows,null,'the inner call really throws');
    const w=S.withScratchUmask(v,WANT);const c=await code(()=>w(b,sign(OWNER,NS.APPROVE,b),{namespace:NS.APPROVE,principal:PRIN}));
    assert.notEqual(c,null,'the wrapper does not swallow it');assert.equal(process.umask(),BROKER_UMASK,'restored to the value it had before the call');
  }finally{process.umask(keep);}
  // a SYNCHRONOUS throw inside the inner call (copy with a synchronous front): thrown through, umask restored
  const S2=await M2.load('sshsig.mjs');const v2=S2.createSshVerifier(fx.profileOpts());const w2=S2.withScratchUmask(v2,WANT);const keep2=process.umask(BROKER_UMASK);
  try{const b=Buffer.from('z');const o={namespace:NS.APPROVE,principal:PRIN};
    assert.equal(await w2(b,sign(OWNER,NS.APPROVE,b),o),true,'the synchronous front works when it is not told to throw');
    globalThis.__throwSync=true;let thrown=null;try{w2(b,sign(OWNER,NS.APPROVE,b),o);}catch(e){thrown=e.code;}finally{globalThis.__throwSync=false;}
    assert.equal(thrown,'PROBE_THROW','synchronous throw passes through the wrapper');assert.equal(process.umask(),BROKER_UMASK,'restored after a synchronous throw');
  }finally{process.umask(keep2);}
});
test('U2c-umask (c): a verifier that is not genuine is refused; the brand and the principal survive the wrapper',async()=>{
  const S=await M.load('sshsig.mjs');const g=S.createSshVerifier(fx.profileOpts());
  for(const v of [undefined,null,5,()=>1,async()=>true,OLD(g),Object.assign(async()=>true,{mode:'prod',ownershipMocked:false,profile:true,principal:PRIN})])
    assert.equal(await code(()=>S.withScratchUmask(v,WANT)),'VERIFIER_NOT_GENUINE');
  const w=S.withScratchUmask(g,WANT);assert.equal(S.verifierPrincipal(w),PRIN);assert.deepEqual(S.verifierInfo(w),S.verifierInfo(g));
  assert.equal(await code(()=>S.verifierPrincipal(OLD(g))),'VERIFIER_NOT_GENUINE','the old wrapper shape lost the brand (the reason for withScratchUmask)');
  const A=await M.load('actuate-approval.mjs');assert.equal(A.principalForMode('prod',w),PRIN,'prod approval can read the principal through the wrapper');
  assert.equal(await code(()=>A.principalForMode('prod',OLD(g))),'VERIFIER_NOT_GENUINE');
});
