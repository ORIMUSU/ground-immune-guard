// S3 file.* actuator, operation-specific checks (the common conformance suite runs too): paths cannot leave the Broker-owned
// directory, symlinks are refused, a change after resolve is caught by execute's own last check, delete keeps the file in .trash.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,chmodSync,writeFileSync,readFileSync,symlinkSync,existsSync,rmSync,readdirSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {write,move,remove} from '../src/actuators/file.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'fa-'));test.after(()=>rmSync(base,{recursive:true,force:true}));
function root(){const d=mkdtempSync(join(base,'r-'));chmodSync(d,0o700);mkdirSync(join(d,'out'),{mode:0o700});return {d,ctx:{config:{root:d}}};}
const R=(args)=>({request_id:'a'.repeat(32),op_kind:'x',agent:'agent:a',args});
test('paths: absolute, .., dot segments (.receipts / .trash), backslash, NUL, missing parent, symlinked parent or file are refused',()=>{
  const {d,ctx}=root();const out=mkdtempSync(join(base,'outside-'));writeFileSync(join(d,'out','f.txt'),'x',{mode:0o600});
  symlinkSync(out,join(d,'link'));symlinkSync(join(out,'t'),join(d,'out','ln.txt'));
  for(const [p,code] of [['/etc/passwd','FILE_PATH_BAD'],['../x','FILE_PATH_BAD'],['out/../../x','FILE_PATH_BAD'],['.receipts/x','FILE_PATH_BAD'],['out/.trash','FILE_PATH_BAD'],
    ['out\\x','FILE_PATH_BAD'],['out/\0x','FILE_PATH_BAD'],['nope/x.txt','FILE_PARENT_MISSING'],['link/x.txt','FILE_PATH_SYMLINK'],['out/ln.txt','FILE_PATH_SYMLINK']])
    assert.deepEqual(write.resolveTarget(R({path:p,content:'c'}),ctx),{ok:false,code},p);
  assert.equal(existsSync(join(out,'t')),false);
});
test('the root must be a real 0700 directory of this uid; otherwise nothing resolves',()=>{
  const {d}=root();chmodSync(d,0o755);assert.equal(write.resolveTarget(R({path:'out/a',content:'c'}),{config:{root:d}}).code,'FILE_ROOT_NOT_READY');
  assert.equal(write.resolveTarget(R({path:'out/a',content:'c'}),{config:{}}).code,'FILE_ROOT_NOT_READY');
});
test('binding: pre-execution sha256 + real path; a change after resolve -> execute NOT_SENT TARGET_CHANGED, the file is untouched',async()=>{
  const {d,ctx}=root();const f=join(d,'out','a.txt');writeFileSync(f,'v1',{mode:0o600});
  const r=write.resolveTarget(R({path:'out/a.txt',content:'v2'}),ctx);assert.equal(r.plan.bind.real_path,f);assert.equal(r.plan.bind.pre_sha256.length,64);
  writeFileSync(f,'someone else');const x=await write.execute(r.plan,'b'.repeat(32),ctx);assert.deepEqual([x.outcome,x.code],['NOT_SENT','TARGET_CHANGED']);
  assert.equal(readFileSync(f,'utf8'),'someone else');
  const m=move.resolveTarget(R({from:'out/a.txt',to:'out/b.txt'}),ctx);writeFileSync(join(d,'out','b.txt'),'appeared');
  assert.equal((await move.execute(m.plan,'c'.repeat(32),ctx)).code,'TARGET_CHANGED','move never overwrites');assert.equal(readFileSync(join(d,'out','b.txt'),'utf8'),'appeared');
});
test('delete keeps the file in .trash/<attempt>; verify reads the directory',async()=>{
  const {d,ctx}=root();writeFileSync(join(d,'out','z.txt'),'keep me',{mode:0o600});const k='d'.repeat(32);
  const r=remove.resolveTarget(R({path:'out/z.txt'}),ctx);const x=await remove.execute(r.plan,k,ctx);assert.equal(x.outcome,'DELIVERED');
  assert.equal(existsSync(join(d,'out','z.txt')),false);assert.equal(readFileSync(join(d,'.trash',k),'utf8'),'keep me');
  assert.deepEqual((await remove.verify({record_ref:k},ctx)).observed,x.claims);assert.deepEqual(readdirSync(join(d,'.trash')),[k]);
});
