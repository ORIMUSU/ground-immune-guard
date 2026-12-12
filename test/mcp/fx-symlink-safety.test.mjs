// D3-C1 regression: fixture cleanup (config-fx, store-fx, clear-fx) must never follow a symlink. A symlink inside a fixture that points OUTSIDE the
// fixture (to a file / directory under <root>/.tmp-run) must not let cleanup chmod the target: the target's mode (and its tree) stays unchanged, while
// the fixture itself is removed. Before the fix, config-fx / store-fx used chmodSync + statSync, which follow links (chmod 0700 on the target).
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,writeFileSync,chmodSync,symlinkSync,lstatSync,existsSync,readdirSync,rmSync} from 'node:fs';
import {join,dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {mkFx as mkConfigFx} from './helpers/config-fx.mjs';
import {mkFx as mkStoreFx} from './helpers/store-fx.mjs';
import {mkClearFx} from './helpers/clear-fx.mjs';
const ROOT=join(dirname(fileURLToPath(import.meta.url)),'..','..');
const OUT=join(ROOT,'.tmp-run','d3c1-outside');mkdirSync(OUT,{recursive:true});
const mode=(p)=>(lstatSync(p).mode&0o7777).toString(8).padStart(4,'0');
const FIXTURES=[['config-fx',()=>mkConfigFx()],['store-fx',()=>mkStoreFx()],['clear-fx',()=>mkClearFx()]];
/** outside target: a 0644 file, or a 0755 directory holding a 0755 subdir, a 0644 file and a 0600 file */
function mkOutside(kind){
  const d=mkdtempSync(join(OUT,'t-'));chmodSync(d,0o700);
  if(kind==='file'){const f=join(d,'target.txt');writeFileSync(f,'outside\n',{mode:0o644});chmodSync(f,0o644);return {root:d,target:f,watch:[f]};}
  const t=join(d,'targetdir');mkdirSync(t,{mode:0o755});chmodSync(t,0o755);
  const sub=join(t,'sub');mkdirSync(sub,{mode:0o755});chmodSync(sub,0o755);
  const a=join(t,'a.txt');writeFileSync(a,'a\n',{mode:0o644});chmodSync(a,0o644);
  const b=join(sub,'b.txt');writeFileSync(b,'b\n',{mode:0o600});chmodSync(b,0o600);
  return {root:d,target:t,watch:[t,sub,a,b]};
}
for(const [name,mk] of FIXTURES)for(const kind of ['file','dir']){
  test(`D3-C1 ${name}: cleanup does not follow a symlink to an outside ${kind==='file'?'file (0644)':'directory (0755)'}; target modes unchanged, fixture removed`,()=>{
    const o=mkOutside(kind);const fx=mk();
    try{
      const link=join(fx.base,'outside-link');symlinkSync(o.target,link);assert.ok(lstatSync(link).isSymbolicLink());
      const before=o.watch.map(mode);
      assert.deepEqual(before,kind==='file'?['0644']:['0755','0755','0644','0600'],'precondition: target modes');
      fx.clean();
      const after=o.watch.map(mode);
      assert.equal(existsSync(fx.base),false,'fixture directory removed');
      assert.equal(existsSync(o.target),true,'outside target still exists');
      assert.deepEqual(after,before,`outside target modes changed by ${name} cleanup: ${before.join(',')} -> ${after.join(',')}`);
    }finally{
      try{if(existsSync(fx.base))fx.clean();}catch{}
      for(const p of o.watch){try{if(lstatSync(p).isDirectory())chmodSync(p,0o700);}catch{}}
      rmSync(o.root,{recursive:true,force:true});
    }
  });
}
test('D3-C1 outside-target area is empty after the checks',()=>{assert.deepEqual(readdirSync(OUT),[]);});
