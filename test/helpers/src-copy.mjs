// U2b test helper (test-only; src never imports test/). A PRIVATE COPY of src/ (own module graph, so its own brand map) in which exact text
// fragments are removed or replaced. Used (1) to run the real sshsig code without root ownership (the one uid check removed: this proves
// "everything but root ownership is right", NOT root ownership) and (2) to unmask a defence that another check hides, one fragment at a time.
// Every edit must match exactly once, so a renamed line fails the test instead of silently doing nothing.
import {cpSync,mkdtempSync,readFileSync,writeFileSync} from 'node:fs';
import {join,dirname,resolve} from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
export const ROOT=resolve(dirname(fileURLToPath(import.meta.url)),'..','..');
export const NOROOT={file:'sshsig.mjs',find:"if(st.uid!==0)throw err('NOT_ROOT_OWNED');",optional:true};   // optional only so a negative-control copy that already lacks this line still loads
export const cut=(find,file='sshsig.mjs')=>({file,find,replace:''});
export const swap=(find,replace,file='sshsig.mjs')=>({file,find,replace});
export function applyEdits(srcDir,edits){
  for(const e of edits){const p=join(srcDir,e.file);const t=readFileSync(p,'utf8');const n=t.split(e.find).length-1;
    if(n===0&&e.optional)continue;
    if(n!==1)throw Error(`src-copy: ${e.file}: ${JSON.stringify(e.find.slice(0,70))} matched ${n} times (want 1)`);
    writeFileSync(p,t.replace(e.find,()=>e.replace??''));}
}
const cache=new Map();
/** copy of the repo's src/ (files of <overlay> copied over it, e.g. the pre-U2b sshsig.mjs) with the edits applied; imports are cached per (base,from,edits) */
export function srcCopy(base,edits=[],overlay=null){
  const key=base+'|'+overlay+'|'+JSON.stringify(edits);if(cache.has(key))return cache.get(key);
  const d=mkdtempSync(join(base,'sc-'));const src=join(d,'src');cpSync(join(ROOT,'src'),src,{recursive:true});if(overlay)cpSync(overlay,src,{recursive:true});applyEdits(src,edits);
  const mods=new Map();const c={dir:src,load:(f)=>{if(!mods.has(f))mods.set(f,import(pathToFileURL(join(src,f)).href));return mods.get(f);}};
  cache.set(key,c);return c;
}
