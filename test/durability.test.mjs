// a property for EVERY registered operation, not a check of one line: whatever the common layer or an
// actuator writes to a file while serving an admitted request is fsync'd before that file is closed or renamed, and before the
// answer is given (the journal's begin/end/verify lines included). Run in a child (test/durability-child.mjs) that watches fs.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {REGISTRY} from '../src/actuators/index.mjs';
import {ROOT} from './rig.mjs';
test('durability: every file write made while serving an admitted request is fsync\'d before close, rename and the answer (all operations)',()=>{
  const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'du-'));
  try{const env=Object.fromEntries(Object.entries({...process.env,TMPDIR:base}).filter(([k])=>k!=='NODE_TEST_CONTEXT'));
    const r=spawnSync(process.execPath,[join(ROOT,'test/durability-child.mjs'),base],{encoding:'utf8',timeout:120000,env});
    assert.equal(r.status,0,r.stderr);
    const rows=r.stdout.trim().split('\n').map((l)=>JSON.parse(l));
    assert.deepEqual(rows.map((x)=>x.kind),REGISTRY.map(([k])=>k),'every registered operation ran');
    for(const x of rows){assert.equal(x.verdict,'ADMITTED',x.kind);assert.ok(x.writes>=2&&x.syncs>=2,`${x.kind}: writes were observed (${x.writes}/${x.syncs})`);
      assert.deepEqual(x.bad,[],x.kind+': not durable');}
  }finally{rmSync(base,{recursive:true,force:true});}
});
