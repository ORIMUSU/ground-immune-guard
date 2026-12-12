// S2: the conformance suite runs UNCHANGED on a new operation that is only the three parts + one registry line
// (+ its test fixture): a toy local counter under test/conformance-selftest/. The suite file and src/actuate.mjs are not touched.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {join} from 'node:path';
import {ROOT} from './rig.mjs';
test('conformance suite passes, unchanged, for a toy operation written as three parts + one registry line',()=>{
  const S=join(ROOT,'test/conformance-selftest');
  const r=spawnSync(process.execPath,['--test','--test-reporter=tap',join(ROOT,'test/conformance/conformance.test.mjs')],{cwd:ROOT,encoding:'utf8',timeout:120000,
    env:{...Object.fromEntries(Object.entries(process.env).filter(([k])=>k!=='NODE_TEST_CONTEXT')),CONFORMANCE_REGISTRY:join(S,'registry.mjs'),CONFORMANCE_FIXTURE_DIR:join(S,'fixtures')}});
  const n=(k)=>Number((r.stdout.match(new RegExp(`^# ${k} (\\d+)`,'m'))??[])[1]);
  assert.equal(r.status,0,r.stdout.split('\n').filter((l)=>/^not ok|Error/.test(l)).join('\n'));
  assert.deepEqual({pass:n('pass'),fail:n('fail'),skipped:n('skipped')},{pass:15,fail:0,skipped:1});
  assert.match(r.stdout,/\[http\.request\] item 6/);
});
