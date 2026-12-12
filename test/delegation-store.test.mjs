// S1: the Broker's delegation store (src/delegation-store.mjs): looked up by sha, file placement checked, fail closed.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,writeFileSync,chmodSync,symlinkSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {createDelegationStore} from '../src/delegation-store.mjs';
import {delegationSha} from '../src/delegation.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'ds-'));test.after(()=>rmSync(base,{recursive:true,force:true}));
const D=(o={})=>({v:1,delegator:'owner:s',agent:'agent:a1',op_kind:'discord.post',target:{kind:'discord_dest',id:'discord:trial'},conditions:[],expires_at:'2026-12-06T05:00:00Z',approval:'card',...o});
const dir=()=>{const d=mkdtempSync(join(base,'d-'));chmodSync(d,0o700);return d;};
test('found by sha; a malformed record is still found (and then refused by the checks); re-read on change',()=>{
  const d=dir(),f=join(d,'delegations.json');writeFileSync(f,JSON.stringify([D(),{v:9}]),{mode:0o600});
  const s=createDelegationStore(f);assert.deepEqual(s.get(delegationSha(D())),D());assert.deepEqual(s.get(delegationSha({v:9})),{v:9});
  assert.equal(s.get(delegationSha(D({agent:'agent:b'}))),null);assert.equal(s.get('not-a-sha'),null);
  writeFileSync(f,JSON.stringify([D(),D({agent:'agent:b'})]),{mode:0o600});assert.deepEqual(s.get(delegationSha(D({agent:'agent:b'}))),D({agent:'agent:b'}));
});
test('fail closed: missing, not configured, bad perms, group-readable dir, symlink, bad JSON -> nothing found',()=>{
  const d=dir(),f=join(d,'delegations.json');const sh=delegationSha(D());
  assert.equal(createDelegationStore(f).get(sh),null);assert.equal(createDelegationStore(f).status(),'DELEGATIONS_MISSING');
  assert.equal(createDelegationStore(null).status(),'DELEGATIONS_NOT_CONFIGURED');
  writeFileSync(f,JSON.stringify([D()]),{mode:0o644});chmodSync(f,0o644);assert.equal(createDelegationStore(f).get(sh),null);
  chmodSync(f,0o600);chmodSync(d,0o750);assert.equal(createDelegationStore(f).get(sh),null);chmodSync(d,0o700);
  const l=join(d,'link.json');symlinkSync(f,l);assert.equal(createDelegationStore(l).get(sh),null);
  writeFileSync(f,'{',{mode:0o600});assert.equal(createDelegationStore(f).get(sh),null);
  assert.equal(createDelegationStore('relative/path.json').status(),'DELEGATIONS_PATH_BAD');
});
