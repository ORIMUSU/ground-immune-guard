// S1: delegation v1 (src/delegation.mjs) — the decision table the common layer applies identically to every op kind.
import test from 'node:test';
import assert from 'node:assert/strict';
import {malformed,checkDelegation,checkTarget,delegationSha,evalCondition} from '../src/delegation.mjs';
import {OP_KINDS} from '../src/actuator-types.mjs';
const T=Date.parse('2026-12-06T04:00:00.000Z');
const D=(o={})=>({v:1,delegator:'owner:o1',agent:'agent:a1',op_kind:'discord.post',target:{kind:'discord_dest',id:'discord:trial'},
  conditions:[{fact:'chars',cmp:'le',value:2000}],expires_at:'2026-12-06T05:00:00Z',approval:'card',...o});
const ctx=(o={})=>({agent:'agent:a1',op_kind:'discord.post',now:T,...o});
const plan=(o={})=>({target_kind:'discord_dest',target_id:'discord:trial',facts:{chars:12},...o});
test('well-formed delegation passes steps 1-3 and 6-7',()=>{assert.equal(malformed(D()),null);assert.deepEqual(checkDelegation(D(),ctx()),{ok:true});assert.deepEqual(checkTarget(D(),plan()),{ok:true});});
test('missing and malformed are DENIED',()=>{
  assert.deepEqual(checkDelegation(null,ctx()),{ok:false,verdict:'DENIED',reason:'DELEGATION_MISSING'});
  assert.deepEqual(checkDelegation(undefined,ctx()),{ok:false,verdict:'DENIED',reason:'DELEGATION_MISSING'});
  for(const bad of [{},[],'x',D({v:2}),D({extra:1}),D({agent:''}),D({op_kind:'shell.exec'}),D({target:{kind:'x'}}),D({target:{kind:'x',id:'a',id_pattern:'b'}}),
    D({conditions:[{fact:'chars',cmp:'lt',value:1}]}),D({conditions:[{fact:'chars',cmp:'in',value:[]}]}),D({expires_at:'2026-12-06T05:00:00'}),D({expires_at:'tomorrow'}),D({approval:'auto'})])
    assert.equal(checkDelegation(bad,ctx()).reason,'DELEGATION_MALFORMED',JSON.stringify(bad));
});
test('agent / op_kind mismatch are DENIED',()=>{
  assert.equal(checkDelegation(D(),ctx({agent:'agent:other'})).reason,'DELEGATION_AGENT_MISMATCH');
  assert.equal(checkDelegation(D(),ctx({op_kind:'mail.send'})).reason,'DELEGATION_OP_MISMATCH');
});
test('valid only while now < expires_at (exactly expires_at is expired)',()=>{
  const e=Date.parse('2026-12-06T05:00:00Z');
  assert.deepEqual(checkDelegation(D(),ctx({now:e-1})),{ok:true});
  assert.equal(checkDelegation(D(),ctx({now:e})).reason,'DELEGATION_EXPIRED');
  assert.equal(checkDelegation(D(),ctx({now:e+1})).reason,'DELEGATION_EXPIRED');
  assert.equal(checkDelegation(D(),ctx({now:NaN})).reason,'DELEGATION_EXPIRED');
  assert.deepEqual(checkDelegation(D({expires_at:'2026-12-06T14:00:00+09:00'}),ctx({now:e-1})),{ok:true});
});
test('target: exact id, pattern, kind; out of scope is DENIED',()=>{
  assert.equal(checkTarget(D(),plan({target_id:'discord:other'})).reason,'DELEGATION_TARGET_OUT_OF_SCOPE');
  assert.equal(checkTarget(D(),plan({target_kind:'file'})).reason,'DELEGATION_TARGET_OUT_OF_SCOPE');
  const P=D({target:{kind:'file',id_pattern:'/srv/box/out/*.txt'},op_kind:'file.write',conditions:[]});
  assert.deepEqual(checkTarget(P,{target_kind:'file',target_id:'/srv/box/out/a.txt',facts:{}}),{ok:true});
  assert.equal(checkTarget(P,{target_kind:'file',target_id:'/srv/box/out/a.txt.bak',facts:{}}).reason,'DELEGATION_TARGET_OUT_OF_SCOPE');
  assert.equal(checkTarget(P,{target_kind:'file',target_id:'/srv/box/outXa.txt',facts:{}}).reason,'DELEGATION_TARGET_OUT_OF_SCOPE');   // '.' is literal
});
test('conditions: violated and unevaluable are both DENIED',()=>{
  assert.equal(checkTarget(D(),plan({facts:{chars:2001}})).reason,'DELEGATION_CONDITION_VIOLATED');
  assert.equal(checkTarget(D(),plan({facts:{}})).reason,'DELEGATION_CONDITION_UNEVALUABLE');
  assert.equal(checkTarget(D(),plan({facts:{chars:'12'}})).reason,'DELEGATION_CONDITION_UNEVALUABLE');
  assert.equal(evalCondition({fact:'a',cmp:'prefix',value:'refs/heads/'},{a:'refs/heads/main'}),true);
  assert.equal(evalCondition({fact:'a',cmp:'in',value:['x','y']},{a:'z'}),false);
  assert.equal(evalCondition({fact:'a',cmp:'in',value:[1,'y']},{a:'y'}),null);
  assert.equal(evalCondition({fact:'a',cmp:'ge',value:1},{a:{}}),null);
});
test('same delegation table for every op kind (pass line 5 at unit level)',()=>{
  const rows=OP_KINDS.map((k)=>{const d=D({op_kind:k,target:{kind:'t',id:'x'}}),c=ctx({op_kind:k}),p={target_kind:'t',target_id:'x',facts:{chars:1}};
    return [checkDelegation(d,c).ok,checkDelegation(null,c).reason,checkDelegation({...d,v:9},c).reason,checkDelegation(d,{...c,agent:'z'}).reason,
      checkDelegation(d,{...c,now:Date.parse(d.expires_at)}).reason,checkTarget(d,{...p,target_id:'y'}).reason,checkTarget(d,{...p,facts:{chars:5000}}).reason,checkTarget(d,{...p,facts:{}}).reason].join('|');});
  assert.equal(new Set(rows).size,1,rows.join('\n'));
});
test('sha is over canonical JSON (key order does not matter)',()=>{
  const a=D(),b=Object.fromEntries(Object.entries(D()).reverse());assert.equal(delegationSha(a),delegationSha(b));assert.match(delegationSha(a),/^[0-9a-f]{64}$/);
});
