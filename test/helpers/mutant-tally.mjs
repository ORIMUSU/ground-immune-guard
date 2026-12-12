// one tally for every mutant self-check. A mutant run that THROWS is "errored", never "caught":
// an infrastructure failure (e.g. "broker not ready") is not a detection. status: caught | errored | survived; each self-check
// asserts errored == 0 and survived == 0 (caught == total).
import assert from 'node:assert/strict';
/** dev: the deviations list (null when the run threw); error: the thrown message (null when it did not) */
export function mutantRow(name,dev,error,k=3,extra={}){
  const errored=error!==null&&error!==undefined;const caught=!errored&&Array.isArray(dev)&&dev.length>0;
  return {name,status:errored?'errored':caught?'caught':'survived',caught,errored,error:errored?String(error).slice(0,300):null,by:errored||!Array.isArray(dev)?[]:dev.slice(0,k),...extra};}
export const mutantSummary=(res)=>({total:res.length,caught:res.filter((x)=>x.status==='caught').length,
  errored:res.filter((x)=>x.status==='errored').length,survived:res.filter((x)=>x.status==='survived').length});
export const mutantReport=(res)=>({summary:mutantSummary(res),mutants:res});
export function assertMutants(res){const s=mutantSummary(res);
  assert.deepEqual(res.filter((x)=>x.status==='errored').map((x)=>[x.name,x.error]),[],'errored mutants (a throw is not a catch): '+JSON.stringify(s));
  assert.deepEqual(res.filter((x)=>x.status==='survived').map((x)=>x.name),[],'surviving mutants: '+JSON.stringify(s));
  assert.equal(s.caught,s.total,'caught == total: '+JSON.stringify(s));}
export const errMsg=(e)=>String(e&&e.message!==undefined?e.message:e);
