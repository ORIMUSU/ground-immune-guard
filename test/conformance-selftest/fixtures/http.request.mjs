// fixture for the self-test toy counter (in-memory counterparty; no Broker variant)
export const fact={name:'chars',limit:500};
export const target={kind:'counter',id:'counter:c1'};
export const args=(text)=>({to:'counter:c1',text});
export const argsOtherTarget=(text)=>({to:'counter:c2',text});
export const variant=(t)=>t.toUpperCase().replace(/ /g,'  ');
export async function counterparty(base,behaviours=['ok']){
  const counters=new Map([['counter:c1',new Map()],['counter:c2',new Map()]]);let n=0,up=true;
  const ctx={counters,next:()=>behaviours[Math.min(n++,behaviours.length-1)],up:()=>up};
  return {ctxFor:()=>ctx,records:()=>[...counters.values()].reduce((a,m)=>a+m.size,0),canary:'none',stop:()=>{up=false;},
    tamper:async(ref)=>{for(const m of counters.values())if(m.has(ref)){m.set(ref,'0'.repeat(64));return true;}return false;}};
}
