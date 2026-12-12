// Helper for test/intrinsics.test.mjs (not a test file itself). argv: mode label
//   before: replace <label> (and make Function.prototype.toString lie that every replacement is native) BEFORE the Guard loads
//   after:  load the Guard, then replace <label>
//   variant: the reviewed attack: Reflect.apply answers "delegated" for the host's own functions (+ the lying toString), before the Guard loads
//   none:   nothing replaced (control)
// Prints one JSON line: {code, calls}. createGuard is given a socket that does not exist: an intact Guard fails later, at the Broker.
const [mode,label]=process.argv.slice(2);
const ap=Reflect.apply,ts=Function.prototype.toString,wmGet=WeakMap.prototype.get;const fakes=new Set(),host=new Set();
const H={'Reflect.apply':[Reflect,'apply'],'Reflect.get':[Reflect,'get'],'WeakMap.prototype.get':[WeakMap.prototype,'get'],'WeakMap.prototype.set':[WeakMap.prototype,'set'],
  'WeakMap.prototype.has':[WeakMap.prototype,'has'],'WeakMap.prototype.delete':[WeakMap.prototype,'delete'],'WeakSet.prototype.has':[WeakSet.prototype,'has'],'WeakSet.prototype.add':[WeakSet.prototype,'add'],
  'Function.prototype.call':[Function.prototype,'call'],'Function.prototype.apply':[Function.prototype,'apply'],'Function.prototype.bind':[Function.prototype,'bind'],'Function.prototype.toString':[Function.prototype,'toString'],
  'Object.freeze':[Object,'freeze'],'Object.isFrozen':[Object,'isFrozen'],'Object.getOwnPropertyDescriptor':[Object,'getOwnPropertyDescriptor'],'Map.prototype.get':[Map.prototype,'get']};
const lie=()=>{const f=function toString(){return fakes.has(this)||this===Function.prototype.toString?`function ${this.name}() { [native code] }`:ap(ts,this,[]);};fakes.add(f);Function.prototype.toString=f;};
const replace=(l)=>{if(l==='Function.prototype.toString'){lie();return;}const [o,k]=H[l];const orig=o[k];const f={[k](...a){return ap(orig,this,a);}}[k];fakes.add(f);o[k]=f;lie();};
if(mode==='before')replace(label);
if(mode==='forge'){const f=function apply(fn,t,a){return fn===wmGet&&a&&host.has(a[0])?'/sock':ap(fn,t,a);};fakes.add(f);Reflect.apply=f;lie();}
const {createGuard}=await import('../src/guard.mjs');const {isDelegated}=await import('../src/delegated-sink.mjs');
if(mode==='after')replace(label);
let calls=0;const sink=(req)=>{calls++;return {ok:true};};host.add(sink);
const opt={files:{get:()=>null,keys:()=>[]},placement:{},provider:{id:'stub',maxC:'confidential',origin:['synthetic']},stub:()=>'x',verifier:Object.assign(async()=>false,{mode:'test'}),mode:'test',
  evidence:{append(){},rows:()=>[]},sinks:{send:sink},fileActuator:sink,evidenceBrokerSocket:'/nonexistent-dir-s4g/b.sock',evidenceBrokerTimeoutMs:500};
let code='STARTED';try{createGuard(opt);}catch(e){code=e?.code??'ERR:'+String(e?.message).slice(0,60);}
process.stdout.write(JSON.stringify({code,calls,delegated:isDelegated(sink,'/sock')})+'\n');process.exit(0);
