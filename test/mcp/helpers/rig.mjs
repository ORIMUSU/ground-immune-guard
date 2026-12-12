// Test rig: fake Guard host + fixed tool table + server. In-memory only.
import {createToolTable,computeListSha256} from '../../../src/mcp/tool-table.mjs';
import {createGuardHost} from '../../../src/mcp/guard-host.mjs';
import {createMcpServer} from '../../../src/mcp/server.mjs';
import {createFakeGuard} from './fake-guard.mjs';
export const EXPOSE=Object.freeze(['git_push','mail_send']);
export const isExternalSendFake=(t)=>t==='git_push'||t==='mail_send'||t==='http_send';
export function mkRig({mode='card',expose=EXPOSE,now=Date.now,guardTimeoutMs=30000,pendingCap=5,lateMs=0,maxInflight}={}){
  const guard=createFakeGuard({mode,now,lateMs});
  const table=createToolTable({expose:[...expose],isExternalSend:isExternalSendFake,pinnedListSha256:computeListSha256([...expose])});
  const host=createGuardHost({guard,sessionId:'E-C-test-session',isExternalSend:isExternalSendFake});
  const server=createMcpServer({host,table,now,guardTimeoutMs,pendingCap,...(maxInflight?{maxInflight}:{})});
  let n=0;
  const rpc=async(method,params,{id}={})=>server.handleLine(JSON.stringify({jsonrpc:'2.0',id:id??++n,method,...(params!==undefined?{params}:{})}),null);
  const raw=async(text)=>server.handleLine(text,null);
  const init=async()=>{const r=await rpc('initialize',{protocolVersion:'2025-11-25',capabilities:{},clientInfo:{name:'t',version:'0'}});
    await server.handleLine(JSON.stringify({jsonrpc:'2.0',method:'notifications/initialized'}),null);return r;};
  const callTool=async(name,args)=>rpc('tools/call',{name,arguments:args});
  return {guard,table,host,server,rpc,raw,init,callTool};
}
export const GOOD_PUSH=Object.freeze({ref:'refs/heads/main',path:'notes/a.txt',content:'hello'});
export const GOOD_MAIL=Object.freeze({to:'a@example.invalid',subject:'hi',text:'body'});
