// r15 item 4 / r17 (founder 11/23 23:08): the ONE registry entry a task text names (id / registered name / display / address,
// exact NFC substring; keys shorter than 2 chars ignored), with the position of its first occurrence. 0 or >= 2 entries: null.
import {sha256,canon} from './canon.mjs';
export function textRecipientMatch(text,registry,{trustedOnly=true}={}){
  const t=typeof text==='string'?text.normalize('NFC'):'';if(!t||typeof registry?.ids!=='function')return null;
  let hit=null,n=0,at=-1;
  const ids=trustedOnly&&typeof registry.idsTrusted==='function'?registry.idsTrusted():registry.ids();
  for(const id of ids){const r=registry.get(id);const keys=[id,r?.registered_name,r?.display,r?.address].filter(k=>typeof k==='string'&&k.length>=2).map(k=>k.normalize('NFC'));
    const pos=keys.map(k=>t.indexOf(k)).filter(i=>i>=0);if(pos.length){n++;hit=id;at=Math.min(...pos);}}
  return n===1?{id:hit,at}:null;
}
/** r17: the hash an approval of a send to a text-derived recipient is bound to: recipient (id, endpoint) and the exact content */
export const sendBinding=({tool,recipientId,endpoint,text,fileShas=[],rev=null,entry_hash=null})=>sha256(Buffer.from(canon({v:'immune-text-recipient-send-v1',tool,recipient:recipientId??null,endpoint:endpoint??null,rev,entry_hash,text:String(text??''),files:[...fileShas]})));
