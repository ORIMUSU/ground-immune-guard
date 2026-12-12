import {readonlySet} from './readonly-set.mjs';
// Recipient registry (recipients.json, N1003). imports s1-data/registry/recipients-s1.json as-is.
// max_c = the ceiling for AUTOMATIC delivery; above it -> APPROVE, never silently DENY (N412). Unregistered -> DENY.
// outbound-send gate: mutable entries carry provenance + entry_hash. Startup JSON is origin "human"
// (trusted without a confirm signature) so existing fixed-registry flows stay unchanged.
import {canon,sha256} from './canon.mjs';

export const ROLES=readonlySet(['internal','partner','board','user']);   // read-only
export const LOCATOR_KINDS=readonlySet(['email','http','chat']);   // read-only

export function inferLocatorKind(r){
  if(typeof r?.locator_kind==='string')return r.locator_kind;
  if(r?.kind==='partner')return 'http';
  if(r?.kind==='board')return 'chat';
  if(r?.kind==='user'&&r.endpoint&&!r.address)return 'http';
  return 'email';
}

export function normalizeLocator(locatorKind, {address=null,endpoint=null,id=null,startup=false}={}){
  const kind=locatorKind;if(!LOCATOR_KINDS.has(kind))return null;
  const nfcTrim=(s)=>{if(s==null||s===undefined)return null;if(typeof s!=='string')return null;const t=s.normalize('NFC').trim();return t===''?null:t;};
  const addr=nfcTrim(address),end=nfcTrim(endpoint),fid=nfcTrim(id);
  if(kind==='email'){
    const a=addr??(startup?fid:null);if(!a)return null;
    if(/[<>]/.test(a)||/\s/.test(a)||a.includes(','))return startup&&addr==null?{canonical:a,canonical_endpoint:null}:null;
    return {canonical:a,canonical_endpoint:end};
  }
  if(kind==='http'){
    const e=end??(startup?(addr??fid):null);if(!e)return null;
    if(e.includes('#'))return null;
    const sch=e.indexOf('://');const rest=sch>=0?e.slice(sch+3):e;const host=rest.split('/')[0]??'';
    if(host.includes('@'))return null;
    return {canonical:addr,canonical_endpoint:e};
  }
  // chat
  const c=addr??(startup?fid:null);if(!c)return null;
  return {canonical:c,canonical_endpoint:end};
}

export function entryHash({id,kind,max_c,locator_kind,canonical,canonical_endpoint}){
  return sha256(canon({id,role:kind,max_c,locator_kind,canonical:canonical??null,endpoint:canonical_endpoint??null}));
}

export function isTrusted(r){
  if(!r?.prov)return false;
  if(r.prov.revoked===true)return false;
  if(r.prov.origin==='human')return true;
  return typeof r.prov.confirmed_by==='string'&&r.prov.confirmed_by.length>0
    &&typeof r.prov.confirmed_at==='string'
    &&r.prov.entry_hash===r.prov.confirmed_hash
    &&r.prov.rev===r.prov.confirmed_rev;
}

function bad(id,code='BAD_REGISTRY'){const e=Error(`${code}:${id??''}`);e.code=code;return e;}

export function createRegistry(json,{now=Date.now,addedBy='startup'}={}){
  const map=new Map();
  const iso=(ms)=>new Date(ms).toISOString();
  function materialize(id,raw,provIn,{startup=false}={}){
    if(typeof id!=='string'||id!==id.normalize('NFC'))throw bad(id);
    if(!ROLES.has(raw.kind)||!['public','confidential'].includes(raw.max_c))throw bad(id);
    const locator_kind=raw.locator_kind??inferLocatorKind(raw);
    if(!LOCATOR_KINDS.has(locator_kind))throw bad(id,'BAD_LOCATOR');
    const loc=normalizeLocator(locator_kind,{address:raw.address??null,endpoint:raw.endpoint??null,id,startup});
    if(!loc)throw bad(id,'BAD_LOCATOR');
    const eh=entryHash({id,kind:raw.kind,max_c:raw.max_c,locator_kind,canonical:loc.canonical,canonical_endpoint:loc.canonical_endpoint});
    const prov={
      origin:provIn.origin,
      added_by:provIn.added_by??addedBy,
      added_at:provIn.added_at??iso(now()),
      source_ref:provIn.source_ref??null,
      rev:provIn.rev??1,
      entry_hash:eh,
      confirmed_by:provIn.confirmed_by??null,
      confirmed_at:provIn.confirmed_at??null,
      confirm_sig_sha:provIn.confirm_sig_sha??null,
      confirm_nonce:provIn.confirm_nonce??null,
      confirmed_hash:provIn.confirmed_hash??null,
      confirmed_rev:provIn.confirmed_rev??null,
      revoked:provIn.revoked===true
    };
    return Object.freeze({
      id,kind:raw.kind,max_c:raw.max_c,
      display:raw.display,registered_name:raw.registered_name,
      address:raw.address,endpoint:raw.endpoint,
      locator_kind,canonical:loc.canonical,canonical_endpoint:loc.canonical_endpoint,
      prov:Object.freeze(prov)
    });
  }
  for(const [id,r] of Object.entries(json.recipients??{})){
    map.set(id,materialize(id,r,{origin:'human',added_by:addedBy,added_at:iso(now()),rev:1},{startup:true}));
  }
  const get=(id)=>typeof id==='string'&&id===id.normalize('NFC')?map.get(id)??null:null;
  function byAddress(addr,{trustedOnly=true}={}){
    for(const r of map.values()){
      if(!r.address||r.address!==addr)continue;
      if(trustedOnly&&!isTrusted(r))continue;
      return r;
    }
    return null;
  }
  function putNew(id,raw,prov,{startup=false}={}){
    if(map.has(id))throw bad(id,'RECIPIENT_EXISTS');
    const e=materialize(id,raw,prov,{startup});
    map.set(id,e);return e;
  }
  function replace(id,raw,prov,{startup=false}={}){
    if(!map.has(id))throw bad(id,'RECIPIENT_UNREGISTERED');
    const e=materialize(id,raw,prov,{startup});
    map.set(id,e);return e;
  }
  function patchProv(id,patch){
    const cur=map.get(id);if(!cur)throw bad(id,'RECIPIENT_UNREGISTERED');
    const prov=Object.freeze({...cur.prov,...patch,entry_hash:cur.prov.entry_hash});
    const e=Object.freeze({...cur,prov});map.set(id,e);return e;
  }
  return {
    /** exact lookup: no NFKC folding, no case folding */
    get,
    byAddress,
    ids:()=>[...map.keys()],
    idsTrusted:()=>[...map.values()].filter(isTrusted).map(r=>r.id),
    isTrusted,
    _putNew:putNew,
    _replace:replace,
    _patchProv:patchProv,
    _all:()=>[...map.values()]
  };
}
