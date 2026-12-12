// IMMUNE Guard MCP shell: strict JSON parser for one JSON-RPC line (M1/M4).
// Why not JSON.parse: JSON.parse silently keeps the LAST of duplicate keys ({"ref":"a","ref":"b"}), which lets two readers of the
// same bytes disagree. Here, fail-closed:
//   - duplicate object keys            -> DUPLICATE_KEY
//   - nesting deeper than maxDepth     -> TOO_DEEP
//   - lone surrogates in any string    -> LONE_SURROGATE (\ud800 escapes included)
//   - numbers that overflow to ±Inf    -> NUMBER_RANGE
//   - anything after the value         -> TRAILING
//   - any other grammar error          -> PARSE_ERROR
// Objects are created with a null prototype, so "__proto__" / "constructor" are plain own keys (the validator rejects them later).
const DEFAULT_MAX_DEPTH=64;
const NUM=/-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;
const HEX4=/^[0-9a-fA-F]{4}$/;
export class StrictJsonError extends Error{constructor(code){super(code);this.code=code;}}
export function parseStrict(text,{maxDepth=DEFAULT_MAX_DEPTH}={}){
  if(typeof text!=='string')throw new StrictJsonError('PARSE_ERROR');
  const n=text.length;let i=0;
  const fail=(c='PARSE_ERROR')=>{throw new StrictJsonError(c);};
  const ws=()=>{while(i<n){const c=text.charCodeAt(i);if(c===0x20||c===0x09||c===0x0a||c===0x0d)i++;else break;}};
  function value(d){
    if(d>maxDepth)fail('TOO_DEEP');
    ws();if(i>=n)fail();
    const c=text[i];
    if(c==='{')return obj(d);
    if(c==='[')return arr(d);
    if(c==='"')return str();
    if(c==='t'){if(text.startsWith('true',i)){i+=4;return true;}fail();}
    if(c==='f'){if(text.startsWith('false',i)){i+=5;return false;}fail();}
    if(c==='n'){if(text.startsWith('null',i)){i+=4;return null;}fail();}
    return num();
  }
  function obj(d){
    i++;const o=Object.create(null);const seen=new Set();ws();
    if(text[i]==='}'){i++;return o;}
    for(;;){
      ws();if(text[i]!=='"')fail();
      const k=str();if(seen.has(k))fail('DUPLICATE_KEY');seen.add(k);
      ws();if(text[i]!==':')fail();i++;
      o[k]=value(d+1);   // null prototype: "__proto__" becomes an own data property, never a prototype change
      ws();
      if(text[i]===','){i++;continue;}
      if(text[i]==='}'){i++;return o;}
      fail();
    }
  }
  function arr(d){
    i++;const a=[];ws();
    if(text[i]===']'){i++;return a;}
    for(;;){
      a.push(value(d+1));ws();
      if(text[i]===','){i++;continue;}
      if(text[i]===']'){i++;return a;}
      fail();
    }
  }
  function str(){
    i++;let out='';
    for(;;){
      if(i>=n)fail();
      const ch=text.charCodeAt(i);
      if(ch===0x22){i++;break;}
      if(ch<0x20)fail();
      if(ch===0x5c){
        const e=text[i+1];i+=2;
        switch(e){
          case '"':out+='"';break;case '\\':out+='\\';break;case '/':out+='/';break;
          case 'b':out+='\b';break;case 'f':out+='\f';break;case 'n':out+='\n';break;case 'r':out+='\r';break;case 't':out+='\t';break;
          case 'u':{const h=text.slice(i,i+4);if(!HEX4.test(h))fail();out+=String.fromCharCode(parseInt(h,16));i+=4;break;}
          default:fail();
        }
        continue;
      }
      out+=text[i];i++;
    }
    if(!out.isWellFormed())fail('LONE_SURROGATE');
    return out;
  }
  function num(){
    NUM.lastIndex=i;const m=NUM.exec(text);
    if(!m||m.index!==i||m[0].length===0)fail();
    i+=m[0].length;const v=Number(m[0]);
    if(!Number.isFinite(v))fail('NUMBER_RANGE');
    return v;
  }
  const v=value(0);ws();
  if(i!==n)fail('TRAILING');
  return v;
}
