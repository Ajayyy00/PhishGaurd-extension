// Standalone numerical runtime. Sole inputs are two reduced count maps.
const context=["parsed", "text_chars", "title", "headings", "forms", "post", "inputs", "hidden", "password", "email", "otp", "card", "submit", "buttons", "frames", "scripts", "images", "refresh", "links", "foreign_links", "foreign_link_hosts", "resources", "foreign_resources", "foreign_resource_hosts", "foreign_base", "foreign_actions", "unknown_actions", "auth_terms", "payment_terms", "urgency_terms", "identity_words", "identity_in_host", "identity_absent_from_host", "identity_in_foreign_host"];
const lexical=["host_chars", "subdomain_labels", "path_chars", "path_depth", "has_ip", "punycode_labels", "root_only"];

const check=x=>{if(!x)throw new Error('invalid contract')};
const exact=(x,keys)=>x&&Object.getPrototypeOf(x)===Object.prototype&&
  Object.keys(x).length===keys.length&&keys.every(k=>Object.hasOwn(x,k));
export const names=Object.freeze([...context,...lexical]);
const count=x=>{check(Number.isSafeInteger(x)&&x>=0&&x<=2**24);return x};
export function vector(d){
  check(exact(d,['context','lex'])&&exact(d.context,context)&&exact(d.lex,lexical));
  check(d.context.parsed===1&&d.lex.host_chars>0&&[0,1].includes(d.lex.has_ip)&&[0,1].includes(d.lex.root_only));
  return [...context.map(k=>Math.fround(Math.log1p(count(d.context[k])))),...lexical.map(k=>count(d.lex[k]))];
}
export function compile(model,limits){
  check(exact(model,['kind','trees','features'])&&model.kind==='plain'&&
    JSON.stringify(model.features)===JSON.stringify(names)&&Array.isArray(model.trees)&&model.trees.length===120);
  check(limits===null||Array.isArray(limits)&&limits.length===2&&limits.every(Number.isFinite)&&limits[0]<limits[1]);
  const [lo,hi]=limits||[];
  function visit(t,depth=0){
    if(Number.isFinite(t))return ()=>t;
    check(depth<5&&Array.isArray(t)&&t.length===4);
    const [i,v,l,r]=t;
    check(Number.isInteger(i)&&i>=0&&i<names.length&&Number.isFinite(v));
    const left=visit(l,depth+1),right=visit(r,depth+1);
    return x=>x[i]<=v?left(x):right(x);
  }
  const trees=Array.from(model.trees,t=>visit(t));
  return d=>{
    try{
      const x=vector(d);
      let score=0;
      for(const tree of trees)score+=tree(x);
      check(Number.isFinite(score));
      return limits===null?{score}:{score,state:score>=hi?'phishing':score<=lo?'no_alert':'uncertain'};
    }catch{return {state:'unavailable'}}
  };
}
// Called by the trusted extension owner only. No page-facing event listener.
// reviewed is the detached digest of the verified operating point in the owner.
async function sha(bytes){
  const hash=await crypto.subtle.digest('SHA-256',bytes);
  return Array.from(new Uint8Array(hash),n=>n.toString(16).padStart(2,'0')).join('');
}
const fields=['session','document','tab','frame','epoch','field','revision'];
function key(x){
  check(exact(x,fields)&&x.frame===0);
  for(const k of fields)check(['session','document','field'].includes(k)?
    typeof x[k]==='string'&&x[k].length>0:Number.isSafeInteger(x[k])&&x[k]>=0);
  return JSON.stringify(fields.map(k=>x[k]));
}
export async function attach(modelBytes,pointBytes,reviewed,current){
  const model=new Uint8Array(modelBytes),point=new Uint8Array(pointBytes);
  check(typeof reviewed==='string'&&await sha(point)===reviewed);
  const parse=b=>JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(b));
  const p=parse(point);
  for(const k of ['protocol','schema','implementation','selection','fit','cut','evaluation','enrollment'])
    check(typeof p[k]==='string'&&/^[0-9a-f]{64}$/.test(p[k]));
  check(p.model.kind==='plain'&&p.model.portable===await sha(model));
  const score=compile(parse(model),[p.low,p.high]);
  let sequence=0,last=null;
  return {
    retire(){sequence++;last=null},
    async assess(identity,reduce){
      try{
        const id=key(identity);
        if(key(current())!==id||last===id)return {state:'stale'};
        last=id;
        const seq=++sequence;
        const evidence=await reduce();
        if(seq!==sequence||key(current())!==id)return {state:'stale'};
        return score(evidence);
      }catch{return {state:'unavailable'}}
    }
  };
}
