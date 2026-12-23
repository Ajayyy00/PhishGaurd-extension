// Pure in-memory scorer. No imports, fetch, persistent cache or fallback.
const need=x=>{if(!x)throw Error('invalid evidence')};
const exact=(obj,keys)=>obj&&Object.getPrototypeOf(obj)===Object.prototype&&
 Object.keys(obj).length===keys.length&&keys.every(k=>Object.hasOwn(obj,k));
function count(x){need(Number.isSafeInteger(x)&&x>=0&&x<=2**24);return x}
function odds(x){
 need(Number.isFinite(x)&&x>=0&&x<=1);
 const p=Math.max(1e-7,Math.min(1-1e-7,x));return Math.fround(Math.log(p/(1-p)));
}
export function classifier(kind,schema){
 need(JSON.stringify(schema)===JSON.stringify({"context":["parsed","text_chars","title","headings","forms","post","inputs","hidden","password","email","otp","card","submit","buttons","frames","scripts","images","refresh","links","foreign_links","foreign_link_hosts","resources","foreign_resources","foreign_resource_hosts","foreign_base","foreign_actions","http_actions","unknown_actions","auth_terms","payment_terms","urgency_terms","identity_words","identity_in_host","identity_absent_from_host","identity_in_foreign_host"],"lexical":["url_chars","host_chars","subdomain_labels","path_chars","path_depth","query_chars","param_count","query_key_chars_max","query_value_chars_max","percent_count","digits","hyphens","underscores","slashes","dots","has_https","explicit_port","has_ip","unicode_count","punycode_labels","fragment_length","root_only","entropy","special_ratio","redacted_segments"],"keep":["host_chars","subdomain_labels","path_chars","path_depth","has_ip","punycode_labels","root_only"],"drop":"http_actions","version":"coverage1-topic-1"}));
 need(['plain','compact','fselect'].includes(kind)&&schema.version==='coverage1-topic-1');
 const f=kind==='fselect',v=kind==='compact';
 const c=schema.context.filter(k=>f||k!==schema.drop),l=[...schema.keep];
 need(c.length===(f?35:34)&&l.length===7);
 const names=f?['logit_v6','logit_v4','present',...c,...Array.from({length:384},(_,i)=>'g'+i)]:
  [...(v?['logit_v6']:[]),...c,...l];
 function vector(d){
  need(exact(d,f?['context','v6','v4','gte']:v?['context','lex','v6']:['context','lex']));
  need(exact(d.context,c)&&d.context.parsed===1);
  const a=c.map(k=>Math.fround(Math.log1p(count(d.context[k]))));
  if(f){
   need(Array.isArray(d.gte)&&d.gte.length===384&&Array.from(d.gte).every(Number.isFinite)&&Math.abs(Math.hypot(...d.gte)-1)<1e-4);
   return [odds(d.v6),odds(d.v4),1,...a,...d.gte.map(Math.fround)];
  }
  need(exact(d.lex,l)&&d.lex.host_chars>0&&[0,1].includes(d.lex.has_ip)&&[0,1].includes(d.lex.root_only));
  return [...(v?[odds(d.v6)]:[]),...a,...l.map(k=>count(d.lex[k]))];
 }
 function compile(model,lo,hi){
  need(exact(model,['kind','features','trees'])&&model.kind===kind&&JSON.stringify(model.features)===JSON.stringify(names));
  need(Number.isFinite(lo)&&Number.isFinite(hi)&&lo<hi&&Array.isArray(model.trees)&&model.trees.length===(f?240:120));
  function node(n,depth=0){
   if(Number.isFinite(n))return ()=>n;
   need(Array.isArray(n)&&n.length===4&&depth<(f?64:5)&&Number.isInteger(n[0])&&n[0]>=0&&n[0]<names.length&&Number.isFinite(n[1]));
   const [i,t]=n,left=node(n[2],depth+1),right=node(n[3],depth+1);
   return x=>x[i]<=t?left(x):right(x);
  }
  const trees=Array.from(model.trees,t=>node(t));
  return d=>{
   try{
    const x=vector(d);let score=0;
    for(const tree of trees)score+=tree(x);
    need(Number.isFinite(score));
    return {score,state:score>=hi?'phishing':score<=lo?'no_alert':'uncertain'};
   }catch{return {state:'unavailable'}}
  };
 }
 return {names:Object.freeze(names),vector,compile};
}
export function isolated(score){
 let generation=0,cache=new Map();
 const ids=['session','tab','document','field','revision'];
 const key=b=>{need(ids.every(k=>typeof b[k]==='string'&&b[k].length||Number.isSafeInteger(b[k])));return JSON.stringify(ids.map(k=>b[k]))};
 return {
  reset(){generation++;cache.clear()},
  async assess(binding,load,current){
   const gen=generation,id=key(binding);
   const valid=()=>gen===generation&&id===key(current());
   try{
    if(!valid())return {state:'stale'};
    if(cache.has(id))return {...cache.get(id),cached:true};
    const d=await load();
    if(!valid())return {state:'stale'};
    const r=score(d);
    if(r.state!=='unavailable'){
     if(cache.size>=16)cache.delete(cache.keys().next().value);
     cache.set(id,r);
    }
    return {...r,cached:false};
   }catch{return {state:'unavailable'}}
  }
 };
}
