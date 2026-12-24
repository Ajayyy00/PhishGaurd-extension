// Frozen numerical functions. No model loader or authority in this public package.
import {linear,bpe,wordpiece,page,joint,decide,ensure} from './features.mjs';
export function newDocument(){
 let latest=0,cache=new Map();
 return {
  clear(){latest++;cache.clear()},
  async evaluate(rev,s,runtime){
   ensure(Number.isSafeInteger(rev)&&rev>latest,'stale');latest=rev;
   if(!runtime){cache.clear();return {state:'unavailable',why:'assets',hits:[]}}
   const {rules:r,encode}=runtime, hits=[],next=new Map(),x={};
   ensure(s.body&&s.context.length===35&&s.lex.length===25,'missing');
   const keys={C1:[s.text,s.lex],v6:bpe(s.url,r),v4:wordpiece(s.url,r.tokens.v4,false),gte:wordpiece(s.body,r.tokens.gte,true)};
   runtime.count?.('tokenize');
   for(const [name,input] of Object.entries(keys)){
    const key=JSON.stringify(input);
    if(cache.get(name)?.key===key){x[name]=cache.get(name).result;hits.push(name)}
    else {
     x[name]=name==='C1'?linear(s,r):await encode(name,input);
     runtime.count?.(name);
    }
    ensure(latest===rev,'stale');next.set(name,{key,result:x[name]});
   }
   const f=page(s,x.v6,x.v4,x.gte,r);
   runtime.count?.('F');
   const margins=[x.C1,f,joint(x.C1,f,r)];
   runtime.count?.('DQ2');
   const [b,why]=decide(margins,r);
   runtime.count?.('B');
   ensure(margins.every(Number.isFinite)&&why!=='missing');
   runtime.compare?.({B:b,why,margins,v4:x.v4,v6:x.v6,gte:x.gte,ids:{v4:keys.v4,v6:keys.v6,gte:keys.gte}});
   ensure(latest===rev,'stale');cache=next;
   return {state:b===null?'uncertain':b?'phishing':'legitimate',why,hits};
  }
 };
}
