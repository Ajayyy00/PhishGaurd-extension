export function ensure(ok,reason='invalid'){if(!ok)throw Error(reason)}
const f=Math.fround,utf=new TextEncoder();
export async function digest(b){
 const a=await crypto.subtle.digest('SHA-256',typeof b==='string'?utf.encode(b):b);
 return Array.from(new Uint8Array(a),x=>x.toString(16).padStart(2,'0')).join('');
}
const rot=(v,n)=>(v<<n)|(v>>>(32-n)),mul=Math.imul;
function mix(x){return mul(rot(mul(x,0xcc9e2d51),15),0x1b873593)}
export function bucket(t){
 let h=0,k=0;
 for(let i=0;i<t.length;i++){
   k|=t.charCodeAt(i)<<(8*(i%4));
   if(i%4===3){h=mul(rot(h^mix(k),13),5)+0xe6546b64;k=0}
 }
 if(t.length%4)h^=mix(k);
 h^=t.length;h=mul(h^(h>>>16),0x85ebca6b);h=mul(h^(h>>>13),0xc2b2ae35);
 return Math.abs(h^(h>>>16))%262144;
}
export function linear({text,lex},r){
 const tf=new Map();
 for(let n=3;n<=5;n++)for(let i=0;i+n<=text.length;i++){
   const k=bucket(text.substring(i,i+n));tf.set(k,(tf.get(k)||0)+1);
 }
 let norm=0,total=0;
 for(const [k,c] of tf){
   const v=f(f(f(Math.log(c))+1)*r.idf[k]);tf.set(k,v);norm+=v*v;
 }
 norm=Math.sqrt(norm);ensure(norm>0);
 for(const [k,v] of tf)total+=r.coef[k]*f(v/norm);
 r.keep.forEach((k,i)=>{total+=r.coef[262144+i]*f(f(lex[k]-r.mean[i])/r.std[i])});
 return total+r.intercept;
}
const bytes=[];
let extra=256;
for(let i=0;i<256;i++)bytes.push(String.fromCodePoint(i>32&&i<127||i>=161&&i<=172||i>=174?i:extra++));
export function bpe(text,r){
 const ids=[1];
 const parts=text.toLowerCase().normalize('NFC').match(/'s|'t|'re|'ve|'m|'ll|'d| ?\p{L}+| ?\p{N}+| ?[^\s\p{L}\p{N}]+|\s+(?!\S)|\s+/gu);
 for(const part of parts){
   let seq=Array.from(utf.encode(part),x=>bytes[x]);
   while(seq.length>1){
     let index=-1,best=Infinity;
     for(let i=0;i+1<seq.length;i++){
       const rank=r.ranks.get(seq[i]+' '+seq[i+1]);
       if(rank<best){index=i;best=rank}
     }
     if(index<0)break;
     seq.splice(index,2,seq[index]+seq[index+1]);
   }
   for(const token of seq){
     ensure(Object.hasOwn(r.tokens.v6,token),'BPE');ids.push(r.tokens.v6[token]);
     if(ids.length===511)return [...ids,2];
   }
 }
 return [...ids,2];
}
export function wordpiece(text,v,gte){
 const norm=text.toLowerCase().normalize('NFD').replace(/\p{Mn}/gu,'')
   .replace(/[\p{Script=Han}\p{P}\x21-\x2f\x3a-\x40\x5b-\x60\x7b-\x7e]/gu,' $& ');
 const ids=[];
 for(const atom of norm.split(/\s+/).filter(Boolean)){
   let pieces=[];
   for(let i=0;i<atom.length;){
     let j=atom.length,part;
     if(j>100)j=i;
     while(j>i){
       part=(i?'##':'')+atom.slice(i,j);
       if(Object.hasOwn(v,part))break;
       j--;
     }
     if(j===i){pieces=[v['[UNK]']];break}
     pieces.push(v[part]);i=j;
   }
   ids.push(...pieces);
 }
 if(!gte)return [2,...ids.slice(0,62),3];
 ensure(ids.length,'empty');
 const m=Math.floor(ids.length/2);
 return [101,...(ids.length<=510?ids:[...ids.slice(0,192),...ids.slice(m-63,m+63),...ids.slice(-192)]),102];
}
export function sum(trees,x){
 ensure(x.every(Number.isFinite));
 let score=0;
 for(let node of trees){
   while(Array.isArray(node)){
     ensure(node[0]<x.length);
     node=node[x[node[0]]<=node[1]?2:3];
   }
   ensure(Number.isFinite(node));score+=node;
 }
 return score;
}
export function page({context},v6,v4,gte,r){
 ensure(gte.length===384&&context.length===35&&[v6,v4].every(v=>Number.isFinite(v)&&v>=0&&v<=1));
 const odds=v=>{const p=Math.max(1e-7,Math.min(1-1e-7,v));return f(Math.log(p/(1-p)))};
 return sum(r.page,[odds(v6),odds(v4),1,...context.map(v=>f(Math.log1p(v))),...gte]);
}
export function joint(a,b,r){
 ensure(Number.isFinite(a)&&Number.isFinite(b));
 return sum(r.tree,[a,b].map((v,i)=>Math.max(-8,Math.min(8,(v-r.center[i])/r.scale[i]))));
}
export function decide(x,r,present=true){
 if(!present||x.length!==3||!x.every(Number.isFinite))return [null,'missing'];
 const vote=['C1','F-tree','tree'].map((k,i)=>Number(x[i]>=r.points[k]));
 if(new Set(vote).size!==1)return [null,'disagreement'];
 const side=vote[2];
 if(Math.abs(x[2]-r.points.tree)<r.limits[side])return [null,'margin'];
 return [side,'classified'];
}
