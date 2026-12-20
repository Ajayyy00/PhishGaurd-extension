// Equivalent only on the finite, authorized browser grammar. No arbitrary page input.
export function ensure(ok,reason='invalid'){if(!ok)throw Error(reason)}
const f=Math.fround,utf=new TextEncoder();
export async function digest(b){
 const a=await crypto.subtle.digest('SHA-256',typeof b==='string'?utf.encode(b):b);
 return Array.from(new Uint8Array(a),x=>x.toString(16).padStart(2,'0')).join('');
}
function project(url,r){
 ensure(typeof url==='string'&&url.length<=2048&&/^[!-~]+$/.test(url));
 const p=new URL(url),host=p.hostname,labels=host.split('.');
 ensure(url===p.href&&['http:','https:'].includes(p.protocol)&&/^(?:[a-z0-9-]+\.)*example\.org$/.test(host));
 ensure(!(p.username||p.password||p.search||p.hash||p.port));
 const path=p.pathname.split('/').filter(Boolean);
 let masked=0;
 const tokens=path.slice(0,64).map(t=>{
   const w=decodeURIComponent(t).normalize('NFKC').toLowerCase();
   const known=(w.match(/\p{L}+/gu)||[]).filter(x=>r.paths.includes(x));
   if(known.length)return known.slice(0,6).join('-');
   masked++;
   return /^\p{Nd}+$/u.test(w)?'num':'seg'+Math.min(8,Math.floor([...w].length/4));
 });
 const prefix=labels.map(l=>l.length>32||/\d{6}|[a-f0-9]{16}/.test(l)?'label':l).join('.');
 const text=p.protocol+'//'+prefix+'/'+tokens.join('/');
 const counts=new Map();
 for(const c of url)counts.set(c,(counts.get(c)||0)+1);
 const n=url.length,count=re=>(url.match(re)||[]).length;
 const entropy=-[...counts.values()].reduce((sum,v)=>sum+v/n*Math.log2(v/n),0);
 const lex=[n,host.length,labels.length-2,p.pathname.length,path.length,0,0,0,0,count(/%/g),count(/\d/g),
 count(/-/g),count(/_/g),count(/\//g),count(/\./g),p.protocol==='https:',0,0,0,count(/xn--/g),0,!path.length,
 entropy,count(/[^a-zA-Z0-9]/g)/n,masked].map(f);
 return {lex,text,host};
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
export function prepare(s,r){
 ensure(s&&typeof s.heading==='string'&&typeof s.text==='string'&&Array.isArray(s.items)&&
   s.items.every(t=>typeof t==='string')&&typeof s.post==='boolean'&&JSON.stringify(s).length<12000);
 const {text,lex,host}=project(s.url,r),kind=s.kind;
 const desc={password:'Password password field',otp:'Verification code one time code field',card:'Payment card payment card field'};
 ensure(kind===''||Object.hasOwn(desc,kind));
 const body=[s.heading,s.heading,s.text,...s.items,...(kind?[desc[kind],'Continue']:[])].join(' ').trim().replace(/\s+/g,' ');
 const words=t=>(t.toLowerCase().match(/\p{L}+/gu)||[]).filter(w=>w.length>=4);
 const id=new Set(words(s.heading).filter(w=>!r.generic.includes(w)));
 const hit=words(host).some(w=>id.has(w));
 const terms=r.patterns.map(p=>new RegExp('(?<![\\p{L}\\p{N}_])'+p.slice(2,-2)+'(?![\\p{L}\\p{N}_])','iu').test(body));
 const on=!!kind;
 const counts={parsed:1,text_chars:[...body].length,title:!!s.heading,headings:1,forms:on,post:on&&s.post,
   inputs:on,password:kind==='password',otp:kind==='otp',card:kind==='card',buttons:on,submit:on,http_actions:on&&s.url.startsWith('http:'),
   auth_terms:terms[0],payment_terms:terms[1],urgency_terms:terms[2],identity_words:id.size,identity_in_host:hit,identity_absent_from_host:!!id.size&&!hit};
 const context=r.features.map(k=>Number(counts[k]??0));
 return {text,lex,context,ids:{v4:wordpiece(s.url,r.tokens.v4,false),v6:bpe(s.url,r),gte:wordpiece(body,r.tokens.gte,true)}};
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
