import {newDocument} from './hybrid.mjs';
import {ensure,digest} from './features.mjs';

const sessions={}, docs=new Map(), status={};
let pins;
async function load(k){
 status.stage=k;
 const pin=pins[k],res=await fetch(new URL('runtime/'+k,import.meta.url),{cache:'no-store',redirect:'error'});
 ensure(res.ok&&pin);
 const b=await res.arrayBuffer();
 ensure(b.byteLength===pin.bytes&&await digest(b)===pin.sha256);
 return b;
}
async function startOwner(){
 pins=await (await fetch(new URL('pins.json',import.meta.url))).json();
 for(const k of Object.keys(pins).filter(x=>x.startsWith('ort')))await load(k);
 status.stage='WASM';
 ort=await import('./runtime/ort.wasm.min.mjs');
 ort.env.wasm.numThreads=1;ort.env.wasm.proxy=false;ort.env.wasm.wasmPaths=new URL('./runtime/',import.meta.url).href;
 const rules=JSON.parse(new TextDecoder().decode(await load('rules.json')));
 rules.ranks=new Map(rules.tokens.merges.map((v,i)=>[v,i]));
 rules.idf=new Float32Array(await load('idf.bin'));rules.coef=new Float64Array(await load('coef.bin'));
 ensure(rules.idf.length===262144&&rules.coef.length===262164&&rules.page.length===240&&rules.tree.length===60);
 for(const k of ['v6','v4']){
  status.stage=k;
  sessions[k]=await ort.InferenceSession.create(new Uint8Array(await load(k+'.onnx')),{executionProviders:['wasm']});
 }

 status.stage='ready';return rules;
}
let ort,loaded,queue=Promise.resolve();
let relay;
async function handle({op,doc,rev,s,request,binding}){
 if(op==='drop'){docs.get(doc)?.clear();docs.delete(doc);return {ok:true}}
 loaded??=startOwner().catch(async error=>{
   loaded=null;
   for(const k of Object.keys(sessions)){
    try{await sessions[k].release()}catch{}delete sessions[k];
   }
   throw error;
 });
 const rules=await loaded;
 if(op==='init')return {ok:true,owner};
 ensure(op==='score'&&s&&Number.isSafeInteger(rev)&&s.url);
 if(!docs.has(doc)){
  if(docs.size>=16)docs.delete(docs.keys().next().value);
  docs.set(doc,newDocument());
 }
 const state=docs.get(doc),t=performance.now();
 let backendMs=null;
 async function encode(k,ids){
  ensure(ids.length>1&&ids.length<=(k==='v4'?64:512)&&ids.every(x=>Number.isSafeInteger(x)&&x>=0));
  if(k==='gte'){
   const res=await new Promise(resolve=>{
    relay={request,resolve};postMessage({op:'embed',request,ids})
   });
   ensure(res&&Array.isArray(res.vector));
   ensure(res.vector.length===384&&res.vector.every(Number.isFinite));
   backendMs=res.ms;
   return res.vector;
  }
  const tensor=new ort.Tensor('int64',BigInt64Array.from(ids,BigInt),[1,ids.length]);
  try{
   const {out}=await sessions[k].run({ids:tensor});
   const v=Array.from(out.data);out.dispose();
   ensure(v.length===1&&Number.isFinite(v[0]));return v[0];
  }finally{tensor.dispose()}
 }
 let margins;
 const result=await state.evaluate(rev,s,{rules,encode,compare:actual=>{
  // Verify the output before committing a document cache entry.
  ensure(actual.margins.every(Number.isFinite)&&s.context.length===35&&rev>0);
  margins=actual.margins;
 }});
 return {...result,owner,binding,margins,doc,rev,backendMs,ms:performance.now()-t};
}
const owner=crypto.randomUUID();
onmessage=({data})=>{
 if(data.op==='vector'){
   if(relay?.request===data.request){relay.resolve(data.vector);relay=null}
   return;
 }
 queue=queue.then(()=>handle(data)).then(result=>postMessage({request:data.request,result}),
   ()=>{docs.delete(data.doc);postMessage({request:data.request,result:{error:loaded?'scoring':status.stage||'loader'}})});
};
