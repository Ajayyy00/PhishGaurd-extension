// Offline reference only. Never packaged with the installed observer.
import {ensure} from '../research/phase4e/features.mjs';
async function loadVerified(name) {
  throw Error('Model access closed');
}
export async function openHybrid() {
 const ort=await loadVerified('onnxruntime-web/wasm');
 ort.env.wasm.numThreads=1;
 ort.env.wasm.proxy=false;
 const sessions={};
 const r=JSON.parse(new TextDecoder().decode(await loadVerified('rules.json')));
 r.ranks=new Map(r.tokens.merges.map((v,i)=>[v,i]));
 r.idf=new Float32Array(await loadVerified('idf.bin'));r.coef=new Float64Array(await loadVerified('coef.bin'));
 ensure(r.idf.length===262144&&r.coef.length===262164&&r.page.length===240&&r.tree.length===60);

 for(const k of ['v6','v4']){
   sessions[k]=await ort.InferenceSession.create(new Uint8Array(await loadVerified(k+'.onnx')),{executionProviders:['wasm']});
 }
 async function encode(k,ids) {
   if(k==='gte')throw Error('Authenticated GTE route unavailable');
   ensure(sessions[k] && ids.length>1 && ids.length<=(k==='v4'?64:512),'URL encoder');
   const input=new ort.Tensor('int64',BigInt64Array.from(ids,BigInt),[1,ids.length]);
   try {
     const {out}=await sessions[k].run({ids:input});
     try {
       ensure(out.data.length===1 && Number.isFinite(out.data[0]),'URL output');
       return out.data[0];
     } finally {out.dispose()}
   } finally {input.dispose()}
 }
 return {rules:r,encode};
}
