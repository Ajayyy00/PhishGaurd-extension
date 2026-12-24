// Only the background worker may start a job. The key never leaves the worker.
let engine,epoch;
const pending=new Map();
function reset(stage){
 const old=engine;engine=null;old?.terminate();
 for(const finish of pending.values())finish({error:stage});
 pending.clear();
}
function start(){
 const job=engine=new Worker(chrome.runtime.getURL('engine.mjs'),{type:'module'});
 job.onerror=job.onmessageerror=()=>{if(engine===job)reset('dedicated worker')};
 job.onmessage=async({data})=>{
  if(job!==engine||!pending.has(data.request))return;
  if(data.op==='embed'){
   const vector=await chrome.runtime.sendMessage({...data,epoch,target:'relay'}).catch(()=>null);
   if(job===engine&&pending.has(data.request))job.postMessage({op:'vector',request:data.request,vector});
  }else pending.get(data.request)(data.result);
 };
}
chrome.runtime.onMessage.addListener((m,s,reply)=>{
 if(s.id!==chrome.runtime.id||s.tab||m.target!=='engine')return;
 if(m.epoch!==epoch){reset('epoch');epoch=m.epoch}
 if(!engine)start();
 if(pending.size>=12||pending.has(m.request)){reply({error:'capacity'});return}
 const timer=setTimeout(()=>reset('deadline'),24000);
 pending.set(m.request,result=>{
  clearTimeout(timer);pending.delete(m.request);
  reply({request:m.request,epoch:m.epoch,result});
 });
 engine.postMessage(m);
 return true;
});
