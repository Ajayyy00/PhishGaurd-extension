'use strict';
const {cases,timing}=require('../phase5a/cases.cjs');
const assert=require('node:assert/strict'),fs=require('node:fs');
const grid={recall:[.5,.7,.8,.9,.95,.99],fpr:[.001,.005,.01,.02,.05],coverage:[.6,.8,.95,1],latency:[25,50,100,200,320,500,1000]};
const panels=['primary','clustered','persistent','jitter','outage','rushed','deliberate','noAbandon'];
const anchors=[[.7,.05,.6],[.9,.01,.95],[.99,.001,1]];
const draws=256,seed=5050621;
function configs(){
 const list=[];
 for(const scenario of panels)for(const recall of grid.recall)for(const fpr of grid.fpr)for(const coverage of grid.coverage){
   if(scenario!=='primary'&&!anchors.some(([r,f,c])=>r===recall&&f===fpr&&c===coverage))continue;
   for(const latency of grid.latency)list.push({id:list.length,scenario,recall,fpr,coverage,latency});
 }
 return list;
}
const schedules=[[270,18,60],[270,18,60],[450,18,60],[450,65,120],
                 [450,150,120],[450,18,60],[600,65,120],[600,18,60],
                 [600,150,120],[600,65,120],[850,18,60],[850,65,120],
                 [850,150,120],[850,18,60],[1400,18,60],[1400,65,120]];
const sources=cases.filter(s=>s.supported).sort((a,b)=>a.id-b.id);
function context(s,scenario='primary',rep=0){
 const k=(2*s.family+s.side+rep)%16;
 let [focus,gap,submit]=schedules[k];
 const dynamic=k!==0&&k!==15;
 if(scenario==='rushed')[focus,gap,submit]=[270,10,25];
 if(scenario==='deliberate')[focus,gap,submit]=[850,100,180];
 return {source:s.id,family:s.family,side:s.side,role:s.role,k,dynamic,focus,gap,submit,
   insecure:s.url.startsWith('http:'),newKind:dynamic&&s.states[0].kind!==s.states[2].kind,
   post:dynamic,abandon:scenario!=='noAbandon'&&s.abandon};
}
// Rows deliberately condition on named detector events, not typical frequencies.
const scripts=[
 [2,25,'N','P'],[9,50,'N','P'],[21,100,'D','P'],[11,200,'N','P'],
 [54,320,'D','P'],[57,500,'D','P'],[39,1000,'N','P'],
 [13,100,'D','P'],[29,50,'N','P'],[42,100,'N','N'],
 [10,320,'D','N'],[47,200,'N','D'],[61,200,'M','M'],[43,500,'X','X'],
 [50,50,'N','P']
];
const answers={N:['legitimate','classified'],P:['phishing','classified'],D:['uncertain','disagreement'],
 M:['uncertain','margin'],X:['unavailable',null]};
function answer(code){const [state,why]=answers[code];return {state,why};}
function visits(){
 return scripts.map(([source,delay,a,b],i)=>{
  const s=cases[source];assert(s.id===source&&s.supported);
  const states=s.states.map(x=>({...x,url:x.url.replace('.example.org/','.test/')}));
  return {key:'V'+String(i+1).padStart(2,'0'),source,states,armOrder:[-1,...[0,1,2,3,4].map(n=>(n+i)%5)],
   role:s.role,abandon:s.abandon,focus:270,gap:i===0?65:18,submit:60,delay,initial:answer(a),final:answer(b),
   scenario:b==='X'?'outage':'primary',recall:.9,fpr:.01,coverage:.95};
 });
}
function design(){
 const items=sources.map(s=>context(s));
 const plan=configs();
 assert.equal(plan.filter(r=>r.scenario==='primary').length,840);
 assert.equal(new Set(items.map(x=>x.family)).size,16);assert.equal(items.length,64);
 assert.equal(timing.wait,320);assert.equal(timing.second+timing.debounce,300);
 return {grid,panels,anchors,draws,seed,schedules,items,configs:plan};
}
if(require.main===module){
 for(const [file,data] of [['design.json',design()],['browser-plan.json',visits()]]){
   const bytes=JSON.stringify(data,null,2)+'\n';
   if(!fs.existsSync(file))fs.writeFileSync(file,bytes,{flag:'wx'});
   assert.equal(fs.readFileSync(file,'utf8'),bytes);
 }
 console.log('Design verified',configs().length,'settings and',visits().length,'browser blocks');
}
module.exports={...design(),context,sources,visits,answer,timing};
