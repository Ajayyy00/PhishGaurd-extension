'use strict';
// Phase 5F scoring reproduced verbatim below, with the arm alias and context projection only.
const {timeline,accept}=require('../phase5f/engine.cjs');
const {timing}=require('../phase5f/design.cjs');
const {remaining5a}=require('../phase5a/policy.js');
const {routeFR}=require('./transport.js');
function play(t,requested){
 const arm=requested===5?2:requested;
 const bare=arm===-1, temporal=arm>0;
 const {initial,final,dynamic,gap,submit,abandon}=t;
 const active=temporal||!dynamic;
 const state=bare?'bare':!active?'retired':final.state;
 const clock=timeline(t);
 const retryOutage=!dynamic&&temporal&&initial.state==='unavailable';
 const ready=bare||!active?Infinity:dynamic?clock.installed:retryOutage?t.delay:-Infinity;
 const hard=state==='phishing'?ready:Infinity;
 const pending=active&&ready>0;
 const focusState=pending?'pending':state;
 const route=bare?'open':routeFR(requested,focusState,true,{newKind:t.newKind,post:t.post,insecure:t.insecure},false,initial.why,false);
 const pause=route==='pause';
 let transition=-1,caution=false,confirm=false,abandoned=false;
 if(pause){
   const limit=arm===2?timing.wait:remaining5a(arm,0,0);
   const release=state==='phishing'||(arm===2&&state==='legitimate')||arm===4;
   transition=Math.min(limit,release?Math.max(0,ready):Infinity);
   caution=arm===2&&transition===limit&&(!release||ready>limit);
 }
 const follow=timing.wait+timing.grace;
 const cancel=hard<=gap||pause&&(transition>gap||caution);
 let pageAt=cancel?null:gap;
 let attempts=1;
 if(cancel&&pause&&hard>follow){
   const visible=caution&&!(state==='legitimate'&&ready<=follow);
   if(visible&&abandon)abandoned=true;
   else {
     confirm=visible;
     attempts=2;
     if(hard>follow+gap)pageAt=follow+gap;
   }
 }
 const page=pageAt!==null;
 const dest=page&&hard>pageAt+submit;
 const shield=hard<Infinity;
 const healthy=t.healthy===true||!Object.hasOwn(t,'healthy');
 const obsolete=temporal&&dynamic;
 const staleAction=obsolete&&accept({doc:1,field:3,rev:3,state:ready<=clock.middle?state:'pending'},
                                    {doc:1,field:2,rev:2});
 const backed=healthy&&!bare&&t.role==='challenge'&&cancel&&!page&&!dest&&shield&&!abandoned;
 const terminalWait=Math.max(transition,Number.isFinite(hard)?hard:-1);
 const responseLag=Number.isFinite(ready)&&ready>=0?ready:-1;
 const maxMs=Math.max(terminalWait,responseLag);
 return {page,destination:dest,pageAt,destAt:dest?pageAt+submit:null,attempts,
   prevention:backed,first:backed&&hard<=gap,cancel,cleanCancel:cancel&&!page&&!dest,
   late:shield&&page&&hard>pageAt,shield,interruption:!bare&&(initial.state==='phishing'||shield||pause),
   pause,caution,abandoned,confirm,completion:healthy&&dest,recovered:healthy&&cancel&&dest,
   retry:attempts===2,added:dest?pageAt-gap:null,uncertain:state==='uncertain',unavailable:state==='unavailable',
   explicit:state==='phishing'||state==='legitimate',positive:shield,retired:state==='retired',
   staleRejected:obsolete&&!staleAction,staleAction,terminalWait,responseLag,maxMs,overrun:maxMs>320,
   healthy,state,transition};
}
module.exports={play};
