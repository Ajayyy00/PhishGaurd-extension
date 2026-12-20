'use strict';
// Reuse the actual JS routing functions. A detector tape carries no arm identity.
global.GuardEI=require('../phase4ei/policy.js');
const {route5a,remaining5a}=require('../phase5a/policy.js');
const {seed,timing,context,answer,sources}=require('./design.cjs');
const N=answer('N'),P=answer('P'),D=answer('D'),M=answer('M'),X=answer('X');
function uniform(source,rep,channel){
 let x=(seed+Math.imul(1+source,0x9e3779b1)+Math.imul(rep+1,0x85ebca6b)+Math.imul(channel+1,0xc2b2ae35))>>>0;
 x=Math.imul(x^(x>>>16),0x7feb352d);x=Math.imul(x^(x>>>15),0x846ca68b);
 return ((x^(x>>>16))>>>0)/4294967296;
}
function tape(source,rep,config){
 const {scenario,recall,fpr,coverage,latency}=config;
 const c=context(source,scenario,rep);
 const u=i=>uniform(source.id,rep,i), shared=i=>uniform(100+c.family,rep,i);
 const blocked=scenario==='outage'&&shared(13)<.1;
 const score=i=>scenario==='clustered'?shared(i):u(i);
 const reason=u(2)<.5?D:M;
 function read(index,challenge){
   if(blocked)return X;
   if(score(index)>=coverage)return reason;
   // A latent signed score is only defined on covered evidence.
   return (challenge?recall:fpr)-score(index+1)>0?P:N;
 }
 const final=read(0,c.role==='challenge');
 // A changed workflow starts with a benign shell. Half retain common ranks.
 const tie=scenario==='persistent'||scenario==='clustered'||u(4)<.5;
 const initial=c.dynamic?read(tie?0:5,false):final;
 const delay=scenario==='jitter'?Math.round(latency*(u(7)<.2?.5:u(7)<.8?1:2)):latency;
 return {...c,initial,final,delay};
}
function fromVisit(v){
 const s=sources.find(s=>s.id===v.source);
 return {...context(s),...v,dynamic:true,newKind:v.states[0].kind!==v.states[2].kind,
         insecure:v.states[2].url.startsWith('http:'),post:v.states[2].post};
}
function timeline(t){
 // A three-request dynamic visit. Rev 2 is intentionally obsolete at arrival.
 const dispatch=Math.min(t.focus,timing.second+timing.debounce);
 return {dispatch,installed:dispatch+t.delay-t.focus,middle:timing.first+timing.debounce+timing.staleDelay-t.focus};
}
// Reject stale results by document, revision and field before routing.
function accept(current,reply){
 return current.state==='pending'&&current.doc===reply.doc&&current.field===reply.field&&current.rev===reply.rev;
}
function play(t,arm){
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
 const route=bare?'open':route5a(arm,focusState,true,t,false,initial.why,false);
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
module.exports={tape,play,fromVisit,timeline,uniform,accept};
