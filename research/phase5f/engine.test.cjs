'use strict';
const assert=require('node:assert/strict'),test=require('node:test');
const d=require('./design.cjs'),{tape,play,accept,fromVisit}=require('./engine.cjs');
const t=fromVisit(d.visits()[1]);
test('exact grid, balanced timing slots and both intents',()=>{
 assert.equal(new Set(d.configs.filter(x=>x.scenario==='primary').map(x=>[x.recall,x.fpr,x.coverage,x.latency].join())).size,840);
 assert.equal(d.configs.length,987);
 for(const s of d.sources)assert.equal(new Set(Array.from({length:16},(_,k)=>d.context(s,'primary',k).k)).size,16);
 for(const role of ['challenge','legitimate'])assert.equal(d.sources.filter(x=>x.role===role).length,32);
});
test('preset browser predictions bind to real draws',()=>{
 assert.equal(require('node:crypto').createHash('sha256').update(JSON.stringify(require('./preflight.cjs').predictions())).digest('hex'),'798b5eccf8c9b4b648f65b08c92c98a387e1cec74b16322d5cb7a427085a6e73');
});
test('matched bare and unbound exposure',()=>{
 assert(play(t,-1).completion);
 assert(!play({...t,healthy:false},2).prevention);
 assert(!play({...t,healthy:null},2).prevention);
});
test('shield after first exposure can only suppress destination',()=>{
 const r=play(t,1);
 assert(r.page&&r.late&&!r.destination&&!r.prevention);
 assert(play({...t,delay:79},1).destination);
 assert(!play({...t,delay:78},1).destination);
});
test('first input and deadline are inclusive',()=>{
 assert(play({...t,delay:18},1).first);
 assert(!play({...t,delay:19},1).first);
 for(const delay of [319,320,321])assert.equal(play({...t,delay},2).overrun,delay>320);
});
test('one attempt after legitimate release costs time',()=>{
 const r=play({...t,final:d.answer('N')},2);
 assert(r.interruption&&r.recovered&&r.retry&&r.completion&&r.added===390&&!r.confirm);
});
test('outage is not a detector shield',()=>{
 const r=play({...t,final:d.answer('X'),abandon:true},2);
 assert(r.unavailable&&r.abandoned&&!r.prevention&&!r.destination&&!r.page);
 const q=play({...t,final:d.answer('D')},2);
 assert(q.confirm&&q.attempts===2&&q.page&&q.uncertain&&!q.unavailable);
});
test('phishing overrides continuation and deadline release',()=>{
 const r=play({...t,delay:404},2);
 assert(r.confirm&&r.attempts===2&&r.prevention&&!r.page);
 assert(!play({...t,delay:410},2).prevention);
});
test('HTTPS, unchanged kind and prior disagreement',()=>{
 assert(!play({...t,insecure:false},2).pause);
 assert(!play({...t,newKind:false},2).pause);
 assert(!play(t,4).pause);
 assert(play({...t,insecure:false,initial:d.answer('D')},4).pause);
 assert(!play({...t,initial:d.answer('M')},4).pause);
 assert.equal(play({...t,final:d.answer('N')},3).transition,240);
});
test('navigation-only retires old verdict, unchanged evidence is shared',()=>{
 const r=play({...t,initial:d.answer('P')},0);
 assert(r.retired&&r.interruption&&r.page&&!r.prevention);
 for(let rep=0;rep<60;rep++){
   const x=tape(d.sources[0],rep,d.configs[1]);
   if(!x.dynamic)assert.strictEqual(x.initial,x.final);
   assert.deepEqual(x,tape(d.sources[0],rep,d.configs[1]));
 }
});
test('stale and duplicate results rejected',()=>{
 const b={state:'pending',rev:2,field:1,doc:'a'};
 assert(accept(b,b));
 for(const changed of [{doc:'b'},{rev:1},{field:2}])assert(!accept(b,{...b,...changed}));
 assert(!accept({...b,state:'uncertain'},b));
 assert(play(t,2).staleRejected);
});
test('joint feasibility witness without using evaluation draws',()=>{
 for(const role of ['challenge','legitimate']){
   let n=0,success=0,extra=0,gain=0;
   for(const s of d.sources.filter(s=>s.role===role))for(let i=0;i<16;i++){
     const c=d.context(s,'primary',i);
     const final=d.answer(role==='challenge'?'P':'N');
     const z={...c,initial:c.dynamic?d.answer('N'):final,final,delay:25};
     const r=play(z,2),base=play(z,1); n++;
     assert(!r.overrun&&!r.staleAction);
     extra+=r.interruption-base.interruption;
     success+=role==='challenge'?r.prevention:r.completion;
     gain+=r.prevention-base.prevention;
   }
   assert(success/n>=(role==='challenge'?.90:.98));
   if(role==='challenge')assert.equal(gain,15);
   else assert.equal(extra,15);
 }
});
