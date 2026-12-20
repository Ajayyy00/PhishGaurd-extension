'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const base=require('../phase5f/engine.cjs'),d=require('../phase5f/design.cjs');
const {play}=require('./simulation.cjs'),{routeFR}=require('./transport.js');
const {route5a}=require('../phase5a/policy.js');
test('frozen public pins',()=>assert(require('./integrity.cjs').check()>20));
test('only the insecure gate can differ, full predicate table',()=>{
 for(const state of ['phishing','legitimate','uncertain','unavailable','pending','retired']){
  for(let m=0;m<64;m++){
   const [newKind,post,insecure,confirmed,spent,activity]=Array.from({length:6},(_,i)=>!!(m&(1<<i)));
   const c={newKind,post,insecure};
   const got=a=>routeFR(a,state,activity,c,confirmed,'disagreement',spent);
   for(let a=0;a<=4;a++)assert.equal(got(a),route5a(a,state,activity,c,confirmed,'disagreement',spent));
   const extra=newKind&&post&&!insecure&&!confirmed&&activity&&['pending','uncertain','unavailable'].includes(state);
   assert.equal(got(5),extra?'pause':got(2));
   if(state==='phishing')assert.equal(got(5),'hard');
  }
 }
});
test('no routing access to outcome metadata',()=>{
 const context=new Proxy({newKind:true,post:true,insecure:false},{get(o,k){assert(Object.hasOwn(o,k));return o[k];}});
 assert.equal(routeFR(5,'pending',true,context,false,'margin',false),'pause');
});
test('unchanged actions and scoring including outages, abandonment and static slots',()=>{
 for(const s of d.sources)for(let r=0;r<16;r++){
  const t=base.tape(s,r,d.configs[(s.id*17+r)%840]);
  if(r%5===0)t.final=d.answer('X');
  for(const a of [-1,0,1,2,3,4])assert.deepEqual(play(t,a),base.play(t,a));
  assert.deepEqual(play(t,5),base.play({...t,insecure:true},2));
 }
});
test('twins, schedules and assignment identity',()=>{
 const v=require('./plan.cjs');
 require('./grid.cjs').verifySources();
 assert.equal(new Set(v.map(x=>x.key)).size,48);
 for(let i=0;i<48;i+=2){
  const a=v[i],b=v[i+1];
  assert.equal(a.pair,b.pair);assert.notEqual(a.scheme,b.scheme);
  const compact=({scheme,key,...rest})=>JSON.stringify(rest).replace(/https?:/g,'web:');
  assert.equal(compact(a),compact(b));
  assert.deepEqual([...a.armOrder].sort(),[-1,1,2,5]);
 }
});
test('unavailable, missing control and prior page exposure never earn prevention',()=>{
 const t=base.fromVisit(require('./plan.cjs')[3]);
 assert(play(t,5).prevention);
 assert(!play({...t,healthy:false},5).prevention);
 assert(!play({...t,final:d.answer('X')},5).prevention);
 const r=play({...t,delay:50,gap:18,submit:60},1);
 assert(r.page&&!r.destination&&!r.prevention&&r.late);
});
test('decision boundaries, stale and duplicate responses',()=>{
 const t=base.fromVisit(require('./plan.cjs')[3]);
 for(const delay of [319,320,321]){
  const r=play({...t,final:d.answer('N'),delay},5);
  assert.equal(r.overrun,delay>320);
  assert.equal(r.caution,delay>320);
 }
 const b={rev:3,field:3,doc:2,state:'pending'};
 for(const change of [{rev:2},{doc:1},{field:2}])assert(!base.accept(b,{...b,...change}));
 assert(!base.accept({...b,state:'legitimate'},b));
});
