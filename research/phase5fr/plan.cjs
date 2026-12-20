'use strict';
const {answer,sources}=require('../phase5f/design.cjs');
const {twin}=require('./grid.cjs'),fs=require('node:fs'),assert=require('node:assert/strict');
// source, final delay, initial, final, focus, first gap. No labels enter routing.
const scripts=[
 [2,25,'N','P',450,65],[9,50,'N','P'],[21,100,'D','P'],[11,150,'N','P'],
 [54,320,'D','P'],[57,500,'D','P'],[39,1000,'N','P'],[13,175,'D','P'],
 [29,50,'N','P'],[45,200,'M','M'],[51,125,'N','N'],[62,320,'N','X'],
 [42,100,'N','N'],[10,320,'D','N'],[47,200,'N','D'],[61,200,'M','M'],
 [43,500,'X','X'],[50,50,'N','P'],[34,125,'N','N'],[24,175,'N','N'],
 [40,100,'D','D',450,35],[41,150,'N','N',600,65],[35,1000,'N','N'],
 [46,500,'M','P']
];
const visits=[];
for(const [i,[source,delay,a,b,focus=270,gap=18]] of scripts.entries()){
 const s=sources.find(s=>s.id===source);
 assert(s&&s.role===(i<12?'challenge':'legitimate'));
 for(const scheme of i%2?['https','http']:['http','https']){
   const pair='T'+String(i+1).padStart(2,'0');
   const armOrder=[-1,...[0,1,2].map(k=>[1,2,5][(k+i)%3])];
   visits.push({pair,key:pair+'-'+scheme,scheme,source,role:s.role,states:twin(s,scheme),armOrder,
    abandon:s.abandon,focus,gap,submit:60,delay,initial:answer(a),final:answer(b)});
 }
}
if(require.main===module){
 const data=JSON.stringify(visits,null,2)+'\n';
 if(!fs.existsSync('browser-plan.json'))fs.writeFileSync('browser-plan.json',data,{flag:'wx'});
 assert.equal(data,fs.readFileSync('browser-plan.json','utf8'));
 console.log('predeclared pairs',visits.length/2);
}
module.exports=visits;
