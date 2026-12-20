'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs'),crypto=require('node:crypto'),path=require('node:path');
const d=require('./design.cjs'),{play,fromVisit,tape}=require('./engine.cjs');
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
function predictions(){
 return d.visits().map(v=>{
  const config=d.configs.find(c=>['recall','fpr','coverage','scenario'].every(k=>v[k]===c[k])&&c.latency===v.delay);
  const source=d.sources.find(x=>x.id===v.source);
  assert(config&&source);
  let rep=10000,p;
  // Ascending disjoint draw IDs. Condition only on registered response types.
  for(;rep<100000;rep++){
   p=tape(source,rep,config);
   if(p.dynamic&&JSON.stringify(p.initial)===JSON.stringify(v.initial)&&JSON.stringify(p.final)===JSON.stringify(v.final))break;
  }
  assert(rep<100000,'no response for '+v.key);
  const plans=Object.fromEntries(v.armOrder.map(a=>[a,play(fromVisit(v),a)]));
  return {key:v.key,id:config.id,rep,plans};
 });
}
module.exports={predictions};
