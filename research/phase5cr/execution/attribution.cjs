'use strict';

// The complete factory is embedded in the owner. Only block totals leave it.
function attribution(){
  const keep=[0,1,2,3,4,9,10,11,12,13,14,15,16,17,18,19,21,22,23,24];
  const blocks=['text','numeric','intercept','scheme','port','composition','other','regroupResidual'];
  const finite=Number.isFinite;
  const check=ok=>{if(!ok)throw Error('C1 attribution')};
  const group=k=>k===15?'scheme':k===16?'port':[0,10,22,23].includes(k)?'composition':'other';
  function verifyBlocks(margin,b){
    check(finite(margin)&&b&&Object.keys(b).length===blocks.length&&
      blocks.every(k=>Object.hasOwn(b,k)&&finite(b[k])));
    // Independent fail-closed check of persisted totals after the transient terms expire.
    const tolerance=256*Number.EPSILON*Math.max(1,Math.abs(margin),...blocks.map(k=>Math.abs(b[k])));
    const regrouped=b.scheme+b.port+b.composition+b.other;
    check(Math.abs(regrouped-b.numeric)<=tolerance);
    check(margin-(b.text+b.numeric+b.intercept)===b.regroupResidual);
    check(Math.abs(b.regroupResidual)<=tolerance);
    return true;
  }
  function verifyTerms(margin,t,b){
    verifyBlocks(margin,b);
    check(t&&t.text===b.text&&t.intercept===b.intercept&&t.terms.length===keep.length);
    let ordered=0,numeric=0;
    for(const term of t.chars){check(finite(term));ordered+=term}
    check(ordered===t.text);
    const total={scheme:0,port:0,composition:0,other:0};
    for(let i=0;i<keep.length;i++){
      const [k,v]=t.terms[i];
      check(k===keep[i]&&finite(v));
      ordered+=v;
      numeric+=v;
      total[group(k)]+=v;
    }
    check(ordered+t.intercept===margin&&numeric===b.numeric);
    check(Object.keys(total).every(k=>b[k]===total[k]));
    return true;
  }
  function capture(margin,text,terms,intercept,chars){
    const t=Object.freeze({text,chars:Object.freeze(chars),terms:Object.freeze(terms.map(x=>Object.freeze(x))),intercept});
    const b={text,numeric:0,intercept,scheme:0,port:0,composition:0,other:0};
    for(const [k,v] of t.terms){
      b.numeric+=v;
      if(k===15)b.scheme+=v;
      else if(k===16)b.port+=v;
      else if(k===0||k===10||k===22||k===23)b.composition+=v;
      else b.other+=v;
    }
    b.regroupResidual=margin-(text+b.numeric+intercept);
    verifyTerms(margin,t,b);
    return Object.freeze({retained:t,blocks:Object.freeze(b),margin});
  }
  return {capture,verifyTerms,verifyBlocks};
}
module.exports={attribution,...attribution()};
