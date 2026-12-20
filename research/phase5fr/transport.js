'use strict';
// Only the eligibility predicate changes. The observer retains P2 state and timers.
function routeFR(requested,state,activity,{newKind,post,insecure},confirmed,previousWhy,spent){
  const neutral=requested===5;
  const route=typeof module==='undefined'?route5a:require('../phase5a/policy.js').route5a;
  return route(neutral?2:requested,state,activity,
    {newKind,post,insecure:neutral||insecure},confirmed,previousWhy,spent);
}
if(typeof module!=='undefined')module.exports={routeFR};
