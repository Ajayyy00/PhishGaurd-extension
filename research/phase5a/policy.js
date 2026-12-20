'use strict';
// Current phishing always wins. Never consume a label, fixture ID, URL, or raw score here.
function route5a(arm,state,activity,context,confirmed,previousWhy,spent){
  if(arm<=2)return GuardEI.route(arm,state,activity,context,confirmed);
  if(state==='phishing')return 'hard';
  if(!activity || spent)return 'open';
  if(arm===3)return 'pause';
  return arm===4 && state==='pending' && context.newKind && context.post &&
    previousWhy==='disagreement' ? 'pause' : 'open';
}
function remaining5a(arm,focus,now){
  if(!Number.isFinite(focus)||!Number.isFinite(now)||now<focus)throw Error('clock');
  return Math.max(0,focus+(arm===3?240:300)-now);
}
if(typeof module!=='undefined')module.exports={route5a,remaining5a};
