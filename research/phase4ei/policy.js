'use strict';
// One predeclared intervention. No score access or fixture-role inputs.
const GuardEI=(()=>{
 function route(arm,state,activity,context,confirmed){
   if(state==='phishing')return 'hard';
   if(state==='legitimate'||arm!==2||!activity||confirmed)return 'open';
   if(!['uncertain','pending','unavailable'].includes(state))return 'open';
   return context.newKind&&context.post&&context.insecure?'pause':'open';
 }
 const same=(a,b)=>!!a&&!!b&&a.rev===b.rev&&a.field===b.field&&a.key===b.key;
 return {route,same};
})();
if(typeof module!=='undefined')module.exports=GuardEI;
