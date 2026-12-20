'use strict';
const Action4B=(()=>{
 function classify(type,autocomplete,name=''){
   const tokens=String(autocomplete).toLowerCase().split(/\s+/);
   const hint=String(name).toLowerCase().replace(/[^a-z0-9]/g,'');
   if(tokens.includes('one-time-code') || /^(otp|totp|verificationcode|securitycode|passcode|smscode)$/.test(hint))return 'otp';
   if(tokens.some(t=>/^cc-(number|csc|exp|exp-month|exp-year)$/.test(t)) ||
       /^(ccnumber|cardnumber|cvc|cvv|ccnum)$/.test(hint))return 'card';
   if(type==='password'||tokens.some(t=>['current-password','new-password'].includes(t)))return 'password';
   return null;
 }
 function block(arm,state,kind){
   return state==='phishing' || (arm==='C' && !!kind && ['pending','uncertain','missing'].includes(state));
 }
 return {classify,block};
})();
if(typeof module!=='undefined')module.exports=Action4B;
