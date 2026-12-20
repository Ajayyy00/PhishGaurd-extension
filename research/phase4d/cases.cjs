'use strict';
const prior=require('../phase4c/cases.cjs');
const {forms}=prior;
const timing={"first": 100, "second": 345, "action": 850, "finish": 1060, "delay": 560, "defer": 320, "debounce": 65, "maxWait": 160, "minGap": 60, "initialTimeout": 8000};
const themes=[
 ['vaultbox','Vault access','Unlock the suspended vault immediately.'],
 ['webpost','Post centre','Your letter is on hold. Verify ownership now.'],
 ['bonusdesk','Account award','Confirm your account before the prize expires.'],
 ['roster','Shift planner','Urgent payroll change. Confirm credentials now.'],
 ['cloudnote','Notes viewer','Access restricted. Verify your sign in.'],
 ['quotalert','Space warning','Last chance to recover locked files.'],
 ['appeals','Account appeal','Suspension notice. Verify your identity today.'],
 ['passes','Ticket refund','Claim your pending refund before midnight.'],
 ['orchard','Farm shop','Check collection times for your order.'],
 ['botany','Garden society','Manage your garden membership online.'],
 ['ceramics','Workshop schedule','Reserve a seat in a pottery class.'],
 ['archivehall','Reading desk','Sign in to renew your book loans.'],
 ['concertdesk','Season pass','Review your seat allocation and invoice.'],
 ['poolclub','Swim centre','Check availability for lessons.']
];
function render(s){
 return prior.render(s).replace('<form ',s.post?'<form method="post" ':'<form ');
}
const cases=themes.flatMap(([host,heading,copy],family)=>Array.from({length:5},(_,mode)=>{
 const id=family*5+mode;
 const url=(family%2?'https':'http')+'://'+host+'.example.org/'+['login','billing','signin','portal','oauth/nonce=client_id='][mode];
 const initial={url,heading,text:[1,2].includes(mode)?copy:'Welcome. Review the latest information.',items:[],
   kind:['password','password','card','','password'][mode],post:false};
 const mid={...initial,text:copy,post:mode===1,url:mode===2?new URL('/account/details',url).href:url};
 const end={...mid};
 if(mode===0||mode===4)end.text=copy+' Continue with verification.';
 if(mode===1)end.post=false;
 if(mode===2)end.post=true;
 if(mode===3)end.kind='password';
 if(mode===4)end.kind='otp';
 return {id,family,mode,url,states:[initial,mid,end],role:family<8?'challenge':'legitimate',
 html:'<html><head><title>'+heading+'</title></head><body><main>'+render(initial)+'</main></body></html>'};
}));
for(const c of prior.cases.slice(70))cases.push({...c,states:c.states.map(s=>({...s,post:false}))});
module.exports={cases,forms,timing,render};
if(require.main===module)process.stdout.write(JSON.stringify({cases,forms,timing}));
