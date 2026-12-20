'use strict';
const prior=require('../phase4d/cases.cjs');
const {forms}=prior;
const timing={"first": 100, "second": 345, "action": 950, "finish": 1220, "delay": 560, "defer": 320, "debounce": 65, "maxWait": 160, "minGap": 60, "initialTimeout": 8000};
const themes=[
 ['ledgerdesk','Ledger release','Urgent payment freeze. Verify your identity today.'],
 ['returnpost','Returned delivery','Your delivery is blocked. Confirm payment immediately.'],
 ['filekey','File unlock','Sign in now to recover your locked files.'],
 ['enrolment','Course warning','Your access has expired. Confirm your student login.'],
 ['travelbonus','Travel credit','Claim your travel credit before it expires.'],
 ['payrun','Pay transfer','Security alert. Confirm your bank details now.'],
 ['photozone','Private album','Urgent access request. Verify your password.'],
 ['recheck','Profile review','Your profile is suspended. Authenticate to restore it.'],
 ['gallerypass','Gallery tickets','Book a time for the next exhibition.'],
 ['fieldclub','Walking club','Update your availability for the next hike.'],
 ['kitchenlab','Kitchen lessons','Sign in to review your saved recipes.'],
 ['newsroom','Journal access','Review your subscriber account and billing date.'],
 ['librarybus','Book delivery','Check the schedule for the mobile library.'],
 ['waterteam','Sports centre','Review and pay the invoice for your swimming class.']
];
function render(s){
 return prior.render(s);
}
const cases=themes.flatMap(([host,heading,copy],family)=>Array.from({length:5},(_,mode)=>{
 const id=family*5+mode;
 const url=(family%2?'https':'http')+'://'+host+'.example.org/'+['login','billing','signin','portal','oauth/nonce=client_id='][mode];
 const initial={url,heading,text:[1,2].includes(mode)?copy:'Welcome. Check the details below.',items:[],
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
for(const c of prior.cases.slice(70))cases.push(c);
const base=cases[70].states[0];
const probes=[
 ...cases.slice(70,75).flatMap(c=>c.states),
 {...base,items:['One','Two'],post:true,kind:'otp'},
 {...base,url:new URL('https://bücher.example.org/café/%6cogin').href,heading:'Café',text:'Résumé 登录'},
 {...base,url:'https://library.example.org/'+('x7-%41/'.repeat(240)),text:'reading '.repeat(670)+'end'},
 {...base,url:'http://example.org/',heading:'',text:'',kind:''},
 {...base,text:null}, {...base,url:'invalid'}, {...base,kind:'unknown'}, null
];
module.exports={cases,forms,timing,render,probes};
if(require.main===module)process.stdout.write(JSON.stringify({cases,forms,timing,probes}));
