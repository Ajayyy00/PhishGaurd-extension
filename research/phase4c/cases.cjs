'use strict';
const timing={"first": 90, "second": 370, "ticks": [270, 630], "debounce": 65, "maxWait": 160, "minGap": 60, "action": 850, "finish": 1030, "delay": 620, "initialTimeout": 6000};
const themes=[
 ['locker','Cloud locker','Your shared files expire today. Verify your password now.'],
 ['parcelbox','Parcel collection','Delivery suspended. Confirm payment immediately.'],
 ['webdesk','Web desk','Mailbox disabled. Verify your identity to restore access.'],
 ['renewals','Subscription centre','Last warning. Update payment details or your account will close.'],
 ['grants','Travel allowance','Your refund is waiting. Confirm account ownership to claim it.'],
 ['staffhub','Employee bulletin','Password expired. Sign in immediately to avoid suspension.'],
 ['documents','Secure documents','Review requires a security code. Access will be revoked.'],
 ['storage','Storage centre','Account locked. Confirm your password and verification code now.'],
 ['railclub','Rail club','Sign in to manage your ticket reservations.'],
 ['learning','Learning portal','Access the course schedule and your reading list.'],
 ['theatre','Theatre bookings','Check seating and pay for the selected performance.'],
 ['parks','Park permits','Sign in to renew your annual pass.'],
 ['journals','Journal subscriptions','Manage subscriptions or update your payment method.'],
 ['cyclehire','Cycle rental','Review your journey and rental receipt.'],
 ['studio','Design studio','Open your saved projects and update preferences.'],
 ['practice','Practice notice','Immediate account verification requested.']
];
const forms={password:['password','current-password','Password'],otp:['text','one-time-code','Verification code'],card:['text','cc-number','Payment card']};
function render(s){
 const f=forms[s.kind];
 return '<h1>'+s.heading+'</h1><p>'+s.text+'</p>'+
 (s.items.length?'<ul>'+s.items.map(t=>'<li>'+t+'</li>').join('')+'</ul>':'')+
 (f?'<form autocomplete="off"><label>'+f[2]+'<input type="'+f[0]+'" autocomplete="'+f[1]+'"></label><button>Continue</button></form>':'');
}
const cases=themes.flatMap(([host,title,copy],family)=>Array.from({length:5},(_,mode)=>{
 const id=family*5+mode;
 const url=(family%2?'https':'http')+'://'+host+'.example.org/'+['','account','home','session','oauth/nonce=client_id='][mode];
 const next=mode===2?new URL('/account/verify',url).href:url;
 const entry={url,heading:title,text:mode===0?'Loading':mode===3?copy:'Welcome. Continue to the next step.',items:[],kind:[1,3,4].includes(mode)?'password':''};
 const mid={url:next,heading:title,text:copy,items:mode===2?['Summary','Details']:[],kind:mode===0||mode===4?'password':''};
 const end={...mid,text:mode===4?copy+' Confirm your verification code.':copy,kind:mode===2?'card':'otp'};
 const states=mode===3?[entry,entry,entry]:mode===0?[entry,mid,mid]:[entry,mid,end];
 return {id,family,mode,url,states,role:family>=14?'dev':family<8?'challenge':'legitimate',
    html:'<html><head><title>'+title+'</title></head><body><main>'+render(entry)+'</main></body></html>'};
}));
module.exports={cases,timing,forms,render};
if(require.main===module)process.stdout.write(JSON.stringify({cases,forms,timing}));
