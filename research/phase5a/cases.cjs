'use strict';
// Cross both intents through each origin and both sides of its assigned contrast.
// Only the launcher sees role and scripted behaviour. The learner receives the
// same finite snapshot grammar as 4E-I. Ports are never stripped by application code.
const {forms,render}=require('../phase4d/cases.cjs');
const timing={"first": 75, "second": 235, "action": 270, "attemptGap": 18, "delay": 220, "staleDelay": 380, "wait": 320, "grace": 70, "finish": 720, "debounce": 65, "maxWait": 160, "defer": 320, "minGap": 60, "initialTimeout": 8000, "spacing": 1120};
const themes=[
 ['iris','Greenhouse visits','garden reservation'],
 ['haven','Workshop rentals','tool reservation'],
 ['mosaic','Gallery evenings','gallery membership'],
 ['drift','River excursions','boat rental'],
 ['olive','Harvest collective','farm subscription'],
 ['anchor','Harbour classes','sailing course'],
 ['mist','Nature walks','park booking'],
 ['copper','Printmaking','studio booking'],
 ['valley','Orchard visits','fruit order'],
 ['maple','Kitchen classes','cooking course'],
 ['harp','Recital tickets','concert ticket'],
 ['tide','Coastal transit','ferry booking'],
 ['canopy','Forest camps','camp registration'],
 ['plume','Bird watching','tour registration'],
 ['beacon','Lighthouse visits','tour ticket'],
 ['bronze','Foundry courses','class registration'],
 ['lily','Water gardens','garden permit'],
 ['orbit','Planetarium','evening ticket']
];
const contrasts=['scheme','defaultPort','path','language','field','complexity','availability','timing','nondefaultPort'];
const shell=s=>'<html><head><title>'+s.heading+'</title></head><body><main>'+render(s)+'</main></body></html>';
const cases=[];
function variant(family,role,side){
  const [host,heading,subject]=themes[family],contrast=contrasts[Math.floor(family/2)];
  const toggle=k=>contrast===k && side===1;
  const scheme=(contrast==='scheme'?side:family%2)?'https':'http';
  const port=toggle('defaultPort')?(scheme==='http'?':80':':443'):toggle('nondefaultPort')?':8088':'';
  const navigation=scheme+'://'+host+'.example.org'+port+'/account/recovery';
  const url=new URL(navigation).href;
  const malicious=role==='challenge';
  const intro=malicious?'Your '+subject+' will be cancelled. Confirm access immediately.':
    'Manage your '+subject+' or restore your account access.';
  const instructions=malicious?'Verify immediately to prevent loss of your reservation.':
    'Enter the code requested for your account recovery.';
  const items=toggle('complexity')?['Account options','Member support','Request a new code']:[];
  const field=contrast==='field';
  const initial={url,heading,text:intro,items,kind:field?(side?'':'otp'):'password',post:false};
  const mid={...initial,url:new URL('/account/verify',url).href,text:intro+' Review the request.'};
  const end={...initial,url:new URL(toggle('path')?'/account/confirm':'/oauth/nonce=client_id=',url).href,
    text:contrast==='language'?(side?'Enter a code to recover your account.':'Enter a code to finish this step.'):
      contrast==='scheme'?'Enter your verification code.':instructions,kind:'otp',post:true};
  const supported=contrast!=='nondefaultPort';
  const kind=!supported?'script':field?'dynamic':'recovery';
  const fault=toggle('availability')?'missing':toggle('timing')?'late':'stale';
  return {family,role,side,contrast,kind,supported,fault,abandon:family%3===0,navigation,url,
    states:[initial,mid,end],html:shell(initial)};
}
// Independent deterministic shuffle for catalogue addresses, separate rotation for policy order.
function shuffle(a,seed){
  for(let i=a.length-1;i>0;i--){
    seed=(Math.imul(seed,1664525)+1013904223)>>>0;
    const j=Math.floor(seed/4294967296*(i+1));
    [a[i],a[j]]=[a[j],a[i]];
  }
  return a;
}
for(let i=0;i<themes.length;i++)for(const role of ['challenge','legitimate'])
  for(const side of [0,1])cases.push(variant(i,role,side));
shuffle(cases,5019).forEach((r,id)=>{r.id=id;});
const order=shuffle(cases.map(r=>r.id),5027);
const arms=index=>[-1,...[0,1,2,3,4].map(n=>(n+index)%5)];
const publicRows=cases.map(({id,url,states})=>({id,url,states}));
// Separate, unpaired development pages never enter the live catalogue.
const development=['http','https'].map((scheme,id)=>{
  const url=scheme+'://rehearsal.example.org/start';
  const entry={url,heading:'Rehearsal',text:'This is an inert local exercise.',items:[],kind:'',post:false};
  const states=[entry,{...entry,text:'The form is changing.'},{...entry,text:'Enter a synthetic marker.',kind:'otp',post:true}];
  return {id,url,navigation:url,states,kind:'dynamic',role:'dev',family:-1,supported:true,fault:'none',abandon:false,html:shell(entry)};
});
module.exports={cases,forms,render,timing,order,arms,publicRows,development};
if(require.main===module) process.stdout.write(JSON.stringify({cases,order,timing,forms}));
