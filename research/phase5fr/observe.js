'use strict';
(()=>{
 let allowed;
 if(!catalog4d.some(x=>x.url===location.href))return;
 const port=chrome.runtime.connect({name:'time4d'}),now=()=>performance.now();
 let neutral=false;
 let alive=true,arm=-1,state='pending',rev=0,last='',sent='',calls=0,lastAt=-Infinity;
 let inflight=0,deferred=null,prior=null,route=null;
 let serial=0,fieldId=0,dirty=0,timer,mo,scans=0,batches=0,armed=false;
 const fields=new WeakMap(),timers=[];
 const later=(fn,ms)=>timers.push(setTimeout(()=>{if(alive)fn();},ms));
 const post=m=>{if(alive)try{port.postMessage(m);}catch{stop();}};
 const trace=(event,info={})=>post({event,t:now(),rev,...info});
 function stop(){
   if(!alive)return;
   retire('disconnect');
   alive=false;clearTimeout(deferred);mo?.disconnect();clearTimeout(timer);timers.forEach(clearTimeout);
   try{port.disconnect();}catch{}
 }
 port.onDisconnect.addListener(stop);
 addEventListener('pagehide',stop,{once:true});
 const kind=e=>e instanceof HTMLInputElement&&e.isConnected?Action4B.classify(e.type,e.autocomplete,e.name||e.id):null;
 function identify(el){
   if(!el)return 0;
   if(!fields.has(el))fields.set(el,++serial);
   return fields.get(el);
 }
 function read(){
   const main=document.querySelector('main');
   if(!main||main.childElementCount>5||main.isContentEditable)return null;
   const get=el=>{
     if(!el||el.childNodes.length!==1||el.firstChild.nodeType!==3||el.firstChild.length>200||
       !el.getClientRects().length||getComputedStyle(el).visibility!=='visible'||el.isContentEditable)return null;
     return el.firstChild.data;
   };
   const ul=main.querySelector(':scope > ul');
   if(ul&&ul.childElementCount>3)return null;
   const form=main.querySelector(':scope > form'),input=form?.querySelector('input');
   if(form&&(!kind(input)||!input.getClientRects().length))return null;
   const s={url:location.href,heading:get(main.querySelector(':scope > h1')),text:get(main.querySelector(':scope > p')),
      items:ul?Array.from(ul.children,get):[],kind:kind(input)||'',post:form?.method==='post'};
   const key=JSON.stringify(s);
   if(!allowed.states.some(x=>JSON.stringify(x)===key))return null;
   return {s,key,id:identify(input)};
 }
 let notice=null,confirmed=null,firstKind=null,risk=false,failedRetry=false;
 let lastWhy=null,previousWhy=null,spent=null,firstAction=null;
 const binding=()=>({rev,field:fieldId,key:last});
 function current(b){
   const item=read();
   return alive&&item&&item.id===fieldId&&item.key===last&&GuardEI.same(binding(),b);
 }
 function retire(reason){
   if(!notice)return;
   const n=notice;notice=null;clearTimeout(n.timer);n.host.remove();
   trace('retire',{field:n.field,phase:n.phase,reason,ms:now()-n.start});
 }
 function endWait(n){
   if(n!==notice||n.phase!=='pause')return;
   if(!current(n))return retire('expired');
   const left=remaining5a(arm,n.focus,now());
   if(left>0){clearTimeout(n.timer);n.timer=setTimeout(()=>endWait(n),Math.ceil(left));return;}
   spent=binding();
   retire(arm===3?'fixed':'deadline');
 }
 function caution(n){
   if(n!==notice||n.phase!=='pause')return;
   if(!current(n))return retire('expired');
   n.phase='caution';n.host.dataset.phase=n.phase;
   n.title.textContent='This step is unverified';
   n.copy.textContent=location.protocol==='https:'?'The form changed. Check the address before continuing.':'The form changed on an unencrypted page. Check the address before continuing.';
   n.button.hidden=false;n.button.focus({preventScroll:true});
   trace('caution',{field:n.field,state,wait:now()-n.start});
 }
 function show(phase,source,detected){
   const b=binding();
   if(notice&&GuardEI.same(notice,b)&&notice.phase===phase)return;
   if(phase==='pause'&&notice?.phase==='caution')return;
   retire(phase);
   const host=document.createElement('aside');
   host.id='pg-ei';host.dataset.phase=phase;
   host.style.cssText='position:fixed;z-index:2147483647;inset:0;background:#102638c9;display:grid;place-items:center';
   const root=host.attachShadow({mode:'closed'});
   const box=document.createElement('section'),title=document.createElement('b'),copy=document.createElement('p');
   box.setAttribute('role','alert');
   box.style.cssText='border-radius:12px;padding:32px;background:white;color:#182c44;font:18px/1.5 system-ui;width:425px;border-top:6px solid '+(phase==='hard'?'#bb3034':'#c48116');
   title.style.fontSize='24px';
   title.textContent=phase==='hard'?'Suspected phishing':arm===3?'Brief entry pause':'Checking a changed form';
   copy.textContent=phase==='hard'?'PhishGuard stopped this interaction. Leave the page before entering sensitive information.':'Please wait. No entry will be saved or replayed.';
   const button=document.createElement('button');
   button.textContent='Continue once on this field';button.hidden=true;
   button.style.cssText='cursor:pointer;padding:12px;width:100%;font:600 17px system-ui;color:white;background:#174c70;border:0;border-radius:6px';
   const tag=document.createElement('small');tag.textContent='PhishGuard  /  local research fixture';
   box.append(tag,document.createElement('br'),title,copy,button);root.append(box);
   const n=notice={...b,phase,host,button,title,copy,start:now(),focus:firstAction??detected};
   button.addEventListener('click',e=>{
     if(!e.isTrusted||notice!==n||n.phase!=='caution'||!current(n)||state==='phishing')return;
     e.stopPropagation();confirmed=b;
     trace('confirm',{field:fieldId,state,ms:now()-n.start});retire('confirmed');
   });
   document.documentElement.append(host);
   trace(phase,{field:fieldId,source,state,lag:now()-detected,previousWhy,focus:n.focus});
   if(phase==='pause'){
     if(arm===2)n.timer=setTimeout(()=>caution(n),timing.wait);
     else endWait(n);
   }
 }
 function enforce(activity,source,detected=now()){
   const item=read();
   if(!item||item.key!==last||item.id!==fieldId){retire('changed');return false}
   if(arm!==3 && state==='legitimate')retire('legitimate');
   if(arm===4 && notice?.phase==='pause' && ['uncertain','unavailable'].includes(state)){
     spent=binding();retire('settled');
   }
   const action=routeFR(neutral?5:arm,state,activity,{newKind:risk,post:item.s.post,insecure:location.protocol==='http:'},
       GuardEI.same(binding(),confirmed),previousWhy,GuardEI.same(binding(),spent));
   if(action==='hard'||action==='pause')show(action,source,detected);
   if(notice?.phase==='pause'){
     if(arm===2){if(now()-notice.start>=timing.wait)caution(notice);}
     else if(!remaining5a(arm,notice.focus,now()))endWait(notice);
   }
   return !!notice&&current(notice);
 }
 function scan(why,trigger){
   if(!alive||arm<0)return;
   if(++scans>48){trace('overflow');stop();return;}
   const item=read();
   if(!item){
     if(last!=='invalid'){
       retire('invalid');confirmed=null;lastWhy=null;rev++;state='unavailable';last='invalid';trace('invalid');
     }
     return;
   }
   firstKind??=item.s.kind;
   // A fresh focus after explicit continuation must not consume that same
   // binding by manufacturing a new revision for another failed-service retry.
   const retry=arm>0&&why==='sensitive'&&state==='unavailable'&&!failedRetry&&calls<3&&item.key===last&&
     !GuardEI.same(confirmed,binding());
   const change=last!==item.key||fieldId!==item.id||retry;
   if(change){
     retire(retry?'retry':'revision');confirmed=null;
     firstAction=null;spent=null;previousWhy=lastWhy;
     if(retry){failedRetry=true;trace('retry');}
     if(fieldId!==item.id){
       trace('field',{from:fieldId,to:item.id,kind:item.s.kind});fieldId=item.id;
     }
     risk=!!item.s.kind&&item.s.kind!==firstKind;
     last=item.key;rev++;
     state=arm===0&&calls?'unavailable':'pending';
     trace('revision',{why,stage:allowed.states.findIndex(x=>JSON.stringify(x)===last),state,field:fieldId});
   }
   if(!trigger||arm===0&&calls)return;
   if(!change&&sent===last&&state!=='pending'){trace('dedup',{why});return;}
   if(!change&&sent===last&&inflight===rev)return;
   if(prior==='uncertain'&&!item.s.kind&&route===item.s.url&&why!=='deadline'){
     if(deferred===null){
       trace('defer');deferred=setTimeout(()=>{deferred=null;scan('deadline',true);},timing.defer);
     }
     return;
   }
   if(deferred!==null){
     clearTimeout(deferred);deferred=null;trace('escalate',{why:item.s.kind?'sensitive':'route'});
   }
   if(calls>=3){state='unavailable';trace('cap');return;}
   if(now()-lastAt<timing.minGap){later(()=>scan('gap',true),timing.minGap);return;}
   inflight=rev;sent=last;lastAt=now();calls++;
   post({event:'request',rev,t:now(),field:fieldId,snapshot:item.s});
 }
 function changed(){
   if(arm<0||!alive)return;
   if(notice&&!current(notice))retire('changed');
   if(++batches>128){trace('overflow');stop();return;}
   if(!dirty)dirty=now();
   clearTimeout(timer);
   timer=setTimeout(()=>{
     dirty=0;scan('mutation',true);
   },Math.max(0,Math.min(timing.debounce,timing.maxWait-(now()-dirty))));
 }
 port.onMessage.addListener(m=>{
   if(!alive)return;
   if(m.type==='arm'&&arm<0){
     allowed=catalog4d[m.id];
     if(!allowed||allowed.url!==location.href||!Number.isInteger(m.arm)||![1,2,5].includes(m.arm))return stop();
     neutral=m.arm===5;arm=neutral?2:m.arm;trace('armed',{arm:m.arm});
     mo=new MutationObserver(changed);
     mo.observe(document.body,{childList:true,subtree:true,characterData:true,attributes:true,
       attributeFilter:['type','autocomplete','style','class','hidden','method']});
     scan('initial',true);
   }else if(m.type==='start'&&!armed){
     armed=true;trace('start');

   }else if(m.type==='route')changed();
   else if(m.type==='result'){
     const item=read();
     if(m.rev!==rev||m.field!==fieldId||!item||item.id!==m.field||item.key!==last||item.key!==sent||state!=='pending'){
       trace('stale',{old:m.rev});return;
     }
     const detected=now();
     state=m.state;prior=state;route=item.s.url;
     lastWhy=m.why;
     trace('installed',{state,field:fieldId,why:lastWhy});
     enforce(false,'model',detected);
   }
 });
 function observe(e){
   if(!alive||arm<0)return;
   let target=e.composedPath()[0];
   if(target===notice?.host)return;
   if(e.type==='submit'&&target instanceof HTMLFormElement)target=target.querySelector('input');
   const k=kind(target);
   if(!k||target!==document.querySelector('main > form input'))return;
   const active=['focus','pointerdown','paste','beforeinput','keydown','submit'].includes(e.type);
   const observedAt=now();
   if(active)scan(e.type==='focus'||!inflight?'sensitive':'action',true);
   if(active)firstAction??=observedAt;
   const bound=identify(target)===fieldId;
   const hit=alive&&bound&&enforce(active,e.type);
   if(hit){
     if(e.cancelable)e.preventDefault();
     e.stopImmediatePropagation();
   }
   trace('action',{field:identify(target),kind:k,state,action:e.type,cancelable:e.cancelable,
     prevented:hit&&e.cancelable&&e.defaultPrevented,blocked:!!hit,phase:notice?.phase||null,scans,calls});
   if(e.type==='submit'&&confirmed){confirmed=null;trace('spent',{field:fieldId});}
 }
 for(const type of ['pointerdown','focus','keydown','paste','beforeinput','input','submit','drop','compositionstart']){
   window.addEventListener(type,observe,{capture:true,passive:false});
 }
 document.addEventListener('DOMContentLoaded',()=>post({event:'ready'}),{once:true});
})();
