const instance=crypto.randomUUID();
let active=false,site='',binding,rev=0,field=0,prior,refs=[],timer,limit,run=0,action=false,mo;
let sequential=Promise.resolve();
const send=m=>chrome.runtime.sendMessage(m);
const hasSite=()=>location.origin===site&&!document.designMode.includes('on')&&!new URL(location.href).username&&!new URL(location.href).password;
function stop(){
 active=false;run++;clearTimeout(timer);clearTimeout(limit);mo?.disconnect();refs=[];binding=null;prior=null;action=false;
}
function inspect(reason){
 if(!active||!hasSite())return stop();
 const t=performance.now();
 const url=location.origin+location.pathname;
 let snap,fields=[],issue='';
 try{
  if(/\/(?:logout|signout|inbox|my-account|profile|dashboard|settings|private)(?:\/|$)/i.test(location.pathname)||
    document.querySelector('a[href*="logout" i],a[href*="signout" i],[data-authenticated="true"]'))throw Error('private');
  if(!document.body||document.contentType!=='text/html')throw Error('document');
  const x=Evidence.extract(document,url,schema,classify);
  fields=x.fields;snap=x.snapshot;
  if(!snap.body||!snap.visibleChars)issue='Incomplete visible text';
 }catch(e){issue=e.message==='private'?'Private page excluded':'Unsupported or oversized document'}
 const swap=fields.length!==refs.length||fields.some((el,i)=>el!==refs[i]);
 if(swap){field++;refs=fields;action=false}
 // A replacement can synchronously take focus before the mutation observer fires.
 // Attribute this event to the newly inspected field generation only.
 if(!issue&&(reason==='Sensitive focus'||reason==='Submit observed'))action=true;
 const keys=snap?[JSON.stringify([snap.text,snap.lex]),url,snap.body,JSON.stringify(snap.context)]:[issue,url,'',''];
 const changed=['C1','URL encoders','GTE','Structure'].filter((k,i)=>keys[i]!==prior?.[i]);
 if(prior&&!reason&&!swap&&!changed.length)return;
 const change=reason||(!prior?'Initial scan':swap?'Field replacement':keys[1]!==prior[1]?'Route change':'New evidence');
 prior=keys;
 const get=k=>snap?.context[schema.features.indexOf(k)]||0;
 const data={op:'update',rev:++rev,field,kinds:snap?.kinds||[],forms:get('forms'),post:get('post'),foreign:get('foreign_actions'),
  visible:snap?.visibleChars||0,change,action,elapsed:performance.now()-t,changed,issue,when:Date.now(),subdomains:snap?.lex[2]||0,https:location.protocol==='https:'};
 const serial=run;
 sequential=sequential.catch(()=>{}).then(async()=>{
  if(!active||run!==serial||data.rev!==rev)return;
  if(!binding)binding=await send({op:'bind',instance});
  if(!binding||run!==serial||data.rev!==rev)return;
  const result=await send({...data,...binding});
  if(result?.rebind&&run===serial&&rev===data.rev){
   binding=await send({op:'bind',instance});
   if(binding&&run===serial&&rev===data.rev)await send({...data,...binding,change:'Worker restored'});
  }
 }).catch(()=>{binding=null});
}
function flush(reason){clearTimeout(timer);clearTimeout(limit);timer=limit=null;inspect(reason)}
function later(){
 if(!active)return;
 clearTimeout(timer);timer=setTimeout(()=>flush(),90);
 limit??=setTimeout(()=>flush(),350);
}
function start(){
 if(!active){
  active=true;
  mo=new MutationObserver(later);
  mo.observe(document.documentElement,{subtree:true,childList:true,characterData:true,attributes:true,
    attributeFilter:['type','method','action','autocomplete','hidden','aria-hidden','contenteditable','href','src','class','style','data-authenticated']});
  inspect();
 }else flush('Manual scan');
}
chrome.runtime.onMessage.addListener((m,s,reply)=>{
 if(s.id!==chrome.runtime.id||s.tab&&!s.url?.startsWith(chrome.runtime.getURL('')))return;
 if(['start','autoStart'].includes(m.op)&&m.site===location.origin){
  site=m.site;if(!active||m.op==='start')start();reply({ok:active});
 }else if(m.op==='ping')reply(active&&m.instance===instance);
 else if(m.op==='alive'&&active&&binding?.key===m.key&&binding?.epoch===m.epoch){
  if(timer||prior?.[1]!==location.origin+location.pathname)flush();
  reply({rev,field});
 }else if(m.op==='route')later();
 else if(m.op==='stop')stop();
});
function sensitive(e){
 if(!active||!e.isTrusted)return;
 const el=e.target;
 const check=x=>x instanceof HTMLInputElement&&classify(x.type,x.autocomplete);
 if(e.type==='focus'&&check(el))flush('Sensitive focus');
 if(e.type==='submit'&&el instanceof HTMLFormElement&&Array.from(el.querySelectorAll('input')).some(check)){
   flush('Submit observed')
 }
}
document.addEventListener('focus',sensitive,true);
document.addEventListener('submit',sensitive,true);
window.addEventListener('pagehide',stop);
window.addEventListener('pageshow',e=>{if(e.persisted)send({op:'auto'}).catch(()=>{})});
window.addEventListener('popstate',later);
