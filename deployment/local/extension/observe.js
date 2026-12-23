let tainted=false;
const routeKey=()=>!permittedUrl(location.href)?'unsupported':location.origin+location.pathname+(ordinary(location.origin)?'':location.hash);
function taint(){
 if(ordinary(location.origin)&&!tainted){tainted=true;if(active)flush()}
}
for(const name of ['beforeinput','input','paste','submit'])addEventListener(name,taint,true);
// HTTP fixture contexts do not expose the secure-context randomUUID API.
const instance=Array.from(crypto.getRandomValues(new Uint8Array(16)),n=>n.toString(16).padStart(2,'0')).join('');
let rev=0,field=0,route=0,refs=[],key,last=routeKey(),timer,limit,watch,active=false;
const send=m=>chrome.runtime.sendMessage(m).catch(()=>null);
function stop(){
 active=false;watch?.disconnect();clearInterval(interval);
 clearTimeout(timer);clearTimeout(limit);timer=limit=null;refs=[];key=null;
}
function flush(manual=false){
 clearTimeout(timer);clearTimeout(limit);timer=limit=null;
 if(!active)return;
 const t=performance.now(),start=performance.timeOrigin+t,url=location.origin+location.pathname;
 if(routeKey()!==last){route++;last=routeKey()}
 let fields=[],s,issue='';
 try{
  if(!permittedUrl(location.href)||tainted||location.search||document.contentType!=='text/html'||document.querySelector('[data-authenticated="true"],a[href*="logout" i],a[href*="signout" i]')||
    /\/(?:private|profile|settings|inbox|dashboard|logout|my-account)(?:\/|$)/i.test(location.pathname))throw Error();
  const x=Evidence.extract(document,url,schema,classify);
  fields=x.fields;s=x.snapshot;
  if(ordinary(location.origin))s.body=topics(s.body);
  if(!s.body||!s.visibleChars)throw Error();
 }catch{issue='Incomplete or unsupported page';s=null}
 const swap=fields.length!==refs.length||fields.some((el,i)=>el!==refs[i]);
 if(swap){field++;refs=fields}
 const current=JSON.stringify([route,issue,s]);
 if(!manual&&!swap&&key===current)return;
 const change=!rev?'Initial inspection':manual?'Manual rescan':swap?'Fields changed':lastRoute!==route?'Route changed':'Page changed';
 lastRoute=route;key=current;
 send({op:'sample',instance,start,rev:++rev,field,route,change,issue,s,extraction:performance.now()-t});
}
function later(){
 if(!active)return;
 clearTimeout(timer);timer=setTimeout(flush,90);limit??=setTimeout(flush,350);
}
let interval,lastRoute;
function begin(manual){
 if(active){if(manual)flush(true);return}
 active=true;
 watch=new MutationObserver(later);
 watch.observe(document,{subtree:true,childList:true,characterData:true,attributes:true,attributeFilter:['action','type','autocomplete','method','hidden','aria-hidden','style','class','contenteditable','role','data-authenticated','href','src']});
 interval=setInterval(()=>{if(routeKey()!==last)flush()},250);
 flush();
}
chrome.runtime.onMessage.addListener((m,s,reply)=>{
 if(s.id!==chrome.runtime.id||s.tab)return;
 if(m.op==='stop'){stop();reply(true)}
 if(m.op==='start'){begin(m.manual);reply(true)}
 if(m.op==='alive'){
  if(active&&(timer||watch?.takeRecords().length||last!==routeKey()))flush();
  reply(active?{instance,rev,field,route}:null);
 }
});
function connect(){
 send({op:'join'}).then(ok=>{if(ok===true)begin(false)});
}
addEventListener('pagehide',stop);
addEventListener('pageshow',e=>{if(e.persisted)connect()});
addEventListener('popstate',later);
connect();
