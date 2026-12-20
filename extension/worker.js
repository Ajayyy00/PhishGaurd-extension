'use strict';
const session=chrome.storage.session, local=chrome.storage.local;
const epoch=crypto.randomUUID(), current=new Map(), ui=chrome.runtime.getURL('');
const allowedUI=['popup.html','dashboard.html','settings.html'];
const tabOf=async id=>{try{return await chrome.tabs.get(id)}catch{return null}};
function origin(address){
 try{
  const u=new URL(address);
  if(!/^https?:$/.test(u.protocol)||u.username||u.password||u.port&&u.hostname!=='127.0.0.1')return null;
  if(u.hostname!=='127.0.0.1'&&(!u.hostname.includes('.')||/^[\d.]+$|\.(local|internal|lan)$/.test(u.hostname)))return null;
  return u.origin;
 }catch{return null}
}
async function ask(op,auth){
 const nonce=crypto.randomUUID();
 const r=await fetch('http://127.0.0.1:18570/v1/'+op,{method:'POST',headers:{
  'Content-Type':'application/json','X-PG-Request':nonce,Authorization:auth},
  body:'{}',cache:'no-store',credentials:'omit',redirect:'error',signal:AbortSignal.timeout(1600)});
 if(!r.ok)throw Error([401,403,429].includes(r.status)?'Authentication failed':'Service rejected request');
 const o=await r.json();
 if(o.nonce!==nonce)throw Error('Invalid response');
 return o;
}
let authGen=0;
async function service(op,code){
 try{
  if(op==='pair'){
   if(!/^[0-9a-f]{16}$/.test(code))return 'Invalid code';
   const k=++authGen,o=await ask('pair','Pair '+code);
   if(k!==authGen||!/^[a-f0-9]{64}$/.test(o.ticket))return 'Pair again';
   await session.set({ticket:o.ticket});
  }
  const {ticket}=await session.get('ticket');
  if(!ticket)return 'Not paired';
  if(op==='disconnect'){++authGen;await session.remove('ticket');await ask(op,'Bearer '+ticket);return 'Not paired'}
  const o=await ask('health','Bearer '+ticket);
  return o.version==='5G.1'&&o.models===false?'Authenticated':'Unexpected service';
 }catch(e){return ['Authentication failed','Service rejected request','Invalid response'].includes(e.message)?e.message:'Disconnected'}
}
async function inject(id,mode){
 const tab=await tabOf(id),site=origin(tab?.url);
 if(!site||tab.incognito)return {error:'Unsupported page or missing permission'};
 try{
  const [{documentId}]=await chrome.scripting.executeScript({target:{tabId:id},files:['observer.js']});
  const response=await chrome.tabs.sendMessage(id,{op:mode,site},{documentId});
  if(!response?.ok)throw Error();
  return {ok:true};
 }catch{return {error:'Page changed or access denied'}}
}
function drop(id){
 const p=current.get(id);
 current.delete(id);
 if(p)chrome.tabs.sendMessage(id,{op:'stop'},{documentId:p.doc}).catch(()=>{});
}
async function sync(){
 const {sites=[]}=await local.get('sites');
 const actual=await chrome.scripting.getRegisteredContentScripts();
 const wanted=[];
 for(const site of sites){
  if(!site||origin(site)!==site)continue;
  const u=new URL(site),pat=u.protocol+'//'+u.hostname+'/*';
  if(await chrome.permissions.contains({origins:[pat]}))wanted.push(pat);
 }
 if(actual.length)await chrome.scripting.unregisterContentScripts();
 if(wanted.length)await chrome.scripting.registerContentScripts([{id:'approved',matches:[...new Set(wanted)],js:['auto.js'],runAt:'document_idle',allFrames:false}]);
}
let queue=Promise.resolve();
function refresh(){return queue=queue.catch(()=>{}).then(sync)}
chrome.runtime.onInstalled.addListener(()=>refresh());
chrome.runtime.onStartup.addListener(()=>refresh());
chrome.permissions.onRemoved.addListener(()=>{for(const id of current.keys())drop(id);refresh()});
chrome.tabs.onRemoved.addListener(id=>current.delete(id));
chrome.tabs.onUpdated.addListener((id,info)=>{
 if(info.status==='loading')current.delete(id);
 if(info.url)chrome.tabs.sendMessage(id,{op:'route'}).catch(()=>{});
});
function valid(s){
 return !!s.tab&&!s.tab.incognito&&s.frameId===0&&s.documentId&&s.documentLifecycle==='active'&&origin(s.url)===s.origin;
}
async function receive(m,s){
 if(!m||s.id!==chrome.runtime.id)return;
 if(valid(s)){
  const id=s.tab.id,doc=s.documentId;
  if(m.op==='auto'){
   const {sites=[]}=await local.get('sites');
   if(sites.includes(s.origin)&&origin((await tabOf(id))?.url)===s.origin)return inject(id,'autoStart');
   return;
  }
  if(m.op==='bind'){
   const p={doc,key:crypto.randomUUID(),rev:0,site:s.origin};
   const ok=await chrome.tabs.sendMessage(id,{op:'ping',instance:m.instance},{documentId:doc}).catch(()=>null);
   if(ok!==true||origin((await tabOf(id))?.url)!==s.origin)return;
   if(current.size>=32&&!current.has(id)) drop(current.keys().next().value);
   current.set(id,p);
   return {epoch,key:p.key};
  }
  const p=current.get(id);
  if(!p||p.doc!==doc||m.epoch!==epoch||m.key!==p.key||s.origin!==p.site)return {rebind:true};
  if(m.op==='update'&&Number.isSafeInteger(m.rev)&&m.rev>p.rev){
   const {rev,field,kinds,forms,post,foreign,visible,change,action,elapsed,changed,issue,when,subdomains,https}=m;
   if(!Array.isArray(kinds)||kinds.some(k=>!['otp','password','card'].includes(k))||kinds.length>3)return;
   if(![forms,post,foreign,visible,rev,field,when,elapsed,subdomains].every(x=>Number.isFinite(x)&&x>=0))return;
   if(!['Initial scan','Field replacement','Route change','New evidence','Manual scan','Sensitive focus','Submit observed','Worker restored'].includes(change))return;
   p.rev=rev;
   p.data={rev,field,kinds,forms,post,foreign,visible,change,action:!!action,elapsed,changed,issue,when,subdomains,https};
   return {accepted:rev};
  }
  return {accepted:p.rev};
 }
 if(!allowedUI.some(x=>s.url?.split('#')[0]===ui+x))return;
 if(['pair','disconnect','health'].includes(m.op))return service(m.op,m.code);
 if(m.op==='sites'){await refresh();return true}
 if(m.op==='remove'){
  for(const [id,p] of current)if(p.site===m.site)drop(id);
  return refresh().then(()=>true);
 }
 if(!Number.isInteger(m.id))return;
 const id=m.id;
 if(m.op==='scan')return inject(id,'start');
 if(m.op==='stop'){drop(id);return true}
 if(m.op==='read'){
  const t=await tabOf(id),site=!t?.incognito&&origin(t?.url);
  const p=current.get(id);
  if(!p||p.site!==site)return {site:site||null};
  const live=await chrome.tabs.sendMessage(id,{op:'alive',epoch,key:p.key},{documentId:p.doc}).catch(()=>null);
  if(current.get(id)!==p||!live||live.rev!==p.rev||live.field!==p.data?.field)return {site:site||null};
  return {site,data:p.data};
 }
}
chrome.runtime.onMessage.addListener((m,s,send)=>{
 receive(m,s).then(v=>send(v??null)).catch(()=>send(null));return true;
});
