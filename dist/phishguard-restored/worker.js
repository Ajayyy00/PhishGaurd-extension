'use strict';
const fixtures=["http://127.0.0.1:18571/","http://alder.test/login/public/0","https://alder.test/login/public/0","http://alder.test/account/recovery/public/0","https://alder.test/payment/public/0","http://birch.test:18642/login/public/1","https://birch.test:18642/login/public/1","http://alder.test/login/en/10","https://alder.test/login/en/10","https://alder.test/account/recovery/en/10","https://alder.test/shop/en/10"];

function matches(a,b){
 return !!a&&!!b&&['epoch','doc','instance','field','rev','route'].every(k=>a[k]===b[k]);
}
function accept(old,next){
 return Number.isSafeInteger(next.rev)&&next.rev>0&&Number.isSafeInteger(next.field)&&next.field>=0&&
 (!old||old.doc!==next.doc||old.instance===next.instance&&next.rev>old.rev&&next.field>=old.field);
}
function site(url){
 try{
  const u=new URL(url);
  if(!/^https?:$/.test(u.protocol)||u.username||u.password||u.search)return null;
  return {origin:u.origin,path:u.origin+u.pathname,pattern:u.protocol+'//'+u.hostname+'/*'};
 }catch{return null}
}

const bytes=new TextEncoder();
const hex=b=>Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,'0')).join('');
async function call(session,op,data={}){
 if(!session||!/^[a-f0-9]{64}$/.test(session.key)||Date.now()>=Number(session.exp)*1000)throw Error('Session expired');
 const key=await crypto.subtle.importKey('raw',Uint8Array.from(session.key.match(/../g),k=>parseInt(k,16)),{name:'HMAC',hash:'SHA-256'},false,['sign']);
 const sign=async text=>hex(await crypto.subtle.sign('HMAC',key,bytes.encode(text)));
 const nonce=crypto.randomUUID(),body=JSON.stringify(data);
 const r=await fetch('http://127.0.0.1:18572/v1/'+op,{method:'POST',credentials:'omit',redirect:'error',cache:'no-store',
  signal:AbortSignal.timeout(op==='embed'?15000:3500),body,headers:{'Content-Type':'application/json','X-Nonce':nonce,'X-Expires':session.exp,'X-Proof':await sign(nonce+op+body)}});
 if(!r.ok)throw Error('Service unavailable');
 const raw=await r.text();
 if(raw.length>26000||await sign(nonce+raw)!==r.headers.get('X-Proof'))throw Error('Invalid response');
 const obj=JSON.parse(raw);
 if(Date.now()>=Number(session.exp)*1000||typeof obj.instance!=='string'||!obj.instance||session.instance&&session.instance!==obj.instance)throw Error('Service restarted');
 return obj;
}

const epoch=crypto.randomUUID(),rows=new Map(),own=chrome.runtime.getURL('');
const local=chrome.storage.local;
let step='start';
let session,creating,healthy,connecting,next=0,failures=0;
// Only theme and approved fixture origins live in storage. No credentials.
try{local.setAccessLevel?.({accessLevel:'TRUSTED_CONTEXTS'})?.catch(()=>{})}catch{}
const settings=async()=> (await local.get('allowed')).allowed||[];
const allowed=async a=>a&&(await settings()).includes(a.origin)&&await chrome.permissions.contains({origins:[a.pattern]});
const address=async tab=>{
 const t=await chrome.tabs.get(tab).catch(()=>null);
 return t&&!t.incognito&&fixtures.includes(t.url?.split('#')[0])?site(t.url):null;
};
const direct=(id,doc,op)=>chrome.tabs.sendMessage(id,{op},{documentId:doc}).catch(()=>null);

const stages=[],jobs=new Map();
function note(stage){
 step=stage;stages.push({stage,at:Date.now()});
 if(stages.length>32)stages.shift();
}
async function bounded(task,ms){
 let timer;
 try{return await Promise.race([task,new Promise((_,bad)=>timer=setTimeout(()=>bad(Error('timeout')),ms))])}
 finally{clearTimeout(timer)}
}
async function engine(m,job){
 if(!creating)creating=(async()=>{
  if(!(await chrome.runtime.getContexts({contextTypes:['OFFSCREEN_DOCUMENT']})).length){
   note('offscreen');
   await chrome.offscreen.createDocument({url:'owner.html',reasons:['WORKERS'],justification:'Dedicated WASM worker for authorized local observations.'});
  }
 })().finally(()=>creating=null);
 await bounded(creating,5000);
 const request=crypto.randomUUID();
 if(job)jobs.set(request,job);
 try{
  const rsp=await bounded(chrome.runtime.sendMessage({...m,target:'engine',request,epoch}),25000);
  if(rsp?.request!==request||rsp.epoch!==epoch||!rsp.result||rsp.result.error){
   note('owner '+(rsp?.result?.error||'response'));throw Error('Unavailable')
  }
  return rsp.result;
 }finally{jobs.delete(request)}
}
async function embed(m){
 const job=jobs.get(m.request);
 if(m.op!=='embed'||m.epoch!==epoch||!job||job.used)return null;
 job.used=true;
 if(!await current(job.id,job.row)||jobs.get(m.request)!==job)return null;
 const reply=await call(job.key,'embed',{ids:m.ids});
 if(jobs.get(m.request)!==job||!await current(job.id,job.row))return null;
 return {vector:reply.vector,ms:reply.ms};
}
function clearRows(){
 jobs.clear();
 for(const row of rows.values()){row.result=null;row.error='Connection lost';row.pending=false;row.retired=true}
}
let closing;
function invalidate(){
 healthy=null;session=null;clearRows();
 closing=chrome.offscreen.closeDocument().catch(()=>{});
}
function health(force=false){
 if(connecting)return connecting;
 if(!force&&Date.now()<next)return Promise.resolve(healthy);
 connecting=(async()=>{
  try{
   await closing;
   if(!session?.key||session.exp*1000<Date.now()+25000){
    note('native');
    session=await bounded(chrome.runtime.sendNativeMessage('org.phishguard.restoration',{op:'session'}),4500);
    if(!session?.key||!Number.isFinite(Number(session.exp)))throw Error();
   }
   note('authentication');
   const h=await call(session,'health');
   if(healthy&&h.instance!==healthy.instance)throw Error();
   session.instance=h.instance;
   if(!['ready','starting'].includes(h.status))throw Error();
   const init=h.status==='ready'?await engine({op:'init'}):null;
   if(init&&(!init.ok||!init.owner))throw Error();
   if(healthy?.owner&&healthy.owner!==init?.owner)clearRows();
   healthy={...h,ready:!!init,owner:init?.owner};next=Date.now()+1200;failures=0;
   note(init?'connected':'starting');
  }catch{
   note('failed '+step);invalidate();next=Date.now()+Math.min(15000,1000*2**Math.min(4,failures++));
  }
  return healthy;
 })().finally(()=>connecting=null);
 return connecting;
}
function drop(id){
 const old=rows.get(id);rows.delete(id);
 if(old&&healthy?.ready)engine({op:'drop',doc:old.doc}).catch(()=>{});
}
chrome.tabs.onRemoved.addListener(drop);
// Unpacked reload can discard dynamic registrations while preserving consent.
// Re-check exact path and site permission before reinjecting the idempotent observer.
async function recoverVisit(id){
 const a=await address(id);
 if(!a||!await allowed(a))return;
 await chrome.scripting.executeScript({target:{tabId:id},files:['observer.js']});
}
chrome.tabs.onUpdated.addListener((id,c)=>{
 if(c.status==='complete')recoverVisit(id).catch(()=>note('observer unavailable'));
 if(c.status==='loading'&&!c.url){const old=rows.get(id);if(old)direct(id,old.doc,'alive').then(v=>{if(!v&&rows.get(id)===old)drop(id)})}
 else if(c.url){const row=rows.get(id);if(row)direct(id,row.doc,'alive').then(v=>{if(!v&&rows.get(id)===row)drop(id)})}
});
chrome.permissions.onRemoved.addListener(async()=>{
 for(const [id,o] of rows)if(!await allowed(await address(id))){drop(id);direct(id,o.doc,'stop')}
});
async function current(id,row){
 if(!row||rows.get(id)!==row||row.retired)return false;
 const live=await direct(id,row.doc,'alive');
 return live&&matches(row,{...live,doc:row.doc,epoch})&&await allowed(await address(id))&&rows.get(id)===row&&!row.retired;
}
async function observe(m,s){
 const id=s.tab.id,doc=s.documentId,a=await address(id);
 if(s.frameId!==0||s.documentLifecycle!=='active'||!doc||!a||site(s.url)?.origin!==a.origin||!await allowed(a))return false;
 if(m.op==='join')return true;
 const {instance,field,rev,route,extraction,change,issue}=m;
 const row={tab:id,epoch,doc,instance,field,rev,route,extraction,change,issue,kinds:m.s?.kinds||[],pending:true,at:Date.now()};
 const live=await direct(id,doc,'alive');
 if(!live||!matches(row,{...live,epoch,doc})||!accept(rows.get(id),row))return false;
 if(rows.get(id)?.doc!==doc)drop(id);
 rows.set(id,row);
 const binding={tab:id,epoch,doc,instance,field,rev,route};
 const t=performance.now();
 try{
  if(issue||m.s?.url!==a.path||!fixtures.includes(a.path))throw Error();

  let h=await health();
  for(let j=0;h?.status==='starting'&&j<20&&rows.get(id)===row;j++){
   await new Promise(ok=>setTimeout(ok,1500));h=await health()
  }
  if(!h?.ready||!await current(id,row))throw Error();
  const key=session,quota=await call(key,'reserve');
  if(!Number.isSafeInteger(quota.slot)||quota.slot<1||!await current(id,row))throw Error();
  const result=await engine({op:'score',binding,doc,rev,s:m.s},{key,id,row});
  if(result.doc!==doc||result.rev!==rev||result.owner!==h.owner||result.binding?.tab!==id||
     !matches(binding,result.binding)||!['legitimate','phishing','uncertain'].includes(result.state))throw Error();
  const check=await call(key,'health');
  if(check.instance!==h.instance||check.status!=='ready'||healthy?.owner!==h.owner||!await current(id,row))throw Error();
  const validated=performance.timeOrigin+performance.now()-m.start;
  if(!Number.isFinite(validated)||validated<0)throw Error();
  row.result={...result,slot:quota.slot,validated,workerMs:performance.now()-t};
 }catch{row.error=issue||'No current model response'}
 finally{row.pending=false}
 return true;
}
async function register(a){
 const sites=await settings();
 if(!sites.includes(a.origin)){sites.push(a.origin);await local.set({allowed:sites})}
 const scripts=await chrome.scripting.getRegisteredContentScripts();
 if(!scripts.some(s=>s.matches.includes(a.pattern)))await chrome.scripting.registerContentScripts([{
   id:'site-'+crypto.randomUUID(),matches:[a.pattern],js:['observer.js'],runAt:'document_idle',persistAcrossSessions:true}]);
}
async function ui(m){
 const id=m.tab,a=Number.isInteger(id)?await address(id):null;
 if(m.op==='forget'){
  const sites=(await settings()).filter(x=>x!==m.origin);
  await local.set({allowed:sites});
  const target=site(m.origin);
  for(const [i,row] of rows)if((await address(i))?.origin===m.origin){drop(i);await direct(i,row.doc,'stop')}
  if(target&&!sites.some(s=>site(s)?.pattern===target.pattern)){
   const ids=(await chrome.scripting.getRegisteredContentScripts()).filter(x=>x.matches.includes(target.pattern)).map(x=>x.id);
   if(ids.length)await chrome.scripting.unregisterContentScripts({ids});
   if(!chrome.runtime.getManifest().host_permissions.includes(target.pattern))await chrome.permissions.remove({origins:[target.pattern]});
  }
 }
 if(m.op==='allow'&&a&&a.origin===m.origin&&await chrome.permissions.contains({origins:[a.pattern]}))await register(a);
 if(['allow','scan'].includes(m.op)&&await allowed(a)){
  await chrome.scripting.executeScript({target:{tabId:id},files:['observer.js']});
  await chrome.tabs.sendMessage(id,{op:'start',manual:m.op==='scan'},{frameId:0});
 }
 const h=await bounded(health(m.op==='retry'),1400).catch(()=>null);
 const permitted=!!await allowed(a),row=rows.get(id);
 const valid=permitted&&row&&!row.retired&&await current(id,row);
 const data=valid?{binding:{tab:id,epoch,doc:row.doc,instance:row.instance,field:row.field,rev:row.rev,route:row.route},rev:row.rev,field:row.field,extraction:row.extraction,change:row.change,kinds:row.kinds,at:row.at,
  pending:row.pending,error:row.error,result:h?.ready?row.result:null}:null;
 return {step,diagnostics:stages.slice(),busy:!!connecting,site:a,permitted,data,sites:await settings(),status:h?.status||'offline',ready:!!h?.ready};
}
chrome.runtime.onMessage.addListener((m,s,reply)=>{
 if(s.id!==chrome.runtime.id)return;
 if(m.target==='relay'&&s.url===own+'owner.html'&&!s.tab){
  embed(m).then(reply,()=>reply(null));return true
 }
 if(m.target)return;
 const path=s.url?.split(/[?#]/)[0];
 const trusted=['popup','dashboard','settings'].some(k=>path===chrome.runtime.getURL(k+'.html'));
 if(trusted&&!['allow','scan','retry','view','forget'].includes(m.op))return;
 if(!trusted&&(!s.tab||!['join','sample'].includes(m.op)))return;
 (trusted?ui(m):observe(m,s)).then(reply,()=>reply(null));return true;
});
chrome.runtime.onStartup.addListener(()=>health(true));
chrome.runtime.onInstalled.addListener(()=>health(true));
