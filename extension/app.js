'use strict';
const $=id=>document.getElementById(id),local=chrome.storage.local;
const send=(op,params={})=>chrome.runtime.sendMessage({op,...params});
const system=matchMedia('(prefers-color-scheme: dark)');
async function theme(){
 const {theme='system'}=await local.get('theme');
 document.documentElement.dataset.theme=theme==='system'?(system.matches?'dark':'light'):theme;
 if($('theme'))$('theme').value=theme;
}
theme();system.onchange=theme;
chrome.storage.onChanged.addListener(theme);
const pattern=site=>{const u=new URL(site);return u.protocol+'//'+u.hostname+'/*'};
const text=(tag,s)=>{const e=document.createElement(tag);e.textContent=s;return e};
async function sites(){
 const {sites=[]}=await local.get('sites');
 $('sites').replaceChildren();
 if(!sites.length)$('sites').append(text('p','No sites enabled.'));
 for(const site of sites){
  const row=text('div',''),remove=text('button','Remove');
  row.className='top';row.append(text('span',site),remove);$('sites').append(row);
  remove.onclick=async()=>{
   const keep=(await local.get('sites')).sites.filter(x=>x!==site);
   await local.set({sites:keep});
   await send('remove',{site});
   if(pattern(site)!=='http://127.0.0.1/*'&&!keep.some(x=>pattern(x)===pattern(site)))
    await chrome.permissions.remove({origins:[pattern(site)]}).catch(()=>{});
   await refreshSites();
  };
 }
}
const refreshSites=()=>sites();
let health='Checking';
async function check(op='health'){
 const code=$('code')?.value.trim();
 if($('code'))$('code').value='';
 health=await send(op,{code})||'Unavailable';
 if($('service'))$('service').textContent=health;
}
if($('theme')){
 $('theme').onchange=()=>local.set({theme:$('theme').value});
 for(const op of ['pair','disconnect','health'])$(op).onclick=()=>check(op);
 sites();check();
}
const verdicts={
 unavailable:['–','Analysis unavailable','Frozen model assets are unavailable.'],
 uncertain:['?','Uncertain','Evidence is insufficient or the classifiers disagree.'],
 legitimate:['✓','No alert detected','This observation cannot rule out phishing.'],
 phishing:['!','Suspected phishing','Leave the page before sharing sensitive information.']
};
function display(state,why){
 const [icon,title,fallback]=verdicts[state]||verdicts.unavailable;
 const symbol=text('strong',icon),copy=text('div','');
 symbol.className='signal';copy.append(text('h2',title),text('p',why||fallback));
 $('state').dataset.state=state;$('state').replaceChildren(symbol,copy);
}
let id,site,serial=0;
async function refresh(){
 const v=++serial;
 const r=Number.isInteger(id)?await send('read',{id}):null;
 if(v!==serial)return;
 site=r?.site;
 const d=r?.data;
 $('host').textContent=site?new URL(site).hostname:'No supported page selected';
 display('unavailable',!site?'Open a supported page and grant access through the popup.':d?.issue||(!d?'Choose Observe page to inspect this document.':'Model access is closed. Local observation only.'));
 const fmt=ms=>ms.toFixed(1)+' ms';
 const kinds=d?.kinds.map(x=>({card:'Payment',password:'Password',otp:'One-time code'})[x]).join(', ');
 const rows=[
  ['Observation',d?'Revision '+d.rev+' • '+d.change:'Not started'],
  ['Sensitive context',d?(d.action?'Action • ':'')+(kinds||'None visible'):'Unknown'],
  ['Evidence',d?(d.issue||d.forms+(d.forms===1?' form • ':' forms • ')+d.visible+' visible chars'):'Unavailable'],
  ['Last extraction',d?new Date(d.when).toLocaleTimeString()+' / '+fmt(d.elapsed):'No measurement'],
  ['Inference / reuse','Not run / no hits'],
  ['Local service',health]
 ];
 if($('current'))rows.push(['Transport',d?(d.https?'HTTPS':'HTTP')+' • '+d.subdomains+' subdomains':'Unknown'],['POST / foreign forms',d?d.post+' / '+d.foreign:'Unknown'],['Changed inputs',d?.changed.join(', ')||'None'],['Verdict latency','Unavailable']);
 $('details').replaceChildren(...rows.map(([k,v])=>{const e=text('div','');e.append(text('dt',k),text('dd',v));return e}));
 $('scan').disabled=!site;$('scan').textContent=d?'Rescan':'Observe page';
 if($('stop'))$('stop').hidden=!d;
 if($('approve'))$('approve').hidden=!site||(await local.get('sites')).sites?.includes(site);
}
if($('scan')){
 const popup=!!$('dashboard');
 (async()=>{
  id=popup?(await chrome.tabs.query({active:true,currentWindow:true}))[0]?.id:
    /^#tab=\d+$/.test(location.hash)?Number(location.hash.slice(5)):undefined;
  await refresh();await check();await refresh();
  setInterval(()=>{if(!document.hidden)refresh()},700);
  setInterval(()=>{if(!document.hidden)check()},5000);
 })();
 $('scan').onclick=async()=>{
  const result=await send('scan',{id});$('note').textContent=result?.ok?'':result?.error||'Unavailable';
  setTimeout(refresh,100);
 };
 if(popup){
  $('dashboard').onclick=()=>chrome.tabs.create({url:chrome.runtime.getURL('dashboard.html#tab='+id)});
  $('stop').onclick=async()=>{await send('stop',{id});refresh()};
  $('approve').onclick=async()=>{
   const saved=site;
   if(!saved)return;
   try{
    const ok=await chrome.permissions.request({origins:[pattern(saved)]});
    if(!ok)throw Error();
    const {sites=[]}=await local.get('sites');
    await local.set({sites:[...new Set([...sites,saved])]});
    if(!await send('sites'))throw Error();
    await send('scan',{id});refresh();
   }catch{$('note').textContent='Automatic access was not enabled.'}
  };
 }else{
  for(const a of document.querySelectorAll('aside a'))a.onclick=()=>{
   for(const link of document.querySelectorAll('aside a'))link.classList.toggle('selected',a===link);
  };
 }
}
