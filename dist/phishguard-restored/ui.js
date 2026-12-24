'use strict';
const $=id=>document.getElementById(id),page=document.body.dataset.page;
let tab,site,serial=0,lastSites;
const show=(id,value)=>$(id).textContent=value;
function table(id,rows){
 $(id).replaceChildren(...rows.map(([name,value])=>{
  const div=document.createElement('div'),dt=document.createElement('dt'),dd=document.createElement('dd');
  dt.textContent=name;dd.textContent=value;div.append(dt,dd);return div;
 }));
}
function signal(key,message){
 const [name,symbol]=({initial:['Initializing','…'],pending:['Analyzing','…'],legitimate:['No alert detected','i'],
 phishing:['Suspected phishing','!'],uncertain:['Uncertain','?'],missing:['Analysis unavailable','–']})[key];
 $('signal').dataset.state=key;show('state',name);show('reason',message);show('mark',symbol);
}
function display(x){
 const d=x?.data,r=d?.result;
 const tag=$('signal').dataset;
 tag.binding=JSON.stringify(d?.binding??null);
 tag.reason=r?.why||'';
 tag.stage=x?.step||'offline';
 site=x?.site;show('host',site?.origin||'Local analysis');
 $('allow').hidden=!site||x?.permitted;$('scan').hidden=!x?.permitted;
 $('retry').hidden=x?.ready===true;
 const svc=({ready:'Authenticated',starting:'Starting',failed:'Model load failed'})[x?.status]||'Disconnected';
 const details=[['Companion',svc],['Model status',x?.ready?'Ready':'Unavailable']];
 if(d)details.push(['Observation',d.change+' · '+d.rev],['Fields',d.kinds.join(', ')||'None detected'],['Extraction',d.extraction.toFixed(1)+' ms']);
 if(r)details.push(['Validated',r.validated.toFixed(1)+' ms'],['Reused',r.hits.join(', ')||'None']);
 table('facts',details);
 if(!x)signal('missing','The extension could not verify the current page.');
 else if(x.busy||x.status==='starting')signal('initial','The local model is starting.');
 else if(!x.ready)signal('missing','Check the local companion and model installation. Last step • '+x.step);
 else if(page==='settings'){signal('initial','The local service and model owner are connected.');show('state','Ready for local fixtures');show('mark','✓')}
 else if(!site)signal('missing','This build accepts only authorized local fixtures.');
 else if(!x.permitted)signal('missing','Choose Allow this site to observe this fixture.');
 else if(d?.pending)signal('pending','Checking the current document.');
 else if(!r)signal('missing',d?.error||'Rescan to check this document.');
 else signal(r.state,({phishing:'Leave before sharing sensitive information.',legitimate:'No warning for this observation. Remain cautious.',
 uncertain:r.why==='margin'?'The decision margin is too small.':'The detectors disagree.'})[r.state]);
 if(page==='dashboard'){
  $('components').hidden=false;
  const status=k=>r?r.hits.includes(k)?'Reused':'Computed':'No current result';
  table('models',[['C1',status('C1')],['URLBERT v6',status('v6')],['URLBERT v4',status('v4')],['GTE-small',status('gte')],
   ['F-tree / DQ2',status('F')],['Raw margins · C1 / F / DQ2',r?.margins?.map(x=>x.toFixed(4)).join(' / ')||'—'],['Frozen B',r?.why||'Unavailable'],['Inference',r?r.ms.toFixed(1)+' ms':'—']]);
  show('explain','Chrome runs the URL models and fusion. The authenticated companion supplies semantic evidence. Scores are not calibrated probabilities.');
 }
 if(page==='settings'&&x&&lastSites!==JSON.stringify(x.sites)){
  lastSites=JSON.stringify(x.sites);$('permissions').replaceChildren();
  if(!x.sites.length)show('permissions','No sites enabled.');
  for(const origin of x.sites){
   const line=document.createElement('div'),b=document.createElement('button');b.textContent='Remove';
   b.onclick=()=>refresh('forget',origin);line.append(origin,b);$('permissions').append(line);
  }
 }
}
let busy=false;
async function refresh(op='view',origin){
 if(busy&&op==='view')return;
 busy=true;const seq=++serial;
 if(op!=='view'){display(null);signal('pending','Refreshing local status.')}
 try{
  const x=await Promise.race([chrome.runtime.sendMessage({op,tab,origin}),new Promise(ok=>setTimeout(()=>ok(null),8000))]);
  if(seq===serial)display(x);
 }catch{if(seq===serial)display(null)}
 finally{if(seq===serial)busy=false}
}
$('allow').onclick=async()=>{
 const a=site;
 if(a&&(await chrome.permissions.contains({origins:[a.pattern]})||await chrome.permissions.request({origins:[a.pattern]})))refresh('allow',a.origin);
};
$('scan').onclick=()=>refresh('scan');
$('retry').onclick=()=>refresh('retry');
function theme(v){$('theme').value=v;document.documentElement.dataset.theme=v==='auto'?(matchMedia('(prefers-color-scheme:dark)').matches?'dark':'light'):v}
$('theme').onchange=()=>chrome.storage.local.set({theme:$('theme').value});
chrome.storage.local.onChanged.addListener(c=>{if(c.theme)theme(c.theme.newValue)});
(async()=>{
 theme((await chrome.storage.local.get('theme')).theme||'auto');
 if(page==='popup')tab=(await chrome.tabs.query({active:true,currentWindow:true}))[0]?.id;
 if(page==='dashboard')tab=Number(location.hash.slice(1))||undefined;
 if(page==='settings')$('preferences').hidden=false;
 $('dash').hidden=page!=='popup';$('prefs').hidden=page==='settings';
 $('dash').href='dashboard.html#'+tab;
 refresh();setInterval(()=>refresh(),1000);
})();
