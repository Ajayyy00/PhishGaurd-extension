'use strict';
// Phase 5F-R simulated detector. The only callers are the local CDP harness and
// the allowlisted Phase 5A observer. No site labels, model calls or network.
importScripts('catalog.js');
let slot;
function retire() {
  const old=slot;
  slot=null;
  if(old?.port)try{old.port.disconnect();}catch{}
}
globalThis.lab5f={
  arm(tab,id,arm){
    if(!Number.isInteger(tab)||!Number.isInteger(id)||!catalog4d[id]||![1,2,5].includes(arm))throw Error('plan');
    retire();
    slot={tab,id,arm,log:[],rev:0,sent:0,count:0,port:null};
  },
  read(tab){return slot?.tab===tab?slot.log:[];}
};
chrome.tabs.onRemoved.addListener(tab=>{if(slot?.tab===tab)retire();});
chrome.webNavigation.onCommitted.addListener(e=>{
  if(slot?.tab===e.tabId && e.frameId===0 && slot.doc && e.documentId!==slot.doc)retire();
});
for(const event of [chrome.webNavigation.onHistoryStateUpdated,chrome.webNavigation.onReferenceFragmentUpdated]){
  event.addListener(e=>{
    if(slot?.tab===e.tabId && e.frameId===0 && e.documentId===slot.doc)slot.send({type:'route'});
  });
}
chrome.runtime.onConnect.addListener(port=>{
  const s=port.sender,p=slot,doc=s?.documentId,frame=s?.frameId,tab=s?.tab?.id;
  const row=p&&catalog4d[p.id];
  if(!row||p.port||p.tab!==tab||!doc||frame!==0||port.name!=='time4d'||s.documentLifecycle!=='active'||
     s.id!==chrome.runtime.id||s.url!==row.url||s.origin!==new URL(row.url).origin)return port.disconnect();
  p.doc=doc;p.port=port;
  const trace=o=>{if(p.log.length<128)p.log.push({...o,tab,frame,doc});};
  port.onDisconnect.addListener(()=>{p.closed=true;});
  p.send=m=>{if(p===slot&&!p.closed)try{port.postMessage(m);}catch{p.closed=true;}};
  async function current(url){
    try{
      const f=await chrome.webNavigation.getFrame({tabId:tab,frameId:0});
      return p===slot&&!p.closed&&f?.documentLifecycle==='active'&&f.documentId===doc&&f.url===url;
    }catch{return false;}
  }
  port.onMessage.addListener(async m=>{
    if(p!==slot||p.closed)return;
    if(m.event==='ready'&&!p.ready){
      if(!await current(row.url))return;
      p.ready=true;p.send({type:'arm',id:p.id,arm:p.arm});return;
    }
    if(!p.ready)return;
    if(['revision','invalid'].includes(m.event)){
      if(m.rev!==p.rev+1){trace({event:'badRevision'});return;}
      p.rev=m.rev;p.field=m.field;
    }
    if(m.event!=='request'){trace(m);return;}
    const {snapshot,rev,field,t}=m;
    const stage=row.states.findIndex(x=>JSON.stringify(x)===JSON.stringify(snapshot));
    if(stage<0||rev!==p.rev||rev<=p.sent||!Number.isInteger(field)||field!==p.field||p.count>=3){
      trace({event:'rejected',rev,field,t});return;
    }
    p.sent=rev;p.count++;
    const hold=[5,timing.staleDelay,row.delay][stage],answer=stage===0?row.initial:row.final;
    const details={stage,rev,field,hold};
    const start=performance.now();
    trace({event:'request',...details,t});
    if(!await current(snapshot.url)||p.rev!==rev||p.field!==field){
      trace({event:'staleBeforeSend',...details});return;
    }
    await new Promise(r=>setTimeout(r,Math.max(0,hold-(performance.now()-start))));
    const active=await current(snapshot.url);
    const ms=performance.now()-start;
    if(!active||rev!==p.rev||field!==p.field||p.sent!==rev){
      trace({event:'staleReply',...details,ms});return;
    }
    trace({event:'reply',...details,ms,...answer});
    p.send({type:'result',rev,field,...answer});
  });
});
