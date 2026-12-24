'use strict';
// Independent browser verification. Never imported by the installation.
const fs=require('fs'),path=require('path'),os=require('os'),assert=require('node:assert/strict'),crypto=require('crypto');
const {execFileSync}=require('child_process');
const {chromium}=require(path.join(os.homedir(),'.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright'));
const {origins}=require('../phase5c/local.cjs'),plan=require('../run1p/plan.json');

// Restoration. Two openings of one fresh profile. No Playwright in the installation.
const mode=process.argv[2],python=process.env.RESTORE_PYTHON||path.resolve('../../../optimize-venv/Scripts/python.exe');
assert.equal(mode,'protected');
const stamp=mode+'-'+Date.now();
const directory=process.env.RESTORE_GALLERY;
assert(/^MultimodalRestoration_\d{8}-\d{6}$/.test(directory));
const dir=path.resolve('../../screenshot',directory);
const groups='Baseline Installation Backend Model_Initialization Live_Inference Dynamic_Reassessment Adaptive_Inference Memory_Profiling Latency Component_Comparison Numerical_Parity Popup Dashboard Settings Browser_Restart Backend_Recovery Failures Public'.split(' ');
const file='benchmarks/'+stamp+'.json';
const log={mode,shots:[],rows:[],errors:[],launches:[],tests:[],network:0,samples:[],stages:[]};
const save=()=>fs.writeFileSync(file,JSON.stringify(log,null,2)+'\n');
assert(!fs.existsSync(file));
const lab=require('./tests/authorized.cjs');
const base=lab.claim();
const profile=path.join(base,'profile'),root=path.join(base,'extension');
let origin,service;
const section=i=>String(i).padStart(2,'0')+'_'+groups[i-1];

let p,ctx,cdp,w,view,settings,remote,scenario='start',debug,launch,server;
const wait=ms=>new Promise(r=>setTimeout(r,ms)),elapsed=t=>performance.now()-t;
async function until(f,label,ms=13000){
 const start=performance.now();
 while(elapsed(start)<ms){let x;try{x=await f()}catch{}if(x)return x;await wait(120)}
 throw Error(label);
}
async function shot(obj,n,name){
 const target=section(n)+'/'+stamp+'-'+name+'.png';
 fs.mkdirSync(path.dirname(path.join(dir,target)),{recursive:true});
 await obj.screenshot({path:path.join(dir,target)});
 log.shots.push({target,scenario,mode,at:new Date().toISOString()});save()
}
function ok(test,pass=true){assert(pass,test);log.tests.push(test);save()}

async function sample(stage){
 const processes=(await cdp.send('SystemInfo.getProcessInfo')).processInfo;
 const measured=JSON.parse(execFileSync(python,['-B','tests/chrome_stats.py',...processes.map(x=>String(x.id))],{windowsHide:true}));
 log.samples.push({...measured,stage,launch});save();
}
async function open(){
 const t=performance.now();
 const childEnv={...process.env};
 delete childEnv.RESTORE_SESSION;delete childEnv.RESTORE_RIGHTS;
 ctx=await chromium.launchPersistentContext(profile,{env:childEnv,headless:false,
  executablePath:path.resolve('../../../main-verification-2026-10-24/browser-runtime/chrome-win64/chrome.exe'),
  viewport:{width:1280,height:920},args:['--load-extension='+root,'--disable-extensions-except='+root,...server.flags]});
 cdp=await ctx.browser().newBrowserCDPSession();
 p=ctx.pages()[0]||await ctx.newPage();
 ctx.on('request',r=>{if(/^https?:/.test(r.url())&&!plan.urls.includes(r.url().split('#')[0])&&!/^http:\/\/127.0.0.1:18572\/v1\/(embed|reserve|health)$/.test(r.url())&&!r.url().endsWith('/favicon.ico'))log.network++});
 log.launches.push({version:ctx.browser().version(),ms:elapsed(t)});save();
 {
   w=ctx.serviceWorkers().find(x=>x.url()===origin+'/worker.js')||await ctx.waitForEvent('serviceworker',{timeout:12000});
   assert.equal(w.url(),origin+'/worker.js');
   await service.pair(w);
   settings=await ctx.newPage();await settings.goto(origin+'/settings.html');
   settings.setDefaultTimeout(8000);
 }
 await sample('open')
}
async function api(tab,op='view',extra={}){
 return settings.evaluate(m=>chrome.runtime.sendMessage(m),{tab,op,...extra})
}
async function tabId(){
 await p.bringToFront();
 return w.evaluate(async()=> (await chrome.tabs.query({active:true,currentWindow:true}))[0].id)
}
async function ready(){
 await api(null,'retry');
 await until(async()=>{const x=await api(null);log.stages=x?.diagnostics||[];if(x?.ready){(log.readyStages??=[]).push({scenario,launch,at:Date.now(),stages:log.stages})}return x?.ready},'readiness',55000);
 await connectProbe();
}
// Read once from the ephemeral validation build, never from the installed UI.
async function connectProbe(){
 debug=()=>w.evaluate(()=>{const v=globalThis.__one;delete globalThis.__one;return v});
}
function instrument(){
 // Chrome does not always list offscreen child workers as CDP targets.
 // Include a validation tuple only inside this private test channel.
 const patch=(file,a,b)=>{
  const f=path.join(root,file),src=fs.readFileSync(f,'utf8');
  assert.equal(src.split(a).length,2);
  fs.writeFileSync(f,src.replace(a,b))
 };
 patch('engine.mjs','let margins;', 'let margins,comparison;');
 patch('engine.mjs','margins=actual.margins;', 'margins=actual.margins;comparison=actual;');
 patch('engine.mjs','return {...result,owner,binding','return {...result,comparison,owner,binding');
 patch('worker.js','row.result={...result,slot:',`globalThis.__one=[rev,m.s.url,{text:m.s.text,lex:m.s.lex},{text:m.s.body,features:m.s.context},result.comparison];
  delete result.comparison;row.result={...result,slot:`);
 log.instrumented=Object.fromEntries(['engine.mjs','worker.js'].map(k=>[k,crypto.createHash('sha256').update(fs.readFileSync(path.join(root,k))).digest('hex')]));
}

function bindingOK(a,b){
 return !!a&&!!b&&['doc','epoch','instance','route','field','tab','rev'].every(k=>a[k]!==undefined&&a[k]===b[k]);
}
function visible(){
 const x=document.querySelector('#signal').dataset;
 return {binding:JSON.parse(x.binding||'null'),state:x.state,why:x.reason}
}
async function checkSurface(surface,binding,result){
 const state=result?.state||'missing',why=result?.why||'';
 await until(async()=>{
  const v=await surface.evaluate(visible);
  return bindingOK(v.binding,binding)&&v.state===state&&v.why===why
 },'surface binding',7500);
 return true
}
async function dashboard(id,binding,r){
 const d=await ctx.newPage();
 try{
  await d.goto(origin+'/dashboard.html#'+id);
  await checkSurface(d,binding,r);
  await shot(d,13,scenario);
  if(log.rows.length===4)await shot(d.locator('#components'),7,scenario);
 }finally{await d.close()}
}
async function observe(id,rev,n,action){
 await action();

 const x=await until(async()=>{
  const x=await api(id);
  log.last={scenario,permitted:x?.permitted,ready:x?.ready,step:x?.step,rev:x?.data?.rev,pending:x?.data?.pending};
  return x?.data?.rev===rev&&!x.data.pending&&x
 },'assessment',40000);
 const d=x.data,r=d.result,b=d.binding;
 const row={scenario,launch,binding:b,change:d.change,kinds:d.kinds,extraction:d.extraction,
  slot:r?.slot,state:r?.state||'unavailable',why:r?.why||d.error,hits:r?.hits,ms:r?.ms,
  validated:r?.validated,workerMs:r?.workerMs,backendMs:r?.backendMs,ownerBound:!!r&&bindingOK(b,r.binding)};
 log.rows.push(row);save();
 assert(b.tab===id&&b.rev===rev&&b.field===d.field&&b.epoch&&b.doc&&b.instance);
 if(rev>1){
  const prev=log.rows.at(-2).binding;
  assert(prev.doc===b.doc&&prev.instance===b.instance&&prev.epoch===b.epoch);
  assert.equal(b.field,prev.field+Number(['add','replace','otp','card'].includes(scenario)));
 }else assert(!log.rows.slice(0,-1).some(z=>z.binding.doc===b.doc));
 if(r)assert(row.ownerBound);
 if(r){
  const v=await debug();
  assert(v&&v[0]===rev&&v[1]===p.url().split('#')[0]);
  assert.equal(v[4].B===null?'uncertain':v[4].B?'phishing':'legitimate',r.state);
  assert.equal(v[4].why,r.why);
  // Send transient tuples only to the permission-checked parent process.
  process.stdout.write(JSON.stringify([r.slot,...v])+'\n');
 }
 if(!view)await openPopup();
 row.popup=await checkSurface(view,b,r);
 await shot(view,n,scenario);await view.close();
 await dashboard(id,b,r);
 row.dashboard=true;save();
}
async function visit(index,n){
 await p.goto(plan.urls[index],{waitUntil:'load'});
 const id=await tabId();
 await observe(id,1,n,async()=>{
  if(!(await api(id)).permitted){
   await openPopup();
   await until(()=>view.evaluate(()=>!document.querySelector('#allow').hidden),'permission');
   await shot(view,12,scenario+'-consent');await view.click('#allow');
  }
 });
 return id;
}
async function run(){
 for(const [i,k] of plan.ids.entries())assert.equal(crypto.createHash('sha256').update(require('../phase5c/fixtures.cjs').html(k)).digest('hex'),plan.hashes[i]);
 assert.equal(crypto.createHash('sha256').update(fs.readFileSync('../run1p/demo.py')).digest('hex'),plan.demo);
 origin=lab.make(root);
 instrument();
 server=await origins();service=await lab.start(origin,python);launch=1;scenario='startup';await open();
 {
  const install=await ctx.newPage();await install.goto('chrome://extensions/?id='+new URL(origin).hostname);
  await wait(750);await shot(install,2,'installation');await install.close();
  await shot(settings,3,'connecting');await ready();await wait(1200);
  ok('authenticated owner');await shot(settings,4,'owner');
  await settings.selectOption('#theme','dark');await wait(200);await shot(settings,14,'dark');
 }
 scenario='local';
 const first=await visit(0,5);

 await sample('initial');
 for(const [index,name] of ['add','replace','manual','otp','card','route'].entries()){
  scenario=name;
  await observe(first,index+2,6,async()=>{
   if(index<2)await p.locator('button').click();
   else if(name==='manual'){{await openPopup();await view.click('#scan')}}
   else if(name==='route')await p.evaluate(()=>history.pushState({},'','#section'));
   else await p.evaluate(ac=>{const e=document.createElement('input');e.readOnly=true;e.autocomplete=ac;document.querySelector('form').replaceChildren(e)},name==='otp'?'one-time-code':'cc-number')
  });
 }
 await sample('changed');
 scenario='reload';await p.reload();await observe(first,1,6,async()=>{});
 const firstPage=p;
 p=await ctx.newPage();
 for(const i of [1,2,3,4,5,6]){
  scenario=String(plan.ids[i-1]);await visit(i,5)
 }
 ok('Tab isolation',(await api(first)).data?.rev===1);
 await sample('tabs');await firstPage.close();await wait(500);await sample('closed');
 scenario='outage';
 {
  const active=await tabId();await settings.bringToFront();
  const before=service;service=null;
  await Promise.race([before.stop(),wait(20000).then(()=>{throw Error('shutdown')})]);
  await until(async()=>!(await api(active,'retry'))?.ready,'outage');
  await wait(1250);await shot(settings,16,'disconnected');
  ok('No stale result after outage',!(await api(active))?.data?.result);
  service=await lab.start(origin,python);await service.pair(w);
  await ready();await wait(1300);await shot(settings,16,'recovered');
  ok('No revived state',!(await api(active)).data?.result);
  scenario='worker';
  const old=log.rows.at(-1).binding.epoch;
  const sw=await ctx.newCDPSession(p);
  let version,stopped=false;
  sw.on('ServiceWorker.workerVersionUpdated',({versions})=>{
   for(const v of versions)if(v.scriptURL===origin+'/worker.js'){
    if(v.runningStatus==='running')version=v.versionId;
    if(version===v.versionId&&v.runningStatus==='stopped')stopped=true;
   }
  });
  await sw.send('ServiceWorker.enable');await until(()=>version,'worker version');
  await sw.send('ServiceWorker.stopWorker',{versionId:version});await until(()=>stopped,'stop');
  await sw.detach();ok('Worker stopped');await settings.reload();
  w=await until(async()=>{
   const sw=ctx.serviceWorkers().find(x=>x.url()===origin+'/worker.js');
   return sw&&await sw.evaluate(()=>!!epoch&&epoch!==undefined)&&await sw.evaluate(()=>epoch)!==old&&sw
  },'worker epoch');
  ok('Cleared on restart',!(await api(active))?.data);
  await service.pair(w);await ready();ok('Fresh worker epoch',await w.evaluate(()=>epoch)!==old);
  await wait(1300);await shot(settings,16,'worker');
 }
 await p.goto('about:blank');await ctx.close();ctx=null;view=null;
 launch=2;scenario='restart';await open();
 {
  await ready();await wait(1300);await shot(settings,15,'reopened');
  ok('Restored theme',await settings.inputValue('#theme')==='dark')
 }
 for(const i of [7,8,9,10]){
  scenario=String(plan.ids[i-1]);await visit(i,5)
 }
 await sample('final');
 {
  const id=await tabId();await api(id,'forget',{origin:new URL(p.url()).origin});
  const x=await api(id);ok('Permission removed',!x.permitted&&!x.data);
  await wait(1250);await shot(settings,18,'end');
 }
 ok('No unexpected page requests',!log.network);
 assert.deepEqual(log.rows.map(x=>x.scenario),plan.schedule.flat().map(String));
}
run().catch(async e=>{
 log.errors.push({scenario,type:e.name,step:e.stack?.match(/controller\.cjs:\d+:\d+/)?.[0],code:/^[a-zA-Z ]{1,42}$/.test(e.message)?e.message:'controller'});
 try{await shot(view||settings,17,'failure')}catch{}
 process.exitCode=1
}).finally(async()=>{
 save();
 try{await ctx?.close()}finally{
  server?.close();await service?.stop();
  save();
 }
});
async function openPopup(){
  if (view) await view.close();
  await p.bringToFront();
  await w.evaluate(()=>chrome.action.openPopup());
  const target=await until(async()=> (await cdp.send('Target.getTargets')).targetInfos.find(t=>t.url===origin+'/popup.html'),'toolbar popup',3500);
  const {sessionId}=await cdp.send('Target.attachToTarget',{targetId:target.targetId,flatten:false});
  let counter=0,closed=false;
  const send=(method,params={})=>new Promise((resolve,reject)=>{
    const id=++counter;
    const finish=(e,v)=>{clearTimeout(timer);cdp.off('Target.receivedMessageFromTarget',handler);e?reject(e):resolve(v);};
    const handler=packet=>{
      if(packet.sessionId!==sessionId) return;
      const msg=JSON.parse(packet.message);
      if(msg.id===id) finish(msg.error?Error(msg.error.message):null,msg.result);
    };
    const timer=setTimeout(()=>finish(Error('Popup command timeout')),2400);
    cdp.on('Target.receivedMessageFromTarget',handler);
    cdp.send('Target.sendMessageToTarget',{sessionId,message:JSON.stringify({id,method,params})}).catch(finish);
  });
  const evaluate=async expression=>{
    const r=await send('Runtime.evaluate',{expression,userGesture:true,returnByValue:true});
    if(r.exceptionDetails)throw Error('Popup evaluation failed');
    return r.result.value;
  };
  const detach=packet=>{
    if(packet.sessionId===sessionId){closed=true; cdp.off('Target.detachedFromTarget',detach);}
  };
  cdp.on('Target.detachedFromTarget',detach);
  view={isClosed:()=>closed,close:async()=>{
    const began=performance.now();
    if(!closed) void evaluate('window.close()').catch(()=>{});
    await until(async()=>!(await cdp.send('Target.getTargets')).targetInfos.some(t=>
      t.targetId===target.targetId || t.url===origin+'/popup.html'),'popup target closed',3500);
    cdp.off('Target.detachedFromTarget',detach);
    closed=true;
    (log.popupClosures??=[]).push({targetGone:true,ms:elapsed(began)});
    view=null;
  },evaluate:fn=>evaluate('('+fn.toString()+')()'),
    click:selector=>evaluate('document.querySelector('+JSON.stringify(selector)+').click()'),
    screenshot:async({path})=>fs.writeFileSync(path,Buffer.from((await send('Page.captureScreenshot',{format:'png'})).data,'base64'))};
  await until(()=>evaluate('document.readyState==="complete"'),'popup ready');
}
