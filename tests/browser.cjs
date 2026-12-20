'use strict';
const path=require('node:path'),fs=require('node:fs'),os=require('node:os'),http=require('node:http');
const {spawn}=require('node:child_process'),{once}=require('node:events'),assert=require('node:assert/strict');
const {chromium}=require('playwright');
const root=path.resolve(__dirname,'../dist/phishguard-v3');
const origin='chrome-extension://'+require('../extension/identity.json').id;
const exe=process.env.CHROME_FOR_TESTING;assert(exe&&fs.existsSync(exe),'Set CHROME_FOR_TESTING');
const dir=path.resolve(__dirname,'../out/run-'+Date.now());fs.mkdirSync(dir,{recursive:true});
const profile=fs.mkdtempSync(path.join(os.tmpdir(),'pg5g-'));
const out=name=>path.join(dir,name);
const wait=ms=>new Promise(r=>setTimeout(r,ms)),elapsed=t=>performance.now()-t;
let view,ctx,cdp,p,w,backend,phase='init',app,code;
const log={extension:origin,build:require(path.join(root,'build.json')).files['manifest.json'].sha256,tests:[],errors:[],network:0};
log.inventory=require('node:crypto').createHash('sha256').update(fs.readFileSync(path.join(root,'build.json'))).digest('hex');
const save=()=>fs.writeFileSync(out('results.json'),JSON.stringify(log,null,2)+'\n');
const pass=(test,detail=true)=>{assert(detail,test);log.tests.push({test,detail});save();console.log(test)};
async function until(f,label,limit=6000){
 const end=performance.now()+limit;
 while(performance.now()<end){const a=await f().catch?.(()=>null)??null;if(a)return a;await wait(90)}
 throw Error(label)
}
async function startBackend(){
 backend=spawn(process.env.PG_PYTHON||'python',['-B','backend.py'],{cwd:path.resolve(__dirname,'../backend'),windowsHide:true,stdio:['ignore','pipe','pipe']});
 code=null;
 backend.stdout.on('data',b=>{const m=b.toString().match(/minutes\): ([a-f0-9]{16})/);if(m)code=m[1]});
 await until(async()=>code,'service start');
}
async function endBackend(){
 if(backend&&backend.exitCode===null&&!backend.killed){backend.kill();await Promise.race([once(backend,'exit'),wait(1800)])}
 code=null;
}
async function open(){
 ctx=await chromium.launchPersistentContext(profile,{headless:false,executablePath:exe,viewport:{width:1320,height:910},
 args:['--load-extension='+root,'--disable-extensions-except='+root,'--disable-background-networking','--disable-sync',
 '--disable-default-apps','--disable-component-update','--proxy-server=http://127.0.0.1:1','--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']});
 w=ctx.serviceWorkers()[0]||await ctx.waitForEvent('serviceworker',{timeout:14000});
 assert.equal(w.url(),origin+'/worker.js');
 cdp=await ctx.browser().newBrowserCDPSession();
 p=ctx.pages()[0]||await ctx.newPage();
 log.chrome=ctx.browser().version();
 ctx.on('request',req=>{if(/^https?:/.test(req.url())&&!req.url().startsWith('http://127.0.0.1:'))log.network++});
}
async function main(){
 console.log(dir);save();
 if(process.argv.includes('--demo-only')){
  phase='manual example';
  backend=spawn(process.env.PG_PYTHON||'python',['-u','-B','demo.py'],{cwd:path.resolve(__dirname,'../backend'),windowsHide:true,stdio:['ignore','pipe','pipe']});
  let ready=false;
  backend.stdout.on('data',chunk=>{if(chunk.toString().includes('127.0.0.1:18571'))ready=true});
  await until(async()=>ready,'local demo startup');
  await open();await p.goto('http://127.0.0.1:18571/');
  await openPopup();await view.click('#scan');
  await until(()=>view.evaluate(()=>document.querySelector('#details').innerText.includes('Revision 1')),'observer');
  pass('Manual example initial inspection');
  await view.close();
  await p.locator('button').click();
  const snap=()=>w.evaluate(()=>[...current.values()][0]?.data);
  await until(async()=> (await snap())?.kinds.includes('password'),'dynamic password kind');
  const a=await snap();
  pass('Read-only synthetic field',a.action&&await p.locator('input').evaluate(x=>x.readOnly));
  await p.locator('button').click();
  await until(async()=> (await snap())?.field>a.field,'manual replacement');
  pass('Fresh field generation');
  await p.screenshot({path:out('example.png')});
  await openPopup();
  await until(()=>view.evaluate(()=>document.querySelector('#details').innerText.includes('Password')),'field visible');
  await view.screenshot({path:out('observation.png')});
  pass('Current popup and observation-only state',await view.evaluate(()=>document.querySelector('#state').innerText.includes('Analysis unavailable')));
  pass('No observed external requests',log.network===0);
  return;
 }
 app=http.createServer((req,res)=>{
  res.writeHead(200,{'Content-Type':'text/html','Cache-Control':'no-store'});
  res.end(req.url==='/blank'?'<html><body></body></html>':'<!doctype html><html lang="en"><title>Orchard visits</title><body><h1>Public visitor guide</h1><p>Review a workshop reservation</p><form method="post"><input type="password" autocomplete="current-password"><button>Continue</button></form></body></html>');
 });
 app.listen(0,'127.0.0.1');await once(app,'listening');
 const site='http://127.0.0.1:'+app.address().port;
 phase='launch';await open();
 pass('Unpacked build and stable worker');
 await p.goto(site+'/guide');
 await w.evaluate(()=>chrome.storage.local.set({theme:'light'}));
 phase='toolbar';await openPopup();
 await until(()=>view.evaluate(()=>document.querySelector('#host').textContent==='127.0.0.1'),'tab hostname');
 await view.click('#scan');
 const details=()=>view.evaluate(()=>document.querySelector('#details').innerText);
 await until(async()=>/Revision 1/.test(await details()),'initial evidence');
 pass('Popup and current document',/Password/.test(await details()));
 await view.screenshot({path:out('popup.png')});
 await view.click('#approve');await wait(700);console.log('approval',await view.evaluate(()=>document.querySelector('#note').innerText));
 pass('Explicit site list',(await w.evaluate(async()=> (await chrome.storage.local.get('sites')).sites?.length))===1);
 const dashReady=ctx.waitForEvent('page',{timeout:5000});
 await view.click('#dashboard');
 const dashboard=await dashReady;
 await dashboard.waitForSelector('#components',{state:'attached',timeout:4000});
 const id=Number(new URL(dashboard.url()).hash.split('=')[1]);
 const read=async tab=>dashboard.evaluate(id=>chrome.runtime.sendMessage({op:'read',id}),tab);
 const status=async()=> (await read(id))?.data;
 const scan=async tab=>dashboard.evaluate(id=>chrome.runtime.sendMessage({op:'scan',id}),tab);
 await until(status,'dashboard state');
 await dashboard.screenshot({path:out('dashboard.png')});
 pass('Dashboard, icon and component section',await dashboard.locator('#components').count()===1&&await dashboard.locator('img').first().evaluate(img=>img.naturalWidth>0));
 phase='mutation';
 const before=await status();
 await p.evaluate(()=>document.body.classList.add('quiet'));
 await wait(400);pass('Cosmetic mutation deduplicated',(await status()).rev===before.rev);
 await p.evaluate(()=>document.querySelector('input').replaceWith(document.querySelector('input').cloneNode(true)));
 await until(async()=> (await status())?.field>before.field,'new field');
 pass('Same-kind field replacement');
 await p.evaluate(()=>document.querySelector('form').insertAdjacentHTML('beforeend','<input autocomplete="one-time-code"><input autocomplete="cc-number">'));
 await until(async()=> (await status())?.kinds.length===3,'new kinds');
 pass('Dynamic OTP and payment metadata');
 phase='action';
 await p.bringToFront();
 await p.evaluate(()=>{
   window.completed=false;
   document.querySelector('form').addEventListener('submit',e=>{window.completed=!e.defaultPrevented;e.preventDefault()});
 });
 await p.locator('input').first().fill('PG_INERT_5G');
 await p.locator('button').click();
 await until(async()=> (await status())?.change==='Submit observed','submission');
 pass('Normal form behavior',await p.evaluate(()=>window.completed));
 pass('No marker in status or extension storage',!JSON.stringify([await status(),await w.evaluate(async()=>[await chrome.storage.local.get(),await chrome.storage.session.get()])]).includes('PG_INERT_5G'));
 const old=await w.evaluate(id=>current.get(id).doc,id);
 await p.reload();
 await until(async()=> (await status())?.rev===1,'same URL');
 pass('Automatic observation and reload',old!==await w.evaluate(id=>current.get(id).doc,id));
 phase='tabs';
 const second=await ctx.newPage();await second.goto(site+'/blank');
 const tab2=await w.evaluate(async()=> (await chrome.tabs.query({active:true,currentWindow:true}))[0].id);
 await until(async()=> (await read(tab2))?.data?.issue,'missing text');
 pass('Isolated tabs and incomplete document',tab2!==id&&!(await status()).issue);
 const restricted=await ctx.newPage();await restricted.goto('chrome://version/');
 const rid=await w.evaluate(async()=> (await chrome.tabs.query({active:true,currentWindow:true}))[0].id);
 pass('Unsupported internal URL',!!(await scan(rid))?.error);await restricted.close();
 await second.close();
 phase='rescan';await p.bringToFront();
 for(let i=2;i<=5;i++){await scan(id);await until(async()=> (await status())?.rev>=i,'rescan')}
 pass('Four manual rescans');
 log.extractMs=(await status()).elapsed;
 pass('Stale and duplicate updates refused',await w.evaluate(async id=>{
  const v=current.get(id),sender={id:chrome.runtime.id,tab:{id},documentId:v.doc,frameId:0,documentLifecycle:'active',origin:v.site,url:v.site+'/'};
  const m={...v.data,key:v.key,op:'update',epoch};
  const before=v.data;
  await receive(m,sender);await receive({...m,rev:m.rev-1},sender);
  await receive({...m,rev:m.rev+1},{...sender,documentId:'retired'});
  await receive({...m,rev:m.rev+1,epoch:'retired'},sender);
  return v.data===before;
 },id));
 phase='auth';
 const opt=await ctx.newPage();await opt.goto(origin+'/settings.html');
 await opt.selectOption('#theme','dark');
 const connect=async key=>{await opt.fill('#code',key);await opt.click('#pair')};
 const reports=async msg=>until(async()=> (await opt.textContent('#service'))===msg,msg);
 await startBackend();
 await connect('0000000000000000');await reports('Authentication failed');pass('Invalid pairing rejected');
 await connect(code);await reports('Authenticated');pass('Authenticated Flask diagnostics');
 await opt.screenshot({path:out('settings.png')});
 await endBackend();
 await opt.click('#health');await reports('Disconnected');pass('Service outage');
 await startBackend();await opt.click('#health');await reports('Authentication failed');
 await connect(code);await reports('Authenticated');pass('Fresh pairing after service restart');
 await opt.click('#disconnect');await reports('Not paired');await endBackend();
 phase='worker';
 const sw=await ctx.newCDPSession(p);
 let version,stopped=false;
 sw.on('ServiceWorker.workerVersionUpdated',({versions})=>{
  for(const v of versions)if(v.scriptURL===origin+'/worker.js'){
   if(v.runningStatus==='running')version=v.versionId;
   if(version===v.versionId&&v.runningStatus==='stopped')stopped=true;
  }
 });
 await sw.send('ServiceWorker.enable');await until(async()=>version,'version');
 await sw.send('ServiceWorker.stopWorker',{versionId:version});await until(async()=>stopped,'stop');
 pass('Worker retirement clears state',!(await status()));
 await p.evaluate(()=>document.querySelector('p').textContent='Review updated schedule');
 await until(async()=> (await status())?.change==='Worker restored','restart');
 pass('Rebind on fresh evidence');
 phase='restart';await ctx.close();ctx=null;await open();
 const cfg=await w.evaluate(()=>chrome.storage.local.get());
 pass('Profile restart retains theme and opt-in',cfg.theme==='dark'&&cfg.sites.length===1);
 await p.goto(site+'/guide');
 await until(()=>w.evaluate(()=>[...current.values()].some(x=>x.data?.rev===1)),'new browser');
 pass('New document after browser restart');
 const prefs=await ctx.newPage();await prefs.goto(origin+'/settings.html');
 await prefs.click('#sites button',{timeout:5000});await wait(550);
 pass('Revocation',await w.evaluate(async()=>!(await chrome.storage.local.get('sites')).sites.length&&!current.size&&!(await chrome.scripting.getRegisteredContentScripts()).length));
 pass('No observed external requests',log.network===0);
}
main().catch(e=>{log.errors.push({phase,name:e.name,reason:e.message.split('\n')[0].replace(/[0-9a-f]{16,}/gi,'�').slice(0,130),where:e.stack?.match(/browser\.cjs:\d+:\d+/)?.[0]});console.error(log.errors);process.exitCode=1}).finally(async()=>{
 try{await endBackend();if(ctx)await ctx.close();if(app)app.close()}catch(e){log.errors.push({close:e.name})}
 try{
  assert(path.dirname(profile)===os.tmpdir()&&/^pg5g-[\w-]{6}$/.test(path.basename(profile)));
  assert(!fs.lstatSync(profile).isSymbolicLink()&&fs.realpathSync(profile).toLowerCase()===profile.toLowerCase());
  fs.rmSync(profile,{recursive:true,maxRetries:5,retryDelay:350});log.removed=!fs.existsSync(profile);
 }catch(e){log.retained=profile;log.errors.push({cleanup:e.code||e.name});process.exitCode=1}
 save();console.log('cleanup',log.removed);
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
