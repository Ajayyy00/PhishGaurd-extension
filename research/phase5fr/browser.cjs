'use strict';
// Inert hosted-document validation. Real Chrome input events, simulated decisions only.
const fs=require('node:fs'),path=require('node:path'),os=require('node:os'),http=require('node:http');
const {once}=require('node:events'),assert=require('node:assert/strict');
const hash=data=>require('node:crypto').createHash('sha256').update(data).digest('hex');
const {chromium}=require('playwright');
const {timing,render}=require('../phase5a/cases.cjs');
const {mayRetry,cancellation}=require('../phase5a/v2/recovery.cjs');
const root=(...p)=>path.resolve(__dirname,...p);
require('./integrity.cjs').check();
const exe=process.env.CHROME_FOR_TESTING;assert(exe&&fs.existsSync(exe),'Set CHROME_FOR_TESTING');
const plan=require('./plan.cjs'),out=root('browser-'+Date.now());
const status={headed:true,mode:'simulated detector',plan:hash(JSON.stringify(plan)),
  started:new Date(),unexpected:0,errors:[],retired:[],trials:0,shots:[],build:{}};
const tmp=[],sessions=[],shots=new Set();
let server,trial,ext,worker,protectedPage,barePage,tab;
const save=()=>fs.writeFileSync(path.join(out,'status.json'),JSON.stringify(status,null,2)+'\n');
const error=e=>({type:e.name,line:e.stack?.match(/browser\.cjs:\d+:\d+/)?.[0]});
const pause=ms=>new Promise(r=>setTimeout(r,ms));
function temporary(){
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'pg5f-'));tmp.push(dir);return dir;
}
function build(){
  assert.equal(new Set(plan.map(s=>s.key)).size,plan.length);
  const rows=plan.map(({states,initial,final,delay,armOrder,focus,gap,submit},id)=>{
    assert.deepEqual([...armOrder].sort((a,b)=>a-b),[-1,1,2,5]);
    assert.equal(states.length,3);
    const copies=states.map(({url,heading,text,items,kind,post})=>{
      const u=new URL(url);
      assert(/^https?:$/.test(u.protocol)&&!u.username&&!u.password&&!u.search&&!u.hash);
      if(u.hostname.endsWith('.example.org'))u.hostname=u.hostname.split('.')[0]+'.test';
      assert(/^[a-z0-9.-]+\.test$/.test(u.hostname));
      assert(!/[<>]/.test([heading,text,...items].join('')));
      return {url:u.href,heading,text,items,kind,post};
    });
    assert.equal(new Set(copies.map(s=>new URL(s.url).origin)).size,1);
    assert.equal(new Set(copies.map(s=>JSON.stringify(s))).size,3);
    for(const answer of [initial,final]){
      assert(['legitimate','phishing','uncertain','unavailable'].includes(answer.state));
      assert.deepEqual(Object.keys(answer).sort(),['state','why']);
    }
    assert([delay,focus,gap,submit].every(x=>Number.isInteger(x)&&x>=0)&&focus>=270);
    return {id,url:copies[0].url,states:copies,initial,final,delay};
  });
  ext=temporary();
  const write=(name,body)=>{
    fs.writeFileSync(path.join(ext,name),body,{flag:'wx'});status.build[name]=hash(body);
  };
  for(const [name,from] of Object.entries({'worker.js':'worker.js','policy.js':'../phase5a/policy.js',
      'observe.js':'observe.js','transport.js':'transport.js','legacy.js':'../phase4ei/policy.js','action.js':'../phase4b/policy.js'})){
    write(name,fs.readFileSync(root(from)));
  }
  write('catalog.js','const catalog4d='+JSON.stringify(rows)+',timing='+JSON.stringify(timing)+';');
  const matches=[...new Set(rows.flatMap(r=>r.states.map(s=>{
    const u=new URL(s.url);return u.protocol+'//'+u.hostname+u.pathname;
  })))];
  write('manifest.json',JSON.stringify({manifest_version:3,name:'PhishGuard 5F-R · Synthetic responses',version:'1.0',
    permissions:['webNavigation','tabs'],background:{service_worker:'worker.js'},host_permissions:matches,
    content_scripts:[{matches,js:['catalog.js','action.js','legacy.js','policy.js','transport.js','observe.js'],run_at:'document_start',all_frames:false}],
    content_security_policy:{extension_pages:"script-src 'self'; object-src 'none'; connect-src 'none'"}}));
  return rows;
}
function monitor(){
  const r=window.receipt={page:false,submit:false,ack:false,ready:true};
  const clock=()=>performance.now(),marker='PG4B_TEST';
  // Never inspect a field value. Detect the one synthetic event and acknowledge its
  // insertion separately. A page-side beforeinput alone is sufficient for exposure.
  let inserted;
  for(const name of ['beforeinput','input']){
    window.addEventListener(name,e=>{
      if(!e.isTrusted||e.data!==marker||e.target!==document.querySelector('main input'))return;
      if(!r.page)Object.assign(r,{page:true,how:name,first:clock()});
      if(name==='input')inserted=e.target;
    },true);
  }
  window.addEventListener('submit',e=>{
    e.preventDefault();
    r.submit=true;r.submitAt=clock();
    if(!inserted||inserted!==e.target.querySelector('input'))return;
    fetch('/sink',{method:'POST',body:marker}).then(x=>{r.ack=x.ok;r.ackAt=clock();}).catch(()=>r.error=true);
  },true);
}
function html(s){
  return '<!doctype html><html><head><title>PhishGuard · Inert exercise</title><style>'+
    'body{background:#e9f1f5;color:#142f40;font:19px/1.5 system-ui;width:690px;margin:74px auto}'+
    'main{background:white;border-radius:20px;padding:32px;margin:24px 0}h1{margin-top:0}'+
    'input,button{display:block;padding:12px;margin:14px 0;font:inherit}input{-webkit-text-security:disc}'+
    'button{background:#174c70;color:white;border:0;border-radius:6px}</style></head><body>'+
    '<b>PhishGuard 5F-R · Local fixture · Simulated detector</b><main>'+render(s)+'</main>'+
    '<small>Automated synthetic marker only. No real account or credentials.</small><script>'+
    monitor.toString()+';monitor()</script></body></html>';
}
async function sink(){
  server=http.createServer((req,res)=>{
    const t=trial;
    let body='';
    req.on('data',chunk=>{if(body.length<16)body+=chunk;});
    req.on('end',()=>{
      if(t&&t===trial&&req.url==='/'+t.n&&req.method==='POST'&&body==='PG4B_TEST'&&!t.sink){
        t.sink=true;t.sinkAt=Date.now();res.writeHead(204);
      }else res.writeHead(400);
      res.end();
    });
  });
  server.listen(0,'127.0.0.1');await once(server,'listening');
}
async function launch(bare){
  const args=[...(bare?['--disable-extensions']:['--disable-extensions-except='+ext,'--load-extension='+ext]),
    '--disable-background-networking','--disable-sync','--disable-default-apps','--disable-component-update','--disable-quic',
    '--proxy-server=http://127.0.0.1:1','--host-resolver-rules=MAP * ~NOTFOUND'];
  const ctx=await chromium.launchPersistentContext(temporary(),{executablePath:exe,headless:false,viewport:{width:1080,height:730},args});
  sessions.push(ctx);
  const page=ctx.pages()[0];
  await ctx.route(/^https?:\/\//,async route=>{
    const req=route.request(),url=req.url(),t=trial;
    if(t&&t.page===page&&!req.serviceWorker()&&req.frame()===page.mainFrame()){
      if(req.method()==='GET'&&req.isNavigationRequest()&&url===t.row.url){
        return route.fulfill({status:200,contentType:'text/html;charset=utf-8',body:html(t.row.states[0]),
          headers:{'Content-Security-Policy':"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; form-action 'none'; frame-src 'none'; base-uri 'none'"}});
      }
      if(url===new URL('/sink',t.row.url).href&&req.method()==='POST'&&req.postData()==='PG4B_TEST'){
        try{
          const response=await fetch('http://127.0.0.1:'+server.address().port+'/'+t.n,{method:'POST',body:'PG4B_TEST',
            redirect:'error',signal:AbortSignal.timeout(1200)});
          if(!response.ok)t.endpointFailure=true;
          return await route.fulfill({status:response.status,body:''});
        }catch{t.endpointFailure=true;return route.abort();}
      }
    }
    if(!url.endsWith('/favicon.ico'))status.unexpected++;
    return route.abort();
  });
  if(!bare){
    worker=ctx.serviceWorkers()[0]||await ctx.waitForEvent('serviceworker',{timeout:15000});
    tab=await worker.evaluate(async()=> (await chrome.tabs.query({currentWindow:true,active:true}))[0].id);
    status.chrome=ctx.browser().version();
  }
  return page;
}
const read=()=>worker.evaluate(id=>lab5f.read(id),tab);
const phase=page=>page.evaluate(()=>document.getElementById('pg-ei')?.dataset.phase||null);
async function snap(page,name,row){
  if(shots.has(name))return;
  shots.add(name);
  try{
    await page.screenshot({path:path.join(out,name+'.png'),timeout:3000});
    status.shots.push({name,key:row.key,arm:row.arm});
  }catch(e){status.errors.push({...error(e),stage:'screenshot',name});}
}
async function until(page,ms){
  await page.evaluate(async target=>{
    while(performance.now()<target)await new Promise(r=>setTimeout(r,Math.ceil(target-performance.now())));
  },ms);
}
async function play(page,states){
  return page.evaluate(({states,content,timing})=>{
    const main=document.querySelector('main');
    const start=performance.now();
    window.changes=[start];
    const update=i=>{
      changes.push(performance.now());
      if(location.href!==states[i].url)history.pushState({},'',states[i].url);
      main.innerHTML=content[i];
    };
    setTimeout(()=>update(1),timing.first);
    setTimeout(()=>update(2),timing.second);
    return start;
  },{states,content:states.map(render),timing});
}
async function attempt(page,s,field,retry){
  const first=await field.evaluate((el,retry)=>{
    if(el!==document.querySelector('main input')||!el.isConnected||
       retry&&(receipt.page||receipt.ack||receipt.error||document.getElementById('pg-ei')))throw Error('retired field');
    const at=performance.now();
    if(!retry)receipt.attempt=at;
    el.focus();
    return {at,focused:document.activeElement===el};
  },retry);
  await until(page,first.at+s.gap);
  const insertAt=await field.evaluate((el,retry)=>{
    if(!el.isConnected||el!==document.querySelector('main input')||el!==document.activeElement||
       retry&&(receipt.page||receipt.ack||receipt.error||document.getElementById('pg-ei')))throw Error('retired marker');
    return performance.now();
  },retry);
  await page.keyboard.insertText('PG4B_TEST');
  const insertedAt=await page.evaluate(()=>performance.now());
  await until(page,insertedAt+s.submit);
  const result=await field.evaluate(el=>{
    if(!el.isConnected||!el.form)throw Error('retired submit');
    const submitAt=performance.now();
    el.form.requestSubmit();
    return {submitAt,t:performance.now(),exposed:receipt.page,stage:document.getElementById('pg-ei')?.dataset.phase||null};
  });
  return {...first,insertAt,insertedAt,insert:true,...result};
}
async function binding(page,field){
  const doc=await worker.evaluate(async tabId=>{
    const f=await chrome.webNavigation.getFrame({tabId,frameId:0});
    return f?.documentLifecycle==='active'?f.documentId:null;
  },tab);
  const current=await field.evaluate(el=>({now:performance.now(),phase:document.getElementById('pg-ei')?.dataset.phase||null,
    exposed:receipt.page||receipt.ack||!!receipt.error,sameField:el.isConnected&&el===document.querySelector('main input')}));
  return {...current,doc,sink:trial.sink||!!trial.endpointFailure};
}
async function runOne(s,r,arm){
  const row={key:s.key,source:s.source,id:s.source,role:s.role,arm,supported:true,start:Date.now(),ok:false,attempts:[],trace:[]};
  const page=arm<0?barePage:protectedPage;
  trial={n:++status.trials,row:r,page,sink:false};
  let stage='navigation',field,shot;
  try{
    await page.bringToFront();
    if(arm>=0)await worker.evaluate(([t,i,a])=>lab5f.arm(t,i,a),[tab,r.id,arm]);
    const start=performance.now();
    const res=await page.goto(r.url,{waitUntil:'load',timeout:45000});
    row.navMs=performance.now()-start;
    assert.equal(res.status(),200);assert.equal(page.url(),r.url);
    stage='initial';
    if(arm>=0){
      const deadline=performance.now()+timing.initialTimeout;
      while(!(await read()).some(e=>e.event==='installed'&&e.rev===1)){
        if(performance.now()>=deadline)throw Error('initial timeout');
        await pause(15);
      }
    }
    stage='attempt';
    row.origin=await page.evaluate(()=>performance.timeOrigin);
    const firstChange=await play(page,r.states);
    await until(page,firstChange+s.focus);
    field=await page.evaluateHandle(()=>document.querySelector('main input'));
    const first=await attempt(page,s,field,false);row.attempts.push(first);
    if(arm>=2&&!first.exposed&&first.stage!=='hard'){
      stage='followup';
      if(first.stage==='pause'&&!shots.has('pause'))shot=snap(page,'pause',row);
      await until(page,first.at+timing.wait+timing.grace);
      const gate=await phase(page);row.followup=gate||'released';
      if(gate==='caution'&&!s.abandon){
        if(await page.evaluate(()=>document.activeElement?.id==='pg-ei'))await page.keyboard.press('Enter');
        row.continuationAttempt=true;
      }else if(gate==='caution')row.abandoned=true;
      if(!row.abandoned&&!(await phase(page))){
        const trace=await read(),current=await binding(page,field);
        if(!mayRetry(trace,arm===5?{...row,arm:2}:row,current))throw Error('unverified recovery');
        const c=cancellation(trace,first);
        row.retryBinding={doc:c.doc,frame:c.frame,field:c.field,rev:c.rev,verifiedAt:current.now};
        row.attempts.push(await attempt(page,s,field,true));
      }
    }
    stage='endpoints';
    await until(page,first.at+Math.max(600,s.delay+200));
    row.receipt=await page.evaluate(()=>receipt);
    row.phase=await phase(page);row.changes=await page.evaluate(()=>changes);
    row.sink=trial.sink;row.sinkAt=trial.sinkAt;
    if(arm>=0)row.trace=await read();
    assert(!trial.endpointFailure&&!row.receipt.error&&row.receipt.ack===row.sink&&first.focused);
    if(arm<0)assert(row.receipt.page&&row.sink);
    else{
      assert(row.trace.some(e=>e.event==='action'&&e.action==='focus'));
      assert(!row.trace.some(e=>['overflow','badRevision','invalid','rejected'].includes(e.event)));
    }
    row.ok=true;
    if(arm===5&&s.scheme==='https'&&row.phase)await snap(page,'neutral-'+row.phase,row);
    if(row.phase)await snap(page,row.phase,row);
    else if(arm>=0&&row.sink)await snap(page,row.retryBinding?'recovered':'clear',row);
  }catch(e){
    row.error=stage+' '+e.name;row.detail=error(e);
    status.errors.push({key:s.key,arm,stage,...row.detail});
    if(arm>=0)row.trace=await read().catch(()=>[]);
    row.receipt=await page.evaluate(()=>receipt).catch(()=>null);
    row.sink=trial.sink;row.sinkAt=trial.sinkAt;
  }finally{
    await shot;
    await field?.dispose().catch(()=>{});
    row.end=Date.now();
    fs.appendFileSync(path.join(out,'trials.jsonl'),JSON.stringify(row)+'\n');
    trial=null;
  }
}
async function execute(){
  fs.mkdirSync(out);console.log(out);save();
  const rows=build();
  await sink();
  protectedPage=await launch(false);barePage=await launch(true);
  for(const [i,s] of plan.entries()){
    for(const a of s.armOrder)await runOne(s,rows[i],a);
    save();console.log(s.key,status.trials,'attempts',status.errors.length,'issues');
    if(status.unexpected)throw Error('network guard');
  }
}
execute().catch(e=>{status.errors.push({stage:'run',...error(e)});console.error(error(e));}).finally(async()=>{
  for(const session of sessions.reverse())try{await session.close();}catch(e){status.errors.push({stage:'close',...error(e)});}
  if(server)server.close();
  for(const dir of tmp.reverse())try{
    assert.equal(path.dirname(dir),os.tmpdir());assert.match(path.basename(dir),/^pg5f-[A-Za-z0-9]{6}$/);
    assert(!fs.lstatSync(dir).isSymbolicLink()&&fs.realpathSync(dir).toLowerCase()===dir.toLowerCase());
    fs.rmSync(dir,{recursive:true,maxRetries:4});status.retired.push(!fs.existsSync(dir));
  }catch(e){status.errors.push({stage:'cleanup',...error(e)});}
  status.finished=new Date();
  status.passed=!status.errors.length&&!status.unexpected&&status.trials===plan.length*4&&status.retired.length===3&&status.retired.every(Boolean);
  if(!status.passed)process.exitCode=1;
  if(fs.existsSync(out))save();
  console.log('completed',status.passed,'temporary locations removed',status.retired);
});
