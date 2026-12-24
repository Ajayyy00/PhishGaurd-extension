const fs=require('fs'),vm=require('vm'),test=require('node:test'),assert=require('node:assert/strict');
const root='../../dist/phishguard-restored/';
const worker=fs.readFileSync(root+'worker.js','utf8');
function boot(method){
 const noop={addListener(){}};
 let n=0,now=0,owner='first',reject=false;
 const chrome={storage:{local:{setAccessLevel:method}},tabs:{onUpdated:noop,onRemoved:noop},permissions:{onRemoved:noop},
 offscreen:{closeDocument:async()=>{}},
 runtime:{getURL:x=>x,id:'id',onInstalled:noop,onStartup:noop,onMessage:noop,
 getContexts:async()=>[{}],sendNativeMessage:async()=>{n++;return {key:'a'.repeat(64),exp:90+now/1000}},
 sendMessage:async m=>({request:m.request,epoch:m.epoch,result:reject?{error:'WASM'}:{ok:true,owner}})}};
 const c=vm.createContext({chrome,crypto,URL,TextEncoder,setTimeout,clearTimeout,Date:{now:()=>now}});
 vm.runInContext(worker+";call=async()=>({instance:'local',status:'ready'})",c);
 return {run:s=>vm.runInContext(s,c),owner:v=>owner=v,fail:v=>reject=v,clock:v=>now=v,count:()=>n};
}
for(const m of [undefined,()=>{throw Error()},async()=>{throw Error()}]){
 test('optional storage guard and fresh authorization',async()=>{
  const x=boot(m);assert((await x.run('health()')).ready);x.clock(75000);assert((await x.run('health()')).ready);assert.equal(x.count(),2);
 });
}
test('rejected owner init permits retry and does not restore old rows',async()=>{
 const x=boot();await x.run('health()');x.run('rows.set(1,{result:true})');x.fail(true);
 assert(!await x.run('health(true)'));x.fail(false);assert((await x.run('health(true)')).ready);
 assert.equal(x.run('rows.get(1).result'),null);
 x.run('rows.set(2,{result:true})');x.owner('different');await x.run('health(true)');assert(x.run('rows.get(2).retired'));
});
test('document scope and sequence',()=>{
 const x=boot(),a={epoch:'e',doc:'d',instance:'i',field:1,rev:4,route:0};
 for(const k of Object.keys(a)){
  assert(!x.run('matches('+JSON.stringify(a)+','+JSON.stringify({...a,[k]:'stale'})+')'));
 }
 for(const rev of [4,3])assert(!x.run('accept('+JSON.stringify(a)+','+JSON.stringify({...a,rev})+')'));
 assert.equal(x.run("site('https://alder.test/?key=value')"),null);
});
test('no authority in messages to the owner and no broad origins',()=>{
 assert(!worker.includes('session:key'));
 const manifest=JSON.parse(fs.readFileSync(root+'manifest.json'));
 assert(!manifest.optional_host_permissions&&!manifest.web_accessible_resources);
 assert(manifest.host_permissions.every(h=>/\/(alder\.test|birch\.test|127\.0\.0\.1)\//.test(h)));
 const observer=fs.readFileSync(root+'observer.js','utf8');
 assert(!/\.value\b|clipboard|\.cookie|preventDefault|\.innerHTML/.test(observer));
});

test('HTTP observers initialize with getRandomValues alone',()=>{
 const src=fs.readFileSync(root+'observer.js','utf8');
 const line=src.split('\n').find(x=>x.startsWith('const instance='));
 const create=()=>vm.runInNewContext(line+';instance',{crypto:{getRandomValues:v=>crypto.getRandomValues(v)}});
 assert.match(create(),/^[0-9a-f]{32}$/);assert.notEqual(create(),create());
});

test('restart bootstrap requires a current allowlisted URL and permission',async()=>{
 const x=boot();
 x.run("count=0;url='https://alder.test/other';chrome.tabs.get=async()=>({url});chrome.storage.local.get=async()=>({allowed:['https://alder.test']});chrome.permissions.contains=async()=>true;chrome.scripting={executeScript:async()=>count++}");
 await x.run('recoverVisit(1)');assert.equal(x.run('count'),0);
 await x.run("url='https://alder.test/login/en/10';recoverVisit(1)");assert.equal(x.run('count'),1);
 await x.run("chrome.permissions.contains=async()=>false;recoverVisit(1)");assert.equal(x.run('count'),1);
});

test('one embedding per current request, reject duplicate and revoked jobs',async()=>{
 const x=boot();
 x.run("calls=0;current=async()=>true;call=async()=>{calls++;return {vector:[]}};msg={request:'id',op:'embed',epoch,ids:[]};jobs.set('id',{})");
 await x.run("Promise.all([embed(msg),embed(msg)])");
 assert.equal(x.run("calls"),1);
 assert.equal(await x.run("jobs.set('id',{});let reply=embed(msg);clearRows();reply"),null);
 assert.equal(x.run("calls"),1);
});
test('an old observation cannot survive a replacement while being verified',async()=>{
 const x=boot();
 const result=await x.run("r={epoch,doc:'d',instance:'i',field:1,route:0,rev:1};rows.set(1,r);chrome.tabs.sendMessage=async()=>({...r});chrome.tabs.get=async()=>({url:fixtures[0]});chrome.storage.local.get=async()=>({allowed:['http://127.0.0.1:18571']});chrome.permissions.contains=async()=>true;let checking=current(1,r);rows.set(1,{...r,field:2,rev:2});checking");
 assert.equal(result,false);
});
