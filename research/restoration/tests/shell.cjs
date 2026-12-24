// Direct public installation. No pairing, temporary registration, credentials or model files.
const path=require('path'),os=require('os'),fs=require('fs'),assert=require('node:assert/strict');
const {chromium}=require(path.join(os.homedir(),'.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright'));
const inv=require('../benchmarks/build.json'),ext=path.resolve('../../dist/phishguard-restored');
const files=fs.readdirSync(ext);
assert.deepEqual(files.sort(),Object.keys(inv.files).sort());
for(const k of files)assert.equal(require('crypto').createHash('sha256').update(fs.readFileSync(path.join(ext,k))).digest('hex'),inv.files[k]);
const origin='chrome-extension://'+inv.id,profile=fs.mkdtempSync(path.join(os.tmpdir(),'restore-shell-'));
let context;
const stamp='shell-'+Date.now(),file='benchmarks/'+stamp+'.json',log={mode:'shell',shots:[],requests:0};
async function open(){
 context=await chromium.launchPersistentContext(profile,{headless:false,executablePath:path.resolve('../../../main-verification-2026-10-24/browser-runtime/chrome-win64/chrome.exe'),
 args:['--disable-background-networking','--disable-component-update','--disable-sync','--no-proxy-server','--host-resolver-rules=MAP * ~NOTFOUND','--load-extension='+ext,'--disable-extensions-except='+ext]});
 context.on('request',r=>{if(/^https?:/.test(r.url()))log.requests++});
 return context.newPage();
}
async function go(){
 let p=await open();
 await p.goto(origin+'/settings.html');
 await p.waitForFunction(()=>document.querySelector('#signal').dataset.state==='missing',null,{timeout:9000});
 log.state=await p.locator('#signal').getAttribute('data-state');
 log.version=context.browser().version();
 assert.equal(log.state,'missing');
 const target='18_Public/'+stamp+'-no-grant.png';
 await p.screenshot({path:path.resolve('../../screenshot/MultimodalRestoration_20261224-110316',target)});
 log.shots.push({target,scenario:'No active grant',mode:'shell',at:new Date().toISOString()});
 await p.selectOption('#theme','dark');
 await p.waitForFunction(()=>document.documentElement.dataset.theme==='dark');
 await context.close();
 p=await open();
 for(const name of ['settings','popup','dashboard']){
  await p.goto(origin+'/'+name+'.html');
  await p.waitForFunction(()=>document.querySelector('#signal').dataset.state==='missing',null,{timeout:9000});
  assert.equal(await p.inputValue('#theme'),'dark');
  const target='18_Public/'+stamp+'-'+name+'-reopened.png';
  await p.screenshot({path:path.resolve('../../screenshot/MultimodalRestoration_20261224-110316',target)});
  log.shots.push({target,scenario:name+' page after relaunch',mode:'shell',at:new Date().toISOString()});
 }
 log.relaunched=true;
 assert(!log.requests);
}
go().catch(e=>{log.failure=e.name;process.exitCode=1}).finally(async()=>{
 await context?.close();
 assert(path.dirname(profile)===os.tmpdir()&&path.basename(profile).startsWith('restore-shell-'));
 fs.rmSync(profile,{recursive:true,maxRetries:5});
 log.cleaned=!fs.existsSync(profile);
 fs.writeFileSync(file,JSON.stringify(log,null,2)+'\n',{flag:'wx'});
 console.log(file,log);
});
