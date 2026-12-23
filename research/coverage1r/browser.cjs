// Only owned HTML in an offline browser. No extension or service is started.
const fs=require('fs'),path=require('path'),os=require('os'),assert=require('node:assert/strict');
const {chromium}=require(path.join(os.homedir(),'.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright'));
const get=k=>JSON.parse(fs.readFileSync(k,'utf8'));
const sha=b=>require('crypto').createHash('sha256').update(b).digest('hex');

const {execFileSync}=require('child_process');
const {pathToFileURL}=require('url');
const schema=get('schema.json');
const source=fs.readFileSync('../../dist/phishguard-final/observer.js','utf8');
assert.equal(sha(source),get('lock.json').observer);
const pre=source.slice(source.indexOf('const schema='),source.indexOf('let tainted=false;'));
assert(pre.includes('const Evidence =')&&pre.includes('const publicOrigins=[];'));
const log={kind:'arithmetic and extraction only',requests:0};
let chrome;
async function main(){
 chrome=await chromium.launch({headless:false,executablePath:path.resolve('../../../main-verification-2026-10-24/browser-runtime/chrome-win64/chrome.exe'),
 args:['--disable-background-networking','--disable-extensions','--disable-sync','--disable-component-update','--no-proxy-server','--host-resolver-rules=MAP * ~NOTFOUND']});
 log.version=chrome.version();
 const ctx=await chrome.newContext({offline:true,serviceWorkers:'block',viewport:{width:1280,height:800}});
 await ctx.route('**/*',r=>{log.requests++;return r.abort()});
 const p=await ctx.newPage();

 const cdp=await chrome.newBrowserCDPSession();
 async function rss(){
   const {processInfo}=await cdp.send('SystemInfo.getProcessInfo');
   return JSON.parse(execFileSync(process.argv[2],['-B','memory.py',...processInfo.map(x=>String(x.id))]));
 }
 log.idle=await rss();
 const html='<main><h1>Welcome Sparrow</h1><p>Account security and contact</p><form method=post action="/verify"><input type=password readonly><button disabled>Continue</button></form></main>';
 await p.setContent(html);
 // The expression runs in memory on about:blank. No location changes or page script.
 const probe=new Function('o','url','topic','inert',pre+'\n'+
 'if(topic)publicOrigins.push(new URL(url).origin);'+
 'const dom=inert?new DOMParser().parseFromString(o,"text/html"):document;'+
 'const s=Evidence.extract(dom,url,schema,classify).snapshot;'+
 'return {context:s.context,lex:s.lex,present:!!(s.body&&s.visibleChars)};');
 const snap=async (u,topic,inert=false)=>p.evaluate('('+probe.toString()+')('+[html,u,topic,inert].map(x=>JSON.stringify(x)).join(',')+')');
 const base='https://a.example.org/';

 const snap1=await snap(base,true);
 assert(snap1.present);
 const input={context:Object.fromEntries(schema.context.map((k,i)=>[k,snap1.context[i]]).filter(([k])=>k!==schema.drop)),
    lex:Object.fromEntries(schema.keep.map(k=>[k,snap1.lex[schema.lexical.indexOf(k)]]))};
 const code=fs.readFileSync('plain.mjs','utf8');
 log.moduleBytes=Buffer.byteLength(code);
 log.runtime=await p.evaluate(async({code,input})=>{
   const mod=await import('data:text/javascript;base64,'+btoa(code));
   const row=mod.vector(input);
   const trees=[[34,8,-1,[34,10,0,1]],...Array(119).fill(0)];
   const f=mod.compile({kind:'plain',features:mod.names,trees},null);
   return {row,raw:[8,9,11].map(n=>f({...input,lex:{...input.lex,host_chars:n}}).score),
      missing:f(null).state};
 },{code,input});
 const expected=JSON.parse(execFileSync(process.argv[2],['-B','-c',
   'import json,sys;from candidate import vector;print(json.dumps(vector("plain",json.load(sys.stdin))))'],{input:JSON.stringify(input)}));
 assert.deepEqual(log.runtime.row,expected);
 log.columns=expected.length;
 delete log.runtime.row;
 assert.deepEqual(log.runtime.raw,[-1,0,1]);
 assert.equal(log.runtime.missing,'unavailable');
 log.after=await rss();
 assert.equal(log.requests,0);
}
main().catch(e=>{log.error=e.message;process.exitCode=1}).finally(async()=>{
 if(chrome)await chrome.close();
 console.log(JSON.stringify(log,null,2));
});
