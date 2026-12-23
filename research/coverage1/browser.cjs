// Only owned HTML in an offline browser. No extension or service is started.
const fs=require('fs'),path=require('path'),os=require('os'),assert=require('node:assert/strict');
const {chromium}=require(path.join(os.homedir(),'.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright'));
const get=k=>JSON.parse(fs.readFileSync(k,'utf8'));
const sha=b=>require('crypto').createHash('sha256').update(b).digest('hex');
const schema=get('schema.json');
const source=fs.readFileSync('../../dist/phishguard-final/observer.js','utf8');
assert.equal(sha(source),get('../deployment1/benchmarks/build.json').files['observer.js']);
const pre=source.slice(source.indexOf('const schema='),source.indexOf('let tainted=false;'));
assert(pre.includes('const Evidence =')&&pre.includes('const publicOrigins=[];'));
const dir=path.resolve('../../screenshot/Coverage1_20261223-084700');
const log={kind:'public contract only',attempt:Date.now(),requests:0,checks:[],captures:[]};
const attempt='offline-'+log.attempt;
let chrome;
async function main(){
 chrome=await chromium.launch({headless:false,executablePath:path.resolve('../../../main-verification-2026-10-24/browser-runtime/chrome-win64/chrome.exe'),
 args:['--disable-background-networking','--disable-extensions','--disable-sync','--disable-component-update','--no-proxy-server','--host-resolver-rules=MAP * ~NOTFOUND']});
 log.version=chrome.version();
 const ctx=await chrome.newContext({offline:true,serviceWorkers:'block',viewport:{width:1280,height:800}});
 await ctx.route('**/*',r=>{log.requests++;return r.abort()});
 const p=await ctx.newPage();
 const {classifier}=await import('./scorer.mjs');
 const plain=classifier('plain',schema);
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
 const initial=await snap(base,false),staticDoc=await snap(base,false,true),topic=await snap(base,true);
 const diff=(a,b)=>schema.context.filter((k,i)=>a.context[i]!==b.context[i]);
 log.staticRendered=diff(staticDoc,initial);log.topicChanges=diff(initial,topic);
 log.visible=[staticDoc.present,initial.present,topic.present];
 assert(topic.present&&initial.present&&log.topicChanges.includes('text_chars'));
 log.checks.push('static DOM, rendered DOM, ordinary filter');
 const reduce=s=>{
  const zip=(keys,v)=>Object.fromEntries(keys.map((k,i)=>[k,v[i]]));
  const context=zip(schema.context,s.context),lex=zip(schema.lexical,s.lex);
  delete context.http_actions;
  return {context,lex:Object.fromEntries(schema.keep.map(k=>[k,lex[k]]))};
 };
 const vectors=[];
 for(const route of ['/','/support/login']){
  const twins=[];
  for(const protocol of ['http','https'])for(const port of ['',':18642']){
   const s=await snap(protocol+'://a.example.org'+port+route,true);
   const row=reduce(s),x=plain.vector(row);
   assert.deepEqual(Object.values(row.lex),[13,1,route.length,route==='/'?0:2,0,0,Number(route==='/')]);
   twins.push(x);vectors.push(row);
  }
  assert(twins.every(t=>JSON.stringify(t)===JSON.stringify(twins[0])));
 }
 log.checks.push('8 transport/path contracts');
 await p.evaluate(()=>{for(const name of ['one-time-code','cc-number']){
  const x=document.createElement('input');x.readOnly=true;x.autocomplete=name;document.querySelector('form').append(x)
 }});
 const after=await snap(base,true);
 log.mutation=diff(topic,after);assert(log.mutation.includes('otp')&&log.mutation.includes('card'));
 vectors.push(reduce(after));
 const py=path.resolve('../../../optimize-venv/Scripts/python.exe');
 const result=JSON.parse(require('child_process').execFileSync(py,['-B','-c',
  "import sys,json,candidate as c;print(json.dumps([c.vector('plain',r) for r in json.load(sys.stdin)]))"],{input:JSON.stringify(vectors)}));
 assert.deepEqual(result,vectors.map(r=>plain.vector(r)));
 log.checks.push('9 reduced vectors identical');
 assert.equal(log.requests,0);
 await ctx.close();
}
main().catch(e=>{log.failure={name:e.name,line:e.stack.match(/browser\.cjs:\d+/)?.[0]};process.exitCode=1}).finally(async()=>{
 await chrome?.close();fs.writeFileSync(attempt+'.log',JSON.stringify(log,null,2)+'\n',{flag:'wx'});console.log(log)
});
