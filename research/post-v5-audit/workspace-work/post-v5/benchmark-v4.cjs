const fs=require('node:fs'),path=require('node:path'),readline=require('node:readline'),{spawn}=require('node:child_process');
const {chromium}=require(process.env.PG_PLAYWRIGHT);
const root=__dirname,repo=path.resolve(root,'../../outputs/PhishGaurd-extension'),output=path.resolve(root,'../../outputs/Compact_V4');
const fast=fs.readFileSync(path.join(repo,'research/compact-v4/fast_extract.mjs'),'utf8');
const suffix=JSON.parse(fs.readFileSync(path.join(repo,'ml/suffixes.json'),'utf8')).public;
const worker=spawn(process.env.PG_PYTHON,[path.resolve(root,'../compact-v4/worker.py')],{stdio:['pipe','pipe','inherit']});
const replies=readline.createInterface({input:worker.stdout})[Symbol.asyncIterator]();
const receive=async()=>{const r=await replies.next();if(r.done)throw Error('worker exited');return JSON.parse(r.value)};
const call=async d=>{worker.stdin.write(JSON.stringify(d)+'\n');return receive()};
const stat=a=>{a=a.filter(Number.isFinite).sort((x,y)=>x-y);return a.length?{n:a.length,p50:a[Math.ceil(a.length*.5)-1],p95:a[Math.ceil(a.length*.95)-1],max:a.at(-1)}:null};
(async()=>{
 const init=await receive();
 const b=await chromium.launch({executablePath:process.env.PG_CHROME,headless:true,args:['--disable-background-networking','--host-resolver-rules=MAP * ~NOTFOUND']});
 try{
 const ctx=await b.newContext({offline:true,serviceWorkers:'block'});let requests=0;await ctx.route('**/*',r=>{requests++;return r.abort()});
 const p=await ctx.newPage();
 await p.evaluate(async({fast,suffix})=>{globalThis.f=await import('data:text/javascript;base64,'+btoa(fast));globalThis.s=new Set(suffix)},{fast,suffix});
 const input=readline.createInterface({input:fs.createReadStream(path.resolve(root,'../compact-v4/selected.ndjson')),crlfDelay:Infinity});
 const results=[];
 for await(const line of input){
  const r=JSON.parse(line);if(r.role!=='eval')continue;
  const start=performance.now();
  try{
   const a=await p.evaluate(({html,url})=>{const t=performance.now();const v4=f.extractFast(html,url,s);return {v4,extractMs:performance.now()-t}},{html:r.html.slice(0,128*1024+1),url:r.url});
   const result=await call({url:r.url,v4:a.v4});results.push({...result,extractMs:a.extractMs,totalMs:performance.now()-start});
  }catch{results.push({state:'unavailable',totalMs:performance.now()-start})}
  if(results.length===200)break;
 }
 const end=await call({stop:true});worker.stdin.end();
 const valid=results.filter(r=>r.state!=='unavailable');
 const report={mode:'offline detached Chrome extraction plus persistent CPU ONNX subprocess roundtrip',scheduled:results.length,successful:valid.length,requests,startupMs:init.startupMs,peakBytes:end.peak,extractMs:stat(results.map(r=>r.extractMs)),inferenceMs:stat(valid.map(r=>r.inferenceMs)),totalMs:stat(valid.map(r=>r.totalMs))};
 fs.writeFileSync(path.resolve(root,'../../outputs/Post_V5_Investigation/v4-runtime-replay.json'),JSON.stringify(report,null,2));console.log(report);
 }finally{await b.close();worker.kill()}
})().catch(e=>{console.error(e.message);worker.kill();process.exitCode=1});
