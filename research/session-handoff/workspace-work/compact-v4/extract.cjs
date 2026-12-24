const fs=require('node:fs'),path=require('node:path'),readline=require('node:readline');
const {chromium}=require(process.env.PG_PLAYWRIGHT);
const root=__dirname, repo=path.resolve(root,'../../outputs/PhishGaurd-extension');
const fast=fs.readFileSync(path.join(repo,'research/compact-v4/fast_extract.mjs'),'utf8');
const baseline=fs.readFileSync(path.join(repo,'research/compact-v2/fast_extract.mjs'),'utf8');const suffix=JSON.parse(fs.readFileSync(path.join(repo,'ml/suffixes.json'),'utf8')).public;
(async()=>{
 const b=await chromium.launch({executablePath:process.env.PG_CHROME,headless:true,args:['--disable-background-networking','--host-resolver-rules=MAP * ~NOTFOUND']});
 try{
 const c=await b.newContext({offline:true,serviceWorkers:'block'});let requests=0;await c.route('**/*',r=>{requests++;return r.abort()});
 const p=await c.newPage();
 const names=await p.evaluate(async({fast,suffix,baseline})=>{globalThis.f=await import('data:text/javascript;base64,'+btoa(fast));globalThis.b2=await import('data:text/javascript;base64,'+btoa(baseline));globalThis.s=new Set(suffix);return f.featureNames},{fast,suffix,baseline});
 const output=fs.createWriteStream(path.join(root,'features.ndjson'));let n=0,missing=0;
 const input=readline.createInterface({input:fs.createReadStream(path.join(root,'selected.ndjson')),crlfDelay:Infinity});
 let batch=[];
 async function flush(){if(!batch.length)return;
 const a=await p.evaluate(rows=>rows.map(row=>{const t=performance.now();try{const v4=f.extractFast(row.html,row.url,s);const ms=performance.now()-t;let v2;try{if(row.role==="eval")v2=b2.extractFast(row.html,row.url,s)}catch{}return {v4,v2,ms}}catch{return {ms:performance.now()-t}}}),batch);
 for(let i=0;i<batch.length;i++){const{html,...meta}=batch[i];if(!a[i].v4)missing++;output.write(JSON.stringify({...meta,...a[i]})+'\n');n++}
 batch=[];if(n%500===0)console.log('extracted',n,'missing',missing)
 }
 for await(const line of input){batch.push(JSON.parse(line));if(batch.length===20)await flush()}
 await flush();await new Promise(resolve=>output.end(resolve));
 fs.writeFileSync(path.join(root,'extraction.json'),JSON.stringify({n,missing,requests,names},null,2));console.log({n,missing,requests});
 }finally{await b.close()}
})().catch(e=>{console.error(e.message);process.exitCode=1});
