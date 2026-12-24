const fs=require('node:fs'),path=require('node:path'),readline=require('node:readline');
const {chromium}=require(process.env.PG_PLAYWRIGHT);
const root=__dirname, repo=path.resolve(root,'../../outputs/PhishGaurd-extension');
const pre='const schema='+fs.readFileSync(path.join(repo,'dist/phishguard-final/observer.js'),'utf8').split('let tainted=false;')[0].split('const schema=')[1];
const fast=fs.readFileSync(path.join(repo,'research/compact-v2/fast_extract.mjs'),'utf8');
const suffix=JSON.parse(fs.readFileSync(path.join(repo,'ml/suffixes.json'),'utf8')).public;
const oldProbe=new Function('row',pre+'const s=performance.now();try{publicOrigins.push(new URL(row.url).origin);const v=Evidence.extract(new DOMParser().parseFromString(row.html,"text/html"),row.url,schema,classify).snapshot;return {context:v.context,lex:v.lex,oldMs:performance.now()-s}}catch{return {oldMs:performance.now()-s}}');
(async()=>{
 const b=await chromium.launch({executablePath:process.env.PG_CHROME,headless:true,args:['--disable-background-networking','--host-resolver-rules=MAP * ~NOTFOUND']});
 try{
 const ctx=await b.newContext({offline:true,serviceWorkers:'block'});let requests=0;await ctx.route('**/*',r=>{requests++;return r.abort()});
 const p=await ctx.newPage();
 const names=await p.evaluate(async({fast,suffix})=>{const m=await import('data:text/javascript;base64,'+btoa(fast));globalThis.fast=m;globalThis.suffix=new Set(suffix);return m.featureNames},{fast,suffix});
 await p.evaluate(fn=>{globalThis.oldProbe=new Function('return ('+fn+')')()},oldProbe.toString());
 const out=fs.createWriteStream(path.join(root,'features.ndjson'));let n=0,oldMissing=0,newMissing=0;
 const inp=readline.createInterface({input:fs.createReadStream(path.join(root,'selected.ndjson')),crlfDelay:Infinity});
 let batch=[];
 async function flush(){if(!batch.length)return;
 const answers=await p.evaluate(rows=>rows.map(row=>{
 if(row.html===null)return {};
 const t=performance.now();let v2,ms;try{v2=fast.extractFast(row.html,row.url,suffix)}catch{}finally{ms=performance.now()-t}
 return {v2,ms,...(row.oversized?{}:oldProbe(row))}
 }),batch);
 for(let i=0;i<batch.length;i++){const{html,...meta}=batch[i];const a=answers[i];if(!a.context)oldMissing++;if(!a.v2)newMissing++;out.write(JSON.stringify({...meta,...a})+'\n');n++}
 batch=[];if(n%200===0)console.log(n,oldMissing,newMissing)
 }
 for await(const line of inp){batch.push(JSON.parse(line));if(batch.length===10)await flush()}
 await flush();await new Promise(resolve=>out.end(resolve));
 fs.writeFileSync(path.join(root,'extraction.json'),JSON.stringify({n,oldMissing,newMissing,requests,names},null,2));console.log({n,oldMissing,newMissing,requests});
 }finally{await b.close()}
})().catch(e=>{console.error(e.message);process.exitCode=1});
