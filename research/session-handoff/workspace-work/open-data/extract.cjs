const fs=require('node:fs'), path=require('node:path'), readline=require('node:readline');
const {chromium}=require(process.env.PG_PLAYWRIGHT);
const work=__dirname;
const repo=path.resolve(work,'../../outputs/PhishGaurd-extension');
const pre=fs.readFileSync(path.join(repo,'dist/phishguard-final/observer.js'),'utf8').split('let tainted=false;')[0].split('const schema=')[1];
const source='const schema='+pre;
const probe=new Function('rows',source+`
return rows.map(row=>{
 const start=performance.now();
 try {
 if(!row.html)throw new Error('bounded HTML');
 const origin=new URL(row.url).origin;
 publicOrigins.push(origin);
 try {
 const doc=new DOMParser().parseFromString(row.html,'text/html');
 const s=Evidence.extract(doc,row.url,schema,classify).snapshot;
 return {id:row.id,context:s.context,lex:s.lex,ms:performance.now()-start};
 }finally{publicOrigins.pop()}
 }catch(e){return {id:row.id,reason:'unavailable',ms:performance.now()-start}}
});
`);
(async()=>{
 const browser=await chromium.launch({executablePath:'C:/Program Files/Google/Chrome/Application/chrome.exe',headless:true,args:['--disable-background-networking','--disable-sync','--disable-component-update','--no-proxy-server','--host-resolver-rules=MAP * ~NOTFOUND']});
 try {
 const ctx=await browser.newContext({offline:true,serviceWorkers:'block'});
 let requests=0;await ctx.route('**/*',r=>{requests++;return r.abort()});
 const page=await ctx.newPage();
 const output=fs.createWriteStream(path.join(work,'features.ndjson'));
 const input=readline.createInterface({input:fs.createReadStream(path.join(work,'selected.ndjson')),crlfDelay:Infinity});
 let queue=[],n=0,unavailable=0;
 async function flush(){
  if(!queue.length)return;
  const features=await page.evaluate(probe,queue);
  for(let i=0;i<features.length;i++){
   const {html,...metadata}=queue[i];
   const row={...metadata,...features[i]};
   if(!row.context)unavailable++;
   output.write(JSON.stringify(row)+'\n');
  }
  n+=queue.length;queue=[];if(n%200===0)console.log('Extracted',n,'unavailable',unavailable);
 }
 for await(const line of input){queue.push(JSON.parse(line));if(queue.length===10)await flush()}
 await flush();output.end();
 const result={rows:n,unavailable,networkAttempts:requests,version:browser.version(),mode:'detached DOM topic extraction'};
 fs.writeFileSync(path.join(work,'extraction.json'),JSON.stringify(result,null,2));console.log(result);
 }finally{await browser.close()}
})().catch(e=>{console.error(e.message);process.exitCode=1});
