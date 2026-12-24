const fs=require('node:fs'),path=require('node:path'),readline=require('node:readline');
const {chromium}=require(process.env.PG_PLAYWRIGHT);
const base=__dirname,repo=path.resolve(base,'../../outputs/PhishGaurd-extension'),out=path.resolve(base,'../../outputs/Open_Data_Experiment');
const schema=JSON.parse(fs.readFileSync(path.join(repo,'research/coverage1r/schema.json'),'utf8'));
const src='const schema='+fs.readFileSync(path.join(repo,'dist/phishguard-final/observer.js'),'utf8').split('let tainted=false;')[0].split('const schema=')[1];
const probe=new Function('payload','const {row,layout}=payload;'+src+`
const start=performance.now();
try{
 if(!row.html)throw Error('bounded');
 publicOrigins.push(new URL(row.url).origin);
 const snap=Evidence.extract(new DOMParser().parseFromString(row.html,'text/html'),row.url,schema,classify).snapshot;
 const reduced={context:Object.fromEntries(layout.context.map((k,i)=>[k,snap.context[i]]).filter(([k])=>k!==layout.drop)),lex:Object.fromEntries(layout.keep.map(k=>[k,snap.lex[layout.lexical.indexOf(k)]]))};
 const extracted=performance.now();
 const score=globalThis.pgPlainScore(reduced);
 const end=performance.now();
 return {extraction:extracted-start,validated:end-start,state:score.state,score:score.score}
}catch{return {extraction:performance.now()-start,state:'unavailable'}}
`);
(async()=>{
 const report=JSON.parse(fs.readFileSync(path.join(out,'results.json'),'utf8'));
 const point=report.models.plain.selection.primary||report.models.plain.selection.diagnostic;
 const model=JSON.parse(fs.readFileSync(path.join(out,'plain.json'),'utf8'));
 const code=fs.readFileSync(path.join(repo,'research/coverage1r/plain.mjs'),'utf8');
 const browser=await chromium.launch({headless:true,executablePath:'C:/Program Files/Google/Chrome/Application/chrome.exe',args:['--disable-background-networking','--disable-sync','--disable-component-update','--no-proxy-server','--host-resolver-rules=MAP * ~NOTFOUND']});
 try{
 const ctx=await browser.newContext({offline:true,serviceWorkers:'block'});
 let attempts=0;await ctx.route('**/*',r=>{attempts++;return r.abort()});
 const page=await ctx.newPage();
 const initialize=performance.now();
 await page.evaluate(async({code,model,limits})=>{
  const mod=await import('data:text/javascript;base64,'+btoa(code));
  globalThis.pgPlainScore=mod.compile(model,limits);
 },{code,model,limits:[point.low,point.high]});
 const startupMs=performance.now()-initialize;
 const input=readline.createInterface({input:fs.createReadStream(path.join(base,'selected.ndjson')),crlfDelay:Infinity});
 let measurements=[];
 for await(const line of input){
  const row=JSON.parse(line);if(row.role!=='eval')continue;
  const t=performance.now(); const result=await page.evaluate(probe,{row,layout:schema});
  measurements.push({...result,observedRoundtrip:performance.now()-t});if(measurements.length===200)break;
 }
 const series=(key)=>{const a=measurements.map(r=>r[key]).filter(Number.isFinite).sort((x,y)=>x-y);return a.length?{n:a.length,p50:a[Math.ceil(a.length*.5)-1],p95:a[Math.ceil(a.length*.95)-1],max:a.at(-1)}:null};
 const result={mode:'offline Chrome detached DOM plus portable scorer, no extension worker',count:measurements.length,unavailable:measurements.filter(r=>r.state==='unavailable').length,networkAttempts:attempts,initMs:startupMs,extraction:series('extraction'),validated:series('validated'),roundtrip:series('observedRoundtrip'),modelBytes:fs.statSync(path.join(out,'plain.json')).size};
 console.log(result);fs.writeFileSync(path.join(out,'plain_browser_profile.json'),JSON.stringify(result,null,2));
 }finally{await browser.close()}
})().catch(e=>{console.error(e.message);process.exitCode=1});
