const fs=require('node:fs'),path=require('node:path');
const {chromium}=require(process.env.PG_PLAYWRIGHT);
const repo='outputs/PhishGaurd-extension', src=fs.readFileSync(repo+'/research/compact-v4/fast_extract.mjs','utf8');
const alternate=src.replace('export const MAX_HTML = 128 * 1024;', 'export const MAX_HTML = 384 * 1024;');
if(src===alternate)throw Error('prefix declaration changed');
const data=p=>fs.readFileSync(p,'utf8').trim().split('\n').map(JSON.parse);
const urls=new Map(data('work/compact-v4/features.ndjson').map(x=>[x.id,x.url]));
const captures=data('work/post-v5/truncation-captures.ndjson');
const suffix=JSON.parse(fs.readFileSync(repo+'/ml/suffixes.json')).public;
(async()=>{const b=await chromium.launch({headless:true,executablePath:process.env.PG_CHROME,args:['--disable-background-networking','--host-resolver-rules=MAP * ~NOTFOUND']});
try{const c=await b.newContext({offline:true,serviceWorkers:'block'});let requests=0;await c.route('**/*',r=>{requests++;return r.abort()});const p=await c.newPage();
await p.evaluate(async({src,alternate,suffix})=>{globalThis.base=await import('data:text/javascript;base64,'+btoa(src));globalThis.alt=await import('data:text/javascript;base64,'+btoa(alternate));globalThis.psl=new Set(suffix)},{src,alternate,suffix});
const rows=[];
for(const x of captures){const url=urls.get(x.id);const result=await p.evaluate(({html,url})=>[base.extractFast(html,url,psl),alt.extractFast(html,url,psl)],{html:x.html,url});rows.push({id:x.id,base:result[0],alt:result[1]})}
fs.writeFileSync('work/post-v5/truncation-vectors.json',JSON.stringify({rows,requests}));
}finally{await b.close()}})().catch(e=>{console.error(e.message);process.exitCode=1})
