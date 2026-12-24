const fs=require('fs'),p=require('path'),crypto=require('crypto'),assert=require('assert/strict');
process.chdir(__dirname);
const read=f=>fs.readFileSync(f),str=f=>read(f).toString().replaceAll('\r\n','\n'),sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const out=p.resolve('../../dist/phishguard-restored'),files={},check=process.argv.includes('--check');
const emit=(name,b)=>{files[name]=Buffer.from(b)},json=v=>JSON.stringify(v,null,2)+'\n';
const {id,key}=require('./identity.json'),m=require('../run1/ext/manifest.json');
m.key=key;m.icons={};
assert.equal(sha(read('../phase5g/evidence/public-pins.json')),'d8ca472ce7540f072798a3e1c16f7174f7137532fb75e8e824d0e51f0e229dae');
Object.assign(m,{key,name:'PhishGuard Restored',version:'3.5.9',description:'Observation only. Local ML and per-site controls. This release is restricted to authorized synthetic fixtures.',
 permissions:['storage','activeTab','offscreen','nativeMessaging','scripting'],
 host_permissions:['http://127.0.0.1/*','http://alder.test/*','https://alder.test/*','http://birch.test/*','https://birch.test/*'],
 background:{service_worker:'worker.js'},incognito:'not_allowed'});
m.action.default_title='PhishGuard Restored';
m.content_security_policy.extension_pages="default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self' http://127.0.0.1:18572; object-src 'none'; base-uri 'none'; form-action 'none'";
for(const n of [16,32,48,128])m.icons[n]='icon'+n+'.png';
m.action.default_icon=m.icons;
emit('manifest.json',json(m));
for(const name of Object.values(m.icons))emit(name,read('../phase5g/icons/'+name));
const numeric=str('../phase4e/features.mjs');
function between(a,b){const start=numeric.indexOf(a),end=b?numeric.indexOf(b):numeric.length;assert(start>=0&&end>start);return numeric.slice(start,end)}
emit('features.mjs',between('export function ensure','function project')+between('const rot','export function prepare')+between('export function sum'));
assert.equal(sha(files['features.mjs']),'1bcbd8905d2b20dab332ff6734d899bff50b056dbcc721dde40e9aa42d05e461');
emit('hybrid.mjs',read('../run1r2/hybrid.mjs'));
assert.equal(sha(files['hybrid.mjs']),require('../run1r2/preflight-lock.json')['hybrid.mjs']);
const schema=JSON.stringify(require('../phase5g/schema.json')),classify=str('../phase4b/policy.js').match(/function classify[\s\S]+?\n \}/)[0];
emit('observer.js',["'use strict';(()=>{if(self!==top||globalThis.__liveGuard)return;globalThis.__liveGuard=true;",
 'const schema='+schema+';schema.public=new Set(schema.public);',classify,str('../run1p/ext/scope.js').replace(/^export /gm,''),str('../phase5c/extension/extract.js'),str('extension/observe.js'),'})();'].join('\n'));
emit('style.css',str('../phase5g/ext/style.css')+'\n'+str('../run1p/extra.css'));

for(const f of ['owner.html','dashboard.html','settings.html','popup.html','owner.js','engine.mjs','ui.js'])
 emit(f,f.endsWith('.html')?str('../run1p/ext/'+f).replaceAll('Live','Restored'):str('extension/'+f));
emit('worker.js',["'use strict';",...['../run1p/ext/scope.js','../run1p/ext/current.mjs','extension/rpc.mjs','extension/worker.js'].map(f=>str(f).replace(/^export /gm,''))].join('\n'));
const pins=require('../run1p/public-pins.json');
emit('pins.json',json(Object.fromEntries(pins.staged.map(k=>[k,pins.requiredPinsOnly[k]]))));
const inventory=Object.fromEntries(Object.entries(files).map(([k,b])=>[k,sha(b)]));
const report=p.resolve('benchmarks/build.json');
for(const dir of [p.dirname(out),out])if(fs.existsSync(dir))assert(!fs.lstatSync(dir).isSymbolicLink());
if(!check)fs.mkdirSync(out,{recursive:true});
const prev=fs.existsSync(report)?JSON.parse(str(report)).files:{};
for(const [k,b] of Object.entries(files)){
 const f=p.join(out,k);
 if(fs.existsSync(f)){assert(!fs.lstatSync(f).isSymbolicLink());if(read(f).equals(b))continue;
 assert(!check&&prev[k]===sha(read(f)),k)}
 assert(!check,k);fs.writeFileSync(f,b)
}
assert.deepEqual(fs.readdirSync(out).sort(),Object.keys(files).sort());
const data=json({id,files:inventory});
if(check)assert.equal(str(report),data);
else fs.writeFileSync(report,data);
console.log('Public deployment',id,Object.keys(files).length,sha(data));
