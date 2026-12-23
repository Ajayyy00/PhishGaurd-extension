const fs=require('fs'),p=require('path'),crypto=require('crypto'),assert=require('assert/strict');
process.chdir(__dirname);
const read=f=>fs.readFileSync(f),str=f=>read(f).toString().replaceAll('\r\n','\n'),sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const out=p.resolve('../../dist/phishguard-final'),files={},check=process.argv.includes('--check');
const emit=(name,b)=>{files[name]=Buffer.from(b)},json=v=>JSON.stringify(v,null,2)+'\n';
const {id,key}=require('./identity.json'),m=require('./extension/manifest.json');
m.key=key;m.icons={};
assert.equal(sha(read('../../research/run1p/public-pins.json')),'d8ca472ce7540f072798a3e1c16f7174f7137532fb75e8e824d0e51f0e229dae');
Object.assign(m,{key,name:'PhishGuard Local',version:'3.6.0',description:'Observation only. Local ML and per-site controls. Requires an authorized companion and explicit site consent.',
 permissions:['storage','activeTab','offscreen','nativeMessaging','scripting'],
 host_permissions:['http://127.0.0.1/*'],optional_host_permissions:['http://*/*','https://*/*'],
 background:{service_worker:'worker.js'},incognito:'not_allowed'});
m.action.default_title='PhishGuard Local';
m.content_security_policy.extension_pages="default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self' http://127.0.0.1:18592; object-src 'none'; base-uri 'none'; form-action 'none'";
for(const n of [16,32,48,128])m.icons[n]='icon'+n+'.png';
m.action.default_icon=m.icons;
emit('manifest.json',json(m));
for(const name of Object.values(m.icons))emit(name,read('../../extension/icons/'+name));
const numeric=str('../../research/phase4e/features.mjs');
function between(a,b){const start=numeric.indexOf(a),end=b?numeric.indexOf(b):numeric.length;assert(start>=0&&end>start);return numeric.slice(start,end)}
emit('features.mjs',between('export function ensure','function project')+between('const rot','export function prepare')+between('export function sum'));
assert.equal(sha(files['features.mjs']),'1bcbd8905d2b20dab332ff6734d899bff50b056dbcc721dde40e9aa42d05e461');
emit('hybrid.mjs',read('extension/hybrid.mjs'));
assert.equal(sha(files['hybrid.mjs']),'67aa4b972bb6c1d6fdf2bffa07b80fd352afa944af1ff34cc36528fb2c3ca50f');
// Reuse the public handoff schema and MPL suffix list. Preserve the original field order.
const suffixes=read('../../ml/suffixes.json');
assert.equal(sha(suffixes),'1ce52372e92a61c76d1a1f506c7398ee2fba9fa3f6b09fc506b73dcaadfeac13');
const fields={...require('../../extension/schema.json'),public:JSON.parse(suffixes).public};
const schemaSource=Object.fromEntries(Object.keys(fields).sort().map(k=>[k,fields[k]]));
const schema=JSON.stringify(schemaSource),classify=str('../../research/phase4b/policy.js').match(/function classify[\s\S]+?\n \}/)[0];
emit('observer.js',["'use strict';(()=>{if(self!==top||globalThis.__liveGuard)return;globalThis.__liveGuard=true;",
 'const schema='+schema+';schema.public=new Set(schema.public);',classify,str('extension/scope.js').replace(/^export /gm,''),str('../../research/phase5c/extension/extract.js').replaceAll('child.data','(ordinary(current.scheme+"//"+new URL(url).host)?topics(child.data):child.data)'),str('extension/observe.js'),'})();'].join('\n'));
emit('style.css',str('../../extension/style.css').split('\n').filter((_,i)=>i<15||i>=22).join('\n')+'\n'+str('../../research/run1p/extra.css'));

for(const f of ['owner.html','dashboard.html','settings.html','popup.html','owner.js','engine.mjs','ui.js'])
 emit(f,str('extension/'+f));
emit('worker.js',["'use strict';",...['extension/scope.js','../../research/run1p/ext/current.mjs','extension/rpc.mjs','extension/worker.js'].map(f=>str(f).replace(/^export /gm,''))].join('\n'));
const pins=require('../../research/run1p/public-pins.json');
emit('pins.json',json(Object.fromEntries(pins.staged.map(k=>[k,pins.requiredPinsOnly[k]]))));
const inventory=Object.fromEntries(Object.entries(files).map(([k,b])=>[k,sha(b)]));
const report=p.resolve('benchmarks/build.json');
for(const dir of [p.dirname(out),out])if(fs.existsSync(dir))assert(!fs.lstatSync(dir).isSymbolicLink());
if(!check)fs.mkdirSync(out,{recursive:true});
// Never overwrite the approved manifest with a newly generated one.
const expected=str(report);
assert.equal(sha(expected),'02f508cb2b578b637576c989974e492e51450c53138190dc402d0851d549fbf6');
assert.equal(json({id,files:inventory}),expected,'Deployment differs from the reviewed build');
const prev=JSON.parse(expected).files;
const extra=fs.readdirSync(out).filter(f=>!Object.hasOwn(prev,f));
assert.deepEqual(extra,[],'Use a clean public output directory');
for(const [k,b] of Object.entries(files)){
 const f=p.join(out,k);
 if(fs.existsSync(f)){assert(!fs.lstatSync(f).isSymbolicLink());if(read(f).equals(b))continue;
 assert(!check&&prev[k]===sha(read(f)),k)}
 assert(!check,k);fs.writeFileSync(f,b)
}
const data=json({id,files:inventory});
assert.equal(expected,data);
console.log('Public deployment',id,Object.keys(files).length,sha(data));
