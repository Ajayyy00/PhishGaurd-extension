'use strict';
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict'),crypto=require('node:crypto');
const root=path.resolve(__dirname,"../extension"),out=path.resolve(root,'../dist/phishguard-v3');
const read=file=>fs.readFileSync(path.resolve(root,file));
const str=file=>read(file).toString().replaceAll('\r\n','\n');
const json=obj=>JSON.stringify(obj,null,2)+'\n';
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const files=new Map();
const put=(name,content)=>files.set(name,Buffer.from(content));
const m=JSON.parse(str('manifest.json'));
m.key=JSON.parse(str('identity.json')).key;
m.icons={};
for(const n of [16,32,48,128,256]){
 const f='icon'+n+'.png';put(f,read('icons/'+f));if(n!==256)m.icons[n]=f;
}
m.action.default_icon=m.icons;
put('manifest.json',json(m));
for(const f of ['popup.html','dashboard.html','settings.html','worker.js','auto.js','app.js','style.css','hybrid.mjs'])put(f,str(f));
const classifier=str('../research/phase4b/policy.js').match(/function classify[\s\S]+?\n \}/)[0];
const schema=JSON.parse(str('schema.json'));
const suffixes=read('../ml/suffixes.json');
assert.equal(sha(suffixes),'1ce52372e92a61c76d1a1f506c7398ee2fba9fa3f6b09fc506b73dcaadfeac13');
schema.public=JSON.parse(suffixes).public;
put('THIRD_PARTY_NOTICES.txt',read('../THIRD_PARTY_NOTICES.txt'));
assert(schema.features.length===35&&schema.names.length===25);
put('observer.js',["'use strict';(()=>{if(self!==top||globalThis.__pg5g)return;globalThis.__pg5g=true;",
 'const schema='+JSON.stringify(schema)+';schema.public=new Set(schema.public);',classifier,
 str('../research/phase5c/extension/extract.js'),str('watch.js'), '})();'].join('\n'));
const numeric=str('../research/phase4e/features.mjs');
function between(a,b){const start=numeric.indexOf(a),end=b?numeric.indexOf(b):numeric.length;assert(start>=0&&end>start);return numeric.slice(start,end)}
put('features.mjs',between('export function ensure','function project')+between('const rot','export function prepare')+between('export function sum'));
const inventory=Object.fromEntries([...files].map(([n,b])=>[n,{size:b.length,sha256:sha(b)}]));
const check=process.argv.includes('--check');
for(const dir of [path.dirname(out),out])if(fs.existsSync(dir))assert(!fs.lstatSync(dir).isSymbolicLink(),'refuse linked directory');
if(fs.existsSync(out)){
 const prior=JSON.parse(fs.readFileSync(path.join(out,'build.json')));
 assert(prior.id===JSON.parse(str('identity.json')).id,'unknown directory');
 for(const f of fs.readdirSync(out,{recursive:true})){
  const p=path.join(out,f),s=fs.lstatSync(p);
  assert(!s.isSymbolicLink(),'link');
  if(s.isFile()&&f!=='build.json'){
   const old=prior.files[f.replaceAll('\\','/')];
   assert(old&&old.sha256===sha(fs.readFileSync(p)),'preserving unexpected edit '+f);
  }
 }
}
put('build.json',json({id:JSON.parse(str('identity.json')).id,files:inventory}));
for(const [n,b] of files){
 const f=path.join(out,n);
 if(!check){
  fs.mkdirSync(path.dirname(f),{recursive:true});
  if(!fs.existsSync(f)||!fs.readFileSync(f).equals(b))fs.writeFileSync(f,b);
 }
 assert(fs.readFileSync(f).equals(b),n);
}
console.log(out,files.size,'public files',sha(files.get('build.json')));
