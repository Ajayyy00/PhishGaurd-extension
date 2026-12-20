const test=require('node:test'),a=require('node:assert/strict'),fs=require('node:fs'),crypto=require('node:crypto');
const dir='../dist/phishguard-v3/';
const read=f=>fs.readFileSync(__dirname+'/'+dir+f);
const json=f=>JSON.parse(read(f));
const r=require('../ml/decision.json');
test('manifest and stable public identity',()=>{
 const m=json('manifest.json');
 a.equal(m.manifest_version,3);
 a.deepEqual(m.host_permissions,['http://127.0.0.1/*']);
 a.deepEqual(m.permissions,['activeTab','scripting','storage']);
 const id=crypto.createHash('sha256').update(Buffer.from(m.key,'base64')).digest('hex').slice(0,32).replace(/./g,c=>'abcdefghijklmnop'[parseInt(c,16)]);
 a.equal(id,require('../extension/identity.json').id);
 for(const n of [16,32,48,128])a.equal(read(m.icons[n]).readUInt32BE(16),n);
});
test('published bytes match inventory and contain no runtime model files',()=>{
 for(const [f,o] of Object.entries(json('build.json').files)){
  a.match(f,/\.(js|mjs|css|txt|png|json|html)$/);
  a.equal(crypto.createHash('sha256').update(read(f)).digest('hex'),o.sha256);
 }
});
test('current observer excludes value APIs, intervention, playback and runtime loading',()=>{
 for(const f of ['worker.js','auto.js','observer.js'])a.doesNotMatch(read(f).toString().replace('current.keys().next().value',''),/\.value\b|preventDefault|stopPropagation|traces\.json|hybrid\.mjs|clipboardData|document\.cookie|playwright/i);
 a.doesNotMatch(read('observer.js').toString(),/fetch\(|XMLHttpRequest/);
});
test('unavailable runtime, repeated revision, document reset',async()=>{
 const d=(await import(dir+'hybrid.mjs')).newDocument();
 a.equal((await d.evaluate(1,{},null)).state,'unavailable');
 await a.rejects(d.evaluate(1,{},null));
 d.clear();await a.rejects(d.evaluate(2,{},null));
});
test('unaltered B margins, abstentions and absence',async()=>{
 const {decide}=await import(dir+'features.mjs');
 const [u,f,d]=[r.points.C1,r.points['F-tree'],r.points.tree];
 a.deepEqual(decide([u,f,d+r.limits[1]],r),[1,'classified']);
 a.deepEqual(decide([u,f,d+r.limits[1]-1e-9],r),[null,'margin']);
 a.deepEqual(decide([u-1,f-1,d-r.limits[0]],r),[0,'classified']);
 a.deepEqual(decide([u-1,f-1,d-r.limits[0]+1e-9],r),[null,'margin']);
 a.deepEqual(decide([u,f-1,d],r),[null,'disagreement']);
 a.deepEqual(decide([u,f,NaN],r),[null,'missing']);
});
