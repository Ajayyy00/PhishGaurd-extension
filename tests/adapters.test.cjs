const test=require('node:test'),assert=require('node:assert/strict');
const {classify}=require('../research/phase4b/policy.js');
const {project,redact}=require('../research/phase5c/extension/extract.js');
const schema={...require('../extension/schema.json'), public:new Set(require('../ml/suffixes.json').public)};
test('observer omits URL payloads, rejects credentials and redacts long digit sequences',()=>{
 const url='https://workshop.example.test:18642/login';
 assert.deepEqual(project(url,schema),project(url+'?q=synthetic#fragment',schema));
 assert.equal(project('https://user@unit.test/',schema).error,'userinfo');
 assert.equal(project(url,schema).lex[16],1);
 assert(!redact('contact 5555555555').includes('5555'));
 assert.equal(classify('text','one-time-code'),'otp');
 assert.equal(classify('text','cc-number'),'card');
 assert.equal(classify('text','name'),null);
});
test('no authorization broker in handoff',async()=>{
 const {openHybrid}=await import('../ml/urlbert.mjs');
 await assert.rejects(openHybrid(),/access closed/);
});
// Local mathematical test doubles only. No browser, model files or dashboard.
function synthetic(){
 const calls=[];
 const rules={ranks:new Map(),tokens:{v4:{a:1},v6:{a:1},gte:{a:1,b:2}},
   idf:new Proxy({},{get:()=>1}),coef:new Proxy({},{get:()=>0}),intercept:0,
   keep:[],page:[0],tree:[0],center:[0,0],scale:[1,1],...require('../ml/decision.json')};
 return {calls,rules,async encode(name){calls.push(name);return name==='gte'?Array(384).fill(0):.5}};
}
const sample={lex:Array(25).fill(0),context:Array(35).fill(0),text:'aaa',url:'aaa',body:'a'};
test('exact reuse per document, change isolation and reset on missing assets',async()=>{
 const {newDocument}=await import('../dist/phishguard-v3/hybrid.mjs');
 const runtime=synthetic(),d=newDocument();
 assert.deepEqual((await d.evaluate(1,sample,runtime)).hits,[]);
 assert.deepEqual((await d.evaluate(2,sample,runtime)).hits,['C1','v6','v4','gte']);
 assert.deepEqual((await d.evaluate(3,{...sample,body:'b'},runtime)).hits,['C1','v6','v4']);
 assert.deepEqual(runtime.calls,['v6','v4','gte','gte']);
 assert.deepEqual((await newDocument().evaluate(1,sample,runtime)).hits,[]);
 assert.equal((await d.evaluate(4,sample,null)).state,'unavailable');
 assert.deepEqual((await d.evaluate(5,sample,runtime)).hits,[]);
});
test('a retired async evaluation cannot repopulate state',async()=>{
 const {newDocument}=await import('../dist/phishguard-v3/hybrid.mjs');
 const runtime=synthetic(),d=newDocument();
 let release;
 runtime.encode=()=>new Promise(r=>{release=r});
 const pending=d.evaluate(1,sample,runtime);
 d.clear();release(.5);
 await assert.rejects(pending,/stale/);
 assert.deepEqual((await d.evaluate(3,sample,synthetic())).hits,[]);
});
