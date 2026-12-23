import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {attach,compile,names,vector} from './plain.mjs';
const digest=x=>createHash('sha256').update(x).digest('hex');
const m={kind:'plain',features:names,trees:[[34,8,-1,[34,10,0,1]],...Array(119).fill(0)]};
const data=n=>({context:{...Object.fromEntries(names.slice(0,34).map(k=>[k,0])),parsed:1},
  lex:{...Object.fromEntries(names.slice(34).map(k=>[k,0])),host_chars:n}});
const bytes=Buffer.from(JSON.stringify(m)),p={model:{kind:'plain',portable:digest(bytes)},low:-1,high:1};
for(const k of ['protocol','schema','implementation','selection','fit','cut','evaluation','enrollment'])p[k]=digest(k);
const point=Buffer.from(JSON.stringify(p));
const id={session:'a',tab:1,document:'d',frame:0,epoch:1,revision:1,field:'f'};
const start=current=>attach(bytes,point,digest(point),current);
test('exact boundaries, missing inputs and invalid trees',()=>{
 const f=compile(m,[-1,1]);
 assert.deepEqual([8,9,11].map(n=>f(data(n)).state),['no_alert','uncertain','phishing']);
 assert.equal(f(null).state,'unavailable');
 assert.throws(()=>compile({...m,trees:m.trees.slice(1)},[-1,1]));
 assert.throws(()=>compile(m,[1,1]));
 assert.throws(()=>vector({...data(2),extra:1}));
});
test('detached identity and model substitution',async()=>{
 await assert.rejects(attach(bytes,point,digest('other'),()=>id));
 await assert.rejects(attach(Buffer.from('other'),point,digest(point),()=>id));
});
test('identity drift on await, duplicate, retirement and recovery',async()=>{
 for(const k of Object.keys(id)){
   let cur={...id};
   const a=await start(()=>cur);
   const delayed=a.assess(id,async()=>data(8));
   cur[k]=typeof cur[k]==='string'?'new':9;
   assert.ok(['unavailable','stale'].includes((await delayed).state));
 }
 const a=await start(()=>id);
 const late=a.assess(id,async()=>data(11));
 a.retire();
 assert.equal((await late).state,'stale');
 assert.equal((await a.assess(id,async()=>data(9))).state,'uncertain');
 assert.equal((await a.assess(id,async()=>data(11))).state,'stale');
});
test('plain module has no import, remote, runtime or storage dependency',()=>{
 const src=fs.readFileSync('plain.mjs','utf8');
 assert.doesNotMatch(src,/\b(import|fetch|require|XMLHttpRequest|WebSocket|localStorage|indexedDB|eval|c1|v[46]|urlbert|gte|dq2|f-tree|torch|transformers|flask|onnx)\b/i);
 assert.doesNotMatch(src,/\bFunction\b/);
 assert.equal(names.length,41);
});

import {resourceGates} from './profile.mjs';
test('resource boundaries, cold, missing and backend scope',()=>{
 const row={extraction:25,validated:320,status:'uncertain'};
 const ok=resourceGates([row],1,[300000000]);
 assert.ok(ok.extraction&&ok.validated&&ok.service);
 assert.equal(resourceGates([row],1,null).service,null);
 assert.equal(resourceGates([row],1,[300000001]).service,false);
 assert.equal(resourceGates([{...row,extraction:25.1}],1,null).extraction,false);
 assert.equal(resourceGates([{...row,validated:320.1}],1,null).validated,false);
 assert.equal(resourceGates([{...row,status:'unavailable'}],1,null).validated,false);
 assert.equal(resourceGates([row],2,null).validated,false);
});
