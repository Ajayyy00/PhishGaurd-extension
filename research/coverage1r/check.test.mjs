import test from 'node:test';
import assert from 'node:assert/strict';
import {classifier,isolated} from './scorer.mjs';
import {measured,stats} from './profile.mjs';
import {readFileSync} from 'node:fs';
const schema=JSON.parse(readFileSync('schema.json'));
const blank=keys=>Object.fromEntries(keys.map(k=>[k,0]));
const c=classifier('plain',schema),d={context:{...blank(schema.context.filter(k=>k!==schema.drop)),parsed:1},lex:{...blank(schema.keep),host_chars:8,root_only:1}};
const model={kind:'plain',features:c.names,trees:[[34,9,-1,1],...Array(119).fill(0)]};
const score=c.compile(model,-1,1);
test('inclusive boundaries and inputs',()=>{
 assert.equal(score(d).state,'no_alert');
 assert.equal(score({...d,lex:{...d.lex,host_chars:10}}).state,'phishing');
 for(const r of [null,{}, {...d,v6:.5},{...d,context:{...d.context,forms:null}},{...d,lex:{...d.lex,has_ip:2}}])assert.equal(score(r).state,'unavailable');
 assert.throws(()=>c.compile(model,0,0));
});
test('reject bad models including unused branches and reversed order',()=>{
 for(const trees of [[],[[99,1,0,0],...model.trees.slice(1)],[[2,3,1,NaN],...model.trees.slice(1)]])assert.throws(()=>c.compile({...model,trees},0,1));
 assert.throws(()=>c.compile({...model,features:[...c.names].reverse()},0,1));
 assert.throws(()=>classifier('plain',{...schema,keep:[...schema.keep].reverse()}));
});
test('separate candidates and F inputs',()=>{
 const f=classifier('fselect',schema),input={context:{...d.context,http_actions:1},v6:.3,v4:.6,gte:[1,...Array(383).fill(0)]};
 assert.equal(f.vector(input).length,422);
 assert.throws(()=>f.vector({...input,gte:null}));
 assert.throws(()=>classifier('compact',schema).vector(d));
 assert.equal(c.vector(d).length,41);
});
test('cache isolation, reset, loss and fresh recovery',async()=>{
 let b={session:'test',tab:3,document:'a',field:1,revision:1};
 const current=()=>b,x=isolated(score),get=()=>x.assess(b,async()=>d,current);
 assert.equal((await get()).cached,false);assert.equal((await get()).cached,true);
 for(const k of Object.keys(b)){
  const old=b;
  const wait=x.assess({...b,revision:12},async()=>d,current);
  b={...old,[k]:'replaced'};
  assert.equal((await wait).state,'stale');assert.equal((await get()).cached,false);
 }
 x.reset();
 assert.equal((await x.assess(b,async()=>{throw Error()},current)).state,'unavailable');
 assert.equal((await get()).cached,false);
});
test('in-flight replies discarded on replacement and restart',async()=>{
 for(const k of ['document','revision','field','session','reset']){
  const x=isolated(score);let b={session:'a',tab:3,document:'t',field:1,revision:1};
  const late=x.assess(b,()=>Promise.resolve(d),()=>b);
  if(k==='reset')x.reset();else b={...b,[k]:'new'};
  assert.equal((await late).state,'stale');
 }
});
test('time missing responses separately',async()=>{
 const row=await measured(()=>null,()=>({state:'unavailable'}),()=>true,{modules:[],embeddings:0});
 assert.equal(stats([row]).validated.n,0);assert.equal(stats([row]).first,null);
 assert.equal(stats([{status:'timeout'}]).timeouts,1);
});
test('no hidden model dependency or egress in numeric module',()=>{
 const src=readFileSync('scorer.mjs','utf8');
 const [comment,...lines]=src.split('\n');
 assert.equal(comment,'// Pure in-memory scorer. No imports, fetch, persistent cache or fallback.');
 assert.doesNotMatch(lines.join('\n'),/\b(import|fetch|require|XMLHttpRequest|WebSocket|localStorage|indexedDB)\b/);
});
