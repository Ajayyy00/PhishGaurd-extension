import test from 'node:test';
import assert from 'node:assert/strict';
import {bucket,decide,sum,joint,page,wordpiece,bpe,prepare} from './features.mjs';
import cases from './cases.cjs';
const toy={points:{C1:0,'F-tree':0,tree:1},limits:[2,1]};
test('Murmur3 unsigned counts match six sklearn buckets',()=>{
 assert.deepEqual(['htt','ttp','https','login','com','a/bc'].map(bucket),[252414,92157,191790,210949,19830,219622]);
});
test('inclusive threshold and open margin, with distinct disagreement',()=>{
 assert.deepEqual(decide([0,0,1],toy),[null,'margin']);
 assert.deepEqual(decide([0,0,2],toy),[1,'classified']);
 assert.deepEqual(decide([-1,-1,-1],toy),[0,'classified']);
 assert.deepEqual(decide([1,-1,3],toy),[null,'disagreement']);
});
test('invalid and incomplete evidence never votes',()=>{
 for(const m of [[0,0],[-1,-2,NaN],[Infinity,1,2]])assert.deepEqual(decide(m,toy),[null,'missing']);
 assert.deepEqual(decide([-1,-2,-4],toy,false),[null,'missing']);
 assert.throws(()=>joint(null,2,toy));assert.throws(()=>page({context:Array(35).fill(0)},null,1,[],toy));
 for(const s of cases.probes.slice(-4))assert.throws(()=>prepare(s,{}));
});
test('numeric LightGBM splits go left at equality and reject missing',()=>{
 const trees=[[0,3,-2,3],1];
 assert.equal(sum(trees,[3]),-1);assert.equal(sum(trees,[3.1]),4);
 for(const v of [[NaN],[],[null]])assert.throws(()=>sum(trees,v));
});
test('WordPiece greedy decoding, unknown and head/middle/tail bounds',()=>{
 const v={a:4,'##a':5,'[UNK]':1,b:7};
 assert.deepEqual(wordpiece('aa c',v,false),[2,4,5,1,3]);
 assert.deepEqual(wordpiece('a'.repeat(101),v,false),[2,1,3]);
 const ids=wordpiece('a '.repeat(300)+'b '+'a '.repeat(300),v,true);
 assert.equal(ids.length,512);assert.equal(ids[256],7);assert.throws(()=>wordpiece('',v,true));
 assert.equal(wordpiece('a '.repeat(90),v,false).length,64);
});
test('BPE respects rank and right truncation',()=>{
 const r={tokens:{v6:{a:10,b:11,ab:12}},ranks:new Map([['a b',0]])};
 assert.deepEqual(bpe('Aba',r),[1,12,10,2]);assert.equal(bpe('ab'.repeat(600),r).length,512);
});
test('pinned sequences are new and paired by construction',()=>{
 const old=new Set((cases.cases.slice(70)).map(c=>c.url));
 const all=cases.cases.slice(0,70);
 assert.equal(all.filter(c=>c.role==='challenge').length,40);
 assert.equal(new Set(all.map(c=>c.url)).size,70);
 assert(all.every((c,i)=>c.id===i&&!old.has(c.url)&&c.states.length===3&&c.states.at(-1).kind));
});
