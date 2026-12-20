'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const {createHash} = require('node:crypto');
const {fixture,plan} = require('./transport.cjs');
const {html,spec} = require('../phase5c/fixtures.cjs');
const hash = rows => createHash('sha256').update(JSON.stringify(rows)).digest('hex');
const panels = ['fixed','relative'];
const arms = ['A','B','C','D'];
const design = plan();

test('transport diagnostic is deterministic, complete and contains no serialized page evidence',()=>{
  assert.deepEqual(design,plan());
  assert.equal(design.blocksSHA256,'474f5108eb565c15981116c121cb00f9503ad8822dad09f75ca394031444282d');
  assert.equal(hash(design.blocks),design.blocksSHA256);
  assert.deepEqual(design.blocks.map(x=>x.id),Array.from({length:48},(_,j)=>6*j));
  assert.deepEqual(design.perPanel,{initial:192,updates:192});
  assert.deepEqual(design.total,{initial:384,updates:384});
  assert.doesNotMatch(JSON.stringify(design),/https?:\/\/|\.test|<form|<script|\/continue|membership/i);
  for (const id of [-1,1,288,320,'6']) assert.throws(()=>fixture(id,'fixed','A'));
  assert.throws(()=>fixture(0,'both','A'));
  assert.throws(()=>fixture(0,'fixed','E'));
});

test('order balances positions and every directed within-panel adjacency per update kind',()=>{
  for (const kind of ['replacement','copy','method','password']) {
    const rows = design.blocks.filter(b=>b.mutation===kind);
    assert.equal(rows.length,12);
    for (const panel of panels) {
      assert.equal(rows.filter(r=>r.first===panel).length,6);
      const orders=rows.map(r=>r[panel].order);
      for(const order of orders)assert.deepEqual([...order].sort(),arms);
      for(const a of arms){
        for(let j=0;j<4;j++)assert.equal(orders.filter(s=>s[j]===a).length,3);
        for(const b of arms)if(a!==b)assert.equal(orders.filter(s=>s.includes(a+b)).length,3);
      }
    }
  }
});

test('all form paths retain method and controlled destination, even scripted and missing-form cases',()=>{
  const expected=[['http:',''],['https:',''],['http:','18642'],['https:','18642']];
  const strip=s=>s.replace(/ action=(?:"[^"]*"|'[^']*')/g,'');
  for(const panel of panels){
    const scripted=[],created=[];
    for(const [j,b] of design.blocks.entries()){
      const original=spec(b.id),source=html(b.id),destinations=new Set();
      const documents=[...b[panel].order].map(a=>fixture(b.id,panel,a));
      assert.equal(hash(documents),b[panel].sha256);
      assert.equal(new Set(documents.map(d=>d.body)).size,1);
      if(source.includes('<form method=post>'))scripted.push(b.id);
      if(documents[0].creation)created.push(b.id);
      for(const [k,arm] of arms.entries()){
        const f=fixture(b.id,panel,arm),u=new URL(f.address);
        assert.deepEqual([u.protocol,u.port],expected[k]);
        assert.equal(u.hostname,original.host);
        assert.equal(u.pathname,original.path);
        assert.equal(f.mutation,['replacement','copy','method','password'][j%4]);
        assert.equal(strip(f.body),strip(source));
        assert.doesNotMatch(f.body,/\bvalue=|\.submit\(|\bfetch\(|XMLHttpRequest|\bformaction=/i);
        if(!source.includes('<form ')){
          assert.equal(f.mutation,'method');
          assert.equal(strip(f.creation),'<form method="post"></form>');
        }else assert.equal(f.creation,null);
        const tags=(f.body+(f.creation||'')).match(/<form\b[^>]*>/g);
        assert(tags?.length>0);
        for(const tag of tags){
          const [,quote,action]=tag.match(/ action=(["'])([^"']+)\1>/);
          if(tag.startsWith('<form method=post '))assert.equal(quote,"'");
          assert.equal(action,panel==='fixed'?'https://'+original.host+'/continue':'/continue');
          destinations.add(new URL(action,u).href);
        }
      }
      assert.equal(destinations.size,panel==='fixed'?1:4);
    }
    // Independently enumerate v % 4 == 3 and the remaining article-only cases.
    assert.deepEqual(scripted,[48,54,60,114,120,126,180,186,240,246,252]);
    assert.deepEqual(created,[12,108,156,204]);
  }
});
