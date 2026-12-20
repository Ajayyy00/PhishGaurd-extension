'use strict';
// Prospective plan only. No renderer, server, service or network request.
const assert = require('node:assert/strict');
const {createHash} = require('node:crypto');
const {readFileSync} = require('node:fs');
const {join} = require('node:path');
const sha256 = x => createHash('sha256').update(x).digest('hex');
const hash = x => sha256(JSON.stringify(x));
const sources = {
  'fixtures.cjs': '5b41f2240905582395e8b47a7515759a433f76065f224573ae18d55beca344aa',
};
for (const [file,expected] of Object.entries(sources)) {
  assert.equal(sha256(readFileSync(join(__dirname,'../phase5c',file))),expected,'5C source drift');
}
const {follow,spec,html} = require('../phase5c/fixtures.cjs');
const methods = ['replacement','copy','method','password'];
const arms = {
  A:['http',80], B:['https',443], C:['http',18642], D:['https',18642]
};
const sequences = ['ABDC','BCAD','CDBA','DACB']; // Williams design

// Narrow rewriting for the two form spellings of the pinned generator. The second
// is inside double-quoted JS. Preserve all methods, text, order and parser timing.
function fixture(id, panel, arm) {
  const index = follow.indexOf(id);
  assert(index>=0 && ['fixed','relative'].includes(panel) && Object.hasOwn(arms,arm));
  const {host,path} = spec(id);
  const [scheme,port] = arms[arm];
  const address = new URL(scheme+'://'+host+':'+port+path);
  assert(address.hostname.endsWith('.test') && !address.search && !address.hash);
  const action = panel==='fixed' ? 'https://'+host+'/continue' : '/continue';
  const source = html(id);
  const body = source
    .replace(/<form method="(get|post)" action="[^"]*">/g, '<form method="$1" action="'+action+'">')
    .replaceAll('<form method=post>',"<form method=post action='"+action+"'>");
  const forms = source.match(/<form\b/g) || [];
  assert.equal(body.split(' action=').length-1,forms.length);
  // Follow the locked update(index % 4) exactly, including first-form selection.
  // The missing-form branch must set the panel action before insertion.
  const mutation = methods[index%4];
  const insert = forms.length===0;
  if (insert) assert.equal(mutation,'method');
  const creation = insert ? '<form method="post" action="'+action+'"></form>' : null;
  return {address:address.href, body, action, mutation, creation};
}

function plan() {
  assert.deepEqual(follow,Array.from({length:48},(_,n)=>n*6));
  const blocks = follow.map((id,index)=>{
    const m=index%4, t=Math.floor(index/4);
    const first=(Math.floor(t/2)+m)%2===0 ? 'fixed' : 'relative';
    const q=(t+Math.floor(t/4)+m)%4;
    const block={id,mutation:methods[m],first};
    for (const panel of ['fixed','relative']) {
      const order=sequences[(q+Number(panel==='relative'))%4];
      const documents=[...order].map(arm=>fixture(id,panel,arm));
      const {body,mutation,creation}=documents[0];
      assert(documents.every(d=>d.body===body && d.mutation===mutation && d.creation===creation));
      assert.equal(new Set(documents.map(d=>d.address)).size,4);
      const destinations=new Set(documents.map(d=>new URL(d.action,d.address).href));
      assert.equal(destinations.size,panel==='fixed' ? 1 : 4);
      block[panel]={order,sha256:hash(documents)};
    }
    return block;
  });
  return {
    design:'5C-R synthetic transport diagnostic v1',status:'planned only',sources,arms,
    unit:'Fresh document and its single update. Ascending blocks, first panel then other, arms left to right.',
    primary:'fixed',secondary:'relative',perPanel:{initial:192,updates:192},
    total:{initial:384,updates:384},blocksSHA256:hash(blocks),blocks
  };
}

if (require.main===module) process.stdout.write(JSON.stringify(plan())+'\n');
module.exports={fixture,plan};
