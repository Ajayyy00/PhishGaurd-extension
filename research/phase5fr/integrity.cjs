'use strict';
const fs=require('node:fs'),crypto=require('node:crypto'),path=require('node:path'),assert=require('node:assert/strict');
function check(){
 const lock=require('./lock.json');
 assert(!lock.protected&&lock.version===1&&lock.purpose==="developer source integrity"&&lock.trials===192);
 for(const [name,expected] of Object.entries(lock.files)){
  assert(!name.includes('..')&&!path.isAbsolute(name));
  const bytes=fs.readFileSync(path.resolve(__dirname,'../..',name));
  assert.equal(crypto.createHash('sha256').update(bytes).digest('hex'),expected,name);
 }
 return Object.keys(lock.files).length;
}
if(require.main===module)console.log('pins',check());
module.exports={check};
