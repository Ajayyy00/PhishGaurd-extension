// Never supplies a credential. The worker must use Chrome Native Messaging.
const fs=require('fs'),p=require('path'),assert=require('assert/strict'),{spawn}=require('child_process');
const home=p.join(process.env.LOCALAPPDATA,'PhishGuardResearch','restoration-f716a73');
const origin='chrome-extension://'+require('../identity.json').id;
function claim(){
 const token=process.env.RESTORE_SESSION;
 assert(token&&require('crypto').createHash('sha256').update(token).digest('hex')===fs.readFileSync(p.join(home,'clearance'),'utf8'));
 assert(!['CLOSED','REVOKED','REVIEWED'].some(x=>fs.existsSync(p.join(home,x))));
 assert(Date.now()<1000*Number(fs.readFileSync(p.join(home,'end'),'ascii')));
 return p.join(home,'work')
}
function make(root){assert.equal(root,p.join(claim(),'extension'));return origin}
async function start(expected,python){
 assert.equal(expected,origin);claim();
 const stop=p.join(home,'stop');
 if(fs.existsSync(stop))fs.unlinkSync(stop);
 const child=spawn(python,['-E','-s','-B','companion/service.py'],{windowsHide:true,stdio:['ignore','pipe','ignore']});
 const exited=new Promise(ok=>child.once('exit',ok));
 await new Promise((resolve,reject)=>{
  const timer=setTimeout(()=>reject(Error('service timeout')),15000);
  child.once('error',reject);child.once('exit',()=>{clearTimeout(timer);reject(Error('service exit'))});
  child.stdout.once('data',b=>{clearTimeout(timer);b.toString().trim()==='listening'?resolve():reject(Error('service start'))})
 });
 return {async pair(){claim()},async stop(){
  fs.writeFileSync(stop,'stop');assert.equal(await exited,0);
 }}
}
module.exports={claim,make,start};
