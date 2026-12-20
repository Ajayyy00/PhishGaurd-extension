'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),z=require('node:zlib');
const base=require('../phase5f/engine.cjs'),d=require('../phase5f/design.cjs');
const fields='n valid prevention page dest late completion interruption recovered stopC stopL uncertainC uncertainL pauseC pauseL pauseUncertainL pausePendingL marginPauseL confirmL stale overrun maxMs readyC readyL eligibleC eligibleL'.split(' ');
const arms=[0,1,2,3,4,5];
const anchors=[[.7,.05,.6],[.99,.005,.95],[.99,.001,1],[.95,.01,1],[.9,.01,.95]];
const primary=d.configs.slice(0,840);
function settings(panel){
 if(['original','primary'].includes(panel))return primary;
 const rows=[];
 for(const [recall,fpr,coverage] of anchors)
  for(const latency of panel==='port'?[100,175,320]:[25,50,100,125,150,175,200,320,500,1000])
   for(const gap of panel==='port'?[null]:[10,18,35,65,100,150,250])
    rows.push({id:rows.length,scenario:'primary',recall,fpr,coverage,latency,gap});
 return rows;
}
function twin(s,scheme,port=''){
 return s.states.map(x=>{
  const u=new URL(x.url);u.protocol=scheme+':';u.port=port;
  u.hostname=u.hostname.replace('.example.org','.test');
  return {...x,url:u.href};
 });
}
function verifySources(){
 for(const s of d.sources)for(const port of ['','18642']){
  const [a,b]=['http','https'].map(p=>twin(s,p,port));
  assert.deepEqual(a.map(x=>({...x,url:x.url.replace(/^http:/,'https:')})),b);
  for(const x of [...a,...b])assert.equal(new URL(x.url).port,port);
  assert(a[2].post);
 }
}
// Evaluate identical deterministic inputs once per setting, never pool the counts.
function vector(t,policies,play){
 const bare=play(t,-1),c=t.role==='challenge',l=!c;
 t.healthy=bare.page&&bare.destination&&bare.completion;
 const ready=!t.dynamic||base.timeline(t).installed<=0;
 const eligible=t.newKind&&t.post;
 return policies.map(a=>{
  const p=play(t,a);
  assert(!p.prevention||t.healthy&&p.shield&&p.cancel&&!p.page&&!p.destination&&!p.abandoned);
  const q=l&&p.pause&&p.uncertain;
  const v=[1,+t.healthy,+p.prevention,c*p.page,c*p.destination,c*p.late,l*p.completion,l*p.interruption,
    l*p.recovered,c*p.abandoned,l*p.abandoned,c*p.uncertain,l*p.uncertain,c*p.pause,l*p.pause,
    +q,+(l&&p.pause&&!ready),+(q&&t.final.why==='margin'),l*p.confirm,+p.staleAction,+p.overrun,
    p.maxMs,c*ready,l*ready,c*eligible,l*eligible];
  assert.equal(v.length,fields.length);return v;
 });
}
function cell(cfg,panel,play){
 const old=panel==='original',policies=old?[1,2]:arms, F=fields.length, A=policies.length;
 const buf=new Int16Array(2*A*256*F),cache=new Map(),max=fields.indexOf('maxMs');
 for(let i=max;i<buf.length;i+=F)buf[i]=-1;
 let twins=0;
 for(const s of d.sources){
  const transports=old?[+s.url.startsWith('https:')]:['http','https'].map(p=>
    +(new URL(twin(s,p,panel==='port'?'18642':'')[2].url).protocol==='https:'));
  for(let rep=0;rep<d.draws;rep++){
   const t=base.tape(s,rep,cfg);
   if(cfg.gap)t.gap=cfg.gap;
   const initial=Object.freeze(t.initial),final=Object.freeze(t.final);
   for(const j of transports){
    t.insecure=!j;
    const key=[j,t.k,t.newKind,t.abandon,t.role,t.initial.state,t.initial.why,t.final.state,t.final.why].join('/');
    let v=cache.get(key);
    if(!v){v=vector(t,policies,play);cache.set(key,v);}
    for(let a=0;a<A;a++){
     const i=((j*A+a)*256+16*s.family+t.k)*F,values=v[a];
     const before=buf[i+max];
     for(let h=0;h<F;h++)buf[i+h]+=values[h];
     buf[i+max]=Math.max(before,values[max]);
    }
    assert(initial===t.initial&&final===t.final);
   }
   if(!old)twins++;
  }
 }
 return {bytes:Buffer.from(buf.buffer),twins};
}
function run(panel){
 const old=panel==='original';
 assert(['original','primary','timing','port'].includes(panel));
 verifySources();
 if(!old)require('./integrity.cjs').check();
 const play=old?base.play:require('./simulation.cjs').play;
 const start=performance.now(),cpu=process.cpuUsage(),rows=settings(panel);
 fs.mkdirSync('results',{recursive:true});
 const target='results/'+panel;
 const fd=fs.openSync(target+'.i16.gz','wx');
 let twins=0;
 try{
  for(const cfg of rows){
   const r=cell(cfg,panel,play);twins+=r.twins;
   const bytes=z.gzipSync(r.bytes,{level:2});
   assert.equal(fs.writeSync(fd,bytes),bytes.length);
   if(cfg.id%200===0)console.log(panel,cfg.id,Math.round(performance.now()-start));
  }
 }finally{fs.closeSync(fd);}
 const info={panel,fields,policies:old?[1,2]:arms,rows,twins,draws:d.draws,
  controls:rows.length*64*d.draws*(old?1:2),wallMs:performance.now()-start,cpu:process.cpuUsage(cpu),maxRSSKiB:process.resourceUsage().maxRSS};
 fs.writeFileSync(target+'.json',JSON.stringify(info)+'\n',{flag:'wx'});
 console.log({...info,rows:rows.length,fields:fields.length});
}
if(require.main===module)for(const p of process.argv.slice(2))run(p);
module.exports={settings,twin,cell,fields,verifySources};
