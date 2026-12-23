// Screenshots of the offline evidence viewer. Never a simulated live verdict.
const fs=require('fs'),os=require('os'),path=require('path'),crypto=require('crypto'),assert=require('node:assert/strict');
const {chromium}=require(path.join(os.homedir(),'.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright'));
const dir=path.resolve('../../screenshot/Coverage1_20261223-084700');
const read=k=>fs.readFileSync(k,'utf8'),s=JSON.parse(read('summary.json')),d=JSON.parse(read('diagnostics.json'));
const live=JSON.parse(read('offline-1797996309957.log'));
const pct=n=>(n*100).toFixed(2)+'%';
const records=[];
function panel(title,note,headers,rows,foot){
 records.push({title,note,headers,rows,foot});
}
const e=s.controls.filter(x=>x.cohort==='E');
panel('Which groups received a decision?', 'Phish360 E · 2,786 previously examined groups. Accuracy uses decided groups. Recall uses every phishing group.',
 ['Policy','Decided','Coverage','Accuracy','Full recall','False alerts'],e.map(x=>[x.policy,x.decided,pct(x.coverage),pct(x.accuracy),pct(x.full_recall),x.fp]),'B needs 1,010 additional decisions to reach 95% coverage. Only four additional false alerts fit if its original ten remain.');
panel('Why B withheld 1,149 decisions','The recorded vote counts limit what relaxing the margin could achieve.',
 ['Source of nondecision','Groups','Interpretation'],[['Disagreement',706,'Valid evidence, different votes'],['Insufficient margin',440,'Valid evidence, narrow tree margin'],['Missing evidence',3,'Unavailable, all benign'],['Unanimous ceiling',s.targets.unanimous,pct(s.targets.ceiling)],['Required decisions',s.targets.needed,'570 above the ceiling']],'Removing the margin rule alone cannot meet the target. No new candidate was fitted.');
panel('What changed versus B?', 'Recorded paired transitions · same E groups. Previously missing evidence is included among unresolved cases.',
 ['Control','Correct additions','Wrong additions','Extra hits','Extra false alerts'],Object.entries(s.voting_changes).map(([k,x])=>[k,x.resolved_correct,x.resolved_wrong,x.extra_tp,x.extra_fp]),'No previously explicit B result was lost or flipped. Majority C added 182 false alerts.');
panel('Unique detections change by cohort','Only one classifier raised a phishing flag. Each cohort stands alone.',
 ['Cohort','F only TP','F only FP','C1 only TP','C1 only FP'],Object.entries(s.unique).map(([k,x])=>[k,x.phishing.F_only,x.benign.F_only,x.phishing.C1_only,x.benign.C1_only]),'C1 contributed more unique detections on V and W. Neither classifier is redundant on these data.');
for(const role of ['E','V','W','Comp']){
 const x=s.controls.filter(r=>r.cohort===role&&r.rank_r1!=null);
 panel(role+' · Fixed decisions and ranking','The ranking ceiling is retrospective. It cannot be treated as a deployed operating point.',
 ['Policy','Fixed recall','Fixed FPR','Recall ceiling at 1% FPR'],x.map(r=>[r.policy,pct(r.full_recall),pct(r.full_fpr),pct(r.rank_r1)]),'The same historical thresholds apply across cohorts. A is binary DQ2.');
}
panel('Earlier feature perturbations','Existing diagnostics only. Values are true alerts / false alerts in the earlier F-tree experiment.',
 ['Cohort','Original','Context masked','Embedding masked','Availability flips'],Object.entries(d).map(([k,v])=>[k,...['full','context','embedding'].map(t=>v.ablation[t].slice(0,2).join(' / ')),v.ablation.availability[2]]),'No trained component was removed. A historical input perturbation cannot establish the quality of a refit.');
panel('Offline browser contract','Chrome '+live.version+' · inert local HTML · zero network requests.',
 ['Probe','Finding'],[['Static vs rendered',live.staticRendered.length+' context differences, visibility changed'],['Topic filter',live.topicChanges.join(', ')],['Field mutation',live.mutation.join(', ')],['Transport twins','2 paths × 4 variants, plain inputs equal'],['Feature parity','9 / 9 reduced vectors matched Python']],'No service or classifier was activated. Browser score agreement and efficacy remain unknown.');
for(const [file,name,what,fix] of [['python-1.log','Transition expectation','Expected 4, measured 8','Four resolutions in each class. Both class transitions are now checked.'],['node-1.log','Dependency test','The word fetch appeared in the header comment','The exact header and executable source are checked separately.']]){
 const hit=read(file).split(/\r?\n/).find(x=>/FAIL: test|not ok 7/.test(x));assert(hit);
 panel(name+' · first attempt failed','Preserved failure evidence · '+file,['Check','Observation'],[['Original failure',hit],['Cause',what],['Disposition',fix]],'The original failure log remains in the review ZIP. The frozen scoring code did not change.');
}
assert(read('python-3.log').includes('Ran 16 tests')&&read('node-2.log').includes('# pass 7')&&read('regression.log').includes('Ran 29 tests'));
panel('Public checks and remaining gaps','The 39 existing tests and 23 new tests have distinct scopes.',
 ['Area','Status'],[['Original build','Inventory verified'],['Deployment 1','29 Python and 10 Node passed'],['Coverage 1','16 Python and 7 Node passed'],['Genuine new predictions','None. Protected access closed.'],['Risk curve and paired effect','Blocked by missing authorized scores'],['Runtime improvement','Unmeasured']],'Keep frozen B. No approved removal, installation, training or site evaluation.');
const esc=s=>String(s).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;');
const css='*{box-sizing:border-box}body{margin:0;background:#f2f6f8;color:#152e42;font:22px/1.4 Segoe UI,sans-serif}main{margin:48px auto;padding:40px 50px;width:1190px;background:white;border-top:7px solid #06796f}header{display:flex;justify-content:space-between;color:#086a62;font-size:16px;letter-spacing:2px;font-weight:700}h1{font-size:43px;letter-spacing:-1px;line-height:1.18;margin:24px 0 12px}p{color:#476075;margin:0 0 25px}table{width:100%;border-collapse:collapse;font-variant-numeric:tabular-nums}th,td{text-align:left;padding:12px 14px;border-bottom:1px solid #dae5ec}th{background:#18394e;color:white;font-size:18px}td:first-child{font-weight:600}tr:nth-child(even){background:#f3f7fa}footer{margin-top:26px;padding:20px 24px;background:#e0f4ee;color:#095951;font-weight:600}a{color:#075f72}img{max-width:100%}';
(async()=>{
 const browser=await chromium.launch({headless:false,executablePath:path.resolve('../../../main-verification-2026-10-24/browser-runtime/chrome-win64/chrome.exe'),args:['--disable-background-networking','--disable-extensions','--host-resolver-rules=MAP * ~NOTFOUND']});
 const images=[];
 try{
  const ctx=await browser.newContext({offline:true,viewport:{width:1300,height:920}});
  const page=await ctx.newPage();
  for(const [i,r] of records.entries()){
   const html='<style>'+css+'</style><main><header>PHISHGUARD &nbsp; / &nbsp; COVERAGE 1 &nbsp; / &nbsp; OFFLINE EVIDENCE<span>'+String(i+1).padStart(2,'0')+' / '+records.length+'</span></header><h1>'+esc(r.title)+'</h1><p>'+esc(r.note)+'</p><table><tr>'+r.headers.map(h=>'<th>'+esc(h)+'</th>').join('')+'</tr>'+r.rows.map(row=>'<tr>'+row.map(v=>'<td>'+esc(v)+'</td>').join('')+'</tr>').join('')+'</table><footer>'+esc(r.foot)+'</footer></main>';
   await page.setContent(html);
   const file=String(i+1).padStart(2,'0')+'.png';
   const bytes=await page.screenshot({fullPage:true});
   fs.writeFileSync(path.join(dir,file),bytes,{flag:'wx'});
   images.push({file,title:r.title,bytes:bytes.length,sha256:crypto.createHash('sha256').update(bytes).digest('hex')});
  }
 }finally{await browser.close()}
 const save=(f,b)=>fs.writeFileSync(path.join(dir,f),b,{flag:'wx'});
 save('manifest.json',JSON.stringify(images,null,2));
 save('index.html','<!doctype html><meta charset=utf-8><meta name="viewport" content="width=device-width"><title>Coverage 1 | Public evidence</title><style>'+css+'main{width:min(1190px,100%);padding:3vw}</style><main><h1>Coverage 1 · Public evidence</h1><p>Offline Chrome captures of the public report and test logs. No live inference.</p>'+images.map(r=>'<a href="#p'+r.file+'">'+esc(r.title)+'</a><br>').join('')+images.map(r=>'<a id="p'+r.file+'" href="'+r.file+'"><img loading="lazy" alt="'+esc(r.title)+'" src="'+r.file+'"></a>').join('')+'</main>');
 console.log(images.length+' offline report captures');
})().catch(e=>{console.error(e);process.exitCode=1});
