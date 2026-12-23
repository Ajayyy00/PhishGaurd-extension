// Screenshots of the offline evidence viewer. Never a simulated live verdict.
const fs=require('fs'),os=require('os'),path=require('path'),crypto=require('crypto'),assert=require('node:assert/strict');
const {chromium}=require(path.join(os.homedir(),'.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright'));
const dir=path.resolve('../../screenshot/Coverage1Repair_20261223-092243');
const read=k=>fs.readFileSync(k,'utf8'),get=k=>JSON.parse(read(k));
const records=[];
function panel(title,note,headers,rows,foot){records.push({title,note,headers,rows,foot})}
const x=get('reproduce.log'),b=get('browser1.log'),s=read('final.log');
assert(s.includes(read('lock.sha256').trim())&&x.unenrolled_screen.point&&x.unenrolled_screen.interval_screen);
assert(read('initial-node.log').includes('not ok 11')&&read('attempt1.log').includes('incomplete TAP run'));
panel('What failed in Coverage 1','Original code at 2b3591e3 · synthetic accounting records only',
 ['Original check','Observed failure'],[
 ['Enrollment',JSON.stringify(x.undated_unversioned.fit)+' per role accepted without dated labels or revision'],
 ['Evaluation','4,000 unenrolled rows passed both screens'],
 ['Implementation pin','review.py in original code lock = '+x.review_in_old_lock],
 [x.node+' default','Exit '+x.reporters.default.exit+' / parser accepted = '+x.reporters.default.original_parser_accepts]],
 'Reproduction only. No site classification or model evaluation.');
panel('Corrections and rejected inputs','Candidate identity, protocol and all three roles travel together.',
 ['Control','Result'],[
 ['Metadata','Unknown source, maturity failure and leakage rejected'],
 ['Signed enrollment','Missing, repeated and substituted observations rejected'],
 ['Score evidence','Changed scores, model bytes and labels invalidate the review'],
 ['Operating point','Frozen before evaluation and tied to the cut inventory'],
 ['Default state','Authority absent. No training or data access.']],
 'Only the independent custodian can attest to label truth and historical clearance.');
panel('Data screening','Publisher observations before exclusion. B / P denotes benign / phishing.',
 ['Release','B / P','Decisive issue'],[
 ['PhiShark 2026','27,993 / 25,598','Restricted. Paper and release differ.'],
 ['PhreshPhish train','276,729 / 221,526','Previous use and label maturity'],
 ['Phish360','6,416 / 4,332','Too few positives'],
 ['CompPhish v4','8,154 / 7,204','At most 1,117 unlinked positives'],
 ['LNU-Phish','15,773 / 7,861','Positive window too short'],
 ['Zenodo v2','28,359 / 31,641','No paired HTML established'],
 ['Phishpedia','29,951 / 29,496','Matched release and rights unverified']],
 'Zero releases certified. Obtain matching PhiShark metadata and rights before transfer.');
panel('Browser arithmetic','Headed Chrome '+b.version+' · local inert page · '+b.requests+' requests',
 ['Observation','Measured'],[
 ['Standalone module',b.moduleBytes+' bytes of JavaScript'],
 ['Reduced feature agreement',b.columns+' / 41 versus Python on one fixture'],
 ['Arithmetic branches',b.runtime.raw.join(' / ')+' · missing input = '+b.runtime.missing],
 ['Idle working sets',b.idle.sum_rss_bytes+' bytes, '+b.idle.processes+' processes'],
 ['After checks',b.after.sum_rss_bytes+' bytes, '+b.after.processes+' processes']],
 'RSS sums may count shared pages repeatedly. These samples do not establish a classifier footprint.');
panel('Development failures','Both negative runs are retained with the review.',
 ['Log','Failure','Correction'],[
 ['initial-node.log','10 / 11. Function scan hit function keyword.','Check constructor case exactly.'],
 ['attempt1.log','11 tests passed. Parser rejected skipped 0.','Read only test directives.'],
 ['attempt2.log','Intermediate pass on both runtimes.','Added resource boundary tests.'],
 ['Edit helper','Quoting syntax error before writes.','Corrected before verification.']],
 'No original tests, classifiers or criteria were changed.');
const python=[...s.matchAll(/Ran (\d+) tests/g)].map(m=>m[1]);
const nodes=[...s.matchAll(/^v(\d+\.\d+\.\d+)/gm)].map(m=>m[1]);
assert(python.length===2&&nodes.length===2&&s.match(/^1\.\.12/gm).length===2&&s.match(/^ok \d+ - /gm).length===24);
panel('Verified public checks','Offline tests · no candidate weights or newly collected examples',
 ['Check','Outcome'],[
 ['Integrity',Object.keys(get('lock.json').files).length+' file pins checked'],
 ['Python',python.join(' original + ')+' repair tests passed'],
 ['Node '+nodes[0]+' and '+nodes[1],'12 / 12 per runtime using explicit TAP'],
 ['Coverage and quality','Unmeasured for both new candidates'],
 ['Timing and service gates','Unmeasured. No backend launched.']],
 'Preserve frozen B. The decision to train remains with the owner and independent custodian.');
panel('Shortest defensible route','One conditional request. No fitting or deployment approval exists.',
 ['Step','Stop condition'],[
 ['1 · Confirm release','No matching revision or signed PhiShark agreement'],
 ['2 · Check metadata','No independent labels, maturity or purpose evidence'],
 ['3 · Exclude overlap','Fewer than 2,000 groups per class in any role'],
 ['4 · Verify inputs','Missing matched rendering or protected reference rights'],
 ['5 · Fit and freeze','Only two fits. No diagnostic substitution.']],
 'Plain can execute its numerical tree locally. Its actual performance is unknown.');
const esc=s=>String(s).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;');
const css='*{box-sizing:border-box}body{margin:0;background:#f2f6f8;color:#152e42;font:22px/1.4 Segoe UI,sans-serif}main{margin:48px auto;padding:40px 50px;width:1190px;background:white;border-top:7px solid #06796f}header{display:flex;justify-content:space-between;color:#086a62;font-size:16px;letter-spacing:2px;font-weight:700}h1{font-size:43px;letter-spacing:-1px;line-height:1.18;margin:24px 0 12px}p{color:#476075;margin:0 0 25px}table{width:100%;border-collapse:collapse;font-variant-numeric:tabular-nums}th,td{text-align:left;padding:12px 14px;border-bottom:1px solid #dae5ec}th{background:#18394e;color:white;font-size:18px}td:first-child{font-weight:600}tr:nth-child(even){background:#f3f7fa}footer{margin-top:26px;padding:20px 24px;background:#e0f4ee;color:#095951;font-weight:600}a{color:#075f72}img{max-width:100%}';
(async()=>{
 const browser=await chromium.launch({headless:false,executablePath:path.resolve('../../../main-verification-2026-10-24/browser-runtime/chrome-win64/chrome.exe'),args:['--disable-background-networking','--disable-extensions','--host-resolver-rules=MAP * ~NOTFOUND']});
 const images=[];
 try{
  const ctx=await browser.newContext({offline:true,viewport:{width:1300,height:920}});
  const page=await ctx.newPage();
  for(const [i,r] of records.entries()){
   const html='<style>'+css+'</style><main><header>PHISHGUARD &nbsp; / &nbsp; COVERAGE 1 REPAIR &nbsp; / &nbsp; OFFLINE EVIDENCE<span>'+String(i+1).padStart(2,'0')+' / '+records.length+'</span></header><h1>'+esc(r.title)+'</h1><p>'+esc(r.note)+'</p><table><tr>'+r.headers.map(h=>'<th>'+esc(h)+'</th>').join('')+'</tr>'+r.rows.map(row=>'<tr>'+row.map(v=>'<td>'+esc(v)+'</td>').join('')+'</tr>').join('')+'</table><footer>'+esc(r.foot)+'</footer></main>';
   await page.setContent(html);
   const file=String(i+1).padStart(2,'0')+'.png';
   const bytes=await page.screenshot({fullPage:true});
   fs.writeFileSync(path.join(dir,file),bytes,{flag:'wx'});
   images.push({file,title:r.title,bytes:bytes.length,sha256:crypto.createHash('sha256').update(bytes).digest('hex')});
  }
 }finally{await browser.close()}
 const save=(f,b)=>fs.writeFileSync(path.join(dir,f),b,{flag:'wx'});
 save('manifest.json',JSON.stringify(images,null,2));
 save('index.html','<!doctype html><meta charset=utf-8><meta name="viewport" content="width=device-width"><title>Coverage 1 repair | Public evidence</title><style>'+css+'main{width:min(1190px,100%);padding:3vw}</style><main><h1>Coverage 1 repair · Public evidence</h1><p>Offline Chrome captures of the public report and test logs. No live inference.</p>'+images.map(r=>'<a href="#p'+r.file+'">'+esc(r.title)+'</a><br>').join('')+images.map(r=>'<a id="p'+r.file+'" href="'+r.file+'"><img loading="lazy" alt="'+esc(r.title)+'" src="'+r.file+'"></a>').join('')+'</main>');
 console.log(images.length+' offline report captures');
})().catch(e=>{console.error(e);process.exitCode=1});
