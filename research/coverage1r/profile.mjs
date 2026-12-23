// Disposable measurement wrapper. Resources supplied by a separately approved harness.
export async function measured(extract,run,validate,meter){
 const start=performance.now(),evidence=await extract(),prepared=performance.now();
 const result=await run(evidence);
 const accepted=await validate(result);
 const end=performance.now();
 const status=accepted?result.state:'stale';
 const valid=['phishing','uncertain','no_alert'].includes(status);
 return {status,cached:result.cached===true,extraction:prepared-start,
  validated:valid?end-start:null,elapsed:end-start,overrun:valid&&end-start>320,
  embeddingCalls:meter.embeddings,modelBytes:meter.modelBytes,runtimeBytes:meter.runtimeBytes,
  loaded:[...meter.modules].sort()};
}

export function stats(records){
 const series=key=>{
  const a=records.map(r=>r[key]).filter(Number.isFinite).sort((a,b)=>a-b);
  return a.length?{n:a.length,p50:a[Math.ceil(a.length*.5)-1],p95:a[Math.ceil(a.length*.95)-1],max:a.at(-1)}:{n:0};
 };
 return {total:records.length,first:records[0]?.validated??null,extraction:series('extraction'),validated:series('validated'),
  timeouts:records.filter(r=>r.status==='timeout').length,overruns:records.filter(r=>r.overrun).length,
  cached:records.filter(r=>r.cached).length,backendPeak:series('backendPeak'),chromeBytes:series('chromeBytes'),cpuSeconds:series('cpuSeconds')};
}


// Separate resource gate for a complete scheduled panel, including cold start.
export function resourceGates(rows,total,serviceSamples){
 const ok=x=>Number.isFinite(x)&&x>=0;
 const complete=Number.isSafeInteger(total)&&total>0&&rows.length===total;
 const valid=rows.filter(r=>['phishing','uncertain','no_alert'].includes(r.status)&&
   ok(r.validated)&&ok(r.extraction)&&r.validated>=r.extraction);
 const accepted=complete&&valid.length===total;
 const service=serviceSamples===null?null:
   Array.isArray(serviceSamples)&&serviceSamples.length>0&&serviceSamples.every(x=>ok(x)&&x>0&&x<=300000000);
 const summary=stats(valid);
 return {complete,missing:total-valid.length,extraction:complete&&rows.every(r=>ok(r.extraction))&&stats(rows).extraction.p95<=25,
   validated:accepted&&summary.validated.p95<=320,service,summary,cold:stats(rows.slice(0,1).filter(r=>valid.includes(r))),
   subsequent:stats(rows.slice(1).filter(r=>valid.includes(r)))};
}
