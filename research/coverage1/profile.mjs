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
