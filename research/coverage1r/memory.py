"""Sample only PIDs from the isolated Chrome process tree."""
import psutil,sys,json
pids={int(x) for x in sys.argv[1:]}
memory=[]
for pid in pids:
    try:
        process=psutil.Process(pid)
        if process.name().lower()!='chrome.exe':raise ValueError('unexpected process')
        memory.append(process.memory_info().rss)
    except psutil.NoSuchProcess:pass
if not memory:raise RuntimeError('sample unavailable')
print(json.dumps(dict(processes=len(memory),requested=len(pids),sum_rss_bytes=sum(memory))))
