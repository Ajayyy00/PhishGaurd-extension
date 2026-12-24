import psutil,sys,json,time
rows=[]
for p in map(int,sys.argv[1:]):
    try:
        proc=psutil.Process(p)
        m=proc.memory_info()
        cpu=proc.cpu_times()
        rows.append((m.rss,m.private,cpu.user+cpu.system))
    except (psutil.NoSuchProcess,psutil.AccessDenied):pass
print(json.dumps(dict(at=time.time(),processes=len(rows),rss=sum(r[0] for r in rows),private=sum(r[1] for r in rows),cpu=sum(r[2] for r in rows))))
