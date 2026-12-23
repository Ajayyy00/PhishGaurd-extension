"""Loopback fixture service. No browser driver, test controller or reference model."""
import threading,time,secrets,psutil,sys
from http.server import ThreadingHTTPServer
import access as a
from access import require,HOME,R
def run(bind,origin):
    name=a.arm()
    sys.path.append(str(R/'run1p'))
    from demo import Demo
    process=psutil.Process()
    started=time.monotonic()
    lock=threading.Lock()
    asset_dir=HOME/'work'/'extension'/'runtime'
    require(asset_dir.resolve()==asset_dir)
    stats=HOME/name/('samples-'+str(time.time_ns())+'.jsonl')
    def sample(stage):
        with lock:
            m=process.memory_info()
            gpu=None
            t=sys.modules.get('torch')
            if t and getattr(t,'cuda',None) and getattr(t.cuda,'is_initialized',lambda:False)():
                gpu=t.cuda.memory_allocated()
            data=dict(stage=stage,rss=m.rss,peak=m.peak_wset,private=m.private,gpu=gpu,cpu=time.process_time(),ms=(time.monotonic()-started)*1000)
            with stats.open('a') as out:out.write(a.json.dumps(data)+'\n')
    sample('idle')
    class Encoder:
        status='starting'
        def load(self):
            try:
                for f in a.scope['staged']:
                    p=asset_dir/f
                    require(a.enabled() and p.resolve()==p)
                    a.vet(f,p.read_bytes())
                sample('verified')
                if name=='ort':
                    from ort_encoder import init
                else:
                    from encoder import init
                self.encode=init(sample)
                sample('ready')
                self.status='ready'
            except Exception as error:
                sample('error-'+type(error).__name__)
                self.status='failed'
                sample('failed')
        def __call__(self,ids):
            require(a.arm()==name)
            v=self.encode(ids)
            sample('embedding')
            return v
    encoder=Encoder()
    web=ThreadingHTTPServer(('127.0.0.1',18571),Demo)
    seed=secrets.token_bytes(32)
    server=bind(seed,origin,a,encoder)
    with (HOME/'seed').open('xb') as f:f.write(seed)
    threading.Thread(target=web.serve_forever,daemon=True).start()
    boot=threading.Thread(target=encoder.load)
    boot.start()
    try:
        print('listening',flush=True)
        while a.enabled() and not (HOME/'stop').exists():
            server.handle_request()
    finally:
        (HOME/'seed').unlink(missing_ok=True)
        server.server_close()
        web.shutdown();web.server_close()
        boot.join()
        sample('stopped')
