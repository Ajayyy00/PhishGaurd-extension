"""One-use storage and authorization monitor."""
import os,threading,time
class Budget:
    def __init__(self,folder,limit,enabled,log):
        self.base=folder
        self.limit=limit
        self.enabled=enabled
        self.log=log
        self.mutex=threading.Lock()
    def transition(self,retire):
        # Run only after child exit. Never spawn a child after abort.
        with self.mutex:
            retire()
    def launch(self,start):
        # start must publish the child handle before the monitor can run again.
        with self.mutex:
            if self.log.get('abort') or not self.enabled():
                raise PermissionError
            start()
    def measure(self,stage):
        with self.mutex:
            cause=None
            try:
                if self.log.get('abort') or not self.enabled():
                    cause='rights'
                    raise PermissionError
                size=0
                folders=[self.base]
                while folders:
                    with os.scandir(folders.pop()) as it:
                        for item in it:
                            try:
                                info=item.stat(follow_symlinks=False)
                            except FileNotFoundError:
                                continue
                            if item.is_symlink() or getattr(info,'st_file_attributes',0)&1024:
                                cause='link'
                                raise PermissionError
                            if item.is_dir(follow_symlinks=False):folders.append(item.path)
                            else:size+=info.st_size
                self.log['maxBytes']=max(size,self.log.get('maxBytes',0))
                if size>=self.limit:
                    cause='budget'
                    raise PermissionError
                if not self.enabled():
                    cause='rights'
                    raise PermissionError
            except Exception as e:
                self.log.update(abort=True,stage=stage,at=time.time(),code=cause or type(e).__name__)
                raise
