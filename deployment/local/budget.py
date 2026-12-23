"""Serialize monitor/retirement/launch. A fatal observation is irreversible."""
import os,stat,threading,time
from pathlib import Path

def usage(root,children=lambda p:list(p.iterdir())):
    root=Path(root)
    queue=[root]
    total=0
    while queue:
        p=queue.pop()
        try:
            meta=p.lstat()
            if stat.S_ISLNK(meta.st_mode) or getattr(meta,'st_file_attributes',0)&1024:
                raise PermissionError('link')
            if stat.S_ISDIR(meta.st_mode):
                queue.extend(children(p))
            elif p!=root and stat.S_ISREG(meta.st_mode):
                total+=meta.st_size
            else:raise PermissionError('type')
        except FileNotFoundError:
            # Ignore a vanished child only if it really disappeared.
            if p==root or os.path.lexists(p):raise
    root.lstat()
    return total

class Budget:
    def __init__(self,folder,limit,enabled,log,revoke=lambda:None):
        self.base,self.limit,self.enabled,self.log,self.revoke=folder,limit,enabled,log,revoke
        self.mutex=threading.Lock()
    def transition(self,retire):
        with self.mutex:retire()
    def _check(self,stage):
        if self.log.get('abort'):raise PermissionError('latched')
        cause='rights'
        try:
            if not self.enabled():raise PermissionError
            cause='scan'
            size=usage(self.base)
            self.log['maxBytes']=max(size,self.log.get('maxBytes',0))
            cause='budget'
            if size>=self.limit:raise PermissionError
            cause='rights'
            if not self.enabled():raise PermissionError
        except Exception as e:
            self.log.update(abort=True,stage=stage,at=time.time(),code=cause,error=type(e).__name__,errno=getattr(e,'errno',None))
            try:self.revoke()
            except Exception as err:self.log['revokeError']=type(err).__name__
            raise
    def measure(self,stage):
        with self.mutex:self._check(stage)
    def launch(self,start):
        with self.mutex:
            self._check('prelaunch')
            start()
