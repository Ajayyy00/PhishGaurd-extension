"""Candidate only. Existing Phase 4E opset 17 graph already pools and normalizes."""
import hashlib,sys
from access import STORE,enabled,require
SHA='b283b541c953e05aeeba4997efb5c439f9102b1ff69f14570e1f1f9a7c5781ef'
def check():
    require(enabled())
    path=STORE/'v3-phase4e/assets/gte.onnx'
    require(path.resolve()==path and path.stat().st_size==133086804)
    with path.open('rb') as f:require(hashlib.file_digest(f,'sha256').hexdigest()==SHA)
    require(enabled())
    return path

def create(graph,sample):
    import onnxruntime as ort
    import numpy as np
    require(ort.__version__=='1.30.0' and not {'transformers','torch'}.intersection(sys.modules))
    sample('ort')
    options=ort.SessionOptions()
    options.intra_op_num_threads=2
    options.inter_op_num_threads=1
    options.enable_cpu_mem_arena=False
    options.enable_mem_pattern=False
    options.execution_mode=ort.ExecutionMode.ORT_SEQUENTIAL
    options.log_severity_level=4
    model=ort.InferenceSession(graph,options,providers=['CPUExecutionProvider'])
    inp,=model.get_inputs()
    out,=model.get_outputs()
    require(inp.name=='ids' and inp.type=='tensor(int64)' and len(inp.shape)==2)
    require(out.name=='out' and out.type=='tensor(float)' and out.shape[-1]==384)
    sample('loaded')
    def encode(ids):
        require(3<=len(ids)<=512 and ids[0]==101 and ids[-1]==102)
        require(all(type(i)==int and 0<=i<30522 for i in ids))
        result,=model.run(['out'],{'ids':np.array([ids],dtype=np.int64)})
        require(result.shape==(1,384) and np.isfinite(result).all() and abs(float(np.linalg.norm(result))-1)<1e-5)
        return result[0].tolist()
    return encode
def init(sample):
    return create(str(check()),sample)
