"""Inference-only Compact V2 runtime. No training libraries or PyTorch."""
import json,math,time
from pathlib import Path
import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer

class Encoder:
 def __init__(self, graph, tokenizer):
  opts=ort.SessionOptions();opts.intra_op_num_threads=2;opts.inter_op_num_threads=1
  opts.graph_optimization_level=ort.GraphOptimizationLevel.ORT_ENABLE_ALL
  self.session=ort.InferenceSession(str(graph),sess_options=opts,providers=['CPUExecutionProvider'])
  self.tokenizer=Tokenizer.from_file(str(tokenizer));self.tokenizer.no_padding();self.tokenizer.enable_truncation(max_length=512)
 def probability(self,url):
  tokens=np.asarray([self.tokenizer.encode(url).ids],dtype=np.int64)
  result=self.session.run(None,{'ids':tokens,'mask':np.ones_like(tokens)})[0]
  return float(result[0])

def transform(features, probability):
 p=max(1e-7,min(1-1e-7,probability))
 return np.asarray([math.log(p/(1-p)),*features],dtype=np.float32)
def score(model, features):
 def walk(tree):
  while isinstance(tree,list):
   i,t,left,right=tree
   tree=left if features[i]<=t else right
  return tree
 return sum(walk(tree) for tree in model['trees'])
def decision(value,low,high):
 return 'phishing' if value>=high else 'no_alert' if value<=low else 'uncertain'
