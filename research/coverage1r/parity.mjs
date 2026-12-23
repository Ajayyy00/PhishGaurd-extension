import fs from 'node:fs';
const {model,limits,inputs}=JSON.parse(fs.readFileSync(0,'utf8'));
let score;
if(model.kind==='plain'){
  score=(await import('./plain.mjs')).compile(model,limits);
}else{
  const {classifier}=await import('./scorer.mjs');
  const schema=JSON.parse(fs.readFileSync('./schema.json'));
  const f=classifier(model.kind,schema).compile(model,...(limits??[-Number.MAX_VALUE,Number.MAX_VALUE]));
  score=d=>{const out=f(d);return limits===null?{score:out.score}:out};
}
process.stdout.write(JSON.stringify(inputs.map(score)));
