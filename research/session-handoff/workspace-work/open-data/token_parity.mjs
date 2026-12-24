import fs from 'node:fs';
import {bpe} from '../../outputs/PhishGaurd-extension/research/phase4e/features.mjs';
const t=JSON.parse(fs.readFileSync('../../outputs/PhishGuard-public-model-recovery/v6.json','utf8'));
const rules={tokens:{v6:t.model.vocab},ranks:new Map(t.model.merges.map((m,i)=>[m.join(' '),i]))};
const rows=JSON.parse(fs.readFileSync(0,'utf8'));
console.log(JSON.stringify(rows.map(u=>{try{return bpe(u,rules)}catch{return null}})));
