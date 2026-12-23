import {classifier} from './scorer.mjs';
import {readFileSync} from 'node:fs';
const schema=JSON.parse(readFileSync(new URL('schema.json',import.meta.url)));
const c=classifier('compact',schema);
const d=JSON.parse(readFileSync(0,'utf8'));
const trees=[[0,0,-2,2],...Array(119).fill(0)];
const test=c.compile({kind:'compact',features:c.names,trees},-2,2);
console.log(JSON.stringify(d.map(row=>({features:c.vector(row),result:test(row)}))));
