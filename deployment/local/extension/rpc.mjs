const bytes=new TextEncoder();
const hex=b=>Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,'0')).join('');
export async function call(session,op,data={}){
 if(!session||!/^[a-f0-9]{64}$/.test(session.key)||Date.now()>=Number(session.exp)*1000)throw Error('Session expired');
 const key=await crypto.subtle.importKey('raw',Uint8Array.from(session.key.match(/../g),k=>parseInt(k,16)),{name:'HMAC',hash:'SHA-256'},false,['sign']);
 const sign=async text=>hex(await crypto.subtle.sign('HMAC',key,bytes.encode(text)));
 const nonce=crypto.randomUUID(),body=JSON.stringify(data);
 const r=await fetch('http://127.0.0.1:18592/v1/'+op,{method:'POST',credentials:'omit',redirect:'error',cache:'no-store',
  signal:AbortSignal.timeout(op==='embed'?15000:3500),body,headers:{'Content-Type':'application/json','X-Nonce':nonce,'X-Expires':session.exp,'X-Proof':await sign(nonce+op+body)}});
 if(!r.ok)throw Error('Service unavailable');
 const raw=await r.text();
 if(raw.length>26000||await sign(nonce+raw)!==r.headers.get('X-Proof'))throw Error('Invalid response');
 const obj=JSON.parse(raw);
 if(Date.now()>=Number(session.exp)*1000||typeof obj.instance!=='string'||!obj.instance||session.instance&&session.instance!==obj.instance)throw Error('Service restarted');
 return obj;
}
