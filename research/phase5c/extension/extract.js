'use strict';
// Feature order and lexical dictionaries are generated from the pinned Python sources.
// No DOM serialization, form values or URL query content in the extension.
const Evidence = (()=>{
  const length=s=>Array.from(s).length;
  const fold=s=>s.toLowerCase().replaceAll('ß','ss').replaceAll('ς','σ');
  function project(input,r){
    if(typeof input!=='string'||!input)return {error:'missing'};
    if(length(input)>2048)return {error:'length'};
    if(/[\x00-\x20\x7f\\]/.test(input))return {error:'syntax'};
    const m=input.match(/^(https?):\/\/([^/?#]+)([^?#]*)/i);
    if(!m)return {error:'no_http_identity'};
    if(m[2].includes('@'))return {error:'userinfo'};
    let u;
    try { u=new URL(input); } catch {return {error:'syntax'}}
    const proto=u.protocol,host=u.hostname.replace(/^\[|\]$/g,'').replace(/\.+$/,'');
    if(!host||host.length>253)return {error:'syntax'};
    const ip=host.includes(':')||/^\d+\.\d+\.\d+\.\d+$/.test(host);
    const parts=host.split('.');
    if(!ip&&parts.some(p=>!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(p)))return {error:'syntax'};
    let suffix=1;
    for(let i=0;i<parts.length&&!ip;i++){
      const s=parts.slice(i).join('.');
      if(r.public.has('!'+s)){suffix=parts.length-i-1;break}
      if(r.public.has(s)||r.public.has('*.'+parts.slice(i+1).join('.')))suffix=Math.max(suffix,parts.length-i);
    }
    const path=m[3]||'/',raw=proto+'//'+(host.includes(':')?'['+host+']':host)+(u.port?':'+u.port:'')+path;
    const segments=path.split('/').filter(Boolean);
    let masked=0;
    const decoder=new TextDecoder();
    const tokens=segments.slice(0,64).map(t=>{
      const word=fold(t.replace(/(?:%[a-f\d]{2})+/gi,s=>decoder.decode(Uint8Array.from(s.slice(1).split('%'),x=>parseInt(x,16)))).normalize('NFKC'));
      const hits=(word.match(/\p{L}+/gu)||[]).filter(k=>r.paths.includes(k));
      if(hits.length)return hits.slice(0,6).join('-');
      masked++;
      return /^\p{Nd}+$/u.test(word)?'num':'seg'+Math.min(8,Math.floor(length(word)/4));
    });
    const text=proto+'//'+parts.map(p=>p.length>32||/\d{6}|[a-f0-9]{16}/.test(p)?'label':p).join('.')+'/'+tokens.join('/');
    const counts=new Map(),n=length(raw),count=re=>(raw.match(re)||[]).length;
    for(const c of raw)counts.set(c,(counts.get(c)||0)+1);
    const entropy=-[...counts.values()].reduce((a,c)=>a+(c/n)*Math.log2(c/n),0);
    return {text,lex:[n,host.length,ip?0:Math.max(0,parts.length-1-suffix),length(path),segments.length,0,0,0,0,
      count(/%/g),count(/\p{Nd}/gu),count(/-/g),count(/_/g),count(/\//g),count(/\./g),proto==='https:',!!u.port,ip,
      count(/[^\x00-\x7f]/gu),count(/xn--/g),0,!segments.length,entropy,count(/[^\p{L}\p{N}]/gu)/n,masked].map(Math.fround)};
  }
  function target(ref,base){
    if(ref==null||ref.length>16384)return null;
    let s=ref.trim();
    if(s.startsWith('//')){if(!base)return null;s=base.scheme+s}
    else if(!/^[a-z][a-z0-9+.-]*:/i.test(s))return base;
    if(!/^https?:\/\//i.test(s))return null;
    try{
      const u=new URL(s);
      return {scheme:u.protocol,host:u.hostname.replace(/\.+$/,'')};
    }catch{return null}
  }
  function redact(text){
    const limited=Array.from(text).slice(0,4096).join('');
    return limited.replace(/(?:https?:\/\/|www\.)\S+|[^\s@]+@[^\s@]+|(?:\+?\d[\s().-]*){4,}|[a-z0-9_-]{24,}|\S*[?&]\S+=\S*/giu,' [redacted] ')
      .replace(/\s+/gu,' ').trim().slice(0,4096);
  }
  function extract(doc,url,r,classify){
    if(!doc.body||!doc.documentElement||doc.designMode==='on')throw Error('document');
    const projection=project(url,r),current=target(url);
    if(!current||projection.error)throw Error('url');
    const counts=Object.fromEntries(r.features.map(k=>[k,0]));
    counts.parsed=1;
    const href=doc.querySelector('base[href]')?.getAttribute('href');
    const base=href==null?current:target(href,current);
    counts.foreign_base=!!base&&base.host!==current.host;
    const hosts={links:new Set(),resources:new Set()},headings=[],titles=[],body=[],visible=[],fields=[];
    const kinds=new Set();
    let size=0,nodes=0,visibilityGap=false;
    function walk(e,depth){
      if(depth>120||++nodes>6000)throw Error('bounds');
      const t=e.localName,attr=k=>e.getAttribute(k)||'',kind=attr('type').trim().toLowerCase();
      if(['script','img','iframe'].includes(t))counts[t==='img'?'images':t==='iframe'?'frames':'scripts']++;
      if(t==='a'||r.resources.includes(t)){
        const ref=attr(t==='a'||t==='link'?'href':'src');
        if(ref){
          const k=t==='a'?'links':'resources',dest=target(ref,base);
          counts[k]++;
          if(dest&&dest.host!==current.host){counts['foreign_'+k]++;hosts[k].add(dest.host)}
        }
      }
      if(t==='meta'&&attr('http-equiv').toLowerCase()==='refresh')counts.refresh++;
      if(t==='input'){
        counts.inputs++;
        if(['hidden','password','email','submit'].includes(kind))counts[kind]++;
        if(kind==='hidden')return;
      }
      if(t!=='input'&&r.skip.includes(t))return;
      if(e.hasAttribute('hidden')||e.hasAttribute('contenteditable')||attr('aria-hidden').trim().toLowerCase()==='true'||
         ['textbox','searchbox','combobox'].includes(attr('role').toLowerCase())||
         /display\s*:\s*none\b|visibility\s*:\s*(?:hidden|collapse)\b/i.test(attr('style')))return;
      if(t==='input'){
        const ac=attr('autocomplete').toLowerCase().split(/\s+/),s=classify(kind,attr('autocomplete'));
        fields.push(e);
        if(s&&e.getClientRects().length&&getComputedStyle(e).visibility==='visible')kinds.add(s);
        if(ac.includes('one-time-code')){counts.otp++;body.push('one time code field')}
        else if(ac.some(k=>k.startsWith('cc-'))){counts.card++;body.push('payment card field')}
        else if(Object.hasOwn(r.hints,kind))body.push(r.hints[kind]);
        return;
      }
      if(t==='form'){
        fields.push(e);counts.forms++;counts.post+=Number(attr('method').toLowerCase()==='post');
        const ref=attr('action').trim(),dest=ref?target(ref,base):current;
        if(!dest)counts.unknown_actions++;
        else{counts.foreign_actions+=Number(dest.host!==current.host);counts.http_actions+=Number(dest.scheme==='http:')}
      }
      if(t==='button'){counts.buttons++;counts.submit+=Number((e.getAttribute('type')??'submit').toLowerCase()==='submit')}
      const start=body.length;
      for(const child of e.childNodes){
        if(child.nodeType===1)walk(child,depth+1);
        if(child.nodeType!==3)continue;
        if(++nodes>6000||(size+=child.length)>128000)throw Error('bounds');
        if(!child.data.trim())continue;
        if(t==='title'){titles.push(child.data);continue}
        body.push(child.data);
        if(e.getClientRects().length&&getComputedStyle(e).visibility==='visible')visible.push(child.data);
        else visibilityGap=true;
      }
      if(/^h[1-6]$/.test(t)){counts.headings++;headings.push(...body.slice(start))}
    }
    walk(doc.documentElement,0);
    const title=titles.join(' ').trim(),text=[title,...body].join(' ').replace(/\s+/gu,' ').trim();
    const words=s=>(fold(s).match(/\p{L}+/gu)||[]).filter(w=>length(w)>=4);
    const identity=new Set(words(Array.from(title+' '+headings.join(' ')).slice(0,2048).join('')).filter(w=>!r.generic.includes(w)));
    const hit=s=>words(s).some(w=>identity.has(w));
    const terms=r.patterns.map(p=>new RegExp('(?<![\\p{L}\\p{N}_])'+p.slice(2,-2)+'(?![\\p{L}\\p{N}_])','iu').test(text));
    Object.assign(counts,{text_chars:length(text),title:!!title,foreign_link_hosts:hosts.links.size,
      foreign_resource_hosts:hosts.resources.size,auth_terms:terms[0],payment_terms:terms[1],urgency_terms:terms[2],
      identity_words:identity.size,identity_in_host:hit(current.host),identity_absent_from_host:identity.size>0&&!hit(current.host),
      identity_in_foreign_host:[...hosts.links,...hosts.resources].some(hit)});
    const reduced=redact(text),visibleChars=length(redact(visible.join(' ')));
    // Preserve local training-style counts. Never forward an ambiguous text window.
    return {fields,snapshot:{url,...projection,context:r.features.map(k=>Number(counts[k])),body:visibilityGap?'':reduced,
      changed:visibilityGap||reduced!==text,visibleChars,kinds:[...kinds]}};
  }
  return {project,extract,redact};
})();
if(typeof module!=='undefined')module.exports=Evidence;
