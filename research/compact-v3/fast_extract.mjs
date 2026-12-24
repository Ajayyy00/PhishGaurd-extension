// Exploratory detached-page reducer. Capture text and URLs remain in memory.
// It deliberately caps the parser input and records truncation as evidence.
export const MAX_HTML = 192 * 1024;
const MAX_NODES = 6000;
const MAX_TEXT = 8192;
const credentialTerms = /\b(?:sign[ -]?in|log[ -]?in|password|passcode|verify|verification|authentication|account|username|credential)\b/i;
const urgencyTerms = /\b(?:suspend(?:ed)?|urgent|immediately|expired|unusual activity|limited time|action required|verify now|locked|security alert)\b/i;
const paymentTerms = /\b(?:payment|billing|credit card|debit card|invoice|bank|checkout|card number)\b/i;
const pathTerms = /(?:login|signin|sign-in|verify|account|secure|auth|webscr|wallet|password|billing|update|recover|confirm)/ig;
const brands = [
  [['paypal'],['paypal.com']],
  [['microsoft','outlook','office365','microsoft365'],['microsoft.com','live.com','outlook.com','office.com','microsoftonline.com']],
  [['google','gmail'],['google.com','gmail.com']],
  [['apple','icloud'],['apple.com','icloud.com']],
  [['amazon','aws'],['amazon.com','amazon.co.uk','amazon.de','amazon.in','amazonaws.com']],
  [['facebook','instagram','meta'],['facebook.com','instagram.com','meta.com']],
  [['netflix'],['netflix.com']],
  [['dropbox'],['dropbox.com']],
  [['docusign'],['docusign.com','docusign.net']],
  [['linkedin'],['linkedin.com']],
  [['adobe'],['adobe.com','adobelogin.com']],
  [['chase'],['chase.com','jpmorganchase.com']],
  [['wells fargo','wellsfargo'],['wellsfargo.com']],
  [['dhl'],['dhl.com']],
  [['fedex'],['fedex.com']],
  [['usps'],['usps.com']],
  [['yahoo'],['yahoo.com']],
  [['steam'],['steampowered.com','steamcommunity.com']],
  [['coinbase'],['coinbase.com']],
  [['binance'],['binance.com']]
];
export const featureNames = Object.freeze([
  'host_length','domain_length','subdomain_count','path_length','path_depth',
  'host_digits','host_hyphens','path_digits','path_hyphens','path_percent',
  'punycode','ip_host','root_path','url_credential_terms','host_credential_terms',
  'host_entropy','path_entropy','host_brand_match','host_brand_mismatch',
  'prefix_truncated','node_truncated','has_title','headings','forms','inputs',
  'password','username','otp','card','hidden_inputs','submit_controls',
  'credential_forms','cross_site_forms','cross_site_credential_forms',
  'unsupported_actions','post_forms','empty_actions',
  'links','cross_site_links','empty_links','scripts','external_scripts',
  'frames','cross_site_frames','images','external_images','meta_refresh',
  'inline_sensitive_handlers','credential_text','urgency_text','payment_text',
  'title_brand_match','title_brand_mismatch','credential_brand_mismatch',
  'body_brand_mismatch','title_host_word_match','title_host_word_mismatch',
  'visible_text_length','text_truncated','base_cross_site',
  'credential_without_form','credential_to_host_mismatch','hidden_forms',
  'link_domain_count','resource_domain_count','foreign_link_domain_count','foreign_resource_domain_count',
  'identity_in_foreign_domain','identity_word_count','same_domain_links','stylesheet_count',
  'cross_site_stylesheets','external_icons','resource_brand_mismatch','external_brand_domains',
  'script_without_src','inline_navigation','copyright_text','contact_text','privacy_text',
  'credential_term_count','urgency_term_count','payment_term_count','topic_word_count',
  'text_word_count','visible_alpha_ratio','link_density','empty_link_ratio','foreign_link_ratio',
  'external_resource_ratio','sparse_root','sparse_root_with_external_resources','title_length',
  'html_prefix_length','anchor_text_chars','same_domain_navigation','contains_data_image'
]);

function count(str, pattern) { return (str.match(pattern) || []).length; }
function domain(host, suffixes) {
  if (host.includes(':') || /^\d+(?:\.\d+){3}$/.test(host)) return host;
  const parts=host.split('.');
  let size=1;
  for(let i=0;i<parts.length;i++){
    const s=parts.slice(i).join('.');
    if(suffixes.has('!'+s)){size=parts.length-i-1;break}
    if(suffixes.has(s)||suffixes.has('*.'+parts.slice(i+1).join('.')))size=Math.max(size,parts.length-i);
  }
  return parts.slice(-Math.min(parts.length,size+1)).join('.');
}
function entropy(text){
  if(!text.length)return 0;
  const frequencies=new Map();
  for(const c of text)frequencies.set(c,(frequencies.get(c)||0)+1);
  let total=0;
  for(const n of frequencies.values()){const p=n/text.length;total-=p*Math.log2(p);}
  return total;
}
function matchingBrands(text,hostname){
  const words=' '+text.toLowerCase().replace(/[^a-z0-9]+/g,' ')+' ';
  let match=0,mismatch=0;
  for(const [names,hosts] of brands){
    if(!names.some(brand=>words.includes(' '+brand+' ')))continue;
    if(hosts.some(h=>hostname===h||hostname.endsWith('.'+h)))match++;
    else mismatch++;
  }
  return [match,mismatch];
}
function target(value, base, suffixes) {
  if(!value || value.length>2048)return null;
  try{
    const u=new URL(value,base);
    if(!/^https?:$/.test(u.protocol)||u.username||u.password)return null;
    return domain(u.hostname.toLowerCase(),suffixes);
  }catch{return null}
}
function hidden(el){
  return el.hasAttribute('hidden')||el.getAttribute('aria-hidden')==='true'||
    /display\s*:\s*none\b|visibility\s*:\s*hidden\b/i.test(el.getAttribute('style')||'');
}
function sensitive(el){
  const type=(el.getAttribute('type')||'').toLowerCase();
  const autocomplete=(el.getAttribute('autocomplete')||'').toLowerCase();
  const hint=[el.getAttribute('name'),el.getAttribute('id'),el.getAttribute('placeholder'),el.getAttribute('aria-label')]
    .filter(Boolean).join(' ').slice(0,256).toLowerCase();
  if(type==='hidden')return null;
  if(type==='password'||/current-password|new-password/.test(autocomplete)||/\b(?:password|passwd|passcode)\b/.test(hint))return 'password';
  if(autocomplete.includes('one-time-code')||/\b(?:otp|totp|verification code|security code)\b/.test(hint))return 'otp';
  if(/\bcc-/.test(autocomplete)||/\b(?:cardnumber|card number|cvv|cvc)\b/.test(hint))return 'card';
  if(type==='email'||/username|email/.test(autocomplete)||/\b(?:username|user id|email|e-mail|login)\b/.test(hint))return 'username';
  return null;
}

export function extractFast(html, inputUrl, suffixes){
  if(typeof html!=='string'||typeof inputUrl!=='string'||inputUrl.length>2048)throw Error('input');
  let u;
  try{u=new URL(inputUrl);}catch{throw Error('url');}
  if(!/^https?:$/.test(u.protocol)||u.username||u.password||!u.hostname)throw Error('url');
  const host=u.hostname.toLowerCase().replace(/\.$/,'');
  const registrable=domain(host,suffixes),path=u.pathname;
  const data=Object.fromEntries(featureNames.map(k=>[k,0]));
  const ip=host.includes(':')||/^\d+(?:\.\d+){3}$/.test(host);
  Object.assign(data,{
    host_length:host.length,domain_length:registrable.length,
    subdomain_count:ip?0:Math.max(0,host.split('.').length-registrable.split('.').length),
    path_length:path.length,path_depth:path.split('/').filter(Boolean).length,
    host_digits:count(host,/\d/g),host_hyphens:count(host,/-/g),
    path_digits:count(path,/\d/g),path_hyphens:count(path,/-/g),path_percent:count(path,/%/g),
    punycode:count(host,/xn--/g),ip_host:Number(ip),root_path:Number(path==='/'),
    url_credential_terms:count(path,pathTerms),host_credential_terms:count(host,pathTerms),
    host_entropy:entropy(host),path_entropy:entropy(path),
    prefix_truncated:Number(html.length>MAX_HTML)
  });
  [data.host_brand_match,data.host_brand_mismatch]=matchingBrands(host,host);

  const doc=new DOMParser().parseFromString(html.slice(0,MAX_HTML),'text/html');
  const baseEl=doc.querySelector('base[href]');
  let base=u.href;
  if(baseEl){
    const href=baseEl.getAttribute('href');
    const baseDomain=target(href,base,suffixes);
    data.base_cross_site=Number(!!baseDomain&&baseDomain!==registrable);
    if(baseDomain)base=new URL(href,base).href;
  }
  const title=(doc.title||'').slice(0,512);
  data.has_title=Number(!!title.trim());
  const headline=[];
  const texts=[];
  let textLength=0,nodes=0;
  const stack=doc.documentElement?[doc.documentElement]:[];
  const formRecords=new Map();
  const formsWithCredentials=new Set();
  const linkDomains=new Set(),resourceDomains=new Set();
  let resourceCount=0,externalResourceCount=0;
  const skip=new Set(['script','style','noscript','template','svg','textarea','option','iframe']);
  while(stack.length){
    if(++nodes>MAX_NODES){data.node_truncated=1;break}
    const el=stack.pop();
    if(el.nodeType===3){
      const text=el.nodeValue||'';
      const remaining=MAX_TEXT-textLength;
      if(remaining>0){const part=text.slice(0,remaining);texts.push(part);textLength+=part.length;}
      if(text.length>remaining)data.text_truncated=1;
      continue;
    }
    if(el.nodeType!==1)continue;
    const tag=el.localName;
    if(/^h[1-6]$/.test(tag)){data.headings++;if(headline.length<6)headline.push((el.textContent||'').slice(0,128));}
    if(tag==='form'){
      data.forms++;
      if(hidden(el))data.hidden_forms++;
      const action=el.getAttribute('action')||'';
      const dest=action?target(action,base,suffixes):registrable;
      const cross=!!dest&&dest!==registrable;
      if(!action)data.empty_actions++;
      if(!dest)data.unsupported_actions++;
      if(cross)data.cross_site_forms++;
      if((el.getAttribute('method')||'').toLowerCase()==='post')data.post_forms++;
      formRecords.set(el,{cross});
    }
    if(tag==='input'||tag==='button'){
      const type=(el.getAttribute('type')||'').toLowerCase();
      if(tag==='input'){
        data.inputs++;
        if(type==='hidden')data.hidden_inputs++;
        const kind=sensitive(el);
        if(kind){
          data[kind]++;
          const form=el.closest('form');
          if(form)formsWithCredentials.add(form);
          else data.credential_without_form++;
          if(el.hasAttribute('oninput')||el.hasAttribute('onchange')||el.hasAttribute('onkeydown'))data.inline_sensitive_handlers++;
        }
      }
      if(type==='submit'||tag==='button'&&(!type||type==='submit'))data.submit_controls++;
    }
    if(tag==='a'){
      data.links++;
      const href=el.getAttribute('href')||'';
      if(!href||href.startsWith('#')||href.startsWith('javascript:'))data.empty_links++;
      const dest=target(href,base,suffixes);
      if(dest)linkDomains.add(dest);
      if(dest===registrable)data.same_domain_links++;
      data.anchor_text_chars+=Math.min(256,(el.textContent||'').length);
      if(dest&&dest!==registrable)data.cross_site_links++;
    }
    if(tag==='script'||tag==='iframe'||tag==='img'||tag==='link'){
      const ref=tag==='link'?el.getAttribute('href'):el.getAttribute('src');
      const dest=target(ref,base,suffixes);
      const external=Number(!!dest&&dest!==registrable);
      if(dest){resourceDomains.add(dest);resourceCount++;externalResourceCount+=external;}
      if(tag==='script'){data.scripts++;data.external_scripts+=external;}
      if(tag==='iframe'){data.frames++;data.cross_site_frames+=external;}
      if(tag==='img'){data.images++;data.external_images+=external;}
      if(tag==='script'&&!ref){
        data.script_without_src++;
        const script=(el.textContent||'').slice(0,1024);
        if(/(?:location\s*\.|location\s*=|window\.open\s*\(|document\.write\s*\()/i.test(script))data.inline_navigation++;
      }
      if(tag==='img'&&ref&&ref.startsWith('data:image/'))data.contains_data_image++;
      if(tag==='link'){
        const rel=(el.getAttribute('rel')||'').toLowerCase();
        if(rel.includes('stylesheet')){data.stylesheet_count++;data.cross_site_stylesheets+=external;}
        if(rel.includes('icon'))data.external_icons+=external;
      }
    }
    if(tag==='meta'&&(el.getAttribute('http-equiv')||'').toLowerCase()==='refresh')data.meta_refresh++;
    if(skip.has(tag)||hidden(el))continue;
    for(let child=el.lastChild;child;child=child.previousSibling)stack.push(child);
  }
  for(const form of formsWithCredentials){
    data.credential_forms++;
    if(formRecords.get(form)?.cross)data.cross_site_credential_forms++;
  }
  const text=texts.join(' ');
  data.visible_text_length=textLength;
  data.credential_text=Number(credentialTerms.test(text));
  data.urgency_text=Number(urgencyTerms.test(text));
  data.payment_text=Number(paymentTerms.test(text));
  const identity=title+' '+headline.join(' ');
  [data.title_brand_match,data.title_brand_mismatch]=matchingBrands(identity,host);
  data.body_brand_mismatch=matchingBrands(text.slice(0,MAX_TEXT),host)[1];
  const credential=data.password+data.otp+data.card+data.username;
  data.credential_brand_mismatch=Number(credential>0&&data.title_brand_mismatch>0);
  data.credential_to_host_mismatch=Number(credential>0&&data.host_brand_mismatch>0);
  const generic=new Set(['welcome','account','login','sign','password','home','page','online','website','service','support','contact','privacy','secure','security','continue','verify','please','information','help','update','your']);
  const words=new Set((identity.toLowerCase().match(/[a-z]{4,}/g)||[]).filter(w=>!generic.has(w)));
  const hostWords=new Set(host.split(/[^a-z0-9]+/));
  data.title_host_word_match=[...words].filter(w=>hostWords.has(w)).length;
  data.title_host_word_mismatch=Math.max(0,words.size-data.title_host_word_match);
  const foreignLinks=[...linkDomains].filter(d=>d!==registrable);
  const foreignResources=[...resourceDomains].filter(d=>d!==registrable);
  const allForeign=new Set([...foreignLinks,...foreignResources]);
  data.link_domain_count=linkDomains.size;data.resource_domain_count=resourceDomains.size;
  data.foreign_link_domain_count=foreignLinks.length;data.foreign_resource_domain_count=foreignResources.length;
  data.identity_in_foreign_domain=[...allForeign].filter(d=>d.split(/[^a-z0-9]+/).some(w=>words.has(w))).length;
  data.identity_word_count=words.size;
  data.resource_brand_mismatch=foreignResources.slice(0,32).reduce((n,d)=>n+matchingBrands(d,host)[1],0);
  data.external_brand_domains=[...allForeign].slice(0,64).filter(d=>matchingBrands(d,host)[1]>0).length;
  data.copyright_text=Number(/copyright|all rights reserved|©/i.test(text));
  data.contact_text=Number(/\b(?:contact|support|customer service|about us)\b/i.test(text));
  data.privacy_text=Number(/\b(?:privacy|terms of use|terms and conditions|cookie policy)\b/i.test(text));
  data.credential_term_count=count(text,new RegExp(credentialTerms.source,'gi'));
  data.urgency_term_count=count(text,new RegExp(urgencyTerms.source,'gi'));
  data.payment_term_count=count(text,new RegExp(paymentTerms.source,'gi'));
  data.topic_word_count=count(text,/\b(?:login|account|verify|password|security|payment|support|help|contact|privacy|register|continue|submit|confirm|update|identity|billing)\b/gi);
  data.text_word_count=count(text,/\p{L}+/gu);
  data.visible_alpha_ratio=count(text,/\p{L}/gu)/Math.max(1,text.length);
  data.link_density=data.links/Math.max(1,data.text_word_count);
  data.empty_link_ratio=data.empty_links/Math.max(1,data.links);
  data.foreign_link_ratio=data.cross_site_links/Math.max(1,data.links);
  data.external_resource_ratio=externalResourceCount/Math.max(1,resourceCount);
  data.sparse_root=Number(data.root_path&&data.text_word_count<100&&data.forms===0);
  data.sparse_root_with_external_resources=Number(data.sparse_root&&externalResourceCount>0);
  data.title_length=title.length;data.html_prefix_length=Math.min(MAX_HTML,html.length);
  data.same_domain_navigation=Number(data.same_domain_links>0);
  return featureNames.map(k=>data[k]);
}
