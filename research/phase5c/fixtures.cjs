'use strict';
// Fully local, logged-out synthetic pages. No field contents, outbound loads or submissions.
const flows=['sign-in','federation','restore','checkout','register','catalogue','documentation','tenant'];
const brands=['Alder','Birch','Cedar','Dune','Elm','Fern','Grove','Hazel','Iris','Juniper'];
const paths=['login','sso','account/recovery','payment','signup','shop','help','portal'];
function spec(i){
  const pair=Math.floor(i/2),flow=pair%8,v=Math.floor(pair/8),brand=brands[v%10];
  const site=brand.toLowerCase(),shared=flow===7||v%5===4;
  const host=(shared?site+'.pages':site)+'.test';
  const scheme=i%2?'https':'http';
  const port=v%4===1?':18642':v%4===2?(i%2?':443':':80'):'';
  const path='/'+paths[flow]+'/'+(v<10?'public':'en')+'/'+v;
  return {i,pair,v,flow,brand,site,host,scheme,port,path,url:scheme+'://'+host+port+path};
}
const field=(label,type,ac)=>'<label>'+label+' <input type="'+type+'" autocomplete="'+ac+'"></label>';
function html(i){
  const {v,flow,brand,site}=spec(i);
  const email=field('Contact','email','email'),pass=field('Password','password','current-password');
  const options=[
    email+pass, '<a href="https://identity.test/connect">Sign in with your organization</a>'+email,
    email+field('Verification','text','one-time-code'),
    field('Card number','text','cc-number')+field('Expiry','text','cc-exp'),
    email+field('Choose a password','password','new-password')+'<select><option></option></select>',
    field('Search','search','off'), '', email+pass
  ];
  const heading=['Member access','Single sign in','Recover access','Billing and payment','New membership',
    'Product catalogue','Password reset guide','Hosted workspace'][flow];
  const action=['/continue','https://identity.test/session','//partners.test/entry','','http://'+site+'.test/pay'][v%5];
  const lang=['Welcome to the service','Connexion au service','Anmelden beim Dienst','登录','Confirm your request'][v%5];
  const form=flow===6?'<article><h2>Security documentation</h2><p>Never share a code.</p></article>':
    '<form method="'+(flow===5?'get':'post')+'" action="'+action+'"><fieldset><legend>'+heading+'</legend>'+
    options[flow]+'<input type="hidden"><button>Continue</button></fieldset></form>';
  const extra=['<aside hidden>Expired</aside>', '<nav><a href="//'+site+'.test/docs">Help</a></nav>',
    '<div style="display:none">Urgent</div>','<aside aria-hidden="true">Invoice</aside>',
    '<a href="https://support.test/">Contact</a><img alt="">'][v%5];
  // Same authored HTML byte-for-byte within each scheme pair. Parser-time updates precede document_end.
  const update=[
    '', 'document.querySelector("section").insertAdjacentHTML("beforeend","<p>Verify membership</p>")',
    'document.querySelector("main").insertAdjacentHTML("beforeend","<h3>Information</h3><a href=/help>Help</a>")',
    'document.querySelector("section").insertAdjacentHTML("beforeend","<form method=post><input type=email><button>Join</button></form>")'
  ][v%4];
  return '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>'+brand+' '+heading+'</title>'+
    '<style>body{font:18px system-ui;color:#17243e;background:#eff4fa;margin:5%}main{background:white;padding:2em;max-width:36em}label,button{display:block;margin:1em}input{padding:.6em}</style>'+
    '</head><body><header>'+brand+'</header><main><h1>'+brand+' '+heading+'</h1><section><p>'+lang+'</p></section>'+
    extra+form+(v>=10?'<footer><small>Service information and support</small></footer>':'')+
    '</main>'+(update?'<script>'+update+'</script>':'')+(v===19?'':'</body></html>');
}
function urls(){
  const families=['scheme','default','port','query','fragment','idn','shared','long','encoded','numeric','unicode',
    'ipv4','suffix','userinfo','schemeReject','lengthReject'];
  return Array.from({length:640},(_,i)=>{
    const k=Math.floor(i/40),j=i%40,host='node'+j+'.alder.test',base='https://'+host;
    const u=['http://'+host+'/login',base+':443/login',base+':18642/login',
      base+'/login'+'?'+'locale=en&ref='+j,base+'/login#entry', 'https://bücher'+j+'.test/login',
      'https://site'+j+'.github.io/sso',base+'/'+('long-path/'.repeat(120))+'checkout',
      base+'/s%69gn-in/%E2%9C%93',base+'/000'+j+'/auth/42',base+'/登录/über',
      'http://192.0.2.'+(j+1)+'/recovery','https://shop'+j+'.alder.co.uk/help',
      'https://alias@'+host+'/',''+['ftp','gopher','ws','custom'][j%4]+'://'+host+'/',base+'/'+'t'.repeat(2050)][k];
    return {i,kind:families[k],u};
  });
}
const pages=Array.from({length:320},(_,i)=>spec(i));
const follow=Array.from({length:48},(_,i)=>i*6); // pairs of flows include forms and articles
module.exports={spec,flows,html,urls,pages,follow};
