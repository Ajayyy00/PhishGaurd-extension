'use strict';
// Ephemeral localhost-only HTTP and TLS origins. No OS trust or hosts-file changes.
const http=require('node:http'),https=require('node:https'),net=require('node:net'),crypto=require('node:crypto');
const {execFileSync}=require('node:child_process'),{pages,html}=require('./fixtures.cjs');
const allowed=pages.map(p=>new URL(p.url).href);
const listen=(server,port=0)=>new Promise((ok,fail)=>{
  server.once('error',fail);server.listen(port,'127.0.0.1',()=>ok(server.address().port));
});
async function origins(){
  const {cert,key}=JSON.parse(execFileSync('pwsh',['-NoProfile','-Command',[
    '$ErrorActionPreference="Stop"','$k=[Security.Cryptography.RSA]::Create(2048)',
    '$req=[Security.Cryptography.X509Certificates.CertificateRequest]::new("CN=PhishGuard Local",$k,[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)',
    '$now=[DateTimeOffset]::UtcNow','$c=$req.CreateSelfSigned($now.AddMinutes(-1),$now.AddHours(2))',
    '@{cert=$c.ExportCertificatePem();key=$k.ExportPkcs8PrivateKeyPem()}|ConvertTo-Json -Compress'
  ].join(';')],{windowsHide:true}));
  const pin=crypto.createHash('sha256').update(crypto.createPublicKey(cert).export({type:'spki',format:'der'})).digest('base64');
  const totals={http:0,https:0,other:0},sockets=new Set();
  const handler=(req,res)=>{
    const proto=req.socket.encrypted?'https':'http';
    const i=allowed.indexOf(proto+'://'+req.headers.host+req.url);
    const negative=req.url==='/denied'&&req.headers.host==='alder.test';
    if(req.method!=='GET'||(i<0&&!negative)){
      if(req.url!=='/favicon.ico')totals.other++;
      res.writeHead(404);return res.end();
    }
    totals[proto]++;
    res.writeHead(200,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store',
      'Content-Security-Policy':"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; form-action 'none'; base-uri 'none'",
      'Referrer-Policy':'no-referrer'});
    res.end(i<0?'<main>Outside research scope</main>':html(i));
  };
  const plain=http.createServer(handler),secure=https.createServer({cert,key},handler);
  const track=s=>{sockets.add(s);s.once('close',()=>sockets.delete(s));s.on('error',()=>s.destroy());return s};
  // Both schemes use the same explicit test port. Forward only to this process.
  const mixed=net.createServer(s=>{
    track(s).once('data',buf=>{
      const target=buf[0]===22?secure:plain;
      const upstream=track(net.connect(target.address().port,'127.0.0.1'));
      s.on('close',()=>upstream.destroy());upstream.on('close',()=>s.destroy());
      upstream.write(buf);s.pipe(upstream).pipe(s);
    });
  });
  const close=()=>{for(const s of sockets)s.destroy();for(const x of [mixed,plain,secure])x.close()};
  try{
    const p=await listen(plain),q=await listen(secure),m=await listen(mixed);
    const map=allowed.map(u=>new URL(u).hostname);
    const rules=[...new Set(map)].flatMap(h=>[[80,p],[443,q],[18642,m]].map(([a,b])=>'MAP '+h+':'+a+' 127.0.0.1:'+b));
    return {close,totals,flags:['--disable-background-networking','--disable-sync','--disable-default-apps',
      '--disable-component-update','--disable-quic','--no-proxy-server','--disable-features=HttpsUpgrades',
      '--ignore-certificate-errors-spki-list='+pin,
      '--host-resolver-rules='+rules.join(', ')+', MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']};
  }catch(e){close();throw e}
}
module.exports={origins,allowed};
