export const fixtures=["http://127.0.0.1:18571/","http://alder.test/login/public/0","https://alder.test/login/public/0","http://alder.test/account/recovery/public/0","https://alder.test/payment/public/0","http://birch.test:18642/login/public/1","https://birch.test:18642/login/public/1","http://alder.test/login/en/10","https://alder.test/login/en/10","https://alder.test/account/recovery/en/10","https://alder.test/shop/en/10"];

// Provisioner replaces only this empty array with individually approved public origins.
const publicOrigins=[];
function ordinary(origin){
 return publicOrigins.includes(origin);
}
function permittedUrl(url){
 try{
  const u=new URL(url);
  if(u.username||u.password||u.search||!/^https?:$/.test(u.protocol))return false;
  if(!ordinary(u.origin))return fixtures.includes(u.origin+u.pathname);
  return !u.hash && /^\/[a-zA-Z0-9._/-]{0,240}$/.test(u.pathname)
   && !/(?:\d{5}|[a-z0-9_-]{24}|\/(?:token|callback|session|oauth|reset|private|profile|inbox|dashboard|settings|logout|my-account)(?:\/|$))/i.test(u.pathname);
 }catch{return false}
}
// Only public topic terms survive the ordinary-page boundary. No arbitrary strings.
const words=new Set('sign in login log out password passcode passkey continue next submit verify account authentication recovery username user email address security personal payment checkout card bank credit debit code one time field confirm update change forgot reset help support privacy search settings new secure service document download invoice order shop information required error session expired access request enter register create welcome details identity billing shipping free mobile phone contact check learn more'.split(' '));
function topics(text){
 return (text.toLowerCase().match(/[a-z]+/g)||[]).filter(k=>words.has(k)).join(' ');
}
