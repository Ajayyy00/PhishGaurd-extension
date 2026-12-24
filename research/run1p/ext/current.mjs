export function matches(a,b){
 return !!a&&!!b&&['epoch','doc','instance','field','rev','route'].every(k=>a[k]===b[k]);
}
export function accept(old,next){
 return Number.isSafeInteger(next.rev)&&next.rev>0&&Number.isSafeInteger(next.field)&&next.field>=0&&
 (!old||old.doc!==next.doc||old.instance===next.instance&&next.rev>old.rev&&next.field>=old.field);
}
export function site(url){
 try{
  const u=new URL(url);
  if(!/^https?:$/.test(u.protocol)||u.username||u.password||u.search)return null;
  return {origin:u.origin,path:u.origin+u.pathname,pattern:u.protocol+'//'+u.hostname+'/*'};
 }catch{return null}
}
