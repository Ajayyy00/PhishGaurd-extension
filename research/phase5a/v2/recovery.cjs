'use strict';
// No page contents or field values. The harness has exactly one synthetic
// insertion command per attempt. A DOM snapshot alone cannot prove release.
function cancellation(trace,first){
 if(!first || first.focused!==true || first.insert!==true || first.exposed!==false ||
    !Number.isFinite(first.at)||!Number.isFinite(first.t)||first.at>first.t)return null;
 const inputs=trace.filter(e=>e.action==='beforeinput');
 if(inputs.length!==1)return null;
 const c=inputs[0], same=e=>e.doc===c.doc&&e.frame===0&&e.rev===c.rev&&e.field===c.field;
 if(!c.doc||c.frame!==0||!Number.isInteger(c.field)||c.field<=0||!Number.isInteger(c.rev)||c.rev<=0||
    c.event!=='action'||!Number.isFinite(c.t)||c.t<first.at||c.t>first.t||c.phase!=='pause'||
    c.prevented!==true||c.blocked!==true||c.cancelable!==true)return null;
 const focus=trace.find(e=>e.event==='action'&&e.action==='focus');
 const pause=trace.find(e=>e.event==='pause'&&same(e));
 if(!focus||!same(focus)||!pause||!(first.at<=focus.t&&focus.t<=c.t&&
    first.at<=pause.t&&pause.t<=c.t)||trace.indexOf(focus)>=trace.indexOf(c)||
    trace.indexOf(pause)>=trace.indexOf(c))return null;
 if(trace.some(e=>e.doc!==c.doc||e.frame!==0||e.event==='hard'||e.action==='input'||
    (e.event==='installed'&&e.state==='phishing')))return null;
 if(trace.slice(trace.indexOf(pause)+1,trace.indexOf(c)).some(e=>
   ['retire','field','revision','invalid','overflow','caution'].includes(e.event)))return null;
 return c;
}
function mayRetry(trace,row,current){
 const first=row.attempts[0],c=cancellation(trace,first);
 if(!c||row.attempts.length!==1||row.abandoned||!current||c.doc!==current.doc||
    !Number.isFinite(current.now)||current.now<first.at+390||current.now<first.t||
    current.exposed!==false||current.sameField!==true||current.sink!==false||current.phase!==null)return false;
 // The worker logs a rejected old request after its artificial delay. It
 // never updates the observer's binding or proves a release.
 const tail=trace.slice(trace.indexOf(c)+1).filter(e=>
   !(['staleReply','staleBeforeSend'].includes(e.event)&&e.rev<c.rev));
 if(tail.some(e=>e.rev!==c.rev||['field','revision','invalid','overflow','pause'].includes(e.event)||
    (e.field!==undefined&&e.field!==c.field)))return false;
 const releases=tail.filter(e=>e.event==='retire');
 if(releases.length!==1)return false;
 const r=releases[0];
 if(r.field!==c.field||!Number.isFinite(r.t)||r.t<c.t||r.t>current.now||!Number.isFinite(current.now))return false;
 const until=trace.slice(0,trace.indexOf(r));
 if(r.reason==='confirmed')return row.arm===2&&row.continuationAttempt===true&&r.phase==='caution'&&
   until.some(e=>e.event==='caution'&&e.rev===c.rev&&e.field===c.field&&e.t>=c.t&&e.t<=r.t)&&
   until.some(e=>e.event==='confirm'&&e.rev===c.rev&&e.field===c.field&&e.t>=c.t&&e.t<=r.t);
 if(r.phase!=='pause'&&!(row.arm===2&&r.phase==='caution'&&r.reason==='legitimate'))return false;
 const pause=trace.find(e=>e.event==='pause'&&e.rev===c.rev&&e.field===c.field);
 const start=pause.focus??pause.t;
 if(r.reason==='fixed')return row.arm===3&&r.t>=start+240;
 if(r.reason==='deadline')return row.arm===4&&r.t>=start+300;
 const last=until.findLast(e=>e.event==='installed'&&e.rev===c.rev&&e.field===c.field);
 if(!last||last.t<c.t||last.t>r.t)return false;
 return (r.reason==='legitimate'&&[2,4].includes(row.arm)&&last.state==='legitimate')||
   (r.reason==='settled'&&row.arm===4&&['unavailable','uncertain'].includes(last.state));
}
module.exports={cancellation,mayRetry};
