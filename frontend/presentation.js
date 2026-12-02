export const requestLabel=value=>({mfa_reset:'MFA reset',enrollment_exception:'Enrollment exception',password_reset:'Password reset',account_unlock:'Account unlock'}[value]||value?.replaceAll('_',' ')||'Service request');
export const sourceTime=value=>value?new Date(value).toLocaleString('en-US',{timeZone:'America/Chicago',month:'short',day:'numeric',hour:'numeric',minute:'2-digit'})+' CT':'Not recorded';
export const workTime=value=>value?new Date(value).toLocaleString('en-US',{timeZone:'America/New_York',month:'short',day:'numeric',hour:'numeric',minute:'2-digit'})+' ET':'Not recorded';
export function scrollToSection(id,{open=false,focus=false}={}){
 const node=document.getElementById(id);if(!node)return;
 if(open&&node.tagName==='DETAILS')node.open=true;
 node.scrollIntoView({behavior:window.matchMedia('(prefers-reduced-motion: reduce)').matches?'auto':'smooth',block:'start'});
 if(focus)(node.querySelector('summary,button,input,textarea')||node).focus({preventScroll:true});
}
export const ruleLabel=rule=>({PASS:'All checks passed',R0:'Outside verification scope',R1:'Identity could not be verified',R2:'Open security alert',R3:'HR contact change',R4:'Employee denied the request',R5:'Employee could not be reached',R6:'Manager approval',R7:'Request exceeds policy limits',R8:'Proxy activity',ANALYST:'Analyst escalation',ERROR:'Evidence unavailable'}[rule]||rule);
