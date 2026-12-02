export function ticketHref(id){const url=new URL(window.location.href);id?url.searchParams.set('ticket',id):url.searchParams.delete('ticket');url.hash='';return url.pathname+url.search}
const dateFormat=new Intl.DateTimeFormat('en-US',{timeZone:'America/New_York',month:'short',day:'numeric',hour:'numeric',minute:'2-digit'});
export function ticketTime(value){return value&&Number.isFinite(Date.parse(value))?dateFormat.format(new Date(value)):'—'}
const duration=ms=>{const minutes=Math.max(0,Math.round(ms/60000));return minutes>=1440?`${Math.floor(minutes/1440)}d ${Math.floor(minutes%1440/60)}h`:minutes>=60?`${Math.floor(minutes/60)}h ${minutes%60}m`:`${minutes}m`};
export function ticketSla(item,scenarioNow){
 const created=Date.parse(item.created_at),storedDue=Date.parse(item.sla_due_at),due=Number.isFinite(storedDue)?storedDue:created+600000,resolved=Date.parse(item.resolved_at),reference=Number.isFinite(resolved)?resolved:Date.parse(scenarioNow);
 if(!Number.isFinite(created)||!Number.isFinite(due)||!Number.isFinite(reference)||reference<created)return {label:'Not available',tone:'neutral',detail:'Source timing is incomplete.',order:Infinity};
 const elapsed=duration(reference-created),late=reference>due;
 if(Number.isFinite(resolved))return {label:late?'Breached':'Met',tone:late?'warning':'success',detail:`Resolved in ${elapsed}${late?' · '+duration(reference-due)+' over target':''}. Due ${ticketTime(new Date(due).toISOString())} ET.`,time:late?duration(reference-due)+' over':elapsed,order:due-reference};
 return {label:late?'Overdue':'Within target',tone:late?'warning':'neutral',time:duration(Math.abs(due-reference))+(late?' over':' left'),detail:`Unresolved at the historical scenario clock, ${ticketTime(scenarioNow)} ET. Due ${ticketTime(new Date(due).toISOString())} ET.`,order:due-reference};
}
export function ticketStatus(item){return item.status||'Open'}
export function sortTickets(rows,sort,items,scenarioNow){
 if(!sort?.key)return rows;
 const priority={Normal:1,High:2,Urgent:3};
 const value=call=>{const item=items[call.call_id]||{};switch(sort.key){case'id':return call.ticket_number;case'subject':return item.subject||call.request_type;case'assignee':return item.assignee_name||'Unassigned';case'status':return ticketStatus(item);case'priority':return priority[item.priority]||0;case'created':return Date.parse(item.created_at)||0;case'sla':return ticketSla(item,scenarioNow).order;default:return ''}};
 return rows.map(call=>({call,value:value(call)})).sort((a,b)=>{const av=a.value,bv=b.value,delta=typeof av==='number'?(av===bv?0:av>bv?1:-1):String(av).localeCompare(String(bv),undefined,{numeric:true});return (sort.direction==='desc'?-delta:delta)||a.call.call_id.localeCompare(b.call.call_id)}).map(row=>row.call);
}
