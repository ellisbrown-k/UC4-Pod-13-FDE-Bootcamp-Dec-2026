import React,{useState,useEffect} from 'react';
import {Icon} from './demo.jsx';
const operationalTime=value=>new Date(value).toLocaleString('en-US',{timeZone:'America/New_York',month:'short',day:'numeric',hour:'numeric',minute:'2-digit'})+' ET';

export function TicketBar({item,session,priority,onPriority,onCopy,scenarioNow,canEdit=true}){
 const ticket=session?.evidence.ticket;
 const opened=ticket?.opened_at?new Date(ticket.opened_at):null;
 const due=opened?new Date(opened.getTime()+10*60000):null;
 const resolved=ticket?.resolved_at?new Date(ticket.resolved_at):null;
 const reference=resolved||new Date(scenarioNow);
 const duration=opened?Math.max(0,Math.round((reference-opened)/60000)):0;
 const late=due&&reference>due;
 const format=value=>value?value.toLocaleString('en-US',{timeZone:'America/Chicago',month:'short',day:'numeric',hour:'2-digit',minute:'2-digit',hour12:false})+' CT':'—';
 const amount=minutes=>minutes>=1440?Math.floor(minutes/1440)+'d '+Math.floor(minutes%1440/60)+'h':minutes>=60?Math.floor(minutes/60)+'h '+minutes%60+'m':minutes+'m';
 return <div className="ticket-bar" aria-label="Ticket details"><div><span>Ticket</span><button title="Copy ticket ID" aria-label="Copy ticket ID" disabled={!ticket} onClick={onCopy}>{ticket?.number||'Loading…'}<Icon name="copy" size={13}/></button></div><div><span>Last verification</span><b>{item?.verification_state||'Not started'}</b></div><div><span>Source status</span><b>{ticket?.state||'—'}</b></div><label><span>Priority</span><select aria-label="Ticket priority" disabled={!canEdit} value={priority} onChange={e=>onPriority(e.target.value)}><option>Normal</option><option>High</option><option>Urgent</option></select></label><div className={'ticket-timer '+(late?'overdue':'')}><span><Icon name="clock" size={12}/>10-minute SLA</span><b>{!opened?'—':resolved?(late?'Breached':'Met')+' · resolved in '+amount(duration):late?'Overdue by '+amount(Math.max(0,duration-10)):amount(Math.max(0,10-duration))+' remaining'}</b></div><div className="ticket-dates"><span>Requester <b>{item?.requester||session?.evidence.call.claimed_name||'—'}</b></span><span>Created <b>{format(opened)}</b></span><span>SLA due <b>{format(due)}</b></span>{resolved&&<span>Source resolved <b>{format(resolved)}</b></span>}</div></div>
}

export function TicketNotes({callId,analyst,api,store,readOnly=false}){
 const [notes,setNotes]=useState([]),[draft,setDraft]=useState(store?.get(callId)||''),[error,setError]=useState(''),[saving,setSaving]=useState(false),[loading,setLoading]=useState(true),[saved,setSaved]=useState(false);
 useEffect(()=>{store?.set(callId,draft)},[callId,draft]);
 useEffect(()=>{let active=true;setLoading(true);api(`tickets/${callId}/notes`).then(r=>active&&setNotes(r.notes)).catch(e=>active&&setError(e.message)).finally(()=>active&&setLoading(false));return()=>{active=false}},[callId]);
 async function save(){setSaving(true);setError('');setSaved(false);try{const r=await api(`tickets/${callId}/notes`,{text:draft,analyst,note_id:crypto.randomUUID()});setNotes(r.notes);setDraft('');setSaved(true)}catch(e){setError(e.message)}finally{setSaving(false)}}
 return <details className="ticket-notes" id="ticket-notes"><summary>Internal notes <span>{loading?'Loading…':notes.length+' notes'}</span></summary><div className="note-list">{!loading&&!notes.length&&!error&&<p className="field-help">No notes yet. Add context for the next analyst.</p>}{notes.map(n=><article key={n.note_id}><div><b>{n.analyst}</b><time dateTime={n.created_at}>{operationalTime(n.created_at)}</time></div><p>{n.text}</p></article>)}</div>{!readOnly&&<><label htmlFor="internal-note">Add a note</label><textarea id="internal-note" maxLength={2000} placeholder="Add context or handoff details…" value={draft} onChange={e=>{setDraft(e.target.value);setSaved(false)}}/><div className="note-actions"><small>Saved as {analyst}. Notes do not change verification.</small><button disabled={saving||!draft.trim()} onClick={save}>{saving?'Saving…':'Save note'}</button></div></>}{saved&&<p role="status">Note saved.</p>}{error&&<p role="alert">{error}</p>}</details>
}

export {AuditRecords} from './audit-log.jsx';

