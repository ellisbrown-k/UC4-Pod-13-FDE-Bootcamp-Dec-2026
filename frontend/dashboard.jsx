import React,{useEffect,useState} from 'react';
import {Icon} from './demo.jsx';

// Placeholder installed by the server-integration workstream so the app builds and runs before the persona dashboards exist.
// The dashboard workstream replaces this file and keeps the props contract the app shell provides:
//   <Dashboard api boot user onNavigate onOpenTicket onOpenAudit />
//   api(path, body?)   the app's fetch helper: GET when body is omitted, POST with the console header otherwise
//   boot, user         /api/bootstrap payload and the signed-in account (user.role decides the persona on the server)
//   onNavigate(tabId)  open a workspace by id (TAB_IDS in workspace-shell.jsx maps link.tab names to ids)
//   onOpenTicket(callId)
//   onOpenAudit({view:'activity'|'decisions'|'golden', filters:{q,category,action,actor_id,outcome,source,call_id,run_id,case_id,batch_id}, batchId?})
export function Dashboard({api,boot,user,onNavigate,onOpenTicket,onOpenAudit}){
 const [envelope,setEnvelope]=useState(null),[error,setError]=useState('');
 useEffect(()=>{let active=true;api('dashboard').then(value=>active&&setEnvelope(value)).catch(failure=>active&&setError(failure.message));return()=>{active=false}},[]);
 return <main className="tab-page" id="main-content" tabIndex={-1}>
  <div className="section-heading"><div><h1>Dashboard</h1><p>{envelope?.headline?.subtitle||'Your priorities, metrics, and next actions.'}</p></div></div>
  {error&&<p role="alert" className="dashboard-error">{error}</p>}
  <section className="panel" aria-label="Dashboard placeholder">
   <div className="panel-heading"><h2>{envelope?.headline?.title||user.role_label}</h2><span className="badge">Placeholder</span></div>
   <div className="empty">
    <p>The dashboard for your role ({user.role_label}) is being built. Until then, use the workspaces below.</p>
    <p><button onClick={()=>onNavigate(0)}><Icon name="list" size={14}/>Open tickets</button> <button onClick={()=>onOpenAudit({view:'activity',filters:{}})}><Icon name="file" size={14}/>Open audit log</button></p>
   </div>
  </section>
 </main>;
}
