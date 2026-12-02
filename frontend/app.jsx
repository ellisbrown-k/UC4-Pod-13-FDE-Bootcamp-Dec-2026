import {ticketHref,sortTickets} from './ticket-table-model.js';
import {TicketPolicy} from './policy-control.jsx';
import React, {useState, useEffect, useRef, useMemo} from 'react';
import {createRoot} from 'react-dom/client';
import './console.css';
import './workspace.css';
import {Directory,TicketAssignment} from './enterprise.jsx';
import {VerificationChecks,PendingDecision,GATES} from './verification.jsx';
import {requestLabel,scrollToSection} from './presentation.js';
import {SignIn} from './identity.jsx';
import {WorkspaceShell,homeTab} from './workspace-shell.jsx';
import {Dashboard} from './dashboard.jsx';
import {TicketQueue} from './ticket-queue.jsx';
import {TicketSections} from './ticket-sections.jsx';
import {Connectors} from './connectors.jsx';
import {PolicyWorkspace,TicketConfidence} from './confidence.jsx';
import {PerformanceCenter} from './performance.jsx';
import {TicketBar,TicketNotes,AuditRecords} from './tickets.jsx';
import {AssistantPanel} from './assistant-panel.jsx';
import {Icon,CaseBrief,ClaimDetails,DecisionSummary,ReceiptDetails,DEMO_CASES} from './demo.jsx';


import './service-desk.css';

let identityEpoch=0;
async function api(path,body){const epoch=identityEpoch;let r=await fetch('/api/'+path,body===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json','X-Console-Request':'1'},body:JSON.stringify(body)});if(!r.ok){if(r.status===401&&epoch===identityEpoch)window.dispatchEvent(new Event('identity-expired'));let e=await r.json();if(r.status===409&&typeof e.detail==='string'&&e.detail.includes('enabled policy changed'))window.dispatchEvent(new Event('ticket-policy-stale'));throw Error(typeof e.detail==='string'?e.detail:JSON.stringify(e.detail))}return r.json()}
function Badge({type='neutral',children}){return <span className={'badge '+type}>{children}</span>}
function Empty({children}){return <div className="empty">{children}</div>}
function Trace({trace}){return <ol className="trace">{trace.map((t,i)=><li key={i}><span className={'dot '+t.outcome}/><div><code>{t.step}</code><small>{t.args_summary}</small><span className="muted">{t.ts} · {t.outcome}</span></div></li>)}</ol>}
function App(){
 const [readVersions,setReadVersions]=useState({}),[unreadOnly,setUnreadOnly]=useState(false),[comparisonActive,setComparisonActive]=useState(false),[refreshingQueue,setRefreshingQueue]=useState(false);
 const manualUnread=useRef(null),readRequests=useRef(new Map()),suiteCache=useRef(new Map()),queueRefreshLock=useRef(false);
 const [ticketOpen,setTicketOpen]=useState(()=>new URLSearchParams(location.search).has('ticket')),[queuePage,setQueuePage]=useState(0),[queueSort,setQueueSort]=useState({key:null,direction:'asc'});
 const [ticketPolicy,setTicketPolicy]=useState(null);
 const [boot,setBoot]=useState(null),[tab,setTab]=useState(0),[selected,setSelected]=useState(()=>new URLSearchParams(location.search).get('ticket')||'CALL-1385626'),[policy,setPolicy]=useState(null),[session,setSession]=useState(null),[busy,setBusy]=useState(false),[error,setError]=useState(''),[toast,setToast]=useState(''),[query,setQuery]=useState(''),[all,setAll]=useState(false),[report,setReport]=useState(null),[simBusy,setSimBusy]=useState(false),[callbackNumber,setCallbackNumber]=useState('');
 const [queueMode,setQueueMode]=useState('demo'),[expanded,setExpanded]=useState(null),[callbackReviewed,setCallbackReviewed]=useState(false);
 const [navigationCollapsed,setNavigationCollapsed]=useState(()=>{try{return localStorage.getItem('calderwick.navigation-collapsed')==='true'}catch{return false}}),[queueStatus,setQueueStatus]=useState('all'),[ticketReload,setTicketReload]=useState(0);
 function toggleNavigation(){setNavigationCollapsed(value=>{try{localStorage.setItem('calderwick.navigation-collapsed',String(!value))}catch{}return !value})}
 function navigate(id){setTicketOpen(false);history.pushState({},'',ticketHref(null));setTab(id);if(id===3)setAuditTicket('');window.scrollTo(0,0)}
 const generation=useRef(0),sessions=useRef(new Map()),noteDrafts=useRef(new Map()),messageDrafts=useRef(new Map()),identity=useRef(null);
 const identityChanging=useRef(false),keepPage=useRef(false),[switchingTo,setSwitchingTo]=useState(null);
 const [auditTicket,setAuditTicket]=useState(''),[draftIntent,setDraftIntent]=useState(null),[cacheVersion,setCacheVersion]=useState(0);
 const [connectorId,setConnectorId]=useState(null),[flowIntent,setFlowIntent]=useState(null);
 function openConnector(id=null){setConnectorId(id);setTab(6);window.scrollTo(0,0)}
 function openFlowIntent(intent){setFlowIntent({...intent,id:crypto.randomUUID()});setTab(2);window.scrollTo(0,0)}
 const [auditIntent,setAuditIntent]=useState(null);
 function openAudit(intent={}){navigate(3);setAuditIntent({...intent,id:crypto.randomUUID()})}
 useEffect(()=>{if(tab!==3)setAuditIntent(null)},[tab]);
 useEffect(()=>{identity.current=boot?.identity;sessions.current.clear();noteDrafts.current.clear();messageDrafts.current.clear()},[boot]);
 const enabledPolicy=ticketPolicy||boot?.ticket_policy;
 const analyst=boot?.identity?.name,canWork=boot?.identity?.permissions.includes('tickets:work');
 useEffect(()=>{const chrome=document.querySelector('.app-chrome');if(!chrome)return;const observer=new ResizeObserver(()=>document.documentElement.style.setProperty('--chrome-height',Math.ceil(chrome.getBoundingClientRect().height)+'px'));observer.observe(chrome);return()=>observer.disconnect()},[!!boot?.identity]);
 const [queueScope,setQueueScope]=useState('mine'),[workItems,setWorkItems]=useState({}),[confidenceScores,setConfidenceScores]=useState({}),[scoreSort,setScoreSort]=useState('default');
 useEffect(()=>{if(!boot?.identity)return;let active=true;async function refreshScores(){try{const value=await api('confidence/queue');if(active)setConfidenceScores(value.scores)}catch{}}refreshScores();window.addEventListener('confidence-profile-updated',refreshScores);return()=>{active=false;window.removeEventListener('confidence-profile-updated',refreshScores)}},[boot]);
 function ticketScore(id){const current=sessions.current.get(id)?.value?.confidence,queued=confidenceScores[id];return current&&(!queued||current.profile_version>=queued.profile_version)?current:queued}

 useEffect(()=>{if(!boot?.identity)return;const comparing=keepPage.current;keepPage.current=false;setWorkItems(boot.work_items||{});setReadVersions(boot.read_tickets||{});setUnreadOnly(false);manualUnread.current=null;readRequests.current.clear();suiteCache.current.clear();setQueueScope(boot.identity.defaults.queue);setQueueMode(!comparing&&boot.identity.id==='luis.ortega'?'demo':'all');if(!comparing)setTab(homeTab(boot.identity.defaults.home));setQuery('');setAll(false);setScoreSort('default');setQueueStatus('all');setQueuePage(0);setQueueSort({key:null,direction:'asc'});setAuditTicket('');setConfidenceScores({});const linked=new URLSearchParams(location.search).get('ticket');if(linked&&boot.calls.some(call=>call.call_id===linked)){setSelected(linked);setTicketOpen(true);setTab(0)}else if(boot.identity.id==='luis.ortega')setSelected('CALL-1385626');else{const first=boot.calls.find(call=>['mfa_reset','enrollment_exception'].includes(call.request_type)&&boot.identity.groups.includes(boot.work_items[call.call_id]?.group_id));setSelected(first?.call_id||'CALL-1385626')}if(comparing)requestAnimationFrame(()=>document.getElementById('main-content')?.focus({preventScroll:true}))},[boot]);
 useEffect(()=>{setTicketPolicy(boot?.ticket_policy||null)},[boot]);
 useEffect(()=>{if(!boot?.identity)return;let live=true;const update=state=>{if(!live)return;setTicketPolicy(previous=>{if((previous||boot.ticket_policy)?.revision===state.revision)return previous;sessions.current.clear();return state})};const changed=event=>update(event.detail);const refresh=()=>api('flows/active').then(update).catch(()=>{});window.addEventListener('ticket-policy-updated',changed);window.addEventListener('focus',refresh);window.addEventListener('ticket-policy-stale',refresh);return()=>{live=false;window.removeEventListener('ticket-policy-updated',changed);window.removeEventListener('focus',refresh);window.removeEventListener('ticket-policy-stale',refresh)}},[boot]);
 async function refreshQueue(){
  if(queueRefreshLock.current)return;queueRefreshLock.current=true;setRefreshingQueue(true);const epoch=identityEpoch;
  try{await Promise.all([...readRequests.current.values()]);const state=await api('tickets');if(epoch===identityEpoch){setWorkItems(state.work_items);setReadVersions(state.read_tickets)}}catch(error){if(epoch===identityEpoch)setToast('Queue could not refresh. '+error.message)}finally{queueRefreshLock.current=false;if(epoch===identityEpoch)setRefreshingQueue(false)}
 }
 useEffect(()=>{if(!boot?.identity)return;const refresh=()=>refreshQueue();window.addEventListener('focus',refresh);return()=>window.removeEventListener('focus',refresh)},[boot]);
 function isUnread(id){return (readVersions[id]||0)<(workItems[id]?.version||1)}
 function setTicketRead(id,version){
  const epoch=identityEpoch;const previous=readVersions[id]||0;setReadVersions(current=>({...current,[id]:version}));
  const queued=(readRequests.current.get(id)||Promise.resolve()).catch(()=>{}).then(async()=>{if(epoch!==identityEpoch)return;try{await api(`tickets/${id}/read`,{version})}catch(error){if(epoch===identityEpoch){setReadVersions(current=>current[id]===version?{...current,[id]:previous}:current);setToast('Read state could not be saved. '+error.message)}}});readRequests.current.set(id,queued);
 }
 useEffect(()=>{if(tab===0&&ticketOpen&&boot?.identity&&session?.evidence.call.call_id===selected&&manualUnread.current!==selected&&isUnread(selected))setTicketRead(selected,workItems[selected]?.version||1)},[tab,ticketOpen,selected,session?.evidence.call.call_id,workItems[selected]?.version,boot?.identity]);
 function updateWork(item){setWorkItems(items=>({...items,[item.call_id]:item}))}
 async function updatePriority(value){const item=workItems[selected];if(!item)return;setError('');try{updateWork(await api(`tickets/${selected}/assignment`,{version:item.version,priority:value}))}catch(error){setError(error.message);try{updateWork(await api(`tickets/${selected}/assignment`))}catch{}}}

 useEffect(()=>{document.title=({0:'Tickets',1:'Dashboard',2:'Policy lab',3:'Audit Log',4:'Performance Center',5:'People & access',6:'Connectors'}[tab])+' · Calderwick'},[tab]);
 useEffect(()=>{setToast('');setError('');setDraftIntent(null)},[tab,selected]);
 useEffect(()=>{function expired(){generation.current++;setBoot({identity:null});setPolicy(null);setSession(null);setReport(null)}window.addEventListener('identity-expired',expired);return()=>window.removeEventListener('identity-expired',expired)},[]);
 useEffect(()=>{api('bootstrap').then(b=>{setBoot(b);setPolicy(b.default_policy)}).catch(e=>setError(e.message))},[]);
 useEffect(()=>{
  if(!boot?.identity||!ticketOpen||tab!==0){setBusy(false);return}if(!boot.calls.some(call=>call.call_id===selected)){setTicketOpen(false);history.replaceState({},'',ticketHref(null));return}const run=++generation.current;
  setCallbackReviewed(false);setExpanded(null);setCallbackNumber('');
  const cached=sessions.current.get(selected);
  if(cached&&Date.now()-cached.created<55*60000){setSession(cached.value);setBusy(false);return}
  setSession(null);setBusy(true);
  (canWork&&enabledPolicy?.active?api('sessions',{call_id:selected,policy:boot.default_policy,analyst}):api(`tickets/${selected}/view`)).then(next=>{if(run!==generation.current)return;sessions.current.set(selected,{value:next,created:Date.now()});setSession(next)}).catch(error=>{if(run===generation.current)setError(error.message)}).finally(()=>{if(run===generation.current)setBusy(false)});
  return()=>{generation.current++};
 },[selected,boot,ticketReload,enabledPolicy?.revision,ticketOpen,tab]);
 useEffect(()=>{if(!policy||tab!==2||!comparisonActive||!boot?.identity?.permissions.includes('policy:simulate'))return;let active=true;const key=JSON.stringify(policy);if(suiteCache.current.has(key)){setReport(suiteCache.current.get(key));setSimBusy(false);return}setSimBusy(true);const timer=setTimeout(()=>api('suite',{policy}).then(r=>{if(active){suiteCache.current.set(key,r);setReport(r)}}).catch(e=>active&&setError(e.message)).finally(()=>active&&setSimBusy(false)),150);return()=>{active=false;clearTimeout(timer)}},[policy,boot,tab,comparisonActive]);
 useEffect(()=>{if(toast){let timer=setTimeout(()=>setToast(''),4500);return()=>clearTimeout(timer)}},[toast]);
 async function signIn(userId='luis.ortega',compare=false){
  if(identityChanging.current)return;identityChanging.current=true;identityEpoch++;generation.current++;setBusy(true);setError('');if(compare)setSwitchingTo(userId);let changed=false;
  try{await api('auth/sign-in',{user_id:userId});changed=true;const next=await api('bootstrap');keepPage.current=compare;setSession(null);setReport(null);setBoot(next);setPolicy(next.default_policy);window.scrollTo(0,0)}catch(error){if(changed){setBoot({identity:null});setSession(null);setPolicy(null);setReport(null)}setError(error.message)}finally{identityChanging.current=false;setSwitchingTo(null);setBusy(false)}
 }
 async function signOut(){await action(async()=>{await api('auth/sign-out',{});generation.current++;setBoot({identity:null});setPolicy(null);setSession(null);setReport(null)})}
 function receive(next,expected,run){
  if(identity.current!==boot.identity)return;
  const callId=next.evidence.call.call_id,cached=sessions.current.get(callId);
  if(expected&&cached?.value.session_id!==expected)return;
  sessions.current.set(callId,{value:next,created:cached?.created||Date.now()});
  if(next.work_item)updateWork(next.work_item);
  if(run===generation.current)setSession(next);else setCacheVersion(value=>value+1);
 }
 async function action(fn,scoped=false){const run=generation.current;setBusy(true);setError('');try{await fn(run)}catch(error){if(!scoped||run===generation.current)setError(error.message)}finally{if(!scoped||run===generation.current)setBusy(false)}}
 async function check(gate,destination){await action(async run=>{const next=await api(`sessions/${session.session_id}/check`,{gate,...(destination?(destination.endsWith('_phone')?{number_type:destination}:{number:destination}):{})});receive(next,session.session_id,run);if(run===generation.current&&next.result)setExpanded(next.result.intercept)},true)}
 async function runVerification(){await action(async run=>{
  let next=session;
  if(next.result){next=await api('sessions',{call_id:selected,policy:boot.default_policy,analyst});if(run!==generation.current)return;receive(next,null,run);setCallbackReviewed(false);setExpanded(null)}
  if(next.policy?.execution_mode==='automated_post_check'){
   next=await api(`sessions/${next.session_id}/run`,{});receive(next,next.session_id,run);
   if(run===generation.current){setExpanded(next.result?.intercept||'callbacks');requestAnimationFrame(()=>scrollToSection('ticket-decision'))}return;
  }
  for(const gate of GATES){
   if(next.result||run!==generation.current)break;
   if(next.done.includes(gate))continue;
   if(gate==='callbacks'&&next.evidence.phones?.length){
    for(const phone of next.evidence.phones){
     if(phone.attempted||phone.answered_by)continue;
     if(run!==generation.current)return;
     next=await api(`sessions/${next.session_id}/check`,{gate,number_type:phone.field});receive(next,next.session_id,run);
     if(next.done.includes('callbacks')||next.result)break;
    }
   }else{next=await api(`sessions/${next.session_id}/check`,{gate});receive(next,next.session_id,run)}
   if(run!==generation.current)return;
  
  }
  if(run!==generation.current)return;
  setExpanded(next.result?.intercept&&GATES.includes(next.result.intercept)?next.result.intercept:'callbacks');
  if(window.innerWidth<=1120)requestAnimationFrame(()=>scrollToSection('ticket-decision'));
 },true)}
 async function acknowledge(){await action(async run=>{await api(`sessions/${session.session_id}/acknowledge`,{analyst_confirmed:true,callback_confirmed:callbackReviewed});receive(await api(`sessions/${session.session_id}`),session.session_id,run);if(run===generation.current)setToast('Disposition acknowledged. Receipt saved.')},true)}
 async function escalate(){await action(async run=>{const next=await api(`sessions/${session.session_id}/escalate`,{});receive(next,session.session_id,run);if(run===generation.current)setToast('IAM escalation recorded.')},true)}
 function nextDemo(){const ids=queue.map(call=>call.call_id);const index=ids.indexOf(selected);if(ids.length)openTicket(ids[(index+1)%ids.length])}
 async function resetCase(){generation.current++;setCallbackReviewed(false);setExpanded(null);await action(async run=>{const next=await api('sessions',{call_id:selected,policy:boot.default_policy,analyst});if(run===generation.current)receive(next,null,run)},true)}
 function openDraft(kind){setDraftIntent({kind,id:Date.now()});requestAnimationFrame(()=>scrollToSection('ticket-drafts',{open:true,focus:true}))}
 function openTicket(id){manualUnread.current=null;setSelected(id);setTicketOpen(true);setTab(0);if(new URLSearchParams(location.search).get('ticket')!==id)history.pushState({},'',ticketHref(id));window.scrollTo(0,0);requestAnimationFrame(()=>document.getElementById('main-content')?.focus({preventScroll:true}))}
 function backToQueue(){setTicketOpen(false);history.pushState({},'',ticketHref(null));window.scrollTo(0,0);requestAnimationFrame(()=>{const link=document.querySelector(`[data-call-id="${selected}"] a`);(link||document.querySelector('[aria-label="Search tickets"]'))?.focus({preventScroll:true})})}
 useEffect(()=>{const pop=()=>{const id=new URLSearchParams(location.search).get('ticket');if(id&&boot?.calls?.some(call=>call.call_id===id)){manualUnread.current=null;setSelected(id);setTicketOpen(true)}else setTicketOpen(false);setTab(0)};window.addEventListener('popstate',pop);return()=>window.removeEventListener('popstate',pop)},[boot]);
 useEffect(()=>{if(tab!==0&&new URLSearchParams(location.search).has('ticket'))history.replaceState({},'',ticketHref(null))},[tab]);

 const e=session?.evidence,r=session?.result;
 const baseQueue=useMemo(()=>boot?.calls?.filter(c=>(!unreadOnly||isUnread(c.call_id))&&(all||['enrollment_exception','mfa_reset'].includes(c.request_type))&&(queueMode==='demo'?DEMO_CASES.includes(c.call_id):queueScope==='all'||queueScope==='mine'&&workItems[c.call_id]?.assigned_to===boot.identity.id||queueScope==='group'&&boot.identity.groups.includes(workItems[c.call_id]?.group_id)||queueScope===workItems[c.call_id]?.group_id)&&(queueStatus==='all'||(workItems[c.call_id]?.verification_state||'Not started')===queueStatus)&&`${c.claimed_name} ${c.ticket_number||''} ${c.call_id} ${c.claimed_employee_id} ${workItems[c.call_id]?.subject||''} ${workItems[c.call_id]?.assignee_name||''}`.toLowerCase().includes(query.trim().toLowerCase())).sort((a,b)=>scoreSort==='low'?(ticketScore(a.call_id)?.score??101)-(ticketScore(b.call_id)?.score??101):scoreSort==='high'?(ticketScore(b.call_id)?.score??-1)-(ticketScore(a.call_id)?.score??-1):queueMode==='demo'?DEMO_CASES.indexOf(a.call_id)-DEMO_CASES.indexOf(b.call_id):0)||[],[boot,all,queueMode,queueScope,queueStatus,query,scoreSort,workItems,confidenceScores,cacheVersion,unreadOnly,readVersions]);
 const queue=useMemo(()=>sortTickets(baseQueue,queueSort,workItems,boot?.stats?.scenario_now),[baseQueue,queueSort,workItems,boot]);
 if(!boot)return <main className="loading"><div className="brandmark">C</div><h1>Calderwick Mutual</h1><p>{error||'Loading the verification console…'}</p></main>;
 if(!boot.identity)return <SignIn busy={busy} error={error} onSignIn={signIn} api={api}/>;

 const queueIndex=queue.findIndex(call=>call.call_id===selected);

 const current=boot.calls.find(c=>c.call_id===selected);
 return <div className={'app service-desk'+(navigationCollapsed?' navigation-collapsed':'')}><a className="skip-link" href="#main-content">Skip to content</a><WorkspaceShell key={boot.identity.id} boot={boot} tab={tab} busy={busy||!!switchingTo} switchingTo={switchingTo} onSwitch={id=>signIn(id,true)} onSignOut={signOut} onNavigate={navigate} onOpenTicket={openTicket} collapsed={navigationCollapsed} onCollapse={toggleNavigation}/>

 {error&&<div role="alert" className="error-banner">{error}<button onClick={()=>setError('')}>Dismiss</button></div>}{toast&&<div role="status" className="toast"><Icon name="check"/>{toast}<button aria-label="Dismiss notification" onClick={()=>setToast('')}><Icon name="close" size={14}/></button></div>}
 {switchingTo&&<main className="identity-switch-status" role="status"><strong>Switching to {boot.people.find(person=>person.id===switchingTo)?.name}…</strong><p>Loading account permissions and workspace defaults.</p></main>}
 {!switchingTo&&tab===0&&<main className={'ticket-page '+(ticketOpen?'ticket-detail-page':'ticket-list-page')} id="main-content" tabIndex={-1}><div className="page-heading"><div>{ticketOpen&&<button className="back-to-queue" onClick={backToQueue}><Icon name="chevron" className="reverse" size={13}/>Back to queue</button>}<h1>{ticketOpen?'Ticket details':'Tickets'}</h1><p>{ticketOpen?'Review evidence and resolve the verification request.':'Manage assignments, prioritize requests, and track service targets.'}</p></div><span className="badge"><Icon name="shield" size={13}/>Versioned verification</span></div>
 <div hidden={ticketOpen} className="ticket-list-container"><TicketQueue selected={sessions.current.has(selected)?selected:null} {...{boot,queue,workItems,queueMode,setQueueMode,queueScope,setQueueScope,query,setQuery,all,setAll,scoreSort,setScoreSort}} status={queueStatus} setStatus={setQueueStatus} {...{isUnread,unreadOnly,setUnreadOnly,refreshingQueue}} sort={queueSort} setSort={setQueueSort} page={queuePage} setPage={setQueuePage} onRefresh={refreshQueue} onOpen={openTicket}/></div>
 {ticketOpen&&<div className="workbench ticket-detail-workbench">
 <section className="verification"><div className="ticket-position"><span><Icon name="list" size={13}/>{current.ticket_number||current.call_id}</span><div><span>{queueIndex<0?'Outside current queue':`${queueIndex+1} of ${queue.length}`}</span><button className="icon-button" aria-label="Previous ticket" disabled={queueIndex<=0} onClick={()=>openTicket(queue[queueIndex-1].call_id)}><Icon name="chevron" size={13} className="reverse"/></button><button className="icon-button" aria-label="Next ticket in queue" disabled={queueIndex<0||queueIndex>=queue.length-1} onClick={()=>openTicket(queue[queueIndex+1].call_id)}><Icon name="chevron" size={13}/></button></div></div><div className="case-heading"><div><div className="eyebrow">{requestLabel(current.request_type)}</div><h2>{current.claimed_name}</h2></div><div className="case-controls"><button className="icon-button" aria-label={isUnread(selected)?'Mark ticket read':'Mark ticket unread'} title={isUnread(selected)?'Mark as read':'Mark as unread'} onClick={()=>{const unread=isUnread(selected);manualUnread.current=unread?null:selected;setTicketRead(selected,unread?(workItems[selected]?.version||1):0)}}><Icon name="mail" size={14}/></button><button className="icon-button" aria-label="Reset case" title="Reset case" disabled={busy||!session||!canWork||!enabledPolicy?.active||session.read_only} onClick={resetCase}><Icon name="refresh"/></button><button className="primary" data-testid="run-verification" disabled={busy||!session||!canWork||!enabledPolicy?.active||session.read_only} onClick={runVerification}><Icon name="play" size={13}/>{!canWork?'Read-only':!session?'Loading…':busy?'Verifying…':r?'Run again':session.done.length?'Continue verification':'Run verification'}</button></div></div><TicketSections callId={selected} canWork={canWork}/><TicketBar item={workItems[selected]} session={session} scenarioNow={boot.stats.scenario_now} priority={workItems[selected]?.priority||'Normal'} canEdit={canWork} onPriority={updatePriority} onCopy={()=>action(async()=>{await navigator.clipboard.writeText(e.ticket.number);setToast('Ticket ID copied')})}/>
 <TicketPolicy state={enabledPolicy} policy={session?.policy} onOpen={id=>id?openFlowIntent({draftId:id}):navigate(2)}/>{session?.policy_stale&&<div role="alert" className="error-banner">The enabled policy changed. <button onClick={async()=>{const fresh=await api('flows/active');window.dispatchEvent(new CustomEvent('ticket-policy-updated',{detail:fresh}));sessions.current.delete(selected);setTicketReload(v=>v+1)}}>Restart with active policy</button></div>}
 <TicketAssignment key={'assignment-'+selected} api={api} callId={selected} user={boot.identity} item={{...workItems[selected],assignee_name:boot.people.find(person=>person.id===workItems[selected]?.assigned_to)?.name}} groups={boot.groups} onUpdate={updateWork} revision={session?.result?.receipt.human_decision||session?.done.length}/>{!canWork&&<div className="role-readonly">Your {boot.identity.role_label.toLowerCase()} role can inspect source tickets and audit records. Verification, notes, and exception actions are read-only.</div>}
 {e&&<CaseBrief call={e.call}/>}
 {!e&&<div className="ticket-loading" role="status"><Icon name={busy?"refresh":"warning"} size={19}/><b>{busy?"Loading ticket evidence…":"Ticket evidence unavailable"}</b>{busy?<><span/><span/><span/></>:<button onClick={()=>{sessions.current.delete(selected);setError('');setTicketReload(value=>value+1)}}>Retry ticket</button>}</div>}

 <VerificationChecks session={session} busy={busy||!canWork} expanded={expanded} onExpand={setExpanded} check={check} callbackNumber={callbackNumber} onCallbackNumber={setCallbackNumber}/>
 <section className="ticket-source-context" id="ticket-source-context" aria-label="Source details"><h3>Source details</h3>{e&&<ClaimDetails evidence={e}/>}
 {e&&<details className="transcript"><summary><span>Original transcript & ticket</span><span className="summary-meta">Source records</span></summary><p>{e.call.short_transcript}</p><small>Caller ID: {e.call.caller_number} · Claimed ID: {e.call.claimed_employee_id||'Not provided'}</small><p><b>{e.ticket.number}</b> · {e.ticket.short_description}</p><blockquote>{e.ticket.close_notes}</blockquote><small>Historical notes are evidence only. They cannot authorize a policy override.</small></details>}
</section>
 {canWork&&<AssistantPanel key={'drafts-'+(session?.session_id||selected)} session={session} api={api} intent={draftIntent} store={messageDrafts.current}/>}<TicketNotes key={'notes-'+selected} callId={selected} analyst={analyst} api={api} store={noteDrafts.current} readOnly={!boot.identity.permissions.includes('tickets:note')}/></section><aside className="disposition panel" id="ticket-decision" tabIndex={-1} aria-label="Ticket decision"><div className="panel-heading"><h2>Decision</h2><Badge><Icon name="shield" size={12}/> {session?.policy?'v'+session.policy.version:'Policy required'}</Badge></div><TicketConfidence session={session} api={api} callId={selected}/>{!r?<PendingDecision session={session} busy={busy} onNextCheck={setExpanded}/>:<><DecisionSummary result={r} busy={busy} callbackReviewed={callbackReviewed} onCallbackReviewed={setCallbackReviewed} onAcknowledge={acknowledge} canConfirm={boot.identity.permissions.includes('exceptions:confirm')} onCompare={()=>{setAuditTicket(e.ticket.number);setTab(3);window.scrollTo(0,0)}} onDraft={openDraft} onNext={nextDemo}/><ReceiptDetails result={r} onCopy={()=>action(async()=>{await navigator.clipboard.writeText(JSON.stringify(r.receipt,null,2));setToast('Receipt copied')})}/><details className="receipt"><summary>Step trace <span>{r.execution_ms} ms</span></summary><Trace trace={r.trace}/></details></>}<div className="policy-foot"><Icon size={14}/><div><strong>1 hour · 1 authenticator</strong><p>Longer requests go to IAM.</p>{(!r||r.decision==='grant'&&r.receipt.human_decision!=='approved')&&canWork&&enabledPolicy?.active&&<button className="escalate-link" disabled={busy||!session} onClick={escalate}>Escalate to IAM →</button>}</div></div></aside></div>}</main>}
 {!switchingTo&&tab===1&&<Dashboard key={boot.identity.id} api={api} boot={boot} user={boot.identity} onNavigate={navigate} onOpenTicket={openTicket} onOpenAudit={openAudit}/>}
 {!switchingTo&&tab===2&&<PolicyWorkspace key={boot.identity.id} api={api} boot={boot} policy={policy} onChange={setPolicy} onComparisonActive={setComparisonActive} report={report} simBusy={simBusy} onOpen={openTicket} onConfigureConnector={openConnector} intent={flowIntent} onIntentUsed={()=>setFlowIntent(null)}/>}
 {!switchingTo&&tab===3&&<main className="tab-page" id="main-content" tabIndex={-1}><div className="section-heading"><div><h1>Audit Log</h1><p>Ticket decisions, analyst confirmations, and supporting evidence.</p></div></div><AuditRecords key={boot.identity.id} api={api} user={boot.identity} onOpen={openTicket} ticketFilter={auditTicket} intent={auditIntent}/></main>}
 {!switchingTo&&tab===4&&<PerformanceCenter key={boot.identity.id} api={api} stats={boot.stats} onOpen={openTicket} user={boot.identity}/>}
 {!switchingTo&&tab===5&&<Directory key={boot.identity.id} api={api} user={boot.identity}/>}
 {!switchingTo&&tab===6&&<Connectors key={boot.identity.id} api={api} user={boot.identity} selectedId={connectorId} onSelect={setConnectorId} onUseOperation={operation=>openFlowIntent({operation})} onOpenFlow={(draftId,stepId)=>openFlowIntent({draftId,stepId})}/>}
 <footer><span>Calderwick Mutual Insurance · Identity Operations</span><span>Synthetic source data · Reviewed delivery is configured per connector</span></footer></div>;
}
createRoot(document.getElementById('root')).render(<App/>);

import './ticket-policy.css';
import './enterprise-polish.css';

import './ticket-table.css';
import './flow-sequence.css';
