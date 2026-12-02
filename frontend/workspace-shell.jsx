import React,{useEffect,useRef,useState} from 'react';
import {Icon} from './demo.jsx';
import {AccountMenu,DemoSwitcher} from './identity.jsx';
import {requestLabel} from './presentation.js';

export const WORKSPACES=[
 {id:1,title:'Dashboard',icon:'grid',group:'Workspace',description:'Your priorities, metrics, and next actions'},
 {id:0,title:'Tickets',icon:'list',group:'Workspace',description:'Queues, evidence, and verification'},
 {id:4,title:'Performance Center',icon:'chart',group:'Workspace',description:'Ownership, service levels, and validation'},
 {id:2,title:'Policy lab',icon:'sliders',group:'Configuration',description:'Policies, rule comparison, and confidence'},
 {id:6,title:'Connectors',icon:'plug',group:'Configuration',description:'Source adapters and action delivery'},
 {id:3,title:'Audit Log',icon:'file',group:'Governance',description:'Decisions, confirmations, and evidence'},
 {id:5,title:'People & access',icon:'person',group:'Governance',description:'People, groups, and role permissions'},
];

// Workspace tab ids by the names the server uses: a role's `defaults.home` and the `link.tab` of dashboard navigation intents.
export const TAB_IDS={dashboard:1,tickets:0,policy:2,audit:3,performance:4,people:5,connectors:6};
export const homeTab=home=>TAB_IDS[home]??TAB_IDS.dashboard;

function WorkspaceSearch({calls,onClose,onNavigate,onOpenTicket}){
 const dialog=useRef(null),input=useRef(null),[query,setQuery]=useState(''),[active,setActive]=useState(0);
 const term=query.trim().toLowerCase();
 const pages=WORKSPACES.filter(page=>(page.title+' '+page.description).toLowerCase().includes(term));
 const tickets=term?calls.filter(call=>`${call.claimed_name} ${call.ticket_number||''} ${call.call_id} ${call.claimed_employee_id}`.toLowerCase().includes(term)):[];
 const results=[...pages.map(page=>({...page,key:'page-'+page.id,kind:'page'})),...tickets.slice(0,20).map(call=>({...call,key:call.call_id,title:call.claimed_name,description:`${call.ticket_number||call.call_id} · ${requestLabel(call.request_type)}`,icon:'list',kind:'ticket'}))];
 useEffect(()=>{const previous=document.activeElement;dialog.current.showModal();input.current.focus();return()=>{if(previous?.isConnected)previous.focus({preventScroll:true})}},[]);
 useEffect(()=>{dialog.current?.querySelector('[aria-selected="true"]')?.scrollIntoView({block:'nearest'})},[active]);
 function choose(result){if(!result)return;onClose();if(result.kind==='page')onNavigate(result.id);else onOpenTicket(result.call_id)}
 function keys(event){if(event.key==='ArrowDown'||event.key==='ArrowUp'){event.preventDefault();setActive(value=>results.length?(value+(event.key==='ArrowDown'?1:-1)+results.length)%results.length:0)}else if(event.key==='Enter'){event.preventDefault();choose(results[active])}}
 return <dialog className="workspace-search-dialog" ref={dialog} aria-labelledby="workspace-search-title" onCancel={event=>{event.preventDefault();onClose()}} onClick={event=>{if(event.target===dialog.current){const r=event.target.getBoundingClientRect();if(event.clientX<r.left||event.clientX>r.right||event.clientY<r.top||event.clientY>r.bottom)onClose()}}}>
  <div className="workspace-search-heading"><h2 id="workspace-search-title">Search workspace</h2><button className="icon-button" aria-label="Close workspace search" onClick={onClose}><Icon name="close"/></button></div>
  <div className="workspace-search-input"><Icon name="search" size={19}/><input ref={input} role="combobox" aria-label="Search tickets and pages" aria-autocomplete="list" aria-expanded="true" aria-controls="workspace-search-results" aria-activedescendant={results[active]?'search-result-'+results[active].key:undefined} placeholder="Search a ticket, person, ID, or page…" value={query} onChange={event=>{setQuery(event.target.value);setActive(0)}} onKeyDown={keys}/>{query&&<button aria-label="Clear workspace search" onClick={()=>{setQuery('');setActive(0);input.current.focus()}}><Icon name="close" size={14}/></button>}</div>
  <div className="workspace-search-context" role="status">{term?`${pages.length} pages · ${tickets.length} tickets${tickets.length>20?' · First 20 shown':''}`:'Go to a workspace, or type to find any service ticket.'}</div>
  <div id="workspace-search-results" role="listbox" aria-label="Workspace results" className="workspace-search-results">{results.map((result,index)=><div role="option" id={'search-result-'+result.key} key={result.key} aria-selected={index===active} className={index===active?'active':''} onPointerMove={()=>setActive(index)} onMouseDown={event=>event.preventDefault()} onClick={()=>choose(result)}><span className="search-result-icon"><Icon name={result.icon} size={17}/></span><span><b>{result.title}</b><small>{result.description}</small></span><span className="search-result-kind">{result.kind==='page'?'Page':'Ticket'}</span><Icon name="arrow" size={14}/></div>)}</div>
  {!results.length&&<div className="empty-search"><Icon name="search" size={24}/><b>No results for “{query}”</b><p>Try a name, ticket number, employee ID, or workspace.</p></div>}
  <div className="workspace-search-foot"><span><kbd>↑</kbd><kbd>↓</kbd> Navigate <kbd>Enter</kbd> Open</span><span><kbd>Esc</kbd> Close</span></div>
 </dialog>;
}

export function WorkspaceShell({boot,tab,busy,switchingTo,onSwitch,onSignOut,onNavigate,onOpenTicket,collapsed,onCollapse}){
 const [search,setSearch]=useState(false);
 useEffect(()=>{function shortcut(event){if(event.key==='/'&&!event.ctrlKey&&!event.metaKey&&!event.altKey&&!event.target.closest('input,textarea,select,[contenteditable="true"]')&&!document.querySelector('dialog[open],.flow-builder-page.is-focused')){event.preventDefault();setSearch(true)}}window.addEventListener('keydown',shortcut);return()=>window.removeEventListener('keydown',shortcut)},[]);
 const current=WORKSPACES.find(page=>page.id===tab);
 return <div className="app-chrome">
  <header className="workspace-topbar"><div className="workspace-breadcrumb"><span>Service desk</span><Icon name="chevron" size={12}/><b>{current?.title}</b></div><button className="workspace-search-trigger" aria-label="Search workspace" title="Search workspace /" onClick={()=>setSearch(true)} disabled={!!switchingTo}><Icon name="search" size={16}/><span>Search workspace</span><kbd>/</kbd></button><div className="header-right"><span className="workspace-environment"><i/>Demo workspace</span><AccountMenu user={boot.identity} busy={busy} onSignOut={onSignOut}/></div></header>
  <aside className="workspace-sidebar" aria-label="Workspace navigation"><div className="sidebar-brand"><div className="brandmark"><Icon size={21}/></div><div><strong>Calderwick</strong><span>Identity operations</span></div></div><div className="sidebar-workspace"><span className="workspace-monogram">CM</span><div><b>Calderwick Mutual</b><span>Service management</span></div></div>
   <nav aria-label="Console tabs">{['Workspace','Configuration','Governance'].map(group=><div className="sidebar-section" key={group}><span className="sidebar-section-label">{group}</span>{WORKSPACES.filter(page=>page.group===group).map(page=><button key={page.id} title={page.title} aria-label={page.title} disabled={!!switchingTo} className={tab===page.id?'active':''} aria-current={tab===page.id?'page':undefined} onClick={()=>onNavigate(page.id)}><Icon name={page.icon} size={18}/><span>{page.title}</span>{tab===page.id&&<i className="nav-selection-dot"/>}</button>)}</div>)}</nav>
   <div className="sidebar-bottom"><div className="sidebar-policy"><Icon name="shield" size={16}/><div><b>SPEC v2</b><span>Human review required</span></div></div><DemoSwitcher user={boot.identity} people={boot.people} busy={busy} onSwitch={onSwitch}/><button className="sidebar-collapse" aria-label={collapsed?'Expand navigation':'Collapse navigation'} aria-expanded={!collapsed} onClick={onCollapse}><Icon name="sidebar" size={16}/><span>{collapsed?'Expand navigation':'Collapse navigation'}</span></button></div>
  </aside>
  {search&&<WorkspaceSearch calls={boot.calls} onClose={()=>setSearch(false)} onNavigate={onNavigate} onOpenTicket={onOpenTicket}/>}
 </div>;
}
