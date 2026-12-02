import {componentItems} from './flow-quick-add.jsx';
import React from 'react';
import {Icon} from './demo.jsx';
import {ViewSwitcher} from './ui.jsx';
import {icons,nodeOwner} from './flow-model.js';
import {workTime} from './presentation.js';
import {connectionForNode} from './connectors.jsx';

export function FlowLibrary({library,setLibrary,search,setSearch,outlineQuery,setOutlineQuery,issuesOnly,setIssuesOnly,flow,catalog,validation,selected,connecting,editable,onAdd,onFocus,onLoad,onConfigureConnector}){
 const items=componentItems(catalog);
 const issues=validation?.issues||[],issueIds=new Set(issues.filter(issue=>issue.level==='error').map(issue=>issue.node_id));
 const matches=items.filter(item=>`${item.label} ${item.description}`.toLowerCase().includes(search.toLowerCase()));
 const outline=flow.nodes.filter(node=>(!issuesOnly||issueIds.has(node.id))&&`${node.label} ${catalog.kinds[node.type]?.label} ${nodeOwner(node,catalog)}`.toLowerCase().includes(outlineQuery.toLowerCase()));
 return <aside className="flow-library" aria-label="Flow library">
  <ViewSwitcher label="Flow library views" className="flow-library-tabs" value={library} onChange={setLibrary} items={[{id:'components',label:'Components'},{id:'outline',label:'Outline'},{id:'drafts',label:'Saved policies'}]}/>
  {library==='components'?<>
   <div className="flow-library-search"><Icon name="search" size={14}/><input aria-label="Search flow components" placeholder="Find a component…" value={search} onChange={event=>setSearch(event.target.value)}/>{search&&<button aria-label="Clear component search" onClick={()=>setSearch('')}><Icon name="close" size={12}/></button>}</div>
   <p className="flow-library-hint">{connecting?'Select a component to insert on this branch.':'Select a component to add it to the canvas.'}</p>
   {['Sources','Logic','People','Agent','Actions'].filter(group=>matches.some(item=>item.group===group)).map(group=><section className="flow-component-group" key={group}><div className="flow-connector-library-heading"><h3>{group==='Sources'?'Connectors':group}</h3>{group==='Sources'&&<button className="link" onClick={()=>onConfigureConnector(null)}>Manage</button>}</div>{matches.filter(item=>item.group===group).map(item=><button className={'type-'+item.type} key={item.connector||item.type} disabled={!editable||flow.nodes.length>=45} title={item.description} aria-label={'Add '+item.label} onClick={()=>onAdd(item.type,item.connector)}><span className="flow-type-icon"><Icon name={icons[item.type]} size={16}/></span><span><b>{item.label}</b><small>{item.type==='source'?'Read source records':item.type==='approval'?'User, group, or HR manager':item.type==='condition'?'ALL / ANY conditions':item.type==='draft'?'Template for human review':item.description}</small></span>{connectionForNode({type:item.type,config:{connector:item.connector,approver_type:'hr_manager'}},catalog)?.available===false&&<span className="flow-component-availability">Off</span>}<span className="flow-library-plus">+</span></button>)}</section>)}
   {!matches.length&&<p className="flow-library-empty">No components match “{search}”. Try a source or action name.</p>}
  </>:library==='outline'?<>
   <div className="flow-library-search"><Icon name="search" size={14}/><input aria-label="Find a step in this flow" placeholder="Find a step or owner…" value={outlineQuery} onChange={event=>setOutlineQuery(event.target.value)}/>{outlineQuery&&<button aria-label="Clear step search" onClick={()=>setOutlineQuery('')}><Icon name="close" size={12}/></button>}</div>
   <label className="flow-outline-filter"><input type="checkbox" checked={issuesOnly} onChange={event=>setIssuesOnly(event.target.checked)}/>Needs attention <span>{issueIds.size}</span></label>
   <div className="flow-outline">{outline.map(node=><button key={node.id} aria-pressed={node.id===selected} className={(node.id===selected?'active ':'')+(issueIds.has(node.id)?'has-issue':'')} onClick={()=>onFocus(node.id)}><Icon name={icons[node.type]} size={15}/><div><b>{node.label}</b><small>{nodeOwner(node,catalog)}</small></div>{issueIds.has(node.id)&&<Icon name="warning" size={13}/>}</button>)}</div>
   {!outline.length&&<p className="flow-library-empty">{issuesOnly?'No matching steps need attention.':'No steps match this search.'}</p>}
  </>:<div className="flow-drafts"><h3>Saved policies</h3><p>Saved policies are shared with the workspace. Working changes stay in this browser tab.</p>{catalog.drafts.length?catalog.drafts.map(draft=><button key={draft.id} onClick={()=>onLoad(draft)}><b>{draft.name}</b><small>{catalog.people.find(person=>person.id===draft.owner_id)?.name||draft.owner_id} · v{draft.version}</small><small>{workTime(draft.updated_at)}</small></button>):<p>No saved policies yet. Save this flow to make it available here.</p>}</div>}
 </aside>;
}
