import {PolicyControl} from './policy-control.jsx';
import {FlowPolicies} from './flow-policies.jsx';
import {flowSignature} from './flow-document.js';
import {FlowQuickAdd} from './flow-quick-add.jsx';
import React,{useState,useEffect,useRef} from 'react';
import {Icon} from './demo.jsx';
import {ViewSwitcher,ConfirmDialog} from './ui.jsx';
import {SpecPanel} from './spec-panel.jsx';
import {FlowCanvas} from './flow-sequence.jsx';
import {FlowInspector} from './flow-inspector.jsx';
import {FlowLibrary} from './flow-library.jsx';
import {FlowRun} from './flow-run.jsx';
import {clone,makeNode,outputPorts,connect,vertical} from './flow-model.js';
import './flow-builder.css';
import './flow-experience.css';
import './flow-policies.css';
import './flow-branches.css';

const storageKey=id=>'calderwick.flow-working-copy.v1.'+id;
function readWorkingCopy(id,catalog){
 try{
  const saved=JSON.parse(sessionStorage.getItem(storageKey(id))||'null');
  if(!saved||saved.flow?.schema_version!==1||!Array.isArray(saved.flow.nodes)||!Array.isArray(saved.flow.edges)||saved.flow.nodes.length>45||typeof saved.savedBody!=='string')return null;
  if(!saved.flow.nodes.every(node=>catalog.kinds[node.type]&&node.config&&(node.type!=='source'||catalog.sources[node.config.connector])))return null;
  return saved;
 }catch{return null}
}

export function FlowBuilder({api,boot,onOpen,onConfigureConnector,intent,onIntentUsed}){
 const [activating,setActivating]=useState(false);
 const [inspectorOpen,setInspectorOpen]=useState(false),[policySettings,setPolicySettings]=useState(false);
 const [quickAdd,setQuickAdd]=useState(false),[view,setView]=useState('policies');
 const [catalog,setCatalog]=useState(null),[flow,setFlow]=useState(null),[selected,setSelected]=useState('hr');
 const [library,setLibrary]=useState('components'),[search,setSearch]=useState(''),[outlineQuery,setOutlineQuery]=useState(''),[issuesOnly,setIssuesOnly]=useState(false);
 const [panel,setPanel]=useState('settings'),[libraryOpen,setLibraryOpen]=useState(false),[focused,setFocused]=useState(false),[replacement,setReplacement]=useState(null);
 const [connecting,setConnecting]=useState(null),[history,setHistory]=useState([]),[future,setFuture]=useState([]),[focusSignal,setFocusSignal]=useState(0);
 const [validationEpoch,setValidationEpoch]=useState(0);
 const [validation,setValidation]=useState(null),[run,setRun]=useState(null),[impact,setImpact]=useState(null);
 const [testing,setTesting]=useState(false),[impactBusy,setImpactBusy]=useState(false),[saving,setSaving]=useState(false);
 const [error,setError]=useState(''),[message,setMessage]=useState(''),[storageError,setStorageError]=useState(false);
 const [meta,setMeta]=useState(null),[savedBody,setSavedBody]=useState('');
 const [callId,setCallId]=useState('CALL-1385626'),[scenarios,setScenarios]=useState({}),[fault,setFault]=useState('');
 const root=useRef(null),inspector=useRef(null),revision=useRef(0),mounted=useRef(true),shortcut=useRef(null),lastEdit=useRef(null),saveLock=useRef(false),handledIntent=useRef(null);
 const validationKey=flowSignature(flow);
 const editable=boot.identity.permissions.includes('policy:simulate'),dirty=!!flow&&JSON.stringify(flow)!==savedBody;

 async function enablePolicy(policy,enabled){
  setActivating(true);setError('');
  try{const state=await api('flows/enable',{id:policy.id,version:policy.version,revision:catalog.ticket_policy.revision,enabled});setCatalog(current=>({...current,ticket_policy:state}));window.dispatchEvent(new CustomEvent('ticket-policy-updated',{detail:state}));setMessage(enabled?policy.name+' enabled for tickets · v'+policy.version:'Policy disabled. Ticket verification is paused.')}
  catch(error){setError(error.message);try{const fresh=await api('flows');setCatalog(fresh)}catch{}}
  finally{setActivating(false)}
 }
 async function loadCatalog(){
  setError('');
  try{
   const data=await api('flows');if(!mounted.current)return;
   const saved=readWorkingCopy(boot.identity.id,data);
   setCatalog(data);setFlow(vertical(saved?.flow||clone(data.templates.spec)));setSavedBody(saved?.savedBody?JSON.stringify(vertical(JSON.parse(saved.savedBody))):JSON.stringify(vertical(data.templates.spec)));setMeta(saved?.meta||null);
   if(saved){setSelected(saved.flow.nodes.some(node=>node.id===saved.selected)?saved.selected:saved.flow.nodes[0]?.id);setLibraryOpen(saved.flow.layout==='vertical-v1'&&saved.libraryOpen===true);if(saved.flow&&JSON.stringify(saved.flow)!==saved.savedBody)setMessage('Working copy restored for '+boot.identity.name+'. Save policy to share these changes.')}
  }catch(e){if(mounted.current)setError(e.message)}
 }
 useEffect(()=>{mounted.current=true;loadCatalog();return()=>{mounted.current=false;revision.current++}},[]);
 useEffect(()=>{
  if(!intent||!catalog||!flow||handledIntent.current===intent.id)return;handledIntent.current=intent.id;
  if(intent.operation){setView('editor');if(!editable)setError('Your role cannot add flow components.');else if(flow.nodes.length>=45)setError('This flow already has 45 components. Remove one before adding another.');else add(({teams_approval:'approval',web_request:'request',email_send:'email',slack_message:'message',teams_message:'message'})[intent.operation]||'source',intent.operation)}
  else if(intent.draftId){const draft=catalog.drafts.find(item=>item.id===intent.draftId);if(draft||intent.draftId==='spec')requestReplacement({...(draft?{draft}:{template:'spec'}),selected:intent.stepId});else setError('This saved flow is no longer available.')}
  onIntentUsed?.();
 },[intent,catalog,!!flow]);
 useEffect(()=>{
  if(!flow)return;
  try{sessionStorage.setItem(storageKey(boot.identity.id),JSON.stringify({flow,savedBody,meta,selected,libraryOpen}));setStorageError(false)}catch{setStorageError(true)}
 },[flow,savedBody,meta,selected,libraryOpen]);
 useEffect(()=>{inspector.current?.scrollTo(0,0)},[panel]);
 useEffect(()=>{if(flow&&!flow.nodes.some(node=>node.id===selected)){setSelected(flow.nodes.find(node=>node.type==='trigger')?.id||flow.nodes[0]?.id);setFocusSignal(value=>value+1)}},[flow,selected]);
 useEffect(()=>{if(!message)return;const timer=setTimeout(()=>setMessage(''),4500);return()=>clearTimeout(timer)},[message]);
 useEffect(()=>{if(panel==='settings')inspector.current?.scrollTo(0,0)},[selected]);
 useEffect(()=>{
  if(!flow||!editable)return;let active=true;
  const timer=setTimeout(()=>api('flows/validate',{document:flow}).then(value=>active&&setValidation(value)).catch(e=>active&&setError(e.message)),300);
  return()=>{active=false;clearTimeout(timer)};
 },[validationKey,validationEpoch]);
 useEffect(()=>{
  if(!focused)return;
  const previousOverflow=document.body.style.overflow,previousFocus=document.activeElement;
  document.body.style.overflow='hidden';
  const surrounding=[...document.querySelector('.app').children].filter(element=>!element.contains(root.current));
  const inert=surrounding.map(element=>[element,element.inert]);surrounding.forEach(element=>element.inert=true);
  root.current?.querySelector('[data-focus-toggle]')?.focus({preventScroll:true});
  return()=>{document.body.style.overflow=previousOverflow;inert.forEach(([element,value])=>element.inert=value);if(previousFocus?.isConnected)previousFocus.focus({preventScroll:true})};
 },[focused]);
 useEffect(()=>{
  const handler=event=>shortcut.current?.(event);window.addEventListener('keydown',handler);return()=>window.removeEventListener('keydown',handler);
 },[]);

 function invalidate(semantic=true){if(semantic){revision.current++;setRun(null);setImpact(null);setValidation(null)}setMessage('')}
 function commit(next,group){
  if(JSON.stringify(next)===JSON.stringify(flow))return;
  const coalesce=group&&lastEdit.current?.group===group&&Date.now()-lastEdit.current.time<800;
  if(!coalesce)setHistory(items=>[...items.slice(-39),clone(flow)]);
  lastEdit.current={group,time:Date.now()};setFuture([]);setFlow(next);invalidate(flowSignature(next)!==flowSignature(flow));
 }
 function travel(direction){
  const from=direction==='undo'?history:future;if(!from.length)return;
  if(direction==='undo'){setFuture([clone(flow),...future]);setHistory(history.slice(0,-1));setFlow(history.at(-1))}
  else{setHistory([...history,clone(flow)]);setFuture(future.slice(1));setFlow(future[0])}
  lastEdit.current=null;invalidate(flowSignature(from[direction==='undo'?from.length-1:0])!==flowSignature(flow));setConnecting(null);
 }
 function focus(id,showSettings=true){
  setSelected(id);setFocusSignal(value=>value+1);
  if(showSettings){setInspectorOpen(true);setPanel('settings');if(innerWidth<=1000)requestAnimationFrame(()=>inspector.current?.scrollIntoView({block:'start',behavior:'auto'}))}
 }
 function choose(id){
  if(connecting&&id!==connecting.source&&flow.nodes.find(node=>node.id===id)?.type!=='trigger'){commit(connect(flow,connecting.source,connecting.port,id));setConnecting(null)}
  else{focus(id)}
 }
 function insert(source,port){setConnecting({source,port});setLibrary('components');setLibraryOpen(true);setSearch('')}
 function add(type,connector){
  const origin=flow.nodes.find(node=>node.id===(connecting?.source||selected))||flow.nodes[0],node=makeNode(type,connector,origin.x,Math.min(14500,origin.y+142));
  if(type==='source')node.label=catalog.sources[connector].operation;
  const placed=connecting?flow.nodes.map(item=>item.y>=node.y-15?{...item,y:Math.min(14500,item.y+142)}:item):flow.nodes;
  while(placed.some(item=>Math.abs(item.x-node.x)<280&&Math.abs(item.y-node.y)<120)&&node.y<14200)node.y+=142;
  let next={...flow,nodes:[...placed,node]};
  if(connecting){const prior=flow.edges.find(edge=>edge.source===connecting.source&&edge.port===connecting.port)?.target;next=connect(next,connecting.source,connecting.port,node.id);if(prior)for(const port of Object.keys(outputPorts(node,catalog)))next=connect(next,node.id,port,prior)}
  commit(next);setConnecting(null);focus(node.id);setMessage('Component added. Configure its settings and next steps.');
 }
 function updateNode(next){
  let edges=flow.edges;if(next.type==='source')edges=edges.filter(edge=>edge.source!==next.id||edge.port in outputPorts(next,catalog));
  const previous=flow.nodes.find(node=>node.id===next.id);
  commit({...flow,nodes:flow.nodes.map(node=>node.id===next.id?next:node),edges},previous?.label!==next.label?'name-'+next.id:null);
 }
 function remove(){
  const node=flow.nodes.find(item=>item.id===selected);
  commit({...flow,nodes:flow.nodes.filter(item=>item.id!==selected),edges:flow.edges.filter(edge=>edge.source!==selected&&edge.target!==selected)});
  setSelected(flow.nodes.find(item=>item.type==='trigger').id);setConnecting(null);setMessage('Removed “'+node.label+'”. Undo restores the component and its connections.');
 }
 function duplicate(){
  const original=flow.nodes.find(node=>node.id===selected),next={...clone(original),id:'node-'+crypto.randomUUID(),label:(original.label+' copy').slice(0,100),x:Math.min(14500,original.x+40),y:Math.min(14500,original.y+142)};
  commit({...flow,nodes:[...flow.nodes,next]});focus(next.id);
 }
 async function save(asCopy=false){
  if(saveLock.current)return false;saveLock.current=true;setSaving(true);setError('');
  const document=clone(flow),submitted=JSON.stringify(flow),own=meta?.owner_id===boot.identity.id;
  if(asCopy)document.name=(document.name+' copy').slice(0,100);
  try{
   const value=await api('flows/save',{document,...(!asCopy&&own?{id:meta.id,version:meta.version}:{})});
   if(!mounted.current)return false;
   if(asCopy&&JSON.stringify(flow)===submitted)setFlow(current=>JSON.stringify(current)===submitted?document:current);
   setMeta(value);setSavedBody(JSON.stringify(document));setCatalog(data=>({...data,drafts:[value,...data.drafts.filter(draft=>draft.id!==value.id)]}));setMessage('Policy saved · v'+value.version+' · '+boot.identity.name);return true;
  }catch(e){if(mounted.current)setError(e.message);return false}
  finally{saveLock.current=false;if(mounted.current)setSaving(false)}
 }
 function applyReplacement(target){
  setView('editor');setValidationEpoch(value=>value+1);
  const draft=target.draft,next=vertical(clone(draft?.document||catalog.templates[target.template]));
  invalidate();setFlow(next);setMeta(draft||null);setSavedBody(JSON.stringify(next));setHistory([]);setFuture([]);lastEdit.current=null;
  setSelected(target.selected||next.nodes[0]?.id);setPanel('settings');setInspectorOpen(!!target.selected);setPolicySettings(false);setConnecting(null);setScenarios({});setFault('');setReplacement(null);setFocusSignal(value=>value+1);
  setMessage(draft?(draft.owner_id===boot.identity.id?'Policy loaded.':'Loaded for review. Save creates your own copy.'):'Template opened. Edit components to create your flow.');
 }
 function requestReplacement(target){if(saving)return;if(dirty&&editable){setError('');setReplacement(target)}else applyReplacement(target)}
 async function test(){
  const stamp=revision.current;setTesting(true);setError('');setInspectorOpen(true);setPanel('test');inspector.current?.scrollTo(0,0);
  try{const value=await api('flows/test',{document:flow,call_id:callId,scenarios,source_errors:fault?[fault]:[]});if(stamp===revision.current){setRun(value);setValidation(value.validation)}}catch(e){if(stamp===revision.current)setError(e.message)}finally{if(mounted.current)setTesting(false)}
 }
 async function compare(){
  const stamp=revision.current;setImpactBusy(true);setError('');
  try{const value=await api('flows/impact',{document:flow});if(stamp===revision.current){setImpact(value);setValidation(value.validation)}}catch(e){if(stamp===revision.current)setError(e.message)}finally{if(mounted.current)setImpactBusy(false)}
 }
 function resetTest(fn,value){revision.current++;fn(value);setRun(null)}
 function showIssues(){setLibraryOpen(true);setLibrary('outline');setIssuesOnly(true);setOutlineQuery('');const first=validation?.issues.find(issue=>issue.level==='error'&&issue.node_id);if(first)focus(first.node_id)}
 shortcut.current=event=>{
  if(focused&&event.key==='Tab'&&!document.querySelector('dialog[open]')){
   const items=[...root.current.querySelectorAll('button:not(:disabled),input:not(:disabled),select:not(:disabled),textarea:not(:disabled),a[href],summary,[tabindex="0"]')].filter(e=>e.getClientRects().length&&getComputedStyle(e).visibility!=='hidden');
   const first=items[0],last=items.at(-1);if(first&&((event.shiftKey&&document.activeElement===first)||(!event.shiftKey&&document.activeElement===last))){event.preventDefault();(event.shiftKey?last:first).focus()}return;
  }
  if(replacement||!flow||quickAdd||view!=='editor')return;
  if((event.ctrlKey||event.metaKey)&&event.key.toLowerCase()==='k'){event.preventDefault();if(editable&&flow.nodes.length<45)setQuickAdd(true);return;}
  if(event.key==='Escape'){if(connecting)setConnecting(null);else if(focused)setFocused(false);return}
  if(!(event.ctrlKey||event.metaKey)||event.altKey||!editable)return;
  if(event.key.toLowerCase()==='s'){event.preventDefault();if(!saving)save();return}
  // Text fields retain native text undo. Canvas and toolbar use document undo.
  if(event.target.closest('input,textarea,select,[contenteditable=true]'))return;
  if(event.key.toLowerCase()==='z'){event.preventDefault();travel(event.shiftKey?'redo':'undo')}
  if(event.key.toLowerCase()==='y'){event.preventDefault();travel('redo')}
 };

 const selectedNode=flow?.nodes.find(node=>node.id===selected),errors=validation?.issues.filter(issue=>issue.level==='error')||[];
 return <main ref={root} className={'tab-page flow-builder-page'+(view==='editor'?' is-editor':'')+(!inspectorOpen?' inspector-collapsed':'')+(focused?' is-focused':'')+(!libraryOpen?' library-collapsed':'')} id="main-content" tabIndex={-1}>
  {view==='editor'&&<><div className="section-heading flow-editor-heading"><div><button className="flow-back-policies" onClick={()=>{setView('policies');setFocused(false)}}>← Policies</button><h1>Policy editor</h1></div><div className="flow-main-actions"><button disabled={!flow||!editable||flow.nodes.length>=45} onClick={()=>setQuickAdd(true)} title="Add a step · Ctrl / ⌘ K"><span aria-hidden="true">+</span>Add step <kbd>⌘ / Ctrl K</kbd></button><button data-focus-toggle aria-pressed={focused} onClick={()=>setFocused(!focused)}><Icon name={focused?'collapse':'expand'} size={15}/>{focused?'Exit full screen':'Full screen'}</button><button disabled={!flow||!editable||saving} onClick={()=>save(true)}>Save a copy</button><button className="primary" disabled={!flow||!editable||saving} onClick={()=>save()} title="Save policy · Ctrl / ⌘ S">{saving?'Saving…':meta&&meta.owner_id!==boot.identity.id?'Save as my policy':'Save policy'}</button><button disabled={!flow||!editable||testing} onClick={test}><Icon name="play" size={13}/>Test flow</button></div></div></>}
  {error&&!replacement&&<p role="alert" className="dashboard-error">{error}</p>}
  {!flow||!catalog?<div className="flow-loading">{error?<button onClick={loadCatalog}>Retry loading flow builder</button>:'Loading policies…'}</div>:view==='policies'?<FlowPolicies {...{catalog,boot,editable,activating}} onEnable={enablePolicy} working={dirty||!!meta} onContinue={()=>setView('editor')} onOpen={draft=>requestReplacement({draft})} onTemplate={template=>requestReplacement({template})}/>:<>
   <div className="flow-document-bar"><div><Icon name="sliders" size={16}/><input aria-label="Flow name" value={flow.name} maxLength={100} disabled={!editable} onChange={event=>commit({...flow,name:event.target.value},'flow-name')}/><span className={'badge '+(dirty?'flow-unsaved':'')}>{dirty?'Working changes':meta?'Policy v'+meta.version:flow.name==='Help desk identity verification'?'SPEC template':'Template'}</span></div><div><button aria-label="Undo flow edit" disabled={!history.length||!editable} onClick={()=>travel('undo')} title="Undo · Ctrl / ⌘ Z"><Icon name="undo" size={14}/>Undo</button><button aria-label="Redo flow edit" disabled={!future.length||!editable} onClick={()=>travel('redo')} title="Redo · Ctrl / ⌘ Shift Z"><Icon name="redo" size={14}/>Redo</button><select aria-label="Flow template" value="" disabled={!editable||saving} onChange={event=>event.target.value&&requestReplacement({template:event.target.value})}><option value="">Start from…</option><option value="spec">SPEC v2 template</option><option value="verification_2026_12_01">December 1 verification</option><option value="blank">Blank flow</option><option value="agent_manager">Agent demo · Manager message</option><option value="agent_escalation">Agent demo · Dana escalation</option></select></div></div>
   <div className="flow-context-bar"><span className="badge">{catalog.ticket_policy?.active?.flow_id===meta?.id?'Enabled for tickets':'Draft policy'}</span><span>Test runs are simulations</span><span className="flow-working-status">{storageError?'Working copy unavailable':dirty?'Changes kept in this tab':'Policies are shared when saved'}</span><button className={!validation?'flow-validation-pending':validation.valid?'flow-valid':'flow-validation-count'} disabled={!editable||!errors.length} onClick={showIssues}>{!editable?'Read-only role':!validation?'Checking connections…':validation.valid?'✓ All branches connected':errors.length+(errors.length===1?' item to fix':' items to fix')}{errors.length>0&&<Icon name="arrow" size={12}/>}</button></div>
   <details className="sequence-policy-settings" open={policySettings} onToggle={event=>setPolicySettings(event.currentTarget.open)}><summary>Policy settings<span>{flow.execution_mode==='automated_post_check'?'Automated checks + analyst review':'Staged checks'}</span></summary><div className="policy-execution-bar"><label>Ticket execution<select aria-label="Ticket execution mode" disabled={!editable} value={flow.execution_mode||'staged'} onChange={event=>commit({...flow,execution_mode:event.target.value})}><option value="staged">Staged checks</option><option value="automated_post_check">Automated checks + post-check review</option></select></label>{meta?<PolicyControl policy={meta} state={catalog.ticket_policy} canActivate={boot.identity.permissions.includes('policy:activate')} busy={activating||saving} dirty={dirty} onEnable={enablePolicy}/>:<small>Save this policy to make it available for activation.</small>}<small>Saving preserves the enabled version. Apply saved changes to update ticket execution.</small></div></details>
   {storageError&&<p role="alert" className="flow-storage-warning">This browser could not retain your working copy. Save policy before leaving this flow.</p>}
   {message&&<div className="flow-status" role="status"><Icon name="check" size={14}/><span>{message}</span><button aria-label="Dismiss flow notification" onClick={()=>setMessage('')}><Icon name="close" size={13}/></button></div>}
   <div className="flow-workspace">
    {libraryOpen&&<FlowLibrary {...{library,setLibrary,search,setSearch,outlineQuery,setOutlineQuery,issuesOnly,setIssuesOnly,flow,catalog,validation,selected,connecting,editable}} onConfigureConnector={onConfigureConnector} onAdd={add} onFocus={focus} onLoad={draft=>requestReplacement({draft})}/>}
    <div className="flow-center"><FlowCanvas key={validationEpoch} {...{flow,catalog,selected,connecting,run,focusSignal,editable,libraryOpen,inspectorOpen}} onToggleInspector={()=>setInspectorOpen(!inspectorOpen)} onToggleLibrary={()=>setLibraryOpen(!libraryOpen)} onSelect={choose} onNavigate={focus} onPort={insert} onQuickAdd={()=>setQuickAdd(true)} onCancel={()=>setConnecting(null)}/>
     {validation?.issues.length>0&&<details className="flow-validation" open={!validation.valid}><summary>{validation.valid?'Design notes':errors.length+' connection or configuration issues'}</summary>{validation.issues.map((issue,index)=><button key={index} className={issue.level} onClick={()=>issue.node_id&&focus(issue.node_id)}><Icon name="warning" size={13}/><span>{flow.nodes.find(node=>node.id===issue.node_id)?.label&&<b>{flow.nodes.find(node=>node.id===issue.node_id).label}: </b>}{issue.message}</span></button>)}</details>}
    </div>
    {inspectorOpen&&<aside className="flow-inspector" ref={inspector} aria-label="Selected component and flow tests"><div className="sequence-inspector-heading"><span>{panel==='test'?'Flow test':'Step settings'}</span><button aria-label="Close step settings" onClick={()=>{setInspectorOpen(false);requestAnimationFrame(()=>root.current?.querySelector('.sequence-card.selected .sequence-select')?.focus({preventScroll:true}))}}><Icon name="close" size={14}/></button></div><ViewSwitcher className="flow-inspector-tabs" label="Flow inspector views" value={panel} onChange={setPanel} items={[{id:'settings',label:'Component settings'},{id:'test',label:'Test run',count:run?.trace.length}]}/>
     {panel==='settings'?<FlowInspector key={selectedNode?.id} node={selectedNode} {...{flow,catalog,editable}} onChange={updateNode} onNavigate={focus} onInsertResponse={(id,response)=>{commit({...flow,nodes:flow.nodes.map(n=>n.id===id?{...n,config:{...n.config,body:'{{agentResponse}}',agent_response_id:response.id,agent_call_id:response.call_id}}:n)});setSelected(id);setMessage('Agent response inserted for '+response.ticket+'. Review the destination and content before delivery.')}} onConnect={(source,port,target)=>commit(connect(flow,source,port,target))} onInsert={insert} onDelete={remove} onDuplicate={duplicate} api={api} boot={boot} options={boot.policy_options} onConfigureConnector={onConfigureConnector}/>:<FlowRun {...{flow,catalog,boot,callId,scenarios,fault,run,testing,impact,impactBusy,editable}} setCallId={value=>resetTest(setCallId,value)} setScenarios={value=>resetTest(setScenarios,value)} setFault={value=>resetTest(setFault,value)} onRun={test} onFocus={id=>focus(id,['request','email','message'].includes(flow.nodes.find(node=>node.id===id)?.type))} onOpen={onOpen} onImpact={compare}/>} </aside>}
   </div>
   <div className="flow-reference">{flow.source_document&&<a className="policy-source-link" href="/api/flows/design-source" target="_blank" rel="noreferrer">December 1 design source ↗</a>}<SpecPanel api={api}/></div>
  </>}
  {quickAdd&&catalog&&<FlowQuickAdd catalog={catalog} context={connecting?'Insert after '+flow.nodes.find(n=>n.id===connecting.source)?.label+' · '+outputPorts(flow.nodes.find(n=>n.id===connecting.source),catalog)[connecting.port]:undefined} onClose={()=>setQuickAdd(false)} onAdd={(type,connector)=>{setQuickAdd(false);add(type,connector)}}/>}
  {replacement&&<ConfirmDialog title="Save changes before opening another policy?" onCancel={()=>!saving&&setReplacement(null)} actions={<><button disabled={saving} onClick={()=>applyReplacement(replacement)}>Discard changes</button><button className="primary" disabled={saving} onClick={async()=>{if(await save())applyReplacement(replacement)}}>{saving?'Saving…':'Save and open'}</button></>}><p>“{flow.name}” has changes that are only in your working copy. Save a policy to keep them before opening {replacement.draft?'“'+replacement.draft.name+'”':'a new policy'}.</p>{error&&<p role="alert">{error}</p>}</ConfirmDialog>}
 </main>;
}
