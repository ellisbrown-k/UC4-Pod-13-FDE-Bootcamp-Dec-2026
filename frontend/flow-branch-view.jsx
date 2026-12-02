import React,{useLayoutEffect,useRef,useState} from 'react';
import {createPortal} from 'react-dom';

export const BRANCH_COLORS={neutral:'var(--text-secondary)',iam:'var(--warning)',soc:'var(--danger)',review:'var(--success)',standard:'var(--muted)',taken:'var(--success)'};
const routeTitles={dana:'IAM review',soc:'Security Operations',grant:'Analyst exception review',out_of_scope:'Standard IT handling'};
const toneTitles={iam:'IAM',soc:'SOC',review:'Review',standard:'IT',neutral:'Step'};

export function BranchConnections({branches,activeKey,selected,walked,width,height,events,onOpen,markerId}){
 return <svg className="flow-connections flow-branch-connections" width={width} height={height} aria-hidden="true"><defs>{Object.entries(BRANCH_COLORS).map(([tone,color])=><marker key={tone} id={markerId+'-'+tone} markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto"><path d="M0,0 L7,3.5 L0,7 z" fill={color}/></marker>)}</defs>{branches.map(group=>{
  const taken=group.ports.includes(walked.get(group.source.id)?.port),active=group.key===activeKey,tone=taken?'taken':group.tone;
  const related=group.source.id===selected||group.target.id===selected;
  const className=`flow-route-wire tone-${tone}${active?' is-active':''}${activeKey&&!active?' is-muted':''}${related?' is-related':''}${taken?' is-taken':''}`;
  return <g key={group.key} data-branch={group.key}><path className={className} d={group.localPath} markerEnd={`url(#${markerId}-${tone})`}/>{group.remotePath&&(active||taken)&&<path data-testid="expanded-branch-path" className={className+' flow-route-remote'} d={group.remotePath} markerEnd={`url(#${markerId}-${tone})`}/>}<path className="flow-route-hit" d={group.localPath} {...events(group,'navigate')} onClick={()=>onOpen(group)}></path></g>;
 })}</svg>;
}

export function BranchLinks({branches,activeKey,walked,events,onOpen,tooltipId}){
 return <>{branches.map(group=>{
  const taken=group.ports.includes(walked.get(group.source.id)?.port),active=group.key===activeKey;
  return <button key={group.key} data-branch-link={group.key} data-destination={group.target.id} className={`flow-branch-link ${group.inline?'is-inline':'is-jump'} tone-${group.tone}${active?' is-active':''}${activeKey&&!active?' is-muted':''}${taken?' is-taken':''}`} style={{left:group.label.x,top:group.label.y,width:group.label.width,height:group.label.height}} aria-label={'Open branch: '+group.source.label+' · '+group.labels.join(' / ')+' → '+group.target.label} aria-describedby={active?tooltipId:undefined} {...events(group,'navigate')} onClick={()=>onOpen(group)}>
   {group.inline?<><span>{group.labels.join(' / ')}</span><span aria-hidden="true">↓</span></>:<><span className="flow-branch-when">{group.labels.join(' / ')}</span><span className="flow-branch-target"><b>{group.target.label}</b><span className="flow-branch-category">{toneTitles[group.tone]}</span><span aria-hidden="true">↗</span></span></>}
  </button>;
 })}</>;
}

export function BranchTooltip({branch,anchor,action,id,viewBounds,zoom,viewport,onKeepOpen,onLeave}){
 const box=useRef(null),[position,setPosition]=useState({left:0,top:0,visibility:'hidden'});
 useLayoutEffect(()=>{
  if(!anchor?.isConnected||!box.current)return;
  const rect=anchor.getBoundingClientRect(),bounds=viewport.current?.getBoundingClientRect(),size=box.current.getBoundingClientRect();
  const visible=!bounds||rect.bottom>bounds.top&&rect.top<bounds.bottom&&rect.right>bounds.left&&rect.left<bounds.right;
  setPosition({left:Math.max(12,Math.min(innerWidth-size.width-12,rect.left)),top:Math.max(12,Math.min(innerHeight-size.height-12,rect.bottom+size.height+10<innerHeight?rect.bottom+10:rect.top-size.height-10)),visibility:visible?'visible':'hidden'});
 },[anchor,branch.key,viewBounds,zoom]);
 const below=branch.target.y>viewBounds.y+viewBounds.height,above=branch.target.y+100<viewBounds.y;
 return createPortal(<div ref={box} id={id} role="tooltip" onMouseEnter={onKeepOpen} onMouseLeave={onLeave} className={'flow-branch-tooltip tone-'+branch.tone} style={position}><span>{branch.source.label}</span><h3>{branch.labels.join(' or ')}</h3><dl><div><dt>Next step</dt><dd>{branch.target.label}</dd></div><div><dt>{branch.destinations.length===1?'Route':'Routes'}</dt><dd>{branch.destinations.length?branch.destinations.map(route=>routeTitles[route]||route).join(' · '):'No terminal route connected'}</dd></div></dl>{branch.path.length>1&&<p className="flow-branch-chain">{branch.path.map(node=>node.label).join(' → ')}</p>}<small>{action==='edit'?'Select this output to change its connection.':'Select to open the connected step.'}{below?' Destination is further down the flow.':above?' Destination is above the current view.':''}</small></div>,document.body);
}
