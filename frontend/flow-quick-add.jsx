import React,{useState,useRef,useEffect} from 'react';
import {Icon} from './demo.jsx';
import {icons} from './flow-model.js';

export function componentItems(catalog){
 return [...Object.entries(catalog.sources).map(([connector,source])=>({id:connector,type:'source',connector,label:source.label,description:source.operation,group:'Sources'})),...['condition','approval','callback','agent','message','email','request','draft','analyst_review','record','route'].map(type=>({id:type,type,label:catalog.kinds[type].label,description:catalog.kinds[type].description,group:type==='condition'?'Logic':['approval','callback'].includes(type)?'People':type==='agent'?'Agent':'Actions'}))];
}

export function FlowQuickAdd({catalog,context,onAdd,onClose}){
 const [query,setQuery]=useState(''),[active,setActive]=useState(0),dialog=useRef(null),input=useRef(null),list=useRef(null);
 const items=componentItems(catalog).filter(item=>(item.label+' '+item.description+' '+item.group).toLowerCase().includes(query.trim().toLowerCase()));
 useEffect(()=>{const element=dialog.current,previous=document.activeElement;element.showModal();input.current?.focus();return()=>{element.close();if(previous?.isConnected)previous.focus({preventScroll:true})}},[]);
 useEffect(()=>{list.current?.children[active]?.scrollIntoView({block:'nearest'})},[active]);
 function choose(item){if(item)onAdd(item.type,item.connector)}
 return <dialog ref={dialog} className="flow-quick-add" aria-labelledby="flow-add-title" onCancel={event=>{event.preventDefault();onClose()}} onKeyDown={event=>event.stopPropagation()}>
  <header><div><h2 id="flow-add-title">Add a step</h2><p>{context||'Choose a component, then configure it in the inspector.'}</p></div><button aria-label="Close quick add" onClick={onClose}><Icon name="close" size={16}/></button></header>
  <div className="flow-quick-search"><Icon name="search" size={18}/><input ref={input} role="combobox" aria-label="Search steps" aria-controls="flow-add-results" aria-expanded="true" aria-autocomplete="list" aria-activedescendant={items[active]?'quick-'+items[active].id:undefined} placeholder="Search sources, actions, or agent…" value={query} onChange={event=>{setQuery(event.target.value);setActive(0)}} onKeyDown={event=>{if(['ArrowDown','ArrowUp'].includes(event.key)){event.preventDefault();setActive(index=>items.length?(index+(event.key==='ArrowDown'?1:-1)+items.length)%items.length:0)}else if(event.key==='Enter'){event.preventDefault();choose(items[active])}}}/><kbd>Esc</kbd></div>
  <div ref={list} id="flow-add-results" role="listbox" aria-label="Matching steps" className="flow-quick-results">{items.map((item,index)=><div key={item.id} id={'quick-'+item.id} role="option" aria-selected={index===active} className={'type-'+item.type} onPointerMove={()=>setActive(index)} onClick={()=>choose(item)}><span className="flow-type-icon"><Icon name={icons[item.type]} size={17}/></span><div><b>{item.label}</b><small>{item.description}</small></div><span className="flow-quick-group">{item.group}</span></div>)}</div>
  {!items.length&&<p className="flow-quick-empty">No matching steps. Try “email”, “condition”, or “agent”.</p>}
  <footer><span>↑ ↓ to choose · Enter to add</span><span>{items.length} components</span></footer>
 </dialog>;
}
