import React,{useEffect,useRef} from 'react';
import {Icon} from './demo.jsx';
import './ui.css';

// Buttons remain native buttons; arrow keys move between choices within a group.
export function ViewSwitcher({label,value,items,onChange,className=''}){
 const buttons=useRef([]);
 function navigate(event,index){
  let next;
  if(event.key==='ArrowRight')next=(index+1)%items.length;
  else if(event.key==='ArrowLeft')next=(index+items.length-1)%items.length;
  else if(event.key==='Home')next=0;
  else if(event.key==='End')next=items.length-1;
  else return;
  event.preventDefault();buttons.current[next]?.focus();
 }
 return <div className={'ui-view-switcher '+className} role="group" aria-label={label}>{items.map((item,index)=><button type="button" key={item.id} ref={el=>buttons.current[index]=el} aria-pressed={value===item.id} className={value===item.id?'active':''} onClick={()=>onChange(item.id)} onKeyDown={event=>navigate(event,index)}>{item.icon&&<Icon name={item.icon} size={15}/>}<span>{item.label}</span>{item.count!=null&&<span className="ui-count">{item.count}</span>}</button>)}</div>;
}

export function ConfirmDialog({title,children,onCancel,actions}){
 const dialog=useRef(null);
 useEffect(()=>{const element=dialog.current,previous=document.activeElement;element.showModal();return()=>{element.close();if(previous?.isConnected)previous.focus({preventScroll:true})}},[]);
 return <dialog className="ui-dialog" ref={dialog} aria-labelledby="confirm-title" onCancel={event=>{event.preventDefault();onCancel()}}><h2 id="confirm-title">{title}</h2><div className="ui-dialog-body">{children}</div><div className="ui-dialog-actions"><button autoFocus onClick={onCancel}>Keep editing</button>{actions}</div></dialog>;
}
