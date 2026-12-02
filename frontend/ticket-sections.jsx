import React,{useEffect,useState} from 'react';
import {Icon} from './demo.jsx';
import {scrollToSection} from './presentation.js';

const sections=[['verification-checks','Checks','list'],['ticket-source-context','Source details','file'],['ticket-decision','Decision','shield'],['ticket-drafts','Drafts','message'],['ticket-notes','Notes','note']];
export function TicketSections({callId,canWork}){
 const [active,setActive]=useState('verification-checks');
 useEffect(()=>{
  setActive('verification-checks');let frame;
  function update(){cancelAnimationFrame(frame);frame=requestAnimationFrame(()=>{
   const threshold=(document.querySelector('.app-chrome')?.getBoundingClientRect().height||64)+160;
   const visible=sections.filter(([id])=>id!=='ticket-decision').map(([id])=>document.getElementById(id)).filter(Boolean);
   const current=visible.filter(node=>node.getBoundingClientRect().top<=threshold).at(-1);
   setActive(current?.id||'verification-checks');
  })}
  window.addEventListener('scroll',update,{passive:true});return()=>{window.removeEventListener('scroll',update);cancelAnimationFrame(frame)};
 },[callId]);
 return <div className="workspace-links" aria-label="Ticket sections">{sections.filter(([id])=>canWork||id!=='ticket-drafts').map(([id,label,icon])=><button key={id} className={active===id?'active':''} aria-current={active===id?'location':undefined} onClick={()=>{setActive(id);scrollToSection(id,{open:true,focus:true})}}><Icon name={icon} size={14}/>{label}</button>)}</div>;
}
