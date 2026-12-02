import React from 'react';
import {Icon} from './demo.jsx';
export function PolicyControl({policy,state,canActivate,busy,dirty=false,onEnable}){
 const active=state?.active,enabled=active?.flow_id===policy?.id,changed=enabled&&active.version!==policy.version;
 return <div className="policy-enable-control"><button type="button" role="switch" aria-checked={!!enabled} aria-label={'Enabled: '+policy.name} className="policy-switch" disabled={!canActivate||busy||dirty} title={dirty?'Save changes before enabling':!canActivate?'IAM leads and Governance manage enabled policies':enabled?'Disable this policy':'Enable this policy for ticket verification'} onClick={()=>onEnable(policy,!enabled)}><span className="policy-switch-track"><span/></span><span>{enabled?'Enabled':'Disabled'}</span></button>{changed&&<button className="policy-apply" disabled={!canActivate||busy||dirty} onClick={()=>onEnable(policy,true)}>Apply v{policy.version}</button>}{enabled&&<small>Tickets use v{active.version}{changed?' · Saved changes pending':''}</small>}</div>;
}
export function TicketPolicy({state,policy,onOpen}){
 const active=policy||state?.active;
 return <section className={'ticket-policy'+(!active?' policy-disabled':'')} aria-label="Ticket verification policy"><Icon name="shield" size={17}/><div><span>{policy?'Verification policy':'Enabled policy'}</span><strong>{active?.name||'No verification policy enabled'}</strong><small>{active?`v${active.version} · ${active.execution_mode==='automated_post_check'?'Automated checks → post-check analyst review':'Staged verification checks'} · Local simulation`:'An IAM lead or Governance user can enable a saved policy to start verification.'}</small></div><button className="quiet-button" onClick={()=>onOpen(active?.flow_id)}>View policies <Icon name="arrow" size={13}/></button></section>;
}
