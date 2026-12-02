"""SPEC v2 §2.1: first matching rule wins; skipped gates never perform actions."""
import copy
import hashlib
import json
import re
import time
import uuid
from datetime import timedelta
from claims import extract_claim, redact

CANONICAL={'grant':'grant_1h','dana':'escalate_dana','soc':'route_crowdstrike','out_of_scope':'not_in_scope'}
SCRIPTS={'grant':'Your identity has been verified. Once the analyst confirms, you may enroll one authenticator within the next hour.','dana':'IAM will arrange a video call with you and your manager to complete verification.','soc':'We cannot complete this request at the service desk. Our security team will review it and follow up through approved channels.','out_of_scope':'This request will continue through the standard IT support process.'}

class Refused(ValueError): pass

def failure_result(data,call_id,analyst):
    from engine import GATES,TITLES,DEFAULT_POLICY,policy_version,NOW
    call=data.call_map.get(call_id,{'call_id':call_id,'ts':NOW,'request_type':'unknown','claimed_name':'Unavailable','short_transcript':'Evidence unavailable.','caller_number':'','claimed_employee_id':''})
    ticket=data.tickets.get(call_id,{'number':'unavailable'})
    rid=str(uuid.uuid4());outcome='escalate_dana: ERROR — Required evidence unavailable; no grant permitted.'
    trace=[]
    for step in ['read_call','escalate_to_dana','log_decision']:
        trace.append({'run_id':rid,'case_id':call_id,'step_index':len(trace)+1,'step':step,'tool':'safe_fallback','args_summary':'Required evidence unavailable.','outcome':'error' if step=='read_call' else 'ok','ts':call['ts']})
    trace.append({'run_id':rid,'case_id':call_id,'step_index':4,'step':'final_decision','decision':outcome,'human_decision':'pending','ts':call['ts']})
    e={'call':call,'ticket':ticket,'claim':{},'claim_extraction':{'mode':'unavailable','error':True},'employee':None,'matches':[],'identity_issue':'Evidence unavailable.','suggested_ids':[],'phones':[],'manager':None,'manager_reply':{},'manager_absent':False,'requested_minutes':None,'requested_authenticators':None,'alerts':[],'changes':[],'pre_events':[],'post_events':[],'devices':[],'post_devices':[]}
    receipt={'run_id':rid,'call_id':call_id,'ticket':ticket['number'],'analyst':redact(analyst),'request_type':call['request_type'],'rule':'ERROR','outcome':outcome,'checks':[],'callback_evidence':[],'manager':None,'evidence_references':{},'human_decision':'pending','policy_version':policy_version(DEFAULT_POLICY),'caller_script':SCRIPTS['dana']}
    return {'call_id':call_id,'name':call['claimed_name'],'decision':'dana','outcome':outcome,'rule':'ERROR','label':'Escalate to Dana Whitfield','reasons':['Required evidence unavailable; no grant permitted.'],'gates':[{'id':g,'title':TITLES[g],'status':'skipped','summary':'Required evidence unavailable.'} for g in GATES],'visited':[],'evidence':e,'trace':trace,'receipt':receipt,'policy_version':receipt['policy_version'],'execution_ms':0,'simulated_minutes':0,'simulated_manager_minutes':0,'caller_script':SCRIPTS['dana'],'intercept':None,'vpn_events':[],'recent_changes':[]}

def evaluate(data,call_id,policy=None,overrides=None,analyst='demo.analyst',claim_result=None):
    from engine import validate_policy, DEFAULT_POLICY, GATES, TITLES, STEPS, SCOPE, dt, policy_version
    start=time.perf_counter();p=validate_policy(policy);e=data.evidence(call_id,overrides)
    overrides=overrides or {};when=dt(e['call']['ts']);run_id=str(uuid.uuid4());elapsed=0;trace=[];actions=[]
    if overrides.get('manager_reply'): e['manager_reply']={**e['manager_reply'],**overrides['manager_reply']}
    if overrides.get('manager_absence'):
        e['manager']=dict(e['manager'] or {},**overrides['manager_absence']);day=when.date().isoformat()
        e['manager_absent']=e['manager'].get('absence_start','')<=day<=e['manager'].get('absence_end','')
    if overrides.get('manager_status'): e['manager']=dict(e['manager'] or {},status=overrides['manager_status'])
    if 'model_output' in overrides: claim,extraction=extract_claim(e['call'],e['ticket'],overrides['model_output'],True)
    elif claim_result is not None: claim,extraction=copy.deepcopy(claim_result)
    else: claim,extraction=extract_claim(e['call'],e['ticket'],force_offline=True)
    e['claim']=redact(claim);e['claim_extraction']=extraction
    e['requested_minutes']=claim['requested_duration_minutes'];e['requested_authenticators']=claim['requested_authenticators']
    if overrides.get('read_error'): extraction['error']=True
    e['pre_events']=[v for v in e['pre_events'] if when-dt(v['published'])<=timedelta(hours=p['vpn_hours'])]
    vpn=[v for v in e['pre_events'] if v.get('securityContext',{}).get('isProxy') is True]
    recent=[v for v in e['changes'] if when-dt(v['changed_at'])<=timedelta(days=p['contact_days'])]
    offcorp=[v for v in recent if v['network']!='corporate' and (p['contact_mode']=='strict' or v['network']!='home_isp')]
    e['okta_summary']={'last_successful_sign_in':next((v['published'] for v in reversed(e['pre_events']) if v['eventType']=='user.session.start' and v.get('outcome',{}).get('result')=='SUCCESS'),None),'factor_events':sum('factor' in v['eventType'] for v in e['pre_events']),'fastpass_registered':any(d['fastpass']=='true' for d in e['devices']),'proxy_events':len(vpn)}
    gate={g:{'id':g,'title':TITLES[g],'status':'skipped','summary':'Not reached after the deciding rule.','source':{'identity':'hr_directory.csv','alerts':'crowdstrike_alerts.json','okta':'okta_system_log.jsonl + okta_devices.csv','contacts':'hr_contact_changes.csv','callbacks':'simulators/callback_outcomes.json','manager':'simulators/teams_manager_approvals.json'}[g]} for g in GATES}
    visited=[];attempts=[];decision=None;rule=None;reason=None;intercept=None;manager_requested=False
    def add(step,summary,outcome='ok',tool='dataset'):
        trace.append({'run_id':run_id,'case_id':call_id,'step_index':len(trace)+1,'step':step,'tool':tool,'args_summary':redact(summary),'ts':(when+timedelta(seconds=elapsed)).isoformat().replace('+00:00','Z'),'outcome':outcome})
    def stop(r,d,why,g=None):
        nonlocal decision,rule,reason,intercept
        decision=d;rule=r;reason=why;intercept=g
        if g: gate[g].update(status='blocked' if d=='soc' else 'review',summary=why)
    add('read_call','Loaded call and untrusted claim; '+extraction['mode'],'error' if extraction['error'] else 'ok')
    if e['call']['request_type'] not in SCOPE: stop('R0','out_of_scope','Request is outside MFA enrollment and reset scope.')
    elif extraction['error']: stop('ERROR','dana','A required check failed; IAM verification is required.')
    # Workflow order is a sandbox-only parameter. Production confirmation always replays DEFAULT_POLICY.
    for g in p['order']:
        if decision: break
        visited.append(g);gate[g].update(status='pass',summary='Check passed.')
        if not p['enabled'][g]:
            gate[g].update(status='disabled',summary='Disabled in policy experiment.');add(STEPS[g],'Sandbox rule disabled','skipped');continue
        if g=='identity':
            if e['identity_issue'] or not e['employee'] or e['employee']['status']!='Active':
                stop('R1','dana',e['identity_issue'] or 'Employee status is not Active; identity requires IAM verification.',g)
            else: gate[g]['summary']='One matching Active HR identity resolved.'
        elif g=='alerts':
            if e['alerts']: stop('R2','soc','An alert is open on the employee account.',g)
            else: gate[g]['summary']='No new or in-progress CrowdStrike alerts.'
        elif g=='okta':
            gate[g].update(status='review' if vpn else 'pass',summary=f'{len(vpn)} proxy event(s) in {p["vpn_hours"]//24} days. R8 is decided after callback and manager checks.')
        elif g=='contacts':
            if offcorp: stop('R3','dana','Recent phone change outside the corporate network. Stop before callback.',g)
            else: gate[g]['summary']=f'No qualifying off-network phone change in {p["contact_days"]} days.'
        elif g=='callbacks':
            for phone in e['phones']:
                attempts.append(phone);elapsed+=60
                add(STEPS[g],phone['field']+': '+phone['answered_by']+('; confirmed' if phone['confirmed'] else '; denied' if phone['denied'] else '; not confirmed'),'error' if phone['denied'] else 'ok','callback_simulator')
                if phone['denied']: stop('R4','soc','The person reached on an HR number denied making the request.',g);break
                if phone['confirmed']: break
            if not decision and not any(v['confirmed'] for v in attempts): stop('R5','dana','No HR number confirmed the request; manager + user video verification is required.',g)
            elif not decision: gate[g]['summary']=f'Employee confirmed on {attempts[-1]["field"].replace("_phone","")}; dialing stopped.'
            continue
        elif g=='manager':
            manager_requested=True;reply=e['manager_reply'];wait=reply.get('response_after_minutes') or 0;elapsed+=min(wait,p['manager_sla'])*60
            if not e['manager'] or e['manager'].get('status')!='Active' or e['manager_absent'] or reply.get('response') in {'no_reply','no_response','unavailable','auto_reply_out_of_office'} or wait>p['manager_sla']:
                stop('R6','dana','The HR manager is unavailable, inactive, absent, or did not approve within the response limit.',g)
            elif reply.get('response')=='deny': stop('R6','soc','The HR manager denied the request.',g)
            elif reply.get('response')!='approve': stop('R6','dana','No valid approval from the HR manager is recorded.',g)
            else: gate[g]['summary']=f'HR manager approved after {wait} minutes.'
        add(STEPS[g],gate[g]['summary'],'needs_approval' if gate[g]['status']=='review' else 'error' if gate[g]['status']=='blocked' else 'ok',gate[g]['source'])
    if not decision and p['enabled']['duration'] and ((claim['requested_duration_minutes'] or 0)>p['max_minutes'] or (claim['requested_authenticators'] or 0)>1): stop('R7','dana','Requested duration or authenticator count exceeds the one-hour, one-authenticator policy.','manager')
    if not decision and p['enabled']['okta'] and vpn and p['vpn_mode']=='escalate': stop('R8','dana','Proxy activity in the pre-call window requires IAM review.','okta')
    for custom in p['custom']:
        if decision: break
        value=(claim['requested_duration_minutes'] or 0) if custom['field']=='requested_minutes' else e['call']['request_type'] if custom['field']=='request_type' else (e['employee'] or {}).get(custom['field'],'')
        matches=value>int(custom['value']) if custom['field']=='requested_minutes' else str(value).casefold()==custom['value'].casefold()
        if custom['enabled'] and matches: stop('EXPERIMENT',custom['action'],'Instructor sandbox condition matched.')
    if not decision: stop('PASS','grant','Active identity, HR callback confirmation, and manager approval verified; awaiting analyst confirmation.')
    action={'grant':'grant_exception_1h','dana':'escalate_to_dana','soc':'route_to_crowdstrike'}.get(decision)
    if action: add(action,rule+': '+reason,'needs_approval' if decision=='grant' else 'ok','proposal_only')
    add('log_decision','Record rule '+rule+' and evidence references.','ok','outbox')
    outcome=CANONICAL[decision]+': '+rule+' — '+reason
    trace.append({'run_id':run_id,'case_id':call_id,'step_index':len(trace)+1,'step':'final_decision','decision':outcome,'human_decision':'pending','ts':(when+timedelta(seconds=elapsed)).isoformat().replace('+00:00','Z')})
    for phone in e['phones']: phone['attempted']=phone in attempts
    refs={'employee_id':(e['employee'] or {}).get('employee_id'),'alert_ids':[a['alert_id'] for a in e['alerts']] if 'alerts' in visited else [],'contact_change_ids':[v['change_id'] for v in recent] if 'contacts' in visited else [],'proxy_event_uuids':[v['uuid'] for v in vpn] if 'okta' in visited else []}
    callback_records=[{'number_type':v['field'],'answered_by':v['answered_by'],'confirmed':v['confirmed'],'denied':v['denied']} for v in attempts]
    manager_record={'manager_employee_id':(e['manager'] or {}).get('employee_id'),'response':e['manager_reply'].get('response'),'after_minutes':e['manager_reply'].get('response_after_minutes'),'absent':e['manager_absent']} if manager_requested else None
    receipt={'mode':'SIMULATION — proposals only','run_id':run_id,'call_id':call_id,'ticket':e['ticket']['number'],'analyst':redact(analyst),'request_type':e['call']['request_type'],'rule':rule,'outcome':outcome,'human_decision':'pending','policy_version':policy_version(p),'checks':[{'gate':g, 'status':gate[g]['status'],'summary':gate[g]['summary']} for g in p['order']],'evidence_references':refs,'callback_evidence':callback_records,'manager':manager_record,'simulated_minutes':elapsed/60,'timing_basis':'1 minute per callback [estimated] + recorded manager wait; not measured SLA','controls':{'minutes':60,'authenticators':1},'caller_script':SCRIPTS[decision],'timestamps':{'call':e['call']['ts'],'simulated_finish':trace[-1]['ts']}}
    return {'call_id':call_id,'name':e['call']['claimed_name'],'decision':decision,'outcome':outcome,'rule':rule,'label':{'grant':'Grant 1-hour exception','soc':'Route to CrowdStrike','dana':'Escalate to Dana Whitfield','out_of_scope':'Standard IT queue'}[decision],'reasons':[reason],'gates':[gate[g] for g in p['order']],'visited':visited,'evidence':e,'vpn_events':vpn,'recent_changes':recent,'intercept':intercept,'trace':trace,'receipt':redact(receipt),'policy_version':policy_version(p),'execution_ms':round((time.perf_counter()-start)*1000,3),'simulated_minutes':elapsed/60,'simulated_manager_minutes':(e['manager_reply'].get('response_after_minutes') or 0) if manager_requested else 0,'caller_script':SCRIPTS[decision],'claim_result':(claim,extraction)}

def pregrant_check(result,analyst_confirmed,confirmation_time):
    from engine import dt
    if not analyst_confirmed: raise Refused('The analyst must explicitly confirm the grant.')
    r=result['receipt'];e=result['evidence']
    if result['decision']!='grant' or result['rule']!='PASS' or e['alerts'] or not any(p['confirmed'] for p in r['callback_evidence']) or not r['manager'] or r['manager']['response']!='approve': raise Refused('Pre-grant verification refused: a required check is not satisfied.')
    starts=dt(confirmation_time)
    return {'run_id':r['run_id'],'call_id':r['call_id'],'employee_id':r['evidence_references']['employee_id'],'analyst':r['analyst'],'request_type':r['request_type'],'minutes':60,'authenticators':1,'starts':starts.isoformat().replace('+00:00','Z'),'expires':(starts+timedelta(minutes=60)).isoformat().replace('+00:00','Z'),'evidence_references':r['evidence_references']}
