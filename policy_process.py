"""Policy-faithful ticket process: the enabled graph is executed as an ordered list of steps.

This module holds the pure parts. `server.py` owns session state and every side effect (outbox writes, SQLite, model
calls, events). Nothing here touches storage or the network, so the same code can plan, derive and check a run that
is being replayed offline (the all-ticket sweep) exactly as it checks a live one.

Contents
  build_plan / tail_chain        ordered steps from the graph path the evaluation visited
  public_step / executed_entry   JSON shapes of a step (future outcomes are never included)
  draft_context                  the only facts a draft may use: steps that already executed
  derive_expected                an independent walk of the graph (not flow_lab.simulate and not the recorded trace)
  conformance                    compares what the process really did and recorded with that derivation
  sweep                          runs every in-scope ticket through the real machinery (runner supplied by server.py)
"""
import threading
import time
from datetime import datetime, timedelta, timezone
import connectors
import verification_policies
from engine import SCOPE, dt

LINEAR={'draft','analyst_review','record'}
GUARDRAIL='@guardrail'
ANALYST='@analyst'
DEST_LABELS={'grant':'Analyst exception review','dana':'IAM review','soc':'Security Operations','out_of_scope':'Standard IT queue'}
STRUCTURAL=('index','node_id','type','label','owner','gate','performed_by','kind','destination','facet')

def now_iso():return datetime.now(timezone.utc).isoformat().replace('+00:00','Z')

# ---------------------------------------------------------------- planning
def _facet(node):
    """A condition's role, from its rule fields (code vocabulary, never author text)."""
    fields={str(rule.get('field')) for rule in node['config'].get('rules',[])}
    if any(field.startswith('ticket.') for field in fields):return 'limits'
    if 'okta.proxy_events' in fields:return 'proxy'
    return 'condition'

def _step(node,mode,gate=None,entry=None):
    kind=node['type'];config=node['config']
    step={'node_id':node['id'],'type':kind,'label':node['label'],'owner':(entry or {}).get('owner'),'gate':gate,
          'kind':config.get('kind') if kind=='draft' else None,'destination':config.get('destination') if kind in {'route','analyst_review'} else None,
          'facet':_facet(node) if kind=='condition' else None,'port':(entry or {}).get('port',''),'port_label':(entry or {}).get('port_label') or (entry or {}).get('port',''),
          'summary':(entry or {}).get('summary',''),'outputs':dict((entry or {}).get('outputs') or {}),
          'performed_by':'analyst' if kind=='analyst_review' or (gate and mode=='staged') else 'system'}
    if not step['owner']:step['owner']={'draft':'Assistant','analyst_review':'Help desk analyst','record':'System','route':'Analyst'}.get(kind,'System')
    return step

def tail_chain(document,destination,need_review=True):
    """The draft / analyst-review / record nodes that lead into a route to `destination`, in order, route last.

    Used for the fail-closed path (an unreadable claim or a canonical guardrail override), which the graph does not
    define itself: the policy's own IAM or SOC review tail is reused so the hand-off still follows the author's order."""
    nodes={n['id']:n for n in document['nodes']}
    parents={}
    for edge in document['edges']:parents.setdefault(edge['target'],[]).append(edge['source'])
    def back(node_id,chain):
        found=[]
        for parent in sorted(set(parents.get(node_id,[]))):
            if nodes[parent]['type'] in LINEAR and parent not in chain:found+=back(parent,[parent]+chain)
        return found or [chain]
    options=[]
    for node in document['nodes']:
        if node['type']=='route' and node['config'].get('destination')==destination:options+=back(node['id'],[node['id']])
    if not options:return []
    def rank(chain):
        reviewed=any(nodes[i]['type']=='analyst_review' for i in chain)
        return (reviewed if need_review else not reviewed,len(chain),tuple(chain))
    return max(options,key=rank)

def _guardrail_step(reason):
    return {'node_id':GUARDRAIL,'type':'guardrail','label':'Fail closed to review','owner':'System','gate':None,'kind':None,'destination':None,'facet':None,
            'port':'error','port_label':'Failed closed','summary':reason,'outputs':{},'performed_by':'system'}

def build_plan(document,compiled,result):
    """Ordered steps for one evaluated ticket. The path is the graph walk the evaluation visited (`flow_run['trace']`).

    Two situations replace it with a fail-closed path: no check could run because the claim or evidence was unreadable,
    or the canonical SPEC ceiling overrode a graph that reached a grant. Both end in the policy's own review tail."""
    nodes={n['id']:n for n in document['nodes']};mode=compiled['mode'];by_gate={node_id:gate for gate,node_id in compiled['gate_ids'].items()}
    run=result['flow_run'];trace=list(run.get('trace') or [])
    fail_closed=result['rule']=='ERROR' and not result['visited'];guardrail=bool(run.get('guardrail_stop')) and not fail_closed
    if fail_closed:entries=trace[:1]
    elif guardrail:
        last=max((i for i,entry in enumerate(trace) if by_gate.get(entry['node_id']) in result['visited']),default=0);entries=trace[:last+1]
    else:entries=trace
    steps=[_step(nodes[entry['node_id']],mode,by_gate.get(entry['node_id']),entry) for entry in entries]
    if fail_closed or guardrail:
        reason='A required check could not run safely; the request fails closed to review.' if fail_closed else 'The canonical SPEC guardrail overrode this policy path.'
        if fail_closed and steps:steps[0].update(port='error',port_label='Read error',summary='The claim or evidence could not be read safely; no check ran.')
        steps.append(_guardrail_step(reason))
        for node_id in tail_chain(document,result['decision'],True):steps.append(_step(nodes[node_id],mode))
    for index,step in enumerate(steps):step['index']=index
    return steps

# ---------------------------------------------------------------- step JSON
FACT_KEYS={'security.open_alerts':'open_alerts','contacts.flagged':'qualifying_changes','okta.proxy_events':'proxy_events'}

def executed_entry(step,*,at,seq,actor,port=None,summary=None,detail=None):
    """What the machinery recorded when a step ran. Facts come from the step's own recorded outputs (allow-listed)."""
    facts={FACT_KEYS[key]:value for key,value in (step.get('outputs') or {}).items() if key in FACT_KEYS}
    return {'index':step['index'],'node_id':step['node_id'],'type':step['type'],'gate':step['gate'],'facet':step.get('facet'),'kind':step.get('kind'),'destination':step.get('destination'),
            'label':step['label'],'port':step['port'] if port is None else port,'port_label':step['port_label'] if port is None else port,'summary':step['summary'] if summary is None else summary,
            'at':at,'seq':seq,'actor':actor,'detail':{**facts,**(detail or {})}}

def public_step(step,status,entry=None,progress=None):
    """JSON for one step. A step that has not run carries structure only: no port, summary or draft that would reveal a later outcome."""
    out={key:step.get(key) for key in STRUCTURAL};out['status']=status
    if entry:out.update(port=entry['port'],port_label=entry['port_label'],summary=entry['summary'],completed_at=entry['at'],detail=dict(entry.get('detail') or {}))
    elif progress:out['detail']=dict(progress)
    return out

# ---------------------------------------------------------------- draft context
PHRASES={
 ('identity','matched'):'the HR identity matched an active employee',('identity','unresolved'):'the HR identity could not be resolved to one active employee',
 ('alerts','clear'):'no open security alerts were found',('alerts','alert'):'an open security alert was found',
 ('okta','ready'):'Okta sign-in context was collected',
 ('contacts','clear'):'no qualifying HR contact changes were found',('contacts','changed'):'a recent off-corporate HR contact change was found',
 ('callbacks','confirmed'):'the HR callback was confirmed',('callbacks','denied'):'the person reached on an HR number denied making the request',('callbacks','unreachable'):'no HR number confirmed the request',
 ('manager','approved'):'the HR manager approved the request',('manager','denied'):'the HR manager denied the request',('manager','timeout'):'the HR manager did not respond within the limit',('manager','unavailable'):'the HR manager was unavailable',
 ('limits','true'):'the requested duration and authenticators are within the policy limits',('limits','false'):'the request exceeds the policy limits',
 ('proxy','false'):'no proxy activity was found',('proxy','true'):'proxy activity was found'}
CHECK_NAMES={'identity':'HR identity','alerts':'security alert','okta':'Okta','contacts':'contact-change','callbacks':'HR callback','manager':'manager approval'}

def _phrase(entry):
    key=(entry['gate'] or entry.get('facet'),entry['port'])
    if key in PHRASES:
        text=PHRASES[key]
        if key==('okta','ready') and entry['detail'].get('proxy_events'):text+=f"; {entry['detail']['proxy_events']} proxy sign-in(s) were flagged"
        return text
    if entry['gate'] and entry['port'] in {'error','unavailable'}:return f"the {CHECK_NAMES[entry['gate']]} source was unavailable"
    if entry['type']=='guardrail':return 'a required safeguard failed closed'
    return None

def draft_context(kind,executed,*,ticket,request_type,cutoff=None):
    """The context one draft may use. It is built ONLY from steps that already executed (index below `cutoff` when given),
    so a draft never states a later outcome, and it never contains raw HR, security or callback records, numbers or text.

    Per kind (the step that precedes it in the graph decides what is known):
      teams        facts through the HR callback; the manager outcome is not yet known and is never included
      close_notes  every completed check, before analyst approval; analyst_review reads 'pending' unless a review step already ran
      iam / soc    every completed check including the one that stopped the run
    Fields: kind, ticket, request_type, callback_confirmed, workflow_status (sentence from the phrases above),
    analyst_review ('pending' | 'confirmed'), steps_completed [{check, result}], exception_minutes (60), authenticators (1)."""
    prior=[entry for entry in executed if cutoff is None or entry['index']<cutoff]
    checks=[{'check':entry['gate'] or entry.get('facet') or entry['type'],'result':entry['port']} for entry in prior if entry['type'] in {'source','callback','approval','condition','guardrail'}]
    phrases=[text for text in (_phrase(entry) for entry in prior) if text]
    confirmed=any(entry['gate']=='callbacks' and entry['port']=='confirmed' for entry in prior)
    reviewed=any(entry['type']=='analyst_review' for entry in prior)
    return {'kind':kind,'ticket':ticket,'request_type':request_type,'callback_confirmed':confirmed,'workflow_status':'Checks completed so far: '+'; '.join(phrases) if phrases else 'No verification check has completed yet',
            'analyst_review':'confirmed' if reviewed else 'pending','steps_completed':checks,'exception_minutes':60,'authenticators':1}

# ---------------------------------------------------------------- independent derivation
def _compare(rule,ctx):
    a=ctx[rule['field']];b=rule['value']
    if isinstance(a,str) and isinstance(b,str):a=a.casefold();b=b.casefold()
    return {'eq':lambda:a==b,'neq':lambda:a!=b,'gt':lambda:a>b,'gte':lambda:a>=b,'lt':lambda:a<b,'lte':lambda:a<=b,'contains':lambda:b in a}[rule['operator']]()

def _fail_closed(document,compiled,prefix,destination,reason,walk=None):
    """Expectation for a path the graph does not define: the nodes it really reached (`prefix`), the guardrail, then the policy's own review tail."""
    nodes={n['id']:n for n in document['nodes']};by_gate={node_id:gate for gate,node_id in compiled['gate_ids'].items()};tail=tail_chain(document,destination,True);through=list(prefix)+tail
    callback=any(nodes[i]['type']=='callback' for i in prefix)
    return {'path':list(prefix)+[GUARDRAIL]+tail,'gates':[by_gate[i] for i in prefix if i in by_gate],'dial':list(walk['dial']) if walk and callback else [],'callback_on_path':callback,'manager_request':any(nodes[i]['type']=='approval' for i in prefix),
            'drafts':[(i,nodes[i]['config']['kind']) for i in through if nodes[i]['type']=='draft'],'review_nodes':[i for i in through if nodes[i]['type']=='analyst_review'],
            'records':[i for i in through if nodes[i]['type']=='record'],'destination':destination,'fail_closed':reason}

def derive_expected(document,compiled,result):
    """Walk the enabled graph from the trigger using only the ticket's evidence. This is deliberately NOT
    `flow_lab.simulate` and NOT the recorded `flow_run` trace: it re-derives, from the HR/alert/Okta/contact/callback/manager
    evidence and the graph structure, which nodes the graph requires for this ticket, which HR numbers it requires to be
    dialed, whether a manager request, drafts, analyst review, records and a hand-off are required, and where it ends."""
    e=result['evidence'];nodes={n['id']:n for n in document['nodes']};links={(x['source'],x['port']):x['target'] for x in document['edges']}
    by_gate={node_id:gate for gate,node_id in compiled['gate_ids'].items()};trigger=next(n['id'] for n in document['nodes'] if n['type']=='trigger')
    if (e.get('claim_extraction') or {}).get('error'):
        return _fail_closed(document,compiled,[trigger],'dana','The claim or evidence could not be read safely; no check may run.')
    when=dt(e['call']['ts']);connections=result.get('connection_state');employee=e.get('employee') or {}
    identity=bool(employee and employee.get('status')=='Active' and not e.get('identity_issue'))
    ctx={'ticket.request_type':e['call']['request_type'],'ticket.requested_minutes':e.get('requested_minutes') or 0,'ticket.authenticators':e.get('requested_authenticators') or 0}
    path=[];gates=[];dial=[];drafts=[];review_nodes=[];records=[];satisfied=set();observed=set();manager_request=False;callback_on_path=False;destination=None
    current=trigger
    for _ in range(80):
        node=nodes[current];kind=node['type'];c=node['config'];path.append(current);port='';gate=by_gate.get(current)
        if gate:gates.append(gate)
        operation=connectors.operation_for_node(node)
        unavailable=connectors.availability(connections.get(connectors.OPERATION_CONNECTOR.get(operation)),operation) if operation and connections is not None else None
        if kind=='trigger':port='next' if ctx['ticket.request_type'] in SCOPE else 'outside'
        elif kind=='source':
            operation=c['connector']
            if unavailable or (operation!='peoplesoft_identity' and not ctx.get('hr.verified')):port='error'
            elif operation=='peoplesoft_identity':
                port='matched' if identity else 'unresolved';ctx.update({'hr.verified':identity,'hr.department':employee.get('department'),'hr.office':employee.get('office'),'hr.manager_id':employee.get('manager_employee_id')});observed.add('identity')
                if identity:satisfied.add('identity')
            elif operation=='crowdstrike_alerts':
                count=len(e.get('alerts') or []);port='alert' if count else 'clear';ctx['security.open_alerts']=count;observed.add('alerts')
                if not count:satisfied.add('alerts')
            elif operation=='peoplesoft_contacts':
                network=c.get('network','off_corporate');hits=[v for v in e.get('changes',[]) if timedelta(0)<=when-dt(v['changed_at'])<=timedelta(days=c.get('days',30)) and v['network']!='corporate' and (network!='external' or v['network']!='home_isp')]
                port='changed' if hits else 'clear';ctx['contacts.flagged']=len(hits);observed.add('contacts')
                if not hits:satisfied.add('contacts')
            else:
                events=[v for v in e.get('pre_events',[]) if timedelta(0)<=when-dt(v['published'])<=timedelta(hours=c.get('hours',168))]
                ctx['okta.proxy_events']=sum(v.get('securityContext',{}).get('isProxy') is True for v in events);port='ready';observed.add('okta')
        elif kind=='condition':
            if any(ctx.get(rule['field']) is None for rule in c['rules']):port='error'
            else:
                values=[_compare(rule,ctx) for rule in c['rules']];port='true' if (all(values) if c['match']=='all' else any(values)) else 'false'
        elif kind=='callback':
            callback_on_path=True
            if not ({'identity','alerts','contacts'}<=satisfied and 'okta' in observed and ctx.get('hr.verified')):port='error'
            else:
                port='unreachable'
                for phone in e.get('phones',[]):
                    dial.append(phone['field'])
                    if phone.get('denied'):port='denied';break
                    if phone.get('confirmed'):port='confirmed';break
                ctx['callback.confirmed']=port=='confirmed'
                if port=='confirmed':satisfied.add('callbacks')
        elif kind=='approval':
            manager_request=manager_request or (not unavailable and bool(ctx.get('callback.confirmed')));reply=e.get('manager_reply') or {};wait=reply.get('response_after_minutes');manager=e.get('manager');response=reply.get('response')
            if c.get('approver_type')!='hr_manager' or not ctx.get('callback.confirmed') or unavailable:port='unavailable'
            elif not (ctx.get('hr.verified') and manager and manager.get('status')=='Active' and not e.get('manager_absent')) or response in {'unavailable','auto_reply_out_of_office'}:port='unavailable'
            elif wait is None or wait>c['timeout'] or response in {'no_reply','no_response'}:port='timeout'
            elif response=='approve':port='approved'
            elif response=='deny':port='denied'
            else:port='unavailable'
            ctx['approval.approved']=port=='approved'
            if port=='approved':satisfied.add('manager')
        elif kind=='draft':port='ready';drafts.append((current,c['kind']))
        elif kind=='analyst_review':port='next';review_nodes.append(current)
        elif kind=='record':port='next';records.append(current)
        elif kind=='route':destination=c['destination'];break
        current=links.get((current,port))
        if not current:destination='error';break
    walk={'path':path,'gates':gates,'dial':dial,'callback_on_path':callback_on_path,'manager_request':manager_request,'drafts':drafts,'review_nodes':review_nodes,'records':records,'destination':destination,'fail_closed':None}
    # The canonical SPEC ceiling: when the evaluation marked an override (the graph would have granted what the SPEC refuses), the process
    # follows the checks the canonical result ran, then fails closed through the policy's review tail. It is reported, not hidden.
    if (result.get('flow_run') or {}).get('guardrail_stop'):
        last=max((i for i,node_id in enumerate(path) if by_gate.get(node_id) in result['visited']),default=0)
        return _fail_closed(document,compiled,path[:last+1],result['decision'],'The canonical SPEC guardrail overrode the policy path.',walk)
    return walk

# ---------------------------------------------------------------- conformance
def _check(checks,id,label,ok,detail,status=None):
    checks.append({'id':id,'label':label,'status':status or ('pass' if ok else 'fail'),'detail':detail})

def _prefix(expected,got,finished):
    return got==expected if finished else expected[:len(got)]==got

def _first_difference(expected,got):
    for index,(a,b) in enumerate(zip(expected,got)):
        if a!=b:return f'step {index+1}: the graph requires {a}, the process ran {b}'
    return f'the graph requires {len(expected)} steps, the process ran {len(got)}'

CHECK_TYPES={'source','callback','approval','condition','guardrail'}
SETTLED_RULES={'R0','R2','R5','R7'}      # decided by code: no analyst review is needed before their hand-off (the K5 rules are the others)

def _sample(pairs,limit=3):
    return ', '.join(f'{stream}:{str(key)[:8]}' for stream,key in sorted(pairs, key=str)[:limit])+(' ...' if len(pairs)>limit else '')

def conformance(document,result,process):
    """Compare what the process actually did and recorded with what the enabled graph requires for this ticket.

    `process` is assembled by the session machinery from recorded artifacts, and wherever a file or a counter can be read back it is
    the real thing rather than the machinery's account of itself:
      executed         [{index,node_id,type,gate,port,at,seq,detail}]  steps in the order they ran
      dialed           HR number types dialed, in order (what the machinery reports; cross-checked with the outbox rows)
      ledger           [{seq,stream,run_id,key,number_type}] the outbox writes. For a session that persists these are READ BACK from
                       the outbox files (audit.observed), in write order; an isolated session writes nothing, so its own record is used
      claimed/observed [(stream,key)] what the machinery says it wrote / what the files hold for the run (the `evidence` check diffs them)
      persists         False for golden and sweep sessions (they must leave the outbox untouched)
      drafts           {key:{node_id,kind,explicit,step_index,basis,facts,requests,model_calls}}: `facts` is the check list the draft
                       generator was really given, `requests` the model requests really sent for it
      decision, human_decision, review_required, mode, finished, analyst_override, approved_seq
      publication / receipt_policy   {id,flow_id,version} of the enabled publication and of the policy stamped on the receipt
    Returns {status: conforms|deviates, complete, checks:[{id,label,status,detail}], expected_path, executed_path, deviations, policy}."""
    compiled=verification_policies.compile_policy(document);expected=derive_expected(document,compiled,result);checks=[]
    executed=process['executed'];ids=[entry['node_id'] for entry in executed];finished=process['finished'];override=process['analyst_override']
    decision=result['decision'];human=process['human_decision'];ledger=process['ledger']
    review_entries=[entry for entry in executed if entry['type']=='analyst_review'];review_entry=review_entries[0] if review_entries else None
    # 1 path ----------------------------------------------------------------
    if override:
        got=[i for i in ids if i!=ANALYST];ok=expected['path'][:len(got)]==got;detail='The analyst chose to escalate; the steps that ran before that match the graph.' if ok else _first_difference(expected['path'],got)
    else:
        ok=_prefix(expected['path'],ids,finished);detail=('The executed steps follow the graph path ('+str(len(ids))+' of '+str(len(expected['path']))+').') if ok else _first_difference(expected['path'],ids)
    _check(checks,'path','Policy steps executed in the graph order',ok,detail)
    # 2 gates ---------------------------------------------------------------
    got_gates=[entry['gate'] for entry in executed if entry['gate']];ok=_prefix(expected['gates'],got_gates,finished and not override)
    _check(checks,'gates','Gate checks executed in the required order',ok,('Gates run: '+', '.join(got_gates or ['none'])) if ok else f"The graph requires {expected['gates']}, the process ran {got_gates}")
    # 3 callbacks -----------------------------------------------------------
    dialed=process['dialed'];ledger_dials=list(dict.fromkeys(row.get('number_type') for row in ledger if row['stream']=='callbacks'))
    callback_done=any(entry['gate']=='callbacks' for entry in executed)
    if not expected['callback_on_path']:ok=not dialed and not callback_done and not ledger_dials;detail='No callback is required on this path and none was placed.' if ok else f'The graph does not reach the callback step but {len(dialed)} HR number(s) were dialed and {len(ledger_dials)} recorded.'
    else:
        ok=(dialed==expected['dial'] if callback_done else expected['dial'][:len(dialed)]==dialed) and ledger_dials==dialed
        detail=('HR numbers dialed in record order: '+', '.join(dialed or ['none'])) if ok else f"Expected HR numbers {expected['dial']}, dialed {dialed}, recorded {ledger_dials}"
    _check(checks,'callbacks','HR callbacks dialed only as the graph requires',ok,detail)
    # 4 manager request -----------------------------------------------------
    manager_node=next((entry for entry in executed if entry['gate']=='manager'),None);requested=any(row['stream']=='manager_requests' for row in ledger)
    claimed_request=bool(manager_node) and bool(manager_node['detail'].get('requested',True))     # a request is made only when the channel is available
    ok=requested==claimed_request and (not finished or override or claimed_request==expected['manager_request'])
    _check(checks,'manager_request','Manager request only when the manager step is reached',ok,('Manager request recorded: '+('yes' if requested else 'no')) if ok else f"manager step reached={bool(manager_node)}, request made={claimed_request}, request recorded={requested}, graph requires={expected['manager_request']}")
    # 5 drafts --------------------------------------------------------------
    drafts=process['drafts'];automatic={d['node_id']:d for d in drafts.values() if not d['explicit']};wanted=dict(expected['drafts'])
    draft_steps={entry['node_id'] for entry in executed if entry['type']=='draft'};by_index={entry['index']:entry for entry in executed}
    def allowed(d):
        """The checks a draft may know: those of the executed steps it was built from (and only those)."""
        return [{'check':entry['gate'] or entry.get('facet') or entry['type'],'result':entry['port']} for index in sorted(d['basis']) for entry in [by_index.get(index)] if entry and entry['type'] in CHECK_TYPES]
    basis_ok=all(max(d['basis'],default=-1)<d['step_index'] for d in automatic.values() if d['step_index'] is not None)
    facts_ok=all(d['facts']==allowed(d) for d in drafts.values())            # what the generator was really given, not what the machinery says it used
    kinds_ok=all(wanted.get(node_id)==d['kind'] for node_id,d in automatic.items());single=all(d['requests']<=1 for d in drafts.values())   # requests counted where they left the process
    progress=len([i for i in ids if i!=ANALYST]);due={node_id for node_id,_ in expected['drafts'] if node_id in expected['path'] and expected['path'].index(node_id)<progress}   # drafts the graph places before the point reached
    complete_set=set(automatic)==set(wanted) if finished and not override else (set(automatic)<=set(wanted) and due<=set(automatic))
    ok=complete_set and kinds_ok and basis_ok and facts_ok and single and set(automatic)==draft_steps
    _check(checks,'drafts','Automatic drafts match the visited draft steps and use prior facts only',ok,('Drafts: '+(', '.join(sorted(automatic)) or 'none')) if ok else f"drafts={sorted(automatic)} draft steps={sorted(draft_steps)} graph requires={sorted(wanted)} (due by now: {sorted(due)}) kinds_ok={kinds_ok} prior_steps_only={basis_ok} facts_given_match={facts_ok} one_request_each={single}")
    # 6 analyst review ------------------------------------------------------
    required=bool(expected['review_nodes']);flag=bool(result.get('review_required'));reviewed={entry['node_id'] for entry in review_entries};all_reviewed=required and set(expected['review_nodes'])<=reviewed
    if override:ok=human=='approved';detail='The analyst escalated; the decision is analyst-approved.' if ok else f'human_decision is {human}'
    elif required:
        ok=flag and human==('approved' if all_reviewed else 'pending') and (all_reviewed or not finished)     # the decision is approved by the LAST review, not the first
        detail=f"Review node(s) on the path; reviews executed={len(review_entries)} of {len(expected['review_nodes'])}, human_decision={human}" if ok else f"Review is required by the graph (review_required={flag}) but reviews executed={len(review_entries)} of {len(expected['review_nodes'])}, human_decision={human}"
    else:
        ok=not review_entries and ((not flag and human=='not_required') if process['mode']=='automated_post_check' else human in {'pending','approved'})
        detail='No review node on this path; settled disposition.' if ok else f"No review node is on the path but reviews executed={len(review_entries)}, human_decision={human}, review_required={flag}"
    _check(checks,'analyst_review','Analyst review required exactly when the graph has a review step',ok,detail)
    # 7 hand-off mirrors ----------------------------------------------------
    mirrors=[row for row in ledger if row['stream'] in {'escalations','soc_routes'}];final_destination='dana' if override else expected['destination']
    stream={'dana':'escalations','soc':'soc_routes'}.get(final_destination)
    record_seqs=[entry['seq'] for entry in executed if entry['type']=='record']
    staged_k5=process['mode']=='staged' and decision in {'dana','soc'} and result['rule'] not in SETTLED_RULES      # a staged policy has no review node: the analyst's acknowledgement is the approval
    approval_seq=max(entry['seq'] for entry in review_entries) if all_reviewed else (process.get('approved_seq') if human=='approved' and not required else None)
    early=[row for row in mirrors if (required or staged_k5) and not override and (approval_seq is None or row['seq']<approval_seq)]
    before_record=[row for row in mirrors if record_seqs and row['seq']<max(record_seqs)]
    right=all(row['stream']==stream for row in mirrors) and len(mirrors)<=1
    ok=not early and not before_record and right and (not finished or len(mirrors)==(1 if stream else 0))
    _check(checks,'handoff','Hand-off mirrors only after approval and the record step',ok,('Hand-off mirrors written: '+str(len(mirrors))) if ok else f"mirrors={[row['stream'] for row in mirrors]} before approval={len(early)} before the record step={len(before_record)} expected stream={stream}")
    # 8 record --------------------------------------------------------------
    records=[entry for entry in executed if entry['type']=='record'];publication=process['publication'];stamp=process['receipt_policy'] or {}
    stamped=all(entry['detail'].get('publication_id')==publication['id'] and entry['detail'].get('policy_version')==publication['version'] for entry in records)
    present=[entry['node_id'] for entry in records]==expected['records'] if finished and not override else set(entry['node_id'] for entry in records)<=set(expected['records'])
    ok=present and stamped and stamp.get('id')==publication['id'] and stamp.get('version')==publication['version']
    _check(checks,'record','Record step present and stamped with the enabled publication',ok,('Record steps: '+(', '.join(entry['node_id'] for entry in records) or 'none')+'; publication '+str(publication['id'])[:8]) if ok else f"records={[e['node_id'] for e in records]} graph requires={expected['records']} stamped={stamped} receipt publication={stamp.get('id')} enabled={publication['id']}")
    # 9 destination ---------------------------------------------------------
    routes=[entry for entry in executed if entry['type']=='route']
    if override:ok=decision=='dana';detail='Analyst escalation ends at IAM review.' if ok else f'decision is {decision}'
    else:
        ok=decision==expected['destination'] and all(entry['destination']==decision for entry in routes) and (not finished or len(routes)==1)
        detail=f"Final destination {decision} equals the graph's route." if ok else f"The graph routes to {expected['destination']}, the decision is {decision}, routes run={[e['destination'] for e in routes]}"
    _check(checks,'destination','Final destination equals the graph route',ok,detail)
    # 10 evidence: the process record against the files ---------------------
    claimed=set(map(tuple,process['claimed']));seen=set(map(tuple,process['observed']))
    if process['persists']:
        unclaimed=seen-claimed;missing=claimed-seen;ok=not unclaimed and not missing
        detail=f'The {len(seen)} outbox row(s) for this run are exactly the writes the process recorded.' if ok else ('Outbox rows the process did not write: '+_sample(unclaimed)+'. ' if unclaimed else '')+('Writes the process reports but the outbox does not hold: '+_sample(missing)+'.' if missing else '')
    else:
        ok=not seen;detail='This isolated session wrote nothing to the outbox.' if ok else f'This isolated session must not write the outbox but {len(seen)} row(s) exist for its run: '+_sample(seen)
    _check(checks,'evidence','Process record matches the real outbox files',ok,detail)
    # 11 guardrails ---------------------------------------------------------
    notes=[]
    if expected['fail_closed']:notes.append(expected['fail_closed'])
    if override:notes.append('Analyst escalation replaced the remaining policy steps.')
    _check(checks,'guardrails','Canonical guardrail overrides',True,' '.join(notes) if notes else 'No canonical guardrail override was needed.','info' if notes else 'pass')
    failed=[c for c in checks if c['status']=='fail']
    return {'status':'deviates' if failed else 'conforms','complete':bool(finished),'checks':checks,'expected_path':list(expected['path']),'executed_path':ids,
            'deviations':[{'id':c['id'],'label':c['label'],'detail':c['detail']} for c in failed],'policy':{'flow_id':publication.get('flow_id'),'name':publication.get('name'),'version':publication['version'],'publication_id':publication['id']}}

# ---------------------------------------------------------------- sweep
_CACHE={};_LOCK=threading.RLock()

def sweep(run_case,call_ids,snapshot,*,signature='',force=False):
    """Run every ticket in `call_ids` through `run_case(call_id)` (the real stepping machinery, offline and non-persisting;
    supplied by server.py) and aggregate conformance. Cached per publication id and `signature` (connector versions);
    `force=True` recomputes. `run_case` returns {conformance, rule, decision, ticket, steps}."""
    if not snapshot.get('active'):return {'status':'unavailable','reason':'No verification policy is enabled.','policy':None,'total':0,'conforms':0,'deviates':0,'errors':0,'by_rule':{},'by_decision':{},'unsafe_grants':[],'checks':{},'deviations':[],'error_cases':[],'cached':False}
    publication=snapshot['active']['id']
    with _LOCK:
        hit=_CACHE.get(publication)
        if hit and hit['signature']==signature and not force:return dict(hit['value'],cached=True)
        started=time.perf_counter();rows=[];errors=[];totals={}
        for call_id in call_ids:
            try:outcome=run_case(call_id)
            except Exception as error:
                errors.append({'call_id':call_id,'error':f'{type(error).__name__}: {error}'[:300]});continue
            report=outcome['conformance'];rows.append({'call_id':call_id,'ticket':outcome.get('ticket'),'rule':outcome.get('rule'),'decision':outcome.get('decision'),'steps':outcome.get('steps'),'unsafe':bool(outcome.get('unsafe')),'status':report['status'],'failed':report['deviations']})
            for check in report['checks']:
                bucket=totals.setdefault(check['id'],{'label':check['label'],'pass':0,'fail':0,'info':0});bucket[check['status']]=bucket.get(check['status'],0)+1
        active=snapshot['active'];by_rule={};by_decision={}
        for row in rows:
            bucket=by_rule.setdefault(row['rule'],{'total':0,'conforms':0});bucket['total']+=1;bucket['conforms']+=row['status']=='conforms'
            by_decision[row['decision']]=by_decision.get(row['decision'],0)+1
        value={'status':'ok','policy':{'flow_id':active['flow_id'],'name':active['name'],'version':active['version'],'publication_id':publication,'revision':snapshot['revision'],'execution_mode':active.get('execution_mode')},
               'generated_at':now_iso(),'duration_ms':round((time.perf_counter()-started)*1000),'total':len(call_ids),'conforms':sum(r['status']=='conforms' for r in rows),'deviates':sum(r['status']!='conforms' for r in rows),'errors':len(errors),
               'by_rule':by_rule,'by_decision':by_decision,'unsafe_grants':[row['call_id'] for row in rows if row['unsafe']],'checks':totals,'deviations':[r for r in rows if r['status']!='conforms'],'error_cases':errors,'method':'Every in-scope ticket is run through the real stepping machinery offline (template drafts, no model calls, nothing persisted) and compared with an independent walk of the enabled graph.','cached':False}
        _CACHE[publication]={'signature':signature,'value':value};return dict(value)

def clear_cache():
    with _LOCK:_CACHE.clear()

def latest(publication_id):
    """The cached sweep for a publication id without computing anything (None when no sweep has run for it). For read-only consumers such as dashboards."""
    with _LOCK:
        hit=_CACHE.get(publication_id);return dict(hit['value'],cached=True) if hit else None

