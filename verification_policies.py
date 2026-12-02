"""Versioned ticket-policy activation and guarded execution over local evidence."""
import copy
import hashlib
import json
import uuid
import flow_lab
import connectors
from engine import DEFAULT_POLICY, GATES, STEPS
from organization import Conflict, Denied
from spec_rules import CANONICAL, SCRIPTS

OLD_NAME='11-30-2026 Verification Exception Policy'
NEW_NAME='12-01-2026 Verification Exception Policy'
MODES={'staged','automated_post_check'}
SOURCE_GATES={'peoplesoft_identity':'identity','crowdstrike_alerts':'alerts','okta_activity':'okta','peoplesoft_contacts':'contacts'}

def dated_flow():
 flow=flow_lab.starter();flow.update(name=NEW_NAME,execution_mode='automated_post_check',source_document='docs/12-01-2026-design-starter.md',description='Pod 13 design: automated checks first, hard stops in code, and post-check analyst approval for grants and K5 dispositions. Local callback and Teams simulators; no external delivery.')
 nodes={n['id']:n for n in flow['nodes']}
 nodes['start']['label']='Read call & extract untrusted claim'
 nodes['callback']['label']='Automatically verify HR numbers';nodes['callback']['config']['automated']=True
 nodes['manager']['label']='Request & classify HR manager approval'
 nodes['review']['label']='Record 60-minute exception proposal'
 nodes['iam']['label']='Hand off to Dana / IAM'
 nodes['soc']['label']='Hand off to CrowdStrike SOC'
 def add(id,kind,label,config=None):flow['nodes'].append({'id':id,'type':kind,'label':label,'x':40,'y':80,'config':config or {}})
 def edge(source,port,target):flow['edges'].append({'id':source+'-'+port,'source':source,'port':port,'target':target})
 for key,kind,destination in [('grant','close_notes','review'),('iam','iam','iam'),('soc','soc','soc')]:
  add('draft-'+key,'draft',{'grant':'Draft close notes & evidence summary','iam':'Draft IAM handoff & caller script','soc':'Draft SOC brief & neutral caller script'}[key],{'kind':kind})
  add('approve-'+key,'analyst_review','Analyst reviews '+('exception proposal' if key=='grant' else key.upper()+' classification'),{'destination':{'grant':'grant','iam':'dana','soc':'soc'}[key]})
  add('log-'+key,'record','Log decision, evidence & policy version')
  edge('draft-'+key,'ready','approve-'+key);edge('approve-'+key,'next','log-'+key);edge('log-'+key,'next',destination)
 add('draft-iam-auto','draft','Draft settled-rule IAM handoff',{'kind':'iam'});edge('draft-iam-auto','ready','log-iam')
 add('draft-soc-auto','draft','Draft open-alert SOC handoff',{'kind':'soc'});edge('draft-soc-auto','ready','log-soc')
 add('draft-manager','draft','Prepare inline Teams manager request',{'kind':'teams'});edge('draft-manager','ready','manager')
 add('log-standard','record','Log standard IT disposition');edge('log-standard','next','standard')
 for link in flow['edges']:
  if link['source'].startswith(('draft-','approve-','log-')):continue
  if link['target']=='review':link['target']='draft-grant'
  elif link['target']=='iam':link['target']='draft-iam-auto' if (link['source'],link['port']) in {('callback','unreachable'),('limits','false')} else 'draft-iam'
  elif link['target']=='soc':link['target']='draft-soc-auto' if link['source']=='alerts' else 'draft-soc'
  elif link['target']=='standard':link['target']='log-standard'
  elif link['target']=='manager':link['target']='draft-manager'
 return flow

def ensure_store(store):
 flow_lab.ensure_store(store)
 with store.connect() as db:
  db.executescript('''CREATE TABLE IF NOT EXISTS ticket_policy_state(id INTEGER PRIMARY KEY CHECK(id=1),revision INTEGER NOT NULL,publication_id TEXT);
   CREATE TABLE IF NOT EXISTS ticket_policy_publications(id TEXT PRIMARY KEY,flow_id TEXT NOT NULL,version INTEGER NOT NULL,name TEXT NOT NULL,document TEXT NOT NULL,fingerprint TEXT NOT NULL,actor_id TEXT NOT NULL,published_at TEXT NOT NULL);
   CREATE TABLE IF NOT EXISTS ticket_policy_migrations(name TEXT PRIMARY KEY);
   CREATE TABLE IF NOT EXISTS verification_runs(run_id TEXT PRIMARY KEY,call_id TEXT NOT NULL,receipt TEXT NOT NULL,trace TEXT NOT NULL,recorded_at TEXT NOT NULL);
   INSERT OR IGNORE INTO ticket_policy_state VALUES(1,0,NULL);''')

def fingerprint(document):return flow_lab.fingerprint(document)

_COMPILED={}
def compile_policy(document):
 """Compile and validate a policy document. Pure in the document, so successful results are cached by content."""
 key=hashlib.sha256(json.dumps(document,sort_keys=True,default=str).encode()).hexdigest()
 if key not in _COMPILED:
  if len(_COMPILED)>64:_COMPILED.clear()
  _COMPILED[key]=_compile_policy(document)
 return copy.deepcopy(_COMPILED[key])

def _compile_policy(document):
 checked=flow_lab.validate(document)
 if not checked['valid']:raise ValueError('Connect and validate every component before enabling a ticket policy.')
 mode=document.get('execution_mode','staged')
 if mode not in MODES:raise ValueError('Choose a supported ticket execution mode.')
 allowed={'trigger','source','callback','approval','condition','draft','analyst_review','record','route'}
 if any(n['type'] not in allowed for n in document['nodes']):raise ValueError('Ticket policies support deterministic checks, drafts, analyst review, and local records. Reviewed HTTP, email, chat, and agent actions remain separate.')
 nodes={n['id']:n for n in document['nodes']};links={(e['source'],e['port']):e['target'] for e in document['edges']}
 gate_ids={};p=copy.deepcopy(DEFAULT_POLICY)
 for n in nodes.values():
  kind=n['type'];c=n['config'];gate=SOURCE_GATES.get(c.get('connector')) if kind=='source' else 'callbacks' if kind=='callback' else 'manager' if kind=='approval' else None
  if gate:
   if gate in gate_ids:raise ValueError('Use each required verification operation exactly once.')
   gate_ids[gate]=n['id']
  if kind=='approval' and c.get('approver_type')!='hr_manager':raise ValueError('Ticket policies require the active HR manager; named/group approvals belong in experiments.')
  if gate=='contacts':
   if c.get('network','off_corporate')!='off_corporate' or c.get('days',30)<30:raise ValueError('Keep all off-corporate contact changes in at least the prior 30 days.')
   p['contact_days']=c.get('days',30)
  if gate=='okta' and c.get('hours',168)!=168:raise ValueError('Keep the required seven-day Okta evidence window.')
  if gate=='manager':
   if c['timeout']>15:raise ValueError('The manager response limit cannot exceed 15 minutes.')
   p['manager_sla']=c['timeout']
 if set(gate_ids)!=set(GATES):raise ValueError('Include identity, alerts, Okta, contacts, HR callback, and HR-manager approval.')
 reverse={v:k for k,v in gate_ids.items()};seen=set()
 def walk(id,passed=(),forced=None,limits=False,proxy=False,review=False,logged=False,needs_review=False):
  state=(id,passed,forced,limits,proxy,review,logged,needs_review)
  if state in seen:return
  seen.add(state)
  if len(seen)>6000:raise ValueError('This policy has too many distinct paths to enable safely.')
  n=nodes[id];kind=n['type'];c=n['config'];gate=reverse.get(id)
  if gate:
   if forced or review or list(passed)!=GATES[:GATES.index(gate)]:raise ValueError('Keep identity → alerts → Okta → contacts → callback → manager in order, with no checks after a stop or analyst review.')
  if kind=='condition' and (forced or review):raise ValueError('A blocked or reviewed outcome must proceed directly through drafts/records to its destination.')
  if kind=='analyst_review':review=True
  if kind=='record':logged=True
  if kind=='route':
   dest=c['destination']
   if forced and dest!=forced:raise ValueError('A required stop must retain its IAM, SOC, or standard IT destination.')
   if dest=='grant' and (list(passed)!=GATES or not limits or not proxy or forced):raise ValueError('Every exception path needs all checks, limits of 60 minutes / one authenticator, and a clear proxy result.')
   if mode=='automated_post_check' and (dest=='grant' or needs_review) and not review:raise ValueError('Add post-check analyst review before grants and K5 handoffs.')
   if mode=='automated_post_check' and not logged:raise ValueError('Add a decision-record step before every terminal outcome.')
   return
  for port in flow_lab.ports(n):
   next_passed=passed;next_forced=forced;nr=needs_review;lim=limits;pr=proxy
   if kind=='trigger' and port=='outside':next_forced='out_of_scope'
   if gate:
    success={'identity':'matched','alerts':'clear','okta':'ready','contacts':'clear','callbacks':'confirmed','manager':'approved'}[gate]
    if port==success:next_passed=(*passed,gate)
    else:
     next_forced='soc' if (gate,port) in {('alerts','alert'),('callbacks','denied'),('manager','denied')} else 'dana'
     nr=(gate,port) not in {('alerts','alert'),('callbacks','unreachable')}
   if kind=='condition':
    rules=c['rules']
    limit= c['match']=='all' and len(rules)==2 and any(r['field']=='ticket.requested_minutes' and r['operator']=='lte' and 0<r['value']<=60 for r in rules) and any(r['field']=='ticket.authenticators' and r['operator']=='lte' and r['value']==1 for r in rules)
    proxy_check=len(rules)==1 and rules[0]=={'field':'okta.proxy_events','operator':'gt','value':0}
    if limit:
     if port=='true':lim=True
     else:next_forced='dana';nr=port=='error'
    elif proxy_check:
     if port=='false':pr=True
     else:next_forced='dana';nr=True
    elif port=='error':next_forced='dana';nr=True
   walk(links[(id,port)],next_passed,next_forced,lim,pr,review,logged,nr)
 start=next(n['id'] for n in nodes.values() if n['type']=='trigger');walk(start)
 return {'policy':p,'mode':mode,'gate_ids':gate_ids}

def _publication(row):
 if not row:return None
 return dict(row,document=json.loads(row['document']))

def revision(store):
 """The activation revision alone (cheap): sessions compare it with the revision they started under."""
 try:
  with store.connect() as db:return db.execute('SELECT revision FROM ticket_policy_state WHERE id=1').fetchone()['revision']
 except Exception:
  ensure_store(store)
  with store.connect() as db:return db.execute('SELECT revision FROM ticket_policy_state WHERE id=1').fetchone()['revision']

def state(store,include_document=False):
 ensure_store(store)
 with store.connect() as db:
  current=dict(db.execute('SELECT * FROM ticket_policy_state WHERE id=1').fetchone())
  active=_publication(db.execute('SELECT * FROM ticket_policy_publications WHERE id=?',(current['publication_id'],)).fetchone())
 if active:
  active['execution_mode']=active['document'].get('execution_mode','staged')
  if not include_document:active.pop('document')
 return {'revision':current['revision'],'active':active}

def _publish(db,store,actor,flow_id,version,name,document):
 publication=str(uuid.uuid4());now=store.now()
 db.execute('INSERT INTO ticket_policy_publications VALUES(?,?,?,?,?,?,?,?)',(publication,flow_id,version,name,json.dumps(document),fingerprint(document),actor['id'],now))
 db.execute('UPDATE ticket_policy_state SET revision=revision+1,publication_id=? WHERE id=1',(publication,))
 return publication

def seed(store):
 """One-time, idempotent migration; subsequent restarts preserve user enablement."""
 ensure_store(store)
 repair_baseline(store)
 with store.connect() as db:
  db.execute('BEGIN IMMEDIATE')
  if db.execute("SELECT 1 FROM ticket_policy_migrations WHERE name='2026-12-01'").fetchone():return
  actor={'id':'system'};now=store.now()
  old=db.execute('SELECT * FROM flow_drafts WHERE name=? ORDER BY updated_at DESC LIMIT 1',('Help desk identity verification',)).fetchone()
  if old:
   document=json.loads(old['document']);document.update(name=OLD_NAME,execution_mode='staged');version=old['version']+1;old_id=old['id']
   db.execute('UPDATE flow_drafts SET name=?,document=?,version=?,updated_at=? WHERE id=?',(OLD_NAME,json.dumps(document),version,now,old_id))
  else:
   document=flow_lab.starter();document.update(name=OLD_NAME,execution_mode='staged');old_id=str(uuid.uuid4())
   db.execute('INSERT INTO flow_drafts VALUES(?,?,?,?,?,?)',(old_id,'luis.ortega',OLD_NAME,json.dumps(document),1,now))
  new=dated_flow();compile_policy(new);new_id=str(uuid.uuid4())
  db.execute('INSERT INTO flow_drafts VALUES(?,?,?,?,?,?)',(new_id,'luis.ortega',NEW_NAME,json.dumps(new),1,now))
  publication=_publish(db,store,actor,new_id,1,NEW_NAME,new)
  store._event(db,actor,'policy.bootcamp_migrated',new_id,{'previous_flow_id':old_id},{'name':NEW_NAME,'enabled':True,'publication_id':publication,'fingerprint':fingerprint(new)})
  db.execute("INSERT INTO ticket_policy_migrations VALUES('2026-12-01')")

def repair_baseline(store):
 """Recover the known starter's two broken links, retaining the original document."""
 with store.connect() as db:
  db.execute('BEGIN IMMEDIATE')
  if db.execute("SELECT 1 FROM ticket_policy_migrations WHERE name='baseline-connection-repair'").fetchone():return
  row=db.execute('SELECT * FROM flow_drafts WHERE name=? ORDER BY updated_at DESC LIMIT 1',(OLD_NAME,)).fetchone()
  if not row:return
  document=json.loads(row['document']);base=flow_lab.starter()
  structural=lambda nodes:{n['id']:(n['type'],n['config']) for n in nodes}
  expected={(e['source'],e['port']):e['target'] for e in base['edges']}
  found={(e['source'],e['port']):e['target'] for e in document['edges']}
  if structural(document['nodes'])==structural(base['nodes']) and set(expected)==set(found) and not flow_lab.validate(document)['valid']:
   db.execute('CREATE TABLE IF NOT EXISTS ticket_policy_recoveries(flow_id TEXT,version INTEGER,document TEXT,recovered_at TEXT,reason TEXT)')
   db.execute('INSERT INTO ticket_policy_recoveries VALUES(?,?,?,?,?)',(row['id'],row['version'],row['document'],store.now(),'Restored required starter connections; retained original graph.'))
   for e in document['edges']:e['target']=expected[(e['source'],e['port'])]
   compile_policy(document)
   db.execute('UPDATE flow_drafts SET document=?,version=version+1,updated_at=? WHERE id=?',(json.dumps(document),store.now(),row['id']))
   store._event(db,{'id':'system'},'policy.baseline_recovered',row['id'],{'version':row['version']},{'version':row['version']+1,'name':OLD_NAME})
  db.execute("INSERT INTO ticket_policy_migrations VALUES('baseline-connection-repair')")

def activate(store,actor,flow_id,version,revision,enabled):
 if 'policy:activate' not in actor['permissions']:raise Denied('IAM leads and Governance can enable ticket policies.')
 ensure_store(store)
 with store.connect() as db:
  db.execute('BEGIN IMMEDIATE');before=dict(db.execute('SELECT * FROM ticket_policy_state WHERE id=1').fetchone())
  if before['revision']!=revision:raise Conflict('The active policy changed elsewhere. Refresh policies before continuing.')
  row=db.execute('SELECT * FROM flow_drafts WHERE id=?',(flow_id,)).fetchone()
  if not row:raise ValueError('Policy not found.')
  if row['version']!=version:raise Conflict('This saved policy changed. Reload it before enabling.')
  current=db.execute('SELECT * FROM ticket_policy_publications WHERE id=?',(before['publication_id'],)).fetchone()
  if enabled:
   document=json.loads(row['document']);compile_policy(document)
   publication=_publish(db,store,actor,flow_id,version,row['name'],document);stamp=fingerprint(document)
  else:
   if not current or current['flow_id']!=flow_id:raise Conflict('This policy is already disabled. Refresh the policy list.')
   db.execute('UPDATE ticket_policy_state SET revision=revision+1,publication_id=NULL WHERE id=1')
   publication=before['publication_id'];stamp=current['fingerprint']
  # The publication id and content fingerprint go into the audit event: they say which exact content was switched on or off.
  store._event(db,actor,'policy.enabled' if enabled else 'policy.disabled',flow_id,{'publication_id':before['publication_id']},{'version':version,'name':row['name'],'enabled':enabled,'publication_id':publication,'fingerprint':stamp})
 return state(store)

def evidence_check(store):
 """Recompute the content fingerprint of every stored publication and compare it with the fingerprint stored beside it and with the one the audit
 chain recorded when the policy was enabled. The publication table is an ordinary mutable table; the chain is not, so a document edited in place
 cannot match both. Returns {consistent, publications, recorded_in_audit_log, problems}."""
 import audit_store
 ensure_store(store)
 with store.connect() as db:rows=[dict(row) for row in db.execute('SELECT id,flow_id,version,document,fingerprint FROM ticket_policy_publications')]
 recorded={};cursor=None
 for _ in range(50):
  page=audit_store.query(store,action=['policy.enabled','policy.bootcamp_migrated'],limit=200,before_seq=cursor)
  for event in page['events']:
   after=event['details'].get('after') or {}
   if after.get('publication_id') and after.get('fingerprint'):recorded[after['publication_id']]=after['fingerprint']
  cursor=page['next_before_seq']
  if cursor is None:break
 problems=[]
 for row in rows:
  try:actual=fingerprint(json.loads(row['document']))
  except Exception:actual=None
  if actual!=row['fingerprint']:problems.append({'publication_id':row['id'],'reason':'the stored document no longer matches its fingerprint'})
  elif row['id'] in recorded and recorded[row['id']]!=row['fingerprint']:problems.append({'publication_id':row['id'],'reason':'the fingerprint differs from the one the audit log recorded when the policy was enabled'})
 return {'consistent':not problems,'publications':len(rows),'recorded_in_audit_log':len(recorded),'problems':problems[:10]}

def connection_state(connections):
 """The availability inputs one evaluation used. Stored on the result so a later conformance check never re-reads live settings."""
 return {cid:{'id':cid,'enabled':bool(c['enabled']),'operations':list(c['operations']),'version':c['version'],'settings':{}} for cid,c in connections.items()}

def evaluate(store,data,snapshot,call_id,analyst,claim_result,overrides=None,connections=None):
 """Evaluate one ticket under the enabled graph. `overrides` are fixture inputs (internal callers only) and reach both the
 policy-parameterised evaluation and the canonical SPEC re-evaluation that bounds it. `connections` pins the connection snapshot
 (the conformance sweep holds one for all its tickets); by default the current one is read."""
 document=snapshot['active']['document'];compiled=compile_policy(document)
 connections=connectors.snapshot(store) if connections is None else connections
 result=data.evaluate(call_id,compiled['policy'],overrides,analyst=analyst,claim_result=claim_result)
 run=flow_lab.simulate(document,result,store,connections=connections,enforce=True)
 # Canonical checks remain a ceiling on every enabled graph's authority.
 canonical=data.evaluate(call_id,overrides=overrides,analyst=analyst,claim_result=claim_result)
 if run['decision']=='grant' and (canonical['decision']!='grant' or run['guardrails']['unsafe_candidate']):
  result=canonical;run={'decision':canonical['decision'],'trace':run['trace'],'drafts':[], 'guardrail_stop':True}
 decision=run['decision'] if run['decision'] in CANONICAL else 'dana'
 visited=[];by_gate={v:k for k,v in compiled['gate_ids'].items()}
 for step in run['trace']:
  if step['node_id'] in by_gate:visited.append(by_gate[step['node_id']])
 if run.get('guardrail_stop'):visited=list(result['visited'])   # the canonical result replaced the graph's: report the checks it ran
 if result['rule']=='ERROR':visited=[];decision='dana'
 rule=result['rule'] if decision==result['decision'] else 'POLICY'
 reasons=result['reasons'] if decision==result['decision'] else ['The enabled policy routes this request to '+flow_lab.DESTINATIONS[decision]+'.']
 failed=next((s for s in reversed(run['trace']) if s['port'] in {'error','unavailable','timeout','unresolved','alert','changed','denied','unreachable'}),None)
 if failed and failed['port']=='error':rule='ERROR';reasons=[failed['summary']]
 outcome=CANONICAL[decision]+': '+rule+' — '+reasons[0]
 for gate in result['gates']:
  if gate['id'] not in visited:gate.update(status='skipped',summary='Not reached by the enabled policy.')
  elif failed and by_gate.get(failed['node_id'])==gate['id']:gate.update(status='blocked' if decision=='soc' else 'review',summary=failed['summary'])
 for phone in result['evidence']['phones']:
  if 'callbacks' not in visited:phone['attempted']=False
 receipt=result['receipt'];receipt['callback_evidence']=receipt['callback_evidence'] if 'callbacks' in visited else [];receipt['manager']=receipt['manager'] if 'manager' in visited else None
 for gate,key in [('alerts','alert_ids'),('contacts','contact_change_ids'),('okta','proxy_event_uuids')]:
  if gate not in visited:receipt['evidence_references'][key]=[]
 # A source or approval channel the policy could not use produced nothing. Keep no evidence for it: the receipt, the outbox and the session view
 # would otherwise contradict the step outcome (a recorded approval for a channel that was unavailable, proxy events from a disabled Okta).
 nodes={n['id']:n for n in document['nodes']};evidence=result['evidence']
 for step in run['trace']:
  gate=by_gate.get(step['node_id'])
  if not gate:continue
  operation=connectors.operation_for_node(nodes[step['node_id']]);channel=connectors.availability(connections.get(connectors.OPERATION_CONNECTOR.get(operation)),operation) if operation else None
  if gate=='alerts' and step['port']=='error':evidence['alerts']=[];receipt['evidence_references']['alert_ids']=[]
  elif gate=='contacts' and step['port']=='error':evidence['changes']=[];receipt['evidence_references']['contact_change_ids']=[]
  elif gate=='okta' and step['port']=='error':
   evidence.update(pre_events=[],devices=[],okta_summary={'last_successful_sign_in':None,'factor_events':0,'fastpass_registered':False,'proxy_events':0});receipt['evidence_references']['proxy_event_uuids']=[]
  elif gate=='manager' and step['port']=='unavailable' and channel:
   receipt['manager']=None;evidence['manager_reply']={'response':'unavailable','message':'The approval channel was unavailable; no request was made.','response_after_minutes':0}
 review=decision=='grant' or any(s['type']=='analyst_review' for s in run['trace']) or rule=='ERROR'
 publication={k:v for k,v in snapshot['active'].items() if k!='document'}
 publication.update(revision=snapshot['revision'],execution_mode=compiled['mode'],contact_days=compiled['policy']['contact_days'],manager_sla=compiled['policy']['manager_sla'])
 minutes=len(receipt['callback_evidence'])+((result['evidence']['manager_reply'].get('response_after_minutes') or 0) if 'manager' in visited else 0)
 result['simulated_minutes']=receipt['simulated_minutes']=minutes
 result['simulated_manager_minutes']=(result['evidence']['manager_reply'].get('response_after_minutes') or 0) if 'manager' in visited else 0
 if failed:result['intercept']=by_gate.get(failed['node_id'])
 if decision!=result['decision'] and decision=='dana':
  limit_step=next((s for s in run['trace'] if s['type']=='condition' and s['port']=='false' and any(r.get('field')=='ticket.requested_minutes' for r in next(n for n in document['nodes'] if n['id']==s['node_id'])['config'].get('rules',[]))),None)
  if limit_step:rule='R7';reasons=['The requested exception exceeds the enabled policy’s limits.'];outcome=CANONICAL[decision]+': '+rule+' — '+reasons[0]
 receipt.update(policy=publication,policy_version=publication['id'],outcome=outcome,rule=rule,caller_script=SCRIPTS[decision],checks=[{'gate':g['id'],'status':g['status'],'summary':g['summary']} for g in result['gates']],review_required=review,flow_trace=run['trace'])
 if compiled['mode']=='automated_post_check' and not review:receipt['human_decision']='not_required'
 allowed={'read_call'}|{STEPS[g] for g in visited}
 trace=[t for t in result['trace'] if t['step'] in allowed]
 from datetime import timedelta
 from engine import dt
 finish=(dt(result['evidence']['call']['ts'])+timedelta(minutes=minutes)).isoformat().replace('+00:00','Z')
 receipt.setdefault('timestamps',{})['simulated_finish']=finish
 for step in [{'grant':'grant_exception_1h','dana':'escalate_to_dana','soc':'route_to_crowdstrike','out_of_scope':'log_decision'}[decision],'log_decision']:
  if trace and trace[-1]['step']==step:continue
  trace.append({'step':step,'tool':'local_policy','args_summary':reasons[0],'outcome':'needs_approval' if review and step!='log_decision' else 'ok','ts':finish})
 trace.append({'step':'final_decision','decision':outcome,'human_decision':receipt['human_decision'],'ts':finish})
 for index,step in enumerate(trace):step.update(run_id=receipt['run_id'],case_id=call_id,step_index=index+1,policy_id=publication['flow_id'],policy_version=publication['version'],publication_id=publication['id'])
 result.update(decision=decision,rule=rule,reasons=reasons,outcome=outcome,caller_script=SCRIPTS[decision],label={'grant':'Grant 1-hour exception','dana':'Escalate to Dana Whitfield','soc':'Route to CrowdStrike','out_of_scope':'Standard IT queue'}[decision],visited=visited,trace=trace,policy=publication,policy_version=publication['id'],flow_run=run,review_required=review,connection_state=connection_state(connections))
 return result

def record(store,result):
 ensure_store(store)
 from claims import redact
 with store.connect() as db:
  result['receipt'].setdefault('recorded_at',store.now())
  receipt=redact(result['receipt']);trace=redact(result['trace'])
  db.execute('INSERT INTO verification_runs VALUES(?,?,?,?,?) ON CONFLICT(run_id) DO UPDATE SET receipt=excluded.receipt,trace=excluded.trace',(receipt['run_id'],result['call_id'],json.dumps(receipt),json.dumps(trace),store.now()))

def recorded_receipt(store,run_id):
 ensure_store(store)
 with store.connect() as db:
  row=db.execute('SELECT receipt FROM verification_runs WHERE run_id=?',(run_id,)).fetchone()
  return json.loads(row['receipt']) if row else None
