"""Bounded, source-backed flow experiments. No network calls or ticket mutations."""
import copy
import json
import re
import uuid
import connectors
import actions
from datetime import timedelta
from engine import dt
from claims import redact
from drafting import templates as message_templates
from organization import Conflict, Denied, GROUPS

SOURCES={
 'peoplesoft_identity':{'label':'PeopleSoft · Employee lookup','system':'PeopleSoft','operation':'Resolve active employee','source':'hr_directory.csv','description':'Match the claimed employee ID and name to the authoritative HR snapshot.','outputs':['hr.verified','hr.department','hr.office','hr.manager_id'],'ports':{'matched':'Matched','unresolved':'Unresolved','error':'Source error'},'requires':[],'spec':'FR-3 · R1'},
 'crowdstrike_alerts':{'label':'CrowdStrike · Open alerts','system':'CrowdStrike','operation':'Find active alerts','source':'crowdstrike_alerts.json','description':'Look up new or in-progress alerts on the matched account. All severities are included.','outputs':['security.open_alerts'],'ports':{'clear':'Clear','alert':'Open alert','error':'Source error'},'requires':['hr.verified'],'spec':'FR-4 · R2'},
 'peoplesoft_contacts':{'label':'PeopleSoft · Contact changes','system':'PeopleSoft','operation':'Read phone change history','source':'hr_contact_changes.csv','description':'Inspect HR phone changes before the call and classify the originating network.','outputs':['contacts.flagged'],'ports':{'clear':'No qualifying change','changed':'Contact changed','error':'Source error'},'requires':['hr.verified'],'spec':'FR-5 · R3'},
 'okta_activity':{'label':'Okta · Sign-in activity','system':'Okta','operation':'Read sign-in context','source':'okta_system_log.jsonl + okta_devices.csv','description':'Collect proxy activity and recent sign-in context. A later condition decides how to route it.','outputs':['okta.proxy_events'],'ports':{'ready':'Context ready','error':'Source error'},'requires':['hr.verified'],'spec':'FR-6 · R8'}
}
FIELDS={
 'ticket.request_type':{'label':'Ticket · Request type','type':'text','values':['mfa_reset','enrollment_exception','other']},
 'ticket.requested_minutes':{'label':'Ticket · Requested minutes','type':'number'},
 'ticket.authenticators':{'label':'Ticket · Authenticators requested','type':'number'},
 'hr.verified':{'label':'PeopleSoft · Active identity matched','type':'boolean'},
 'hr.department':{'label':'PeopleSoft · Department','type':'text'},
 'hr.office':{'label':'PeopleSoft · Office','type':'text'},
 'security.open_alerts':{'label':'CrowdStrike · Open alert count','type':'number'},
 'contacts.flagged':{'label':'PeopleSoft · Qualifying phone changes','type':'number'},
 'okta.proxy_events':{'label':'Okta · Proxy event count','type':'number'},
 'callback.confirmed':{'label':'Callback · Employee confirmed','type':'boolean'},
 'approval.approved':{'label':'Approval · Approved','type':'boolean'}
}
KINDS={
 'trigger':{'label':'Ticket trigger','owner':'Service desk','description':'Start with an identity-verification request.','ports':{'next':'In scope','outside':'Other request'}},
 'source':{'label':'Read a source','owner':'System','description':'Read authoritative source records.','ports':{}},
 'condition':{'label':'Condition & branch','owner':'System','description':'Evaluate typed fields with ALL or ANY matching.','ports':{'true':'Matches','false':'Does not match','error':'Missing evidence'}},
 'callback':{'label':'HR callback','owner':'Analyst','description':'Call HR mobile, alternate, then work; stop at confirmation or denial.','ports':{'confirmed':'Confirmed','denied':'Denied','unreachable':'Unreachable','error':'Missing identity'}},
 'approval':{'label':'Request approval','owner':'Approver','description':'Wait for an HR manager, workspace user, or group to respond.','ports':{'approved':'Approved','denied':'Denied','timeout':'Timed out','unavailable':'Unavailable'}},
 'agent':{'label':'Ask agent','owner':'Agent · Human review','description':'Generate a manager request or Dana escalation report for review.','ports':{'ready':'Response ready'}},
 'draft':{'label':'Draft a message','owner':'Assistant','description':'Prepare a message for human review. This test uses templates and never sends.','ports':{'ready':'Draft ready'}},
 'route':{'label':'Route & finish','owner':'Analyst','description':'End at analyst review, IAM, SOC, or the standard queue.','ports':{}}
}
DESTINATIONS={'grant':'Analyst exception review','dana':'IAM review','soc':'Security Operations','out_of_scope':'Standard IT queue','pending':'Waiting for approval','error':'Flow stopped'}
KINDS.update({
 'analyst_review':{'label':'Post-check analyst review','owner':'Help desk analyst','description':'Review the completed evidence packet. Approve the proposed outcome or escalate; a blocked request can never become a grant.','ports':{'next':'After review'}},
 'record':{'label':'Record decision','owner':'System','description':'Record the outcome, evidence, actor, and enabled policy version in the local audit store.','ports':{'next':'Recorded outcome'}},
 'request':{'label':'Custom Web Request / API Call','owner':'HTTP action','description':'Call a configured API and inspect its response. Execution requires review.','ports':{'success':'Successful response','error':'Request failed'}},
 'email':{'label':'Send email','owner':'Email action','description':'Send customized plain-text email through the email connection.','ports':{'success':'Accepted','error':'Delivery failed'}},
 'message':{'label':'Send instant message','owner':'Message action','description':'Post a customized message through Slack or Teams.','ports':{'success':'Accepted','error':'Delivery failed'}}
})

def ports(node):
 config=node.get('config',{});config=config if isinstance(config,dict) else {}
 connector=config.get('connector');connector=connector if isinstance(connector,str) else ''
 return SOURCES.get(connector,{}).get('ports',{}) if node.get('type')=='source' else KINDS.get(node.get('type'),{}).get('ports',{})

def starter():
 nodes=[];edges=[]
 def node(id,type,label,x,y,config=None):nodes.append({'id':id,'type':type,'label':label,'x':x,'y':y,'config':config or {}})
 def edge(source,port,target):edges.append({'id':source+'-'+port,'source':source,'port':port,'target':target})
 node('start','trigger','Identity request opened',40,80)
 node('hr','source','Resolve employee identity',340,80,{'connector':'peoplesoft_identity'})
 node('alerts','source','Check open security alerts',640,80,{'connector':'crowdstrike_alerts'})
 node('okta','source','Collect sign-in context',940,80,{'connector':'okta_activity','hours':168})
 node('contacts','source','Check contact changes',1240,80,{'connector':'peoplesoft_contacts','days':30,'network':'off_corporate'})
 node('callback','callback','Verify through an HR number',1540,80,{'owner_group':'service_desk'})
 node('manager','approval','Ask the HR manager',1840,80,{'approver_type':'hr_manager','approver_id':'','timeout':15,'channel':'Teams'})
 node('limits','condition','Within exception limits?',2140,80,{'match':'all','rules':[{'field':'ticket.requested_minutes','operator':'lte','value':60},{'field':'ticket.authenticators','operator':'lte','value':1}]})
 node('proxy','condition','Any proxy activity?',2440,80,{'match':'all','rules':[{'field':'okta.proxy_events','operator':'gt','value':0}]})
 node('review','route','Ready for analyst review',2740,80,{'destination':'grant'})
 node('iam','route','IAM verification',1240,470,{'destination':'dana'})
 node('soc','route','Security review',1840,470,{'destination':'soc'})
 node('standard','route','Standard service queue',40,470,{'destination':'out_of_scope'})
 for a,p,b in [('start','next','hr'),('start','outside','standard'),('hr','matched','alerts'),('hr','unresolved','iam'),('hr','error','iam'),('alerts','clear','okta'),('alerts','alert','soc'),('alerts','error','iam'),('okta','ready','contacts'),('okta','error','iam'),('contacts','clear','callback'),('contacts','changed','iam'),('contacts','error','iam'),('callback','confirmed','manager'),('callback','denied','soc'),('callback','unreachable','iam'),('callback','error','iam'),('manager','approved','limits'),('manager','denied','soc'),('manager','timeout','iam'),('manager','unavailable','iam'),('limits','true','proxy'),('limits','false','iam'),('limits','error','iam'),('proxy','true','iam'),('proxy','false','review'),('proxy','error','iam')]:edge(a,p,b)
 return {'schema_version':1,'name':'Help desk identity verification','description':'SPEC v2 checks with explicit approval, exception-limit, and proxy branches.','nodes':nodes,'edges':edges}

def blank():
 flow={'schema_version':1,'name':'Untitled flow','description':'','nodes':[{'id':'start','type':'trigger','label':'Identity request opened','x':80,'y':100,'config':{}}],'edges':[]}
 return flow

def agent_demo(task):
 from flow_agent import PROMPTS
 flow=starter();flow['name']='Agent demo · '+('Manager approval message' if task=='manager' else 'Dana escalation report')
 target='manager' if task=='manager' else 'iam'
 for edge in flow['edges']:
  if (task=='manager' and edge['source']=='callback' and edge['port']=='confirmed') or (task=='escalation' and edge['target']=='iam'):edge['target']='ask-agent'
 flow['nodes'] += [
  {'id':'ask-agent','type':'agent','label':'Ask agent · '+('Manager request' if task=='manager' else 'Dana report'),'x':1540,'y':850,'config':{'task':task,'prompt':PROMPTS[task]}},
  {'id':'agent-delivery','type':'message' if task=='manager' else 'email','label':'Review and send '+('manager message' if task=='manager' else 'Dana email'),'x':1870,'y':850,'config':{'connection_id':'teams','body':'Generate and insert the manager request from Ask agent.'} if task=='manager' else {'to':'dana@example.com','subject':'IAM escalation · {{ticket.number}}','body':'Generate and insert the Dana escalation report from Ask agent.'}}
 ]
 for source,port,dest in [('ask-agent','ready','agent-delivery'),('agent-delivery','success',target),('agent-delivery','error','iam')]:flow['edges'].append({'id':source+'-'+port,'source':source,'port':port,'target':dest})
 return flow

def validate(flow):
 issues=[];phase='document'
 def add(level,message,node=None,code=None):issues.append({'level':level,'message':message,'node_id':node,'code':code or phase})
 if not isinstance(flow,dict) or flow.get('schema_version')!=1:return {'valid':False,'issues':[{'level':'error','message':'Unsupported flow document.','node_id':None}]}
 if not isinstance(flow.get('name'),str) or not 1<=len(flow['name'].strip())<=100:add('error','Give the flow a name of 1–100 characters.')
 nodes=flow.get('nodes');edges=flow.get('edges')
 if not isinstance(nodes,list) or not 1<=len(nodes)<=45 or not isinstance(edges,list) or len(edges)>180:return {'valid':False,'issues':[{'level':'error','message':'Use 1–45 components and at most 180 connections.','node_id':None}]}
 if any(not isinstance(n,dict) or not isinstance(n.get('type'),str) or not isinstance(n.get('config'),dict) for n in nodes):return {'valid':False,'issues':[{'level':'error','message':'Each component needs a type and a settings object.','node_id':None}]}
 ids={};triggers=[];phase='component'
 for n in nodes:
  if not isinstance(n,dict) or not isinstance(n.get('id'),str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,80}',n['id']):add('error','Each component needs a valid ID.');continue
  id=n['id']
  if id in ids:add('error','Component IDs must be unique.',id)
  ids[id]=n
  if n.get('type') not in KINDS:add('error','Unknown component type.',id);continue
  if not isinstance(n.get('label'),str) or not 1<=len(n['label'].strip())<=100:add('error','Use a component name of 1–100 characters.',id)
  if any(type(n.get(axis)) not in {int,float} or not 0<=n[axis]<=15000 for axis in ['x','y']):add('error','Component positions must be inside the canvas.',id)
  c=n.get('config')
  if not isinstance(c,dict):add('error','Component settings must be an object.',id);continue
  if n['type']=='trigger':triggers.append(id)
  if n['type']=='source':
   if not isinstance(c.get('connector'),str) or c['connector'] not in SOURCES:add('error','Choose a supported source operation.',id)
   for key,maximum in [('days',60),('hours',168)]:
    if key in c and (type(c[key]) is not int or not 1<=c[key]<=maximum):add('error',f'{key.title()} must be a whole number from 1 to {maximum}.',id)
   if not isinstance(c.get('network','off_corporate'),str) or c.get('network','off_corporate') not in {'off_corporate','external'}:add('error','Choose a supported contact-network filter.',id)
  if n['type']=='condition':
   if not isinstance(c.get('match'),str) or c['match'] not in {'all','any'}:add('error','Choose ALL or ANY condition matching.',id)
   rules=c.get('rules')
   if not isinstance(rules,list) or not 1<=len(rules)<=8:add('error','A condition needs 1–8 rules.',id)
   else:
    for rule in rules:
     if not isinstance(rule,dict) or not isinstance(rule.get('field'),str) or rule['field'] not in FIELDS:add('error','Choose a known condition field.',id);continue
     kind=FIELDS[rule['field']]['type'];allowed={'number':{'eq','neq','gt','gte','lt','lte'},'text':{'eq','neq','contains'},'boolean':{'eq','neq'}}[kind]
     if not isinstance(rule.get('operator'),str) or rule['operator'] not in allowed:add('error','The operator does not match the field type.',id)
     value=rule.get('value')
     if kind=='number' and (type(value) not in {int,float} or not -1e9<=value<=1e9) or kind=='boolean' and type(value) is not bool or kind=='text' and (not isinstance(value,str) or len(value)>200):add('error','The condition value does not match the field type.',id)
  if n['type']=='approval':
   if not isinstance(c.get('approver_type'),str) or c['approver_type'] not in {'hr_manager','user','group'}:add('error','Choose an approver source.',id)
   if c.get('approver_type') in ['user','group'] and (not isinstance(c.get('approver_id'),str) or not 1<=len(c['approver_id'])<=80):add('error','Choose a specific approver or group.',id)
   if type(c.get('timeout')) is not int or not 1<=c['timeout']<=60:add('error','Approval timeout must be 1–60 minutes.',id)
   if type(c.get('timeout')) is int and c['timeout']>15:add('warning','This timeout exceeds the SPEC manager limit of 15 minutes.',id)
  if n['type']=='agent':
   if not isinstance(c.get('task'),str) or c.get('task') not in {'manager','escalation'} or not isinstance(c.get('prompt'),str) or not 1<=len(c['prompt'].strip())<=2000:add('error','Choose a demo task and a prompt of 1–2000 characters.',id)
  if n['type']=='draft' and (not isinstance(c.get('kind'),str) or c['kind'] not in {'teams','iam','soc','close_notes'}):add('error','Choose a supported message type.',id)
  if n['type']=='route' and (not isinstance(c.get('destination'),str) or c['destination'] not in {'grant','dana','soc','out_of_scope'}):add('error','Choose a valid destination.',id)
  if n['type']=='callback' and (not isinstance(c.get('owner_group','service_desk'),str) or len(c.get('owner_group','service_desk'))>80):add('error','Choose a valid callback owner group.',id)
  if n['type'] in actions.KINDS:
   for message in actions.validate_config(n['type'],c):add('error',message,id)
 phase='graph'
 if len(triggers)!=1:add('error','Use exactly one ticket trigger.')
 outgoing={};adj={id:[] for id in ids}
 for edge in edges:
  if not isinstance(edge,dict) or any(not isinstance(edge.get(k),str) for k in ['id','source','port','target']):add('error','A connection has malformed identifiers.',code='component');continue
  if edge['source'] not in ids or edge['target'] not in ids:add('error','A connection points to a missing component.');continue
  a,b=edge['source'],edge['target'];port=edge.get('port');key=(a,port)
  if not isinstance(port,str) or port not in ports(ids[a]):add('error','A connection uses an unknown output.',a);continue
  if key in outgoing:add('error','Each output can connect to only one next component.',a)
  outgoing[key]=b;adj[a].append(b)
  if ids[b].get('type')=='trigger':add('error','Connections cannot return to the trigger.',a)
 for id,n in ids.items():
  for port,label in ports(n).items():
   if (id,port) not in outgoing:add('error',f'Connect the “{label}” output.',id)
 visiting=set();seen=set()
 def visit(id):
  if id in visiting:add('error','A cycle was found. Flow tests require an acyclic graph.',id);return
  if id in seen:return
  visiting.add(id)
  for target in adj[id]:visit(target)
  visiting.remove(id);seen.add(id)
 for id in ids:visit(id)
 reached=set()
 def reachable(id):
  if id in reached:return
  reached.add(id)
  for target in adj[id]:reachable(target)
 if len(triggers)==1:reachable(triggers[0])
 for id in ids:
  if id not in reached:add('error','This component is not reachable from the trigger.',id)
 if not any(n.get('type')=='route' for n in nodes):add('error','Add at least one route to finish the flow.')
 return {'valid':not any(i['level']=='error' for i in issues),'issues':issues,'node_count':len(nodes),'edge_count':len(edges)}

def simulate(flow,result,store,scenarios=None,source_errors=None,connections=None,enforce=False):
 validation=validate(flow)
 if not validation['valid']:return {'validation':validation,'trace':[],'decision':'error','label':DESTINATIONS['error']}
 e=result['evidence'];when=dt(e['call']['ts']);scenarios=scenarios or {};source_errors=set(source_errors or []);connections=connections if connections is not None else connectors.snapshot(store)
 ctx={'ticket.request_type':e['call']['request_type'],'ticket.requested_minutes':e.get('requested_minutes') or 0,'ticket.authenticators':e.get('requested_authenticators') or 0}
 nodes={n['id']:n for n in flow['nodes']};links={(v['source'],v['port']):v['target'] for v in flow['edges']};current=next(n['id'] for n in flow['nodes'] if n['type']=='trigger');trace=[];decision='error';observed=set();satisfied=set();test_drafts=[]
 for _ in range(45):
  n=nodes[current];c=n['config'];kind=n['type'];port='';summary='';outputs={};owner=KINDS[kind]['owner'];source=None
  operation=connectors.operation_for_node(n);connection=connections.get(connectors.OPERATION_CONNECTOR.get(operation));connection_error=connectors.availability(connection,operation) if operation else None
  if kind=='trigger':port='next' if ctx['ticket.request_type'] in {'mfa_reset','enrollment_exception'} else 'outside';summary='Loaded the source ticket and untrusted request limits.'
  elif kind=='source':
   key=c['connector'];definition=SOURCES[key];source=definition['source'];missing=[field for field in definition['requires'] if ctx.get(field) is not True]
   if connection_error:port='error';summary=connection_error
   elif key in source_errors:port='error';summary='Source unavailable in this test scenario.'
   elif missing:port='error';summary='A matched HR identity is required before this lookup.'
   elif key=='peoplesoft_identity':
    verified=bool(e.get('employee') and e['employee']['status']=='Active' and not e.get('identity_issue'));employee=e.get('employee') or {};outputs={'hr.verified':verified,'hr.department':employee.get('department'),'hr.office':employee.get('office'),'hr.manager_id':employee.get('manager_employee_id')};port='matched' if verified else 'unresolved';summary='One active employee matched.' if verified else e.get('identity_issue') or 'No active identity matched.';observed.add('identity')
    if verified:satisfied.add('identity')
   elif key=='crowdstrike_alerts':
    count=len(e['alerts']);outputs={'security.open_alerts':count};port='alert' if count else 'clear';summary=f'{count} new or in-progress alert(s); all severities included.';observed.add('alerts')
    if not count:satisfied.add('alerts')
   elif key=='peoplesoft_contacts':
    changed=[v for v in e['changes'] if timedelta(0)<=when-dt(v['changed_at'])<=timedelta(days=c.get('days',30)) and v['network']!='corporate' and (c.get('network','off_corporate')!='external' or v['network']!='home_isp')];outputs={'contacts.flagged':len(changed)};port='changed' if changed else 'clear';summary=f'{len(changed)} qualifying phone change(s) in {c.get("days",30)} days.';observed.add('contacts')
    if not changed:satisfied.add('contacts')
   else:
    events=[v for v in e['pre_events'] if timedelta(0)<=when-dt(v['published'])<=timedelta(hours=c.get('hours',168))];count=sum(v.get('securityContext',{}).get('isProxy') is True for v in events);outputs={'okta.proxy_events':count};port='ready';summary=f'{count} proxy event(s). Routing is handled by a downstream condition.';observed.add('okta')
    if not count:satisfied.add('okta')
  elif kind=='condition':
   missing=[rule['field'] for rule in c['rules'] if ctx.get(rule['field']) is None]
   if missing:port='error';summary='Missing evidence: '+', '.join(missing)
   else:
    values=[]
    for rule in c['rules']:
     a=ctx[rule['field']];b=rule['value'];op=rule['operator']
     if isinstance(a,str) and isinstance(b,str):a=a.casefold();b=b.casefold()
     values.append({'eq':lambda:a==b,'neq':lambda:a!=b,'gt':lambda:a>b,'gte':lambda:a>=b,'lt':lambda:a<b,'lte':lambda:a<=b,'contains':lambda:b in a}[op]())
    matched=all(values) if c['match']=='all' else any(values);port='true' if matched else 'false';summary=f'{sum(values)} of {len(values)} conditions matched ({c["match"].upper()}).';outputs={rule['field']:ctx[rule['field']] for rule in c['rules']}
  elif kind=='callback':
   owner='System · HR callback simulator' if c.get('automated') else GROUPS.get(c.get('owner_group','service_desk'),{}).get('name','Assigned group')+' analyst'
   if enforce and (not {'identity','alerts','contacts'}.issubset(satisfied) or 'okta' not in observed):port='error';summary='Required pre-callback gates did not pass. No callback attempted.'
   elif not ctx.get('hr.verified'):port='error';summary='No verified HR identity. No callback attempted.'
   else:
    attempted=[];port='unreachable'
    for phone in e['phones']:
     attempted.append(phone['field'].replace('_phone',''))
     if phone['denied']:port='denied';break
     if phone['confirmed']:port='confirmed';break
    outputs={'callback.confirmed':port=='confirmed'};summary='Recorded callback sequence: '+(' → '.join(attempted) or 'No HR numbers')+'. '+ports(n)[port]+'.';observed.add('callbacks')
    if port=='confirmed':satisfied.add('callbacks')
  elif kind=='approval':
   at=c['approver_type'];reply=e.get('manager_reply') or {};wait=reply.get('response_after_minutes');owner='HR manager' if at=='hr_manager' else GROUPS.get(c['approver_id'],{}).get('name',c['approver_id']);source='simulators/teams_manager_approvals.json' if at=='hr_manager' else 'Explicit test response'
   valid=True
   if enforce and not ctx.get('callback.confirmed'):port='unavailable';summary='A confirming HR callback is required before requesting manager approval.'
   elif connection_error:port='unavailable';summary=connection_error
   elif at=='hr_manager':
    manager=e.get('manager');valid=bool(ctx.get('hr.verified') and manager and manager.get('status')=='Active' and not e.get('manager_absent'))
    port='unavailable' if not valid or reply.get('response') in {'unavailable','auto_reply_out_of_office'} else 'timeout' if wait is None or wait>c['timeout'] or reply.get('response') in {'no_reply','no_response'} else 'approved' if reply.get('response')=='approve' else 'denied' if reply.get('response')=='deny' else 'unavailable';observed.add('manager')
    summary=f'HR manager response: {reply.get("response","unavailable")} · {wait if wait is not None else "no"} min / {c["timeout"]} min limit.'
    if port=='approved':satisfied.add('manager')
   else:
    person=store.user(c['approver_id']) if at=='user' else None;members=[u for u in store.users() if u['active'] and c['approver_id'] in u['groups']] if at=='group' else []
    if person:owner=person['name']
    valid=bool(person and person['active']) if at=='user' else bool(members)
    port=scenarios.get(current,'pending') if valid else 'unavailable';summary='Selected approver: '+(person['name'] if person else c['approver_id'])+'. '+('Waiting for a test response; no message sent.' if port=='pending' else 'Explicit simulated response: '+port+'.')
   outputs={'approval.approved':port=='approved'}
  elif kind in actions.KINDS:
   if connection_error:port='error';summary=connection_error
   else:port='pending';summary='Action ready for review. Flow simulation pauses here without sending a request or message.'
  elif kind=='agent':
   port='ready';summary='Agent-in-the-loop: generate explicitly in the inspector. No model call or delivery during simulation.';outputs={'agent.response':'Not generated in simulation'}
  elif kind=='draft':
   context={'ticket':e['ticket']['number'],'request_type':e['call']['request_type'],'callback_confirmed':ctx.get('callback.confirmed',False),'workflow_status':'Flow test in progress; no ticket action performed','analyst_review':'pending'};draft=message_templates(context)[c['kind']];test_drafts.append({'node_id':current,**draft,'mode':'Template preview · human review required'});port='ready';summary='Prepared a '+c['kind'].replace('_',' ')+' draft. No model call or external message.'
  elif kind=='analyst_review':port='next';summary='Post-check approval checkpoint. The analyst reviews the evidence packet; this simulation does not approve it.';outputs={'analyst.review':'Pending explicit authenticated approval'}
  elif kind=='record':port='next';summary='Decision, evidence, actor, and policy version are recorded during a ticket run. Simulation writes no ticket record.'
  elif kind=='route':decision=c['destination'];summary='Proposed destination: '+DESTINATIONS[decision]+'. No ticket action performed.'
  ctx.update(outputs);trace.append({'node_id':current,'label':n['label'],'type':kind,'port':port,'port_label':ports(n).get(port,port),'summary':summary,'outputs':redact(outputs),'owner':owner,'source':source,'connection':{'id':connection['id'],'name':connection['name'],'version':connection['version'],'operation':operation,'mode':'demo'} if connection else None})
  if kind=='route':break
  if port=='pending':decision='pending';break
  current=links.get((current,port))
  if not current:decision='error';break
 missing=sorted({'identity','alerts','contacts','okta','callbacks','manager'}-satisfied) if decision=='grant' else []
 unsafe=decision=='grant' and (result['decision']!='grant' or bool(missing))
 return {'validation':validation,'decision':decision,'label':('Action review required' if decision=='pending' and trace[-1]['type'] in actions.KINDS else DESTINATIONS[decision]),'trace':trace,'drafts':test_drafts,'baseline':{'decision':result['decision'],'label':DESTINATIONS[result['decision']],'rule':result['rule'],'reason':result['reasons'][0]},'changed':decision!=result['decision'],'guardrails':{'unsafe_candidate':unsafe,'missing_checks':missing,'message':'This route lacks required verification evidence.' if missing else 'SPEC would block this exception candidate.' if unsafe else 'Simulation only. Ticket execution uses the enabled policy with SPEC v2 guardrails.'},'call_id':result['call_id'],'ticket':e['ticket']['number'],'mode':'Source-backed simulation','external_actions':0}

def fingerprint(document):
 """The content fingerprint of a policy document (layout, description and node positions do not count). Stored with every publication and
 recorded in the policy audit events, so an auditor can later prove which content governed a run."""
 import hashlib
 meaningful={k:v for k,v in document.items() if k not in {'layout','description'}}
 meaningful['nodes']=[{k:v for k,v in n.items() if k not in {'x','y'}} for n in document['nodes']]
 return hashlib.sha256(json.dumps(meaningful,sort_keys=True).encode()).hexdigest()

def ensure_store(store):
 with store.connect() as db:db.execute('CREATE TABLE IF NOT EXISTS flow_drafts(id TEXT PRIMARY KEY,owner_id TEXT NOT NULL,name TEXT NOT NULL,document TEXT NOT NULL,version INTEGER NOT NULL,updated_at TEXT NOT NULL)')

def drafts(store):
 ensure_store(store)
 with store.connect() as db:return [dict(row,document=json.loads(row['document'])) for row in db.execute('SELECT * FROM flow_drafts ORDER BY updated_at DESC LIMIT 100')]

def save(store,actor,document,id=None,version=None):
 if 'policy:simulate' not in actor['permissions']:raise Denied('Your role cannot save flow drafts.')
 # Incomplete graphs can be saved; malformed or oversized documents cannot.
 if not isinstance(document,dict) or len(json.dumps(document))>55000 or not isinstance(document.get('nodes'),list) or len(document['nodes'])>45 or not isinstance(document.get('edges'),list) or len(document['edges'])>180 or document.get('schema_version')!=1:raise ValueError('Invalid or oversized flow document.')
 if not isinstance(document.get('name'),str) or not 1<=len(document['name'].strip())<=100:raise ValueError('Give the flow a name of 1–100 characters.')
 checked=validate(document)
 if any(issue['level']=='error' and issue.get('code')!='graph' for issue in checked['issues']):raise ValueError('Fix malformed component settings before saving this draft.')
 ensure_store(store)
 with store.connect() as db:
  db.execute('BEGIN IMMEDIATE');row=db.execute('SELECT * FROM flow_drafts WHERE id=?',(id,)).fetchone() if id else None
  if id and not row:raise ValueError('Flow draft not found.')
  if row and row['owner_id']!=actor['id']:raise Denied('Save a copy to edit another author’s flow.')
  if row and row['version']!=version:raise Conflict('This draft changed elsewhere. Reload it or save a copy.')
  next_version=row['version']+1 if row else 1;id=id or str(uuid.uuid4());now=store.now()
  db.execute('INSERT OR REPLACE INTO flow_drafts VALUES(?,?,?,?,?,?)',(id,actor['id'],document['name'].strip(),json.dumps(document),next_version,now));store._event(db,actor,'flow.draft_saved',id,{'version':row['version'] if row else None},{'version':next_version,'name':document['name'],'fingerprint':fingerprint(document)})
 return {'id':id,'owner_id':actor['id'],'name':document['name'],'document':document,'version':next_version,'updated_at':now}
