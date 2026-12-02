"""Workspace connector registry. Local snapshot adapters only; no network or secrets."""
import json
import os
import re
from urllib.parse import urlsplit
from organization import GROUPS,Conflict,Denied

CATALOG={
 'peoplesoft':{'name':'PeopleSoft','category':'HR & identity','mark':'PS','description':'Employee identity and contact history from the authoritative HR records.','owner_group':'iam','operations':[
  {'id':'peoplesoft_identity','name':'Look up employee','description':'Resolve an active employee and their HR manager.','kind':'source','source':'hr_directory.csv','collection':'hr','inputs':['Claimed employee ID','Claimed name'],'outputs':['hr.verified','hr.department','hr.office','hr.manager_id'],'spec':'FR-3 · R1'},
  {'id':'peoplesoft_contacts','name':'Read contact changes','description':'Inspect phone changes and the network where each change originated.','kind':'source','source':'hr_contact_changes.csv','collection':'changes','inputs':['Matched employee'],'outputs':['contacts.flagged'],'spec':'FR-5 · R3'}]},
 'crowdstrike':{'name':'CrowdStrike Falcon','category':'Endpoint security','mark':'CF','description':'Open security alerts for the matched employee, across every severity.','owner_group':'soc','operations':[
  {'id':'crowdstrike_alerts','name':'Read open alerts','description':'Find new or in-progress alerts for the matched employee.','kind':'source','source':'crowdstrike_alerts.json','collection':'alerts','inputs':['Matched employee'],'outputs':['security.open_alerts'],'spec':'FR-4 · R2'}]},
 'okta':{'name':'Okta','category':'Identity provider','mark':'O','description':'Sign-in events and device context used to assess the verification request.','owner_group':'iam','operations':[
  {'id':'okta_activity','name':'Read sign-in activity','description':'Collect sign-in context and proxy activity for a later decision.','kind':'source','source':'okta_system_log.jsonl + okta_devices.csv','collection':'events','inputs':['Matched employee'],'outputs':['okta.proxy_events'],'spec':'FR-6 · R8'}]},
 'teams':{'name':'Microsoft Teams','category':'Communication','mark':'T','description':'Recorded manager responses for approval steps. Flow tests do not send messages.','owner_group':'service_desk','operations':[
  {'id':'teams_approval','name':'Collect approval response','description':'Read the recorded HR manager response, or wait for an explicit user/group test response.','kind':'approval','source':'simulators/teams_manager_approvals.json','collection':'managers','inputs':['HR manager or selected approver','Response deadline'],'outputs':['approval.approved'],'spec':'FR-8 · R6'}]}
}
CATALOG['teams']['operations'].append({'id':'teams_message','name':'Send instant message','description':'Post a customized message through a Teams Workflow webhook.','kind':'message','inputs':['Message body'],'outputs':['delivery.status'],'spec':'User-requested action'})
CATALOG.update({
 'slack':{'name':'Slack','category':'Communication','mark':'S','description':'Customized messages delivered to a Slack channel through an incoming webhook.','owner_group':'service_desk','operations':[{'id':'slack_message','name':'Send instant message','description':'Post a customized message to the channel linked to the webhook.','kind':'message','inputs':['Message body'],'outputs':['delivery.status'],'spec':'User-requested action'}]},
 'email':{'name':'Email','category':'Communication','mark':'@','description':'Send a customized email using a configured SMTP connection.','owner_group':'service_desk','operations':[{'id':'email_send','name':'Send email','description':'Send plain-text email with a customized recipient, subject, and body.','kind':'email','inputs':['To','Subject','Message body'],'outputs':['delivery.status'],'spec':'User-requested action'}]},
 'web':{'name':'Web Request','category':'HTTP & APIs','mark':'{}','description':'Call an API with an explicit method, path, headers, and JSON body.','owner_group':'iam','operations':[{'id':'web_request','name':'Custom Web Request / API Call','description':'Send an HTTP request and inspect its status, duration, and response.','kind':'request','inputs':['Method','Path','Headers','JSON body'],'outputs':['http.status','http.body'],'spec':'User-requested action'}]}
})
OPERATION_CONNECTOR={operation['id']:id for id,provider in CATALOG.items() for operation in provider['operations']}
DELIVERY_DEFAULTS={'web':{'delivery_mode':'local','base_url':'','secret_ref':'CALDERWICK_HTTP_TOKEN','destination_label':'Local request inspector'},'email':{'delivery_mode':'local','secret_ref':'CALDERWICK_SMTP','destination_label':'Local email outbox'},'slack':{'delivery_mode':'local','secret_ref':'CALDERWICK_SLACK_WEBHOOK','destination_label':'Local Slack outbox'},'teams':{'delivery_mode':'local','secret_ref':'CALDERWICK_TEAMS_WEBHOOK','destination_label':'Local Teams outbox'}}

def operation_for_node(node):
 if node.get('type')=='source':return node.get('config',{}).get('connector')
 if node.get('type')=='approval':return 'teams_approval'
 if node.get('type')=='request':return 'web_request'
 if node.get('type')=='email':return 'email_send'
 if node.get('type')=='message':return 'slack_message' if node.get('config',{}).get('connection_id')=='slack' else 'teams_message'
 return None

def ensure_store(store):
 with store.connect() as db:
  db.execute('CREATE TABLE IF NOT EXISTS connectors(id TEXT PRIMARY KEY,name TEXT NOT NULL,owner_group TEXT NOT NULL,description TEXT NOT NULL,enabled INTEGER NOT NULL,operations TEXT NOT NULL,version INTEGER NOT NULL,updated_at TEXT NOT NULL,updated_by TEXT,last_check TEXT)')
  if 'settings' not in {row['name'] for row in db.execute('PRAGMA table_info(connectors)')}:db.execute("ALTER TABLE connectors ADD COLUMN settings TEXT NOT NULL DEFAULT '{}'")
  for id,provider in CATALOG.items():
   db.execute('INSERT OR IGNORE INTO connectors(id,name,owner_group,description,enabled,operations,version,updated_at,updated_by,last_check,settings) VALUES(?,?,?,?,?,?,?,?,?,?,?)',(id,provider['name']+' · Demo',provider['owner_group'],'',1,json.dumps([operation['id'] for operation in provider['operations']]),1,store.now(),None,None,json.dumps(DELIVERY_DEFAULTS.get(id,{}))))

def _row(row):return dict(row,enabled=bool(row['enabled']),operations=json.loads(row['operations']),last_check=json.loads(row['last_check']) if row['last_check'] else None,settings={**DELIVERY_DEFAULTS.get(row['id'],{}),**json.loads(row['settings'])},mode='demo')

def credential_status(id,settings):
 if settings.get('delivery_mode')!='live':return {'ready':True,'required':[],'missing':[]}
 ref=settings.get('secret_ref','');required=[ref+suffix for suffix in ['_HOST','_FROM','_USERNAME','_PASSWORD']] if id=='email' else [ref] if id in {'slack','teams'} else []
 return {'ready':not any(not os.getenv(name) for name in required),'required':required,'missing':[name for name in required if not os.getenv(name)],'optional_token_present':bool(os.getenv(ref)) if id=='web' else False}

def snapshot(store):
 ensure_store(store)
 with store.connect() as db:return {row['id']:_row(row) for row in db.execute('SELECT * FROM connectors')}

def availability(config,operation):
 if not config:return 'Connection is not configured.'
 if not config['enabled']:return 'Connection is disabled for flow tests.'
 if operation not in config['operations']:return 'This operation is disabled on the connection.'
 if operation in {'web_request','email_send','slack_message','teams_message'} and not credential_status(config['id'],config['settings'])['ready']:return 'Live delivery is missing its server credential references. Configure the connection first.'
 return None

def usage_for(id,flows):
 rows=[]
 for flow in flows:
  steps=[{'id':node['id'],'name':node['label'],'operation':operation_for_node(node)} for node in flow['document']['nodes'] if OPERATION_CONNECTOR.get(operation_for_node(node))==id]
  if steps:rows.append({'id':flow['id'],'name':flow['name'],'version':flow.get('version'),'owner_id':flow.get('owner_id'),'steps':steps,'template':flow.get('template',False)})
 return rows

def catalog(store,data,flows):
 configs=snapshot(store);items=[]
 for id,provider in CATALOG.items():
  config=configs[id];operations=[dict(operation,enabled=operation['id'] in config['operations'],record_count=len(getattr(data,operation.get('collection',''),[]))) for operation in provider['operations']]
  items.append(dict(id=id,provider=provider['name'],category=provider['category'],mark=provider['mark'],summary=provider['description'],config=config,operations=operations,usage=usage_for(id,flows),status='disabled' if not config['enabled'] else 'restricted' if not config['operations'] or not credential_status(id,config['settings'])['ready'] else 'ready',credentials=credential_status(id,config['settings']),authentication='Local source snapshots · No credentials',transport='Indexed demo adapter'))
 return {'connectors':items,'groups':[dict(id=id,**group) for id,group in GROUPS.items()],'people':store.users(),'scope':'Flow tests and dataset comparisons. Ticket execution stays on SPEC v2.'}

def save(store,actor,id,*,name,owner_group,description,enabled,operations,version,settings=None):
 if 'connectors:manage' not in actor['permissions']:raise Denied('Your role can inspect and use connectors. An IAM lead manages their configuration.')
 if id not in CATALOG:raise ValueError('Unknown connector.')
 if not isinstance(name,str) or not 1<=len(name.strip())<=80:raise ValueError('Use a connection name of 1–80 characters.')
 if owner_group not in GROUPS:raise ValueError('Choose a workspace owner group.')
 if not isinstance(description,str) or len(description)>300:raise ValueError('Connection notes must be 300 characters or fewer.')
 allowed={operation['id'] for operation in CATALOG[id]['operations']}
 if not isinstance(operations,list) or any(not isinstance(operation,str) or operation not in allowed for operation in operations) or len(operations)!=len(set(operations)):raise ValueError('Choose unique operations supported by this connector.')
 if type(enabled) is not bool or type(version) is not int or version<1:raise ValueError('Use a valid connection state and version.')
 settings=settings if settings is not None else DELIVERY_DEFAULTS.get(id,{})
 if not isinstance(settings,dict) or set(settings)-set(DELIVERY_DEFAULTS.get(id,{})):raise ValueError('Unsupported connection setting.')
 settings={**DELIVERY_DEFAULTS.get(id,{}),**settings}
 if settings:
  if not isinstance(settings['delivery_mode'],str) or settings['delivery_mode'] not in {'local','live'}:raise ValueError('Choose local or live delivery.')
  if not isinstance(settings['secret_ref'],str) or not re.fullmatch(r'CALDERWICK_[A-Z0-9_]{1,70}',settings['secret_ref']):raise ValueError('Use a CALDERWICK_ environment-variable name, not a credential value.')
  if not isinstance(settings['destination_label'],str) or len(settings['destination_label'])>100:raise ValueError('Destination labels must be 100 characters or fewer.')
  if id=='web':
   if not isinstance(settings['base_url'],str):raise ValueError('Enter a text API base URL.')
   url=urlsplit(settings['base_url'])
   if len(settings['base_url'])>500 or settings['delivery_mode']=='live' and (url.scheme!='https' or not url.hostname or url.username or url.password or url.query or url.fragment or url.port not in {None,443}):raise ValueError('Use an HTTPS API base URL without credentials, query parameters, or a custom port.')
 ensure_store(store)
 with store.connect() as db:
  db.execute('BEGIN IMMEDIATE');before=_row(db.execute('SELECT * FROM connectors WHERE id=?',(id,)).fetchone())
  if before['version']!=version:raise Conflict('This connection changed elsewhere. Reload its configuration before saving.')
  db.execute('UPDATE connectors SET name=?,owner_group=?,description=?,enabled=?,operations=?,settings=?,version=version+1,updated_at=?,updated_by=?,last_check=NULL WHERE id=?',(name.strip(),owner_group,description.strip(),int(enabled),json.dumps(operations),json.dumps(settings),store.now(),actor['id'],id))
  after=_row(db.execute('SELECT * FROM connectors WHERE id=?',(id,)).fetchone())
  keys=['name','owner_group','description','enabled','operations','settings','version'];store._event(db,actor,'connector.updated',id,{key:before[key] for key in keys},{key:after[key] for key in keys})
 return dict(after,credentials=credential_status(id,after['settings']))

def check(store,data,actor,id,version):
 if 'connectors:test' not in actor['permissions']:raise Denied('Your role can inspect connector checks but cannot run them.')
 if id not in CATALOG:raise ValueError('Unknown connector.')
 ensure_store(store)
 with store.connect() as db:
  db.execute('BEGIN IMMEDIATE');config=_row(db.execute('SELECT * FROM connectors WHERE id=?',(id,)).fetchone())
  if config['version']!=version:raise Conflict('Configuration changed. Reload it before running a check.')
  checks=[]
  for operation in CATALOG[id]['operations']:
   reason=availability(config,operation['id']);records=len(getattr(data,operation.get('collection',''),[]));credentials=credential_status(id,config['settings']);is_action=operation['kind'] in {'request','email','message'}
   ready=credentials['ready'] if is_action else bool(records)
   message=('Local execution is available.' if config['settings'].get('delivery_mode')!='live' else 'Credential references found. Delivery has not been tested.') if is_action and ready else 'Missing environment variables: '+', '.join(credentials['missing']) if is_action else f'{records} source records indexed.' if records else 'No source records were indexed.'
   checks.append({'operation':operation['id'],'name':operation['name'],'status':'disabled' if reason else 'passed' if ready else 'failed','message':reason or message,'records':records,'source':operation.get('source','Delivery adapter')})
  report={'checked_at':store.now(),'actor_id':actor['id'],'version':version,'status':'passed' if any(item['status']=='passed' for item in checks) and not any(item['status']=='failed' for item in checks) else 'unavailable','checks':checks,'scope':'Local adapter only. Vendor authentication and network connectivity were not tested.','external_actions':0}
  db.execute('UPDATE connectors SET last_check=? WHERE id=?',(json.dumps(report),id));store._event(db,actor,'connector.checked',id,{},dict(status=report['status'],version=version))
 return report
