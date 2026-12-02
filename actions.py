"""Explicit, reviewed action execution, separate from side-effect-free graph tests."""
import hashlib
import http.client
import ipaddress
import json
import os
import re
import secrets
import smtplib
import socket
import ssl
import time
from email.message import EmailMessage
from urllib.parse import urlsplit,quote,unquote
import connectors
from claims import redact
from organization import Conflict,Denied

INSPECTOR_TOKEN=secrets.token_urlsafe(32)
INSPECTOR_PORT=None     # set by server.py when this process is the one listening (python server.py); never assume the live server's port
VARIABLES={'agentResponse':'Persisted agent response','ticket.number':'Source ticket number','ticket.name':'Caller’s claimed name (unverified)','ticket.request_type':'Requested service'}
METHODS={'GET','POST','PUT','PATCH','DELETE'}
KINDS={'request','email','message'}

def validate_config(kind,config):
 errors=[]
 if not isinstance(kind,str) or kind not in KINDS or not isinstance(config,dict):return ['Choose a supported action.']
 fields={'request':{'method':12,'path':1000,'headers':4000,'body':16000},'email':{'to':1000,'subject':200,'body':16000},'message':{'connection_id':20,'body':16000}}[kind]
 for name,limit in fields.items():
  if not isinstance(config.get(name),str) or len(config[name])>limit:errors.append(f'{name.title()} must be text of at most {limit} characters.')
 if errors:return errors
 if 'agentResponse' in ''.join(str(v) for v in config.values()):
  if kind not in {'email','message'} or not isinstance(config.get('agent_response_id'),str):errors.append('Insert a generated agent response into a message or email first.')
  if any('agentResponse' in str(v) for k,v in config.items() if k!='body'):errors.append('Agent responses are supported only in message bodies.')
 if kind=='request':
  if config['method'] not in METHODS:errors.append('Choose GET, POST, PUT, PATCH, or DELETE.')
  path=config['path']
  try:parts=urlsplit(path)
  except ValueError:return ['Use a valid relative API path.']
  if not path.startswith('/') or path.startswith('//') or parts.scheme or parts.netloc or parts.fragment or any(char in path for char in '\r\n\\') or '..' in unquote(parts.path).split('/'):errors.append('Use a relative API path beginning with /, without a hostname or parent traversal.')
  try:
   headers=json.loads(config['headers'] or '{}')
   if not isinstance(headers,dict) or len(headers)>15:raise ValueError()
   for key,value in headers.items():
    if not re.fullmatch(r'[A-Za-z0-9-]{1,60}',key) or not isinstance(value,str) or len(value)>1000 or '\n' in value or '\r' in value or key.lower() in {'host','authorization','cookie','content-length','connection','transfer-encoding','proxy-authorization','x-api-key','api-key'}:raise ValueError()
  except (ValueError,TypeError):errors.append('Headers must be a JSON object of text values. Configure credentials on the connection; authentication and transport headers are reserved.')
  try:
   if config['body'].strip():json.loads(config['body'])
  except ValueError:errors.append('Request body must be valid JSON. Put text variables inside JSON strings.')
  if config['method']=='GET' and config['body'].strip():errors.append('GET requests do not use a request body.')
 elif kind=='email':
  recipients=[item.strip() for item in config['to'].split(',')]
  if not 1<=len(recipients)<=10 or any(not re.fullmatch(r'[^\s@,<>]+@[^\s@,<>]+\.[^\s@,<>]+',item) for item in recipients):errors.append('Enter 1–10 email addresses, separated by commas.')
  if not config['subject'].strip() or any(char in config['subject'] for char in '\r\n'):errors.append('Enter a subject without line breaks.')
 elif config['connection_id'] not in {'slack','teams'}:errors.append('Choose Slack or Teams.')
 if kind in {'email','message'} and not config['body'].strip():errors.append('Enter a message body.')
 for text in config.values():
  if isinstance(text,str):
   for variable in re.findall(r'\{\{\s*([^{}]+?)\s*\}\}',text):
    if variable not in VARIABLES:errors.append('Unknown variable: '+variable)
 return errors

def render(value,variables):
 if isinstance(value,str):return re.sub(r'\{\{\s*([^{}]+?)\s*\}\}',lambda match:str(variables[match[1]]),value)
 if isinstance(value,list):return [render(item,variables) for item in value]
 if isinstance(value,dict):return {key:render(item,variables) for key,item in value.items()}
 return value

def prepare(store,data,kind,config,call_id):
 errors=validate_config(kind,config)
 if errors:raise ValueError(' '.join(errors))
 if call_id not in data.call_map:raise ValueError('Unknown source ticket.')
 call=data.call_map[call_id];ticket=data.tickets[call_id];variables={'ticket.number':ticket['number'],'ticket.name':call['claimed_name'],'ticket.request_type':call['request_type']}
 operation=connectors.operation_for_node({'type':kind,'config':config});id=connectors.OPERATION_CONNECTOR[operation];connection=connectors.snapshot(store)[id];reason=connectors.availability(connection,operation)
 if reason:raise ValueError(reason)
 settings=connection['settings'];live=settings.get('delivery_mode')=='live';credentials=connectors.credential_status(id,settings)
 if not credentials['ready']:raise ValueError('Configure the connection first. Missing environment variables: '+', '.join(credentials['missing']))
 provenance=None
 if 'agentResponse' in config.get('body',''):
  from flow_agent import load_response
  provenance=load_response(store,config['agent_response_id'],call_id,kind)
  variables['agentResponse']=provenance['body']
 values=render(config,variables)
 if kind=='request':
  body=render(json.loads(config['body']),variables) if config['body'].strip() else None
  headers=render(json.loads(config['headers'] or '{}'),variables)
  if any('\r' in value or '\n' in value for value in headers.values()):raise ValueError('Resolved header values cannot contain line breaks.')
  path=quote(values['path'],safe='/?&=:%+$,;@-_.~');destination=settings['base_url'].rstrip('/')+path if live else 'Local request inspector'+path
  payload={'method':config['method'],'path':path,'headers':headers,'body':body}
 else:
  payload={key:values[key] for key in (['to','subject','body'] if kind=='email' else ['body'])};destination=values['to'] if kind=='email' else settings['destination_label']
  if kind=='email' and any(char in payload['subject'] for char in '\r\n'):raise ValueError('The resolved email subject contains a line break.')
 # Fingerprints bind review to the saved configuration, exact rendered data, and secret target.
 target=os.getenv(settings['secret_ref'],'') if live and id in {'slack','teams'} else settings.get('base_url','')
 fingerprint=hashlib.sha256(json.dumps([kind,payload,connection,target,provenance],sort_keys=True).encode()).hexdigest()
 return {'agent_response':provenance,'kind':kind,'connection_id':id,'connection_name':connection['name'],'connection_version':connection['version'],'mode':'live' if live else 'local','destination':destination,'payload':payload,'fingerprint':fingerprint,'ticket':ticket['number'],'notice':'Runs this action once, independently of the graph. Flow tests and dataset comparisons never send.'}

def _public_target(url):
 parts=urlsplit(url)
 if parts.scheme!='https' or not parts.hostname or parts.username or parts.password or parts.port not in {None,443}:raise ValueError('Live HTTP delivery requires an HTTPS endpoint on port 443 without URL credentials.')
 addresses=list(dict.fromkeys(result[4][0] for result in socket.getaddrinfo(parts.hostname,443,type=socket.SOCK_STREAM)))
 if not addresses or any(not ipaddress.ip_address(address).is_global for address in addresses):raise ValueError('The endpoint must resolve only to public IP addresses. Private, loopback, and metadata endpoints are blocked.')
 return parts,addresses[0]

class PinnedHTTPS(http.client.HTTPSConnection):
 def __init__(self,host,address):super().__init__(host,timeout=10,context=ssl.create_default_context());self.address=address
 def connect(self):
  self.sock=socket.create_connection((self.address,443),self.timeout)
  self.sock=self._context.wrap_socket(self.sock,server_hostname=self.host)

def request(url,method,payload,headers=None,local=False):
 if local:
  if not INSPECTOR_PORT:raise ValueError('The local request inspector is not listening in this process.')
  connection=http.client.HTTPConnection('127.0.0.1',INSPECTOR_PORT,timeout=10);path='/api/actions/echo?path='+quote(url,safe='');headers={**(headers or {}),'X-Console-Request':'1','X-Action-Inspector':INSPECTOR_TOKEN}
 else:
  parts,address=_public_target(url);connection=PinnedHTTPS(parts.hostname,address);path=parts.path or '/';path+=('?'+parts.query) if parts.query else ''
 encoded=json.dumps(payload).encode() if payload is not None else None
 if encoded and len(encoded)>32768:raise ValueError('The rendered request exceeds 32 KB.')
 try:
  connection.request(method,path,body=encoded,headers={'Content-Type':'application/json','Accept':'application/json',**(headers or {})});response=connection.getresponse();raw=response.read(65537);body=raw[:65536].decode('utf-8',errors='replace')
  try:body=json.loads(body)
  except ValueError:pass
  return {'status_code':response.status,'body':body,'truncated':len(raw)>65536,'content_type':response.getheader('Content-Type',''),'redirect_followed':False}
 finally:connection.close()

def _smtp(payload,settings):
 ref=settings['secret_ref'];host=os.environ[ref+'_HOST'];sender=os.environ[ref+'_FROM'];port=int(os.getenv(ref+'_PORT','465'))
 if port not in {465,587}:raise ValueError('SMTP requires TLS on port 465 or STARTTLS on port 587.')
 if any(char in sender for char in '\r\n'):raise ValueError('The configured sender is invalid.')
 message=EmailMessage();message['From']=sender;message['To']=payload['to'];message['Subject']=payload['subject'];message.set_content(payload['body'])
 client=smtplib.SMTP_SSL(host,port,timeout=10,context=ssl.create_default_context()) if port==465 else smtplib.SMTP(host,port,timeout=10)
 with client:
  if port==587:client.starttls(context=ssl.create_default_context())
  client.login(os.environ[ref+'_USERNAME'],os.environ[ref+'_PASSWORD']);refused=client.send_message(message)
 return {'status_code':250 if not refused else 207,'body':{'accepted':not bool(refused),'refused_count':len(refused)}}

def _sanitize(value,secrets_to_remove=()):
 def hide_fields(item):
  if isinstance(item,dict):return {key:'[credential redacted]' if re.search(r'password|secret|token|authorization|cookie|api[_-]?key',key,re.I) else hide_fields(child) for key,child in item.items()}
  if isinstance(item,list):return [hide_fields(child) for child in item]
  return item
 value=hide_fields(value)
 text=json.dumps(value,ensure_ascii=False)
 for secret in secrets_to_remove:
  if secret:text=text.replace(json.dumps(secret,ensure_ascii=False)[1:-1],'[credential redacted]')
 return redact(json.loads(text))

def ensure_store(store):
 with store.connect() as db:db.execute('CREATE TABLE IF NOT EXISTS action_runs(id INTEGER PRIMARY KEY AUTOINCREMENT,actor_id TEXT NOT NULL,request_id TEXT NOT NULL,fingerprint TEXT NOT NULL,connection_id TEXT NOT NULL,status TEXT NOT NULL,created_at TEXT NOT NULL,result TEXT,UNIQUE(actor_id,request_id))')

def execute(store,data,actor,*,kind,config,call_id,fingerprint,request_id,confirmed):
 if 'actions:execute' not in actor['permissions']:raise Denied('Your role can design actions but cannot execute them.')
 if confirmed is not True:raise ValueError('Review and confirm the action before execution.')
 preview=prepare(store,data,kind,config,call_id)
 if not secrets.compare_digest(preview['fingerprint'],fingerprint):raise Conflict('The action or connection changed. Preview the current action before executing.')
 ensure_store(store)
 with store.connect() as db:
  db.execute('BEGIN IMMEDIATE');previous=db.execute('SELECT * FROM action_runs WHERE actor_id=? AND request_id=?',(actor['id'],request_id)).fetchone()
  if previous:
   if previous['fingerprint']!=fingerprint:raise Conflict('This request ID was already used for a different action.')
   if not previous['result']:raise Conflict('This action is already running or its outcome is unknown. Check the action history before retrying.')
   return dict(json.loads(previous['result']),replayed=True)
  cursor=db.execute('INSERT INTO action_runs(actor_id,request_id,fingerprint,connection_id,status,created_at) VALUES(?,?,?,?,?,?)',(actor['id'],request_id,fingerprint,preview['connection_id'],'running',store.now()));run_id=cursor.lastrowid
  # Write-ahead audit: the request is recorded in the same transaction as the running row and BEFORE anything is delivered. If the audit event
  # cannot be written nothing is delivered; if the process dies mid-delivery the log still shows what was attempted and that the outcome is unknown.
  store._event(db,actor,'action.requested',str(run_id),{},dict(kind=kind,connection_id=preview['connection_id'],mode=preview['mode'],version=preview['connection_version']))
 connection=connectors.snapshot(store)[preview['connection_id']];settings=connection['settings'];payload=preview['payload'];start=time.monotonic();known_secrets=[]
 try:
  # A config change between review and execution must never redirect a delivery.
  if connection['version']!=preview['connection_version']:raise Conflict('The connection changed. Preview again.')
  if kind=='request':
   headers=dict(payload['headers']);token=os.getenv(settings['secret_ref'],'') if preview['mode']=='live' else ''
   if token:headers['Authorization']='Bearer '+token;known_secrets.append(token)
   response=request(preview['destination'] if preview['mode']=='live' else payload['path'],payload['method'],payload['body'],headers,local=preview['mode']=='local')
  elif preview['mode']=='local':response={'status_code':202,'body':{'captured':True,'destination':preview['destination'],'message':payload,'external_delivery':False}}
  elif kind=='email':
   known_secrets.append(os.getenv(settings['secret_ref']+'_PASSWORD',''));response=_smtp(payload,settings)
  else:
   webhook=os.environ[settings['secret_ref']];known_secrets.append(webhook)
   message={'text':payload['body']} if preview['connection_id']=='slack' else {'type':'message','attachments':[{'contentType':'application/vnd.microsoft.card.adaptive','content':{'type':'AdaptiveCard','version':'1.2','body':[{'type':'TextBlock','text':payload['body'],'wrap':True}]}}]}
   response=request(webhook,'POST',message)
  status='succeeded' if 200<=response['status_code']<300 and response['status_code']!=207 else 'failed'
  result={'id':run_id,'status':status,'mode':preview['mode'],'connection_id':preview['connection_id'],'connection_version':preview['connection_version'],'kind':kind,'destination':preview['destination'],'ticket':preview['ticket'],'response':_sanitize(response,known_secrets),'duration_ms':round((time.monotonic()-start)*1000),'recorded_at':store.now(),'actor_id':actor['id'],'external_delivery':preview['mode']=='live','replayed':False}
 except Exception as error:
  # Do not expose URLs, credential material, SMTP responses, or request headers from exceptions.
  safe_message=str(error) if isinstance(error,(ValueError,Conflict)) else 'Delivery failed or timed out. Its external outcome may be unknown; check the destination before retrying.'
  result={'id':run_id,'status':'failed','mode':preview['mode'],'kind':kind,'connection_id':preview['connection_id'],'connection_version':preview['connection_version'],'error':_sanitize(safe_message,known_secrets),'duration_ms':round((time.monotonic()-start)*1000),'recorded_at':store.now(),'actor_id':actor['id'],'replayed':False}
 if preview.get('agent_response'):result['agent_response']={k:preview['agent_response'][k] for k in ['id','node_id','task','mode','model','actor_id','created_at']}
 with store.connect() as db:
  db.execute('UPDATE action_runs SET status=?,result=? WHERE id=?',(result['status'],json.dumps(result),run_id));store._event(db,actor,'action.executed',str(run_id),{},dict(kind=kind,connection_id=preview['connection_id'],mode=preview['mode'],status=result['status'],version=preview['connection_version']))
 return result

def history(store):
 ensure_store(store)
 with store.connect() as db:return [dict(json.loads(row['result'])) if row['result'] else {'id':row['id'],'status':row['status'],'actor_id':row['actor_id'],'recorded_at':row['created_at'],'connection_id':row['connection_id']} for row in db.execute('SELECT * FROM action_runs ORDER BY id DESC LIMIT 50')]
