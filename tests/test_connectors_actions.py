import copy,json,os,tempfile,threading,unittest
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch,MagicMock
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'.vendor'))
import server,identity,audit,connectors,actions,flow_lab
from organization import Workspace,Conflict,Denied
from fastapi.testclient import TestClient

HTTP_CONFIG={'method':'POST','path':'/requests','headers':'{"X-Ticket":"{{ticket.number}}"}','body':'{"ticket":"{{ticket.number}}"}'}
EMAIL_CONFIG={'to':'analyst@example.com','subject':'Review {{ticket.number}}','body':'Hello {{ticket.name}}, please review this request.'}

class ConnectorActionTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.store=Workspace(Path(self.temp.name)/'workspace.sqlite3');self.dana=self.store.user('dana.whitfield');self.luis=self.store.user('luis.ortega')
 def tearDown(self):self.temp.cleanup()
 def save(self,id,**changes):
  config=connectors.snapshot(self.store)[id];body={key:config[key] for key in ['name','owner_group','description','enabled','operations','version','settings']};body.update(changes);return connectors.save(self.store,self.dana,id,**body)
 def prepare(self,kind='request',config=None):return actions.prepare(self.store,server.data,kind,config or HTTP_CONFIG,'CALL-1385626')
 def execute(self,kind='request',config=None,request_id='test-request-0001',**extra):
  preview=self.prepare(kind,config);return actions.execute(self.store,server.data,self.luis,kind=kind,config=config or HTTP_CONFIG,call_id='CALL-1385626',fingerprint=preview['fingerprint'],request_id=request_id,confirmed=True,**extra)
 def test_registry_ownership_versions_and_usage(self):
  catalog=connectors.catalog(self.store,server.data,[{'id':'spec','name':'Spec','template':True,'document':flow_lab.starter()}]);self.assertEqual(len(catalog['connectors']),7)
  peoplesoft=next(item for item in catalog['connectors'] if item['id']=='peoplesoft');self.assertEqual(len(peoplesoft['usage'][0]['steps']),2)
  result=self.save('peoplesoft',name='HR reference',owner_group='service_desk');self.assertEqual(result['version'],2);self.assertEqual(connectors.snapshot(Workspace(self.store.path))['peoplesoft']['name'],'HR reference')
  body={key:result[key] for key in ['name','owner_group','description','enabled','operations','version','settings']};body['version']=1
  with self.assertRaises(Conflict):connectors.save(self.store,self.dana,'peoplesoft',**body)
  with self.assertRaises(Denied):connectors.save(self.store,self.luis,'peoplesoft',**body)
 def test_disabled_source_and_operation_follow_failure_branches(self):
  self.save('crowdstrike',enabled=False);run=flow_lab.simulate(flow_lab.starter(),server.data.evaluate('CALL-1385626'),self.store);self.assertEqual(run['decision'],'dana');self.assertEqual(run['trace'][-2]['port'],'error');self.assertEqual(run['trace'][-2]['connection']['version'],2)
  self.save('crowdstrike',enabled=True);self.save('teams',operations=['teams_message']);run=flow_lab.simulate(flow_lab.starter(),server.data.evaluate('CALL-1385626'),self.store);self.assertEqual(run['trace'][-2]['port'],'unavailable')
 def test_settings_reject_secrets_extra_fields_and_malformed_types(self):
  for settings in [{'token':'secret'},{'delivery_mode':[]},{'secret_ref':'https://secret-hook.example/a'},{'base_url':[]},{'delivery_mode':'live','base_url':'http://example.com'}]:
   with self.assertRaises(ValueError):self.save('web',settings=settings)
  with self.assertRaises(ValueError):self.save('peoplesoft',operations=['web_request'])
 def test_connector_check_does_not_send_and_is_version_bound(self):
  with patch('actions.request') as network:
   report=connectors.check(self.store,server.data,self.luis,'peoplesoft',1);self.assertEqual(report['status'],'passed');network.assert_not_called()
  self.save('peoplesoft',enabled=False)
  with self.assertRaises(Conflict):connectors.check(self.store,server.data,self.luis,'peoplesoft',1)
  self.assertIsNone(connectors.snapshot(self.store)['peoplesoft']['last_check'])
 def test_live_credential_readiness_exposes_names_not_values(self):
  settings={**connectors.DELIVERY_DEFAULTS['slack'],'delivery_mode':'live'}
  with patch.dict(os.environ,{'CALDERWICK_SLACK_WEBHOOK':'https://hooks.example/secret-123'}):
   self.save('slack',settings=settings);catalog=connectors.catalog(self.store,server.data,[]);self.assertNotIn('secret-123',json.dumps(catalog));self.assertTrue(next(item for item in catalog['connectors'] if item['id']=='slack')['credentials']['ready'])
 def test_http_request_really_reaches_local_server(self):
  received=[]
  class Handler(BaseHTTPRequestHandler):
   def do_POST(self):
    body=json.loads(self.rfile.read(int(self.headers['Content-Length'])));received.append((self.path,body,self.headers['X-Action-Inspector']));self.send_response(201);self.send_header('Content-Type','application/json');self.end_headers();self.wfile.write(json.dumps({'received':body}).encode())
   def log_message(self,*args):pass
  http=ThreadingHTTPServer(('127.0.0.1',0),Handler);worker=threading.Thread(target=http.serve_forever,daemon=True);worker.start()
  try:
   with patch.object(actions,'INSPECTOR_PORT',http.server_port):result=self.execute()
   self.assertEqual(result['status'],'succeeded');self.assertEqual(result['response']['status_code'],201);self.assertEqual(received[0][1]['ticket'],'INC5002338');self.assertEqual(received[0][2],actions.INSPECTOR_TOKEN)
  finally:http.shutdown();http.server_close();worker.join()
 def test_a_request_action_never_connects_to_the_live_servers_port_unless_this_process_is_the_listener(self):
  # The inspector used to be 127.0.0.1:8000 in every process, so any test or script that ran a request action POSTed to whatever listened there: the user's live server.
  self.assertIsNone(actions.INSPECTOR_PORT,'there is no default port: the live server is never assumed')
  with patch('actions.http.client.HTTPConnection',side_effect=AssertionError('connected to a port nobody said was ours')) as connection:
   result=self.execute();self.assertEqual(result['status'],'failed');self.assertIn('not listening in this process',result['error']);connection.assert_not_called()
  self.assertEqual(self.execute('email',EMAIL_CONFIG,request_id='no-port-needed-0001')['status'],'succeeded','actions that never use the inspector are unaffected')
  self.assertIn('actions.INSPECTOR_PORT=8000',(Path(__file__).resolve().parents[1]/'server.py').read_text(encoding='utf-8'),'python server.py is the process that announces itself')
 def test_local_email_and_messages_capture_without_delivery(self):
  with patch('actions.request') as request,patch('actions._smtp') as smtp:
   for kind,config in [('email',EMAIL_CONFIG),('message',{'connection_id':'slack','body':'Review {{ticket.number}}'})]:
    result=self.execute(kind,config,request_id='capture-'+kind+'-0001');self.assertEqual(result['status'],'succeeded');self.assertFalse(result['external_delivery']);self.assertTrue(result['response']['body']['captured'])
   request.assert_not_called();smtp.assert_not_called()
  self.assertEqual(len(actions.history(self.store)),2)
 def test_live_slack_and_teams_payloads(self):
  for id in ['slack','teams']:
   settings={**connectors.DELIVERY_DEFAULTS[id],'delivery_mode':'live'};env=settings['secret_ref']
   with patch.dict(os.environ,{env:'https://hooks.example/credential'}),patch('actions.request',return_value={'status_code':200,'body':'ok'}) as request:
    self.save(id,settings=settings);result=self.execute('message',{'connection_id':id,'body':'Review {{ticket.number}}'},request_id='live-'+id+'-0001');self.assertEqual(result['status'],'succeeded');payload=request.call_args.args[2]
    self.assertIn('text' if id=='slack' else 'attachments',payload);self.assertNotIn('credential',json.dumps(actions.history(self.store)))
 def test_live_smtp_uses_tls_and_custom_content(self):
  settings={**connectors.DELIVERY_DEFAULTS['email'],'delivery_mode':'live'};env={'CALDERWICK_SMTP_HOST':'smtp.example.com','CALDERWICK_SMTP_FROM':'desk@example.com','CALDERWICK_SMTP_USERNAME':'user','CALDERWICK_SMTP_PASSWORD':'private-password','CALDERWICK_SMTP_PORT':'587'}
  with patch.dict(os.environ,env),patch('actions.smtplib.SMTP') as smtp:
   client=smtp.return_value;client.send_message.return_value={};self.save('email',settings=settings);result=self.execute('email',EMAIL_CONFIG);self.assertEqual(result['status'],'succeeded');client.starttls.assert_called_once();client.login.assert_called_once();message=client.send_message.call_args.args[0];self.assertEqual(message['Subject'],'Review INC5002338');self.assertIn('Kim Nakamura',message.get_content())
 def test_idempotency_confirmation_and_stale_preview(self):
  preview=self.prepare();body=dict(kind='request',config=HTTP_CONFIG,call_id='CALL-1385626',fingerprint=preview['fingerprint'],request_id='idempotency-test-1',confirmed=True)
  with patch('actions.request',return_value={'status_code':200,'body':'ok'}) as request:
   first=actions.execute(self.store,server.data,self.luis,**body);second=actions.execute(self.store,server.data,self.luis,**body);self.assertEqual(first['id'],second['id']);self.assertTrue(second['replayed']);request.assert_called_once()
  with self.assertRaises(ValueError):actions.execute(self.store,server.data,self.luis,**{**body,'confirmed':False})
  self.save('web',name='Changed connection')
  with self.assertRaises(Conflict):actions.execute(self.store,server.data,self.luis,**body)
 def test_private_networks_and_unsafe_request_shapes_are_blocked(self):
  for address in ['127.0.0.1','10.0.0.1','169.254.169.254','::1']:
   with patch('actions.socket.getaddrinfo',return_value=[(2,1,6,'',(address,443))]):
    with self.assertRaises(ValueError):actions._public_target('https://api.example.com/path')
  for patch_value in [{'path':'https://example.com'},{'path':'//example.com'},{'path':'/%2e%2e/admin'},{'headers':'{"Authorization":"secret"}'},{'body':'{"bad":}'},{'method':'GET'}]:self.assertTrue(actions.validate_config('request',{**HTTP_CONFIG,**patch_value}))
 def test_credentials_and_timeout_errors_are_not_exposed(self):
  settings={**connectors.DELIVERY_DEFAULTS['web'],'delivery_mode':'live','base_url':'https://api.example.com'}
  with patch.dict(os.environ,{'CALDERWICK_HTTP_TOKEN':'secret-token-xyz'}),patch('actions.request',return_value={'status_code':200,'body':{'echo':'secret-token-xyz'}}):
   self.save('web',settings=settings);result=self.execute();self.assertNotIn('secret-token-xyz',json.dumps(result));self.assertIn('redacted',json.dumps(result))
  with patch('actions.request',side_effect=TimeoutError('secret-token-xyz')):result=self.execute(request_id='timeout-test-0001');self.assertNotIn('secret-token-xyz',json.dumps(result));self.assertIn('unknown',result['error'])
 def test_graph_tests_pause_at_actions_and_never_execute(self):
  flow=flow_lab.starter();node=next(node for node in flow['nodes'] if node['id']=='proxy');node.update(type='request',config=HTTP_CONFIG);flow['edges']=[edge for edge in flow['edges'] if edge['source']!='proxy'];flow['edges'] += [{'id':'action-ok','source':'proxy','port':'success','target':'review'},{'id':'action-error','source':'proxy','port':'error','target':'iam'}]
  with patch('actions.request') as request:
   run=flow_lab.simulate(flow,server.data.evaluate('CALL-1385626'),self.store);self.assertEqual(run['decision'],'pending');self.assertEqual(run['trace'][-1]['node_id'],'proxy');self.assertEqual(run['external_actions'],0);request.assert_not_called()
 def test_response_credentials_are_removed_recursively(self):
  value=actions._sanitize({'body':{'access_token':'returned-secret','nested':[{'api_key':'returned-key','status':'ok'}]}})
  self.assertNotIn('returned-secret',json.dumps(value));self.assertNotIn('returned-key',json.dumps(value));self.assertEqual(value['body']['nested'][0]['status'],'ok')

class ConnectorActionApiTests(unittest.TestCase):
 def setUp(self):
  # Signing in writes the outbox (identity_events): redirect the audit root too, so this test never appends to the live outbox.
  self.temp=tempfile.TemporaryDirectory();self.original=(server.workspace,identity.workspace,audit.ROOT);server.workspace=identity.workspace=Workspace(Path(self.temp.name)/'workspace.sqlite3');audit.ROOT=Path(self.temp.name);self.headers={'X-Console-Request':'1'}
 def tearDown(self):server.workspace,identity.workspace,audit.ROOT=self.original;self.temp.cleanup()
 def client(self,uid):
  client=TestClient(server.app);client.post('/api/auth/sign-in',json={'user_id':uid},headers=self.headers);return client
 def test_permission_boundaries_and_internal_inspector(self):
  luis=self.client('luis.ortega');dana=self.client('dana.whitfield');board=self.client('morgan.chen');auditor=self.client('priya.shah');config=connectors.snapshot(server.workspace)['web'];body={key:config[key] for key in ['name','owner_group','description','enabled','operations','version','settings']}
  for client in [luis,board,auditor]:self.assertEqual(client.post('/api/connectors/web/save',json=body,headers=self.headers).status_code,403)
  self.assertEqual(dana.post('/api/connectors/web/save',json=body,headers=self.headers).status_code,200);self.assertEqual(auditor.get('/api/connectors').status_code,200);self.assertEqual(auditor.post('/api/connectors/web/check',json={'version':2},headers=self.headers).status_code,403)
  action={'kind':'email','config':EMAIL_CONFIG,'call_id':'CALL-1385626'};preview=luis.post('/api/actions/preview',json=action,headers=self.headers).json();run={**action,'fingerprint':preview['fingerprint'],'request_id':'api-request-0001','confirmed':True}
  self.assertEqual(board.post('/api/actions/run',json=run,headers=self.headers).status_code,403);self.assertEqual(luis.post('/api/actions/run',json=run,headers=self.headers).status_code,200)
  self.assertEqual(luis.get('/api/actions/echo').status_code,403)
  self.assertEqual(dana.post('/api/connectors/web/save',json={**body,'enabled':'true'},headers=self.headers).status_code,422)

if __name__=='__main__':unittest.main()
