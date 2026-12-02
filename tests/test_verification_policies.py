import copy,json,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'.vendor'))
from fastapi.testclient import TestClient
import server,identity,audit,flow_lab,verification_policies as policies
from organization import Workspace

class TicketPolicyTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.original=(server.workspace,identity.workspace,audit.ROOT)
  server.workspace=identity.workspace=self.store=Workspace(Path(self.temp.name)/'workspace.sqlite3');self.store.seed_tickets(server.data);audit.ROOT=Path(self.temp.name)
  self.luis=self.store.user('luis.ortega');self.dana=self.store.user('dana.whitfield')
  self.original_flow=flow_lab.save(self.store,self.luis,flow_lab.starter());policies.seed(self.store)
  self.client=TestClient(server.app);self.headers={'X-Console-Request':'1'};self.client.get('/api/bootstrap')
  self.admin=TestClient(server.app);self.admin.post('/api/auth/sign-in',json={'user_id':'dana.whitfield'},headers=self.headers)
 def tearDown(self):
  server.workspace,identity.workspace,audit.ROOT=self.original;self.temp.cleanup()
 def post(self,path,body=None,admin=False):return (self.admin if admin else self.client).post(path,json=body or {},headers=self.headers)
 def named(self,name):return next(d for d in flow_lab.drafts(self.store) if d['name']==name)
 def enable(self,flow,enabled=True):return self.post('/api/flows/enable',{'id':flow['id'],'version':flow['version'],'revision':policies.state(self.store)['revision'],'enabled':enabled},admin=True)
 def start(self,call='CALL-1385626'):
  response=self.post('/api/sessions',{'call_id':call});self.assertEqual(response.status_code,200,response.text);return '/api/sessions/'+response.json()['session_id']
 def run_ticket(self,call='CALL-1385626'):
  base=self.start(call);response=self.post(base+'/run');self.assertEqual(response.status_code,200,response.text);return base,response.json()
 def test_seed_preserves_old_identity_and_restart_state(self):
  old=self.named(policies.OLD_NAME);new=self.named(policies.NEW_NAME)
  self.assertEqual(old['id'],self.original_flow['id']);self.assertEqual(old['version'],2)
  self.assertEqual(policies.state(self.store)['active']['flow_id'],new['id'])
  self.assertEqual(self.enable(new,False).status_code,200);policies.seed(Workspace(self.store.path))
  self.assertIsNone(policies.state(self.store)['active']);self.assertEqual(len(flow_lab.drafts(self.store)),2)
  self.assertEqual(self.post('/api/sessions',{'call_id':'CALL-1385626'}).status_code,409)
 def test_role_and_optimistic_activation_controls(self):
  old=self.named(policies.OLD_NAME);body={'id':old['id'],'version':old['version'],'revision':1,'enabled':True}
  self.assertEqual(self.post('/api/flows/enable',body).status_code,403)
  self.assertEqual(self.post('/api/flows/enable',body,admin=True).status_code,200)
  self.assertEqual(self.post('/api/flows/enable',body,admin=True).status_code,409)
  body['revision']=2;body['version']=1
  self.assertEqual(self.post('/api/flows/enable',body,admin=True).status_code,409)
 def test_activation_changes_actual_tickets_and_invalidates_old_runs(self):
  base,_=self.run_ticket();document=policies.dated_flow();document['name']='Strict manager response'
  next(n for n in document['nodes'] if n['id']=='manager')['config']['timeout']=3
  saved=flow_lab.save(self.store,self.luis,document);self.assertEqual(self.enable(saved).status_code,200)
  self.assertEqual(self.post(base+'/grant',{'analyst_confirmed':True,'callback_confirmed':True}).status_code,409)
  self.assertEqual(self.post(base+'/run').status_code,409)
  new_base,result=self.run_ticket();self.assertEqual(result['result']['decision'],'dana');self.assertEqual(result['result']['rule'],'R6')
  self.assertEqual(result['policy']['flow_id'],saved['id']);self.assertFalse(server.outbox_rows('exceptions'))
  document['nodes'][next(i for i,n in enumerate(document['nodes']) if n['id']=='manager')]['config']['timeout']=15
  updated=flow_lab.save(self.store,self.luis,document,saved['id'],saved['version'])
  self.assertEqual(self.run_ticket()[1]['result']['decision'],'dana','Saving must not activate edits')
  self.assertEqual(self.enable(updated).status_code,200);self.assertEqual(self.run_ticket()[1]['result']['decision'],'grant')
  self.assertEqual(self.client.get(base).json()['result']['receipt']['policy']['name'],policies.NEW_NAME)
 def test_old_policy_rollback_restores_staged_mode(self):
  self.assertEqual(self.enable(self.named(policies.OLD_NAME)).status_code,200)
  base=self.start();self.assertEqual(self.client.get(base).json()['policy']['execution_mode'],'staged')
  self.assertEqual(self.post(base+'/check',{'gate':'identity'}).json()['done'],['identity'])
  _,r=self.run_ticket('CALL-1273833');self.assertEqual(r['result']['receipt']['human_decision'],'pending')
 def test_new_policy_matches_all_154_outcomes_and_expected_review_gates(self):
  snapshot=policies.state(self.store,True);count=0
  for cid,baseline in server.confidence_sources.items():
   r=policies.evaluate(self.store,server.data,snapshot,cid,'Luis Ortega',None)
   with self.subTest(cid=cid):
    self.assertEqual(r['decision'],baseline['decision']);self.assertEqual(r['rule'],baseline['rule'])
    self.assertEqual(r['review_required'],r['rule'] not in {'R0','R2','R5','R7'})
   count+=1
  self.assertEqual(count,154)
 def test_k5_handoff_waits_for_approval_and_r3_never_calls(self):
  base,r=self.run_ticket('CALL-4452235');rid=r['result']['receipt']['run_id']
  self.assertEqual(set(r['done']),{'contacts','identity','alerts','okta'})
  self.assertNotIn('callbacks',r['done']);self.assertFalse(r['dialed'])
  # Replaces the inline_drafts bundle assertion: only the IAM draft step of this path ran; the Teams manager draft belongs to the manager step, which R3 never reaches.
  self.assertFalse(server.outbox_rows('escalations'));self.assertEqual(list(r['drafts']),['draft-iam']);self.assertEqual((r['drafts']['draft-iam']['kind'],r['drafts']['draft-iam']['review_status']),('iam','pending'));self.assertNotIn('inline_drafts',r)
  self.assertEqual(self.post(base+'/acknowledge').status_code,403)
  for _ in range(2):self.assertEqual(self.post(base+'/acknowledge',{'analyst_confirmed':True}).status_code,200)
  self.assertEqual(len([v for v in server.outbox_rows('escalations') if v['run_id']==rid]),1)
  self.assertEqual(self.store.ticket('CALL-4452235')['group_id'],'iam')
 def test_open_alert_is_automatic_and_does_not_call(self):
  _,r=self.run_ticket('CALL-1273833');self.assertEqual(r['result']['receipt']['human_decision'],'not_required')
  self.assertFalse(r['dialed']);self.assertEqual(len(server.outbox_rows('soc_routes')),1)
  self.assertEqual(self.store.ticket('CALL-1273833')['status'],'Escalated')
 def test_atomic_record_failure_cannot_grant(self):
  base,r=self.run_ticket();rid=r['result']['receipt']['run_id']
  with patch.object(policies,'record',side_effect=OSError('simulated disk failure')):
   with self.assertRaises(OSError):self.post(base+'/grant',{'analyst_confirmed':True,'callback_confirmed':True})
  self.assertEqual(policies.recorded_receipt(self.store,rid)['human_decision'],'pending')
  self.assertEqual(server.sessions[base.rsplit('/',1)[1]]['result']['receipt']['human_decision'],'pending')
  self.assertFalse(server.outbox_rows('exceptions'))
 def test_committed_approval_recovers_mirror_failure_without_duplicate(self):
  base,r=self.run_ticket();rid=r['result']['receipt']['run_id'];original=audit.append_once
  def fail(stream,*args,**kwargs):
   if stream=='exceptions':raise OSError('mirror failure')
   return original(stream,*args,**kwargs)
  with patch.object(audit,'append_once',side_effect=fail):
   with self.assertRaises(OSError):self.post(base+'/grant',{'analyst_confirmed':True,'callback_confirmed':True})
  receipt=policies.recorded_receipt(self.store,rid);self.assertEqual(receipt['human_decision'],'approved')
  for _ in range(2):self.assertEqual(self.post(base+'/grant',{'analyst_confirmed':True,'callback_confirmed':True}).status_code,200)
  self.assertEqual(len(server.outbox_rows('exceptions')),1)
  self.assertEqual(server.outbox_rows('exceptions')[0]['starts'],receipt['exception']['starts'])
 def test_activation_rejects_unsafe_paths_and_external_actions(self):
  changes=[('alerts','alert','draft-grant'),('contacts','changed','callback'),('proxy','true','draft-grant'),('draft-grant','ready','log-grant')]
  for source,port,target in changes:
   document=policies.dated_flow();next(e for e in document['edges'] if e['source']==source and e['port']==port)['target']=target
   with self.subTest(source=source),self.assertRaises(ValueError):policies.compile_policy(document)
  with self.assertRaises(ValueError):policies.compile_policy(flow_lab.agent_demo('manager'))
 def test_ticket_fields_are_source_backed_and_assignment_survives_seed(self):
  item=self.store.ticket('CALL-1385626');self.assertEqual(item['assignee_name'],'Luis Ortega')
  self.assertEqual(item['created_at'],server.data.tickets['CALL-1385626']['opened_at'])
  self.assertTrue(item['subject']);self.assertTrue(item['sla_due_at']);self.assertEqual(item['requester'],'Kim Nakamura')
  self.store.assign(self.dana,'CALL-1385626',{'priority':'Urgent','assigned_to':None},item['version']);self.store.seed_tickets(server.data)
  self.assertIsNone(self.store.ticket('CALL-1385626')['assigned_to']);self.assertEqual(self.store.ticket('CALL-1385626')['priority'],'Urgent')
 def test_disabled_source_fails_closed_before_callbacks(self):
  import connectors
  connections=connectors.snapshot(self.store);connections['crowdstrike']['enabled']=False
  with patch.object(connectors,'snapshot',return_value=connections):
   _,r=self.run_ticket()
  self.assertEqual(r['result']['decision'],'dana');self.assertEqual(r['result']['rule'],'ERROR')
  self.assertFalse(r['dialed']);self.assertIsNone(r['result']['receipt']['manager']);self.assertEqual(r['result']['simulated_minutes'],0)
  self.assertTrue(r['result']['review_required']);self.assertFalse(server.outbox_rows('escalations'))
 def test_read_state_is_personal_durable_and_tracks_ticket_versions(self):
  cid='CALL-1385626';version=self.store.ticket(cid)['version']
  self.assertEqual(self.post('/api/tickets/'+cid+'/read',{'version':version}).status_code,200)
  self.assertEqual(Workspace(self.store.path).read_versions('luis.ortega')[cid],version)
  self.assertNotIn(cid,self.store.read_versions('dana.whitfield'))
  self.store.assign(self.dana,cid,{'priority':'Urgent'},version)
  self.assertLess(self.store.read_versions('luis.ortega')[cid],self.store.ticket(cid)['version'])
  self.assertEqual(self.post('/api/tickets/'+cid+'/read',{'version':0}).json()['version'],0)
  self.assertEqual(self.post('/api/tickets/'+cid+'/read',{'version':999999}).status_code,409)
 def test_baseline_recovery_preserves_original_graph(self):
  old=self.named(policies.OLD_NAME);broken=copy.deepcopy(old['document'])
  next(e for e in broken['edges'] if e['source']=='alerts' and e['port']=='clear')['target']='manager'
  next(e for e in broken['edges'] if e['source']=='proxy' and e['port']=='false')['target']='limits'
  with self.store.connect() as db:
   db.execute("DELETE FROM ticket_policy_migrations WHERE name='baseline-connection-repair'")
   db.execute('UPDATE flow_drafts SET document=? WHERE id=?',(json.dumps(broken),old['id']))
  policies.seed(self.store);recovered=self.named(policies.OLD_NAME);policies.compile_policy(recovered['document'])
  self.assertEqual(recovered['id'],old['id']);self.assertEqual(recovered['version'],old['version']+1)
  with self.store.connect() as db:self.assertEqual(json.loads(db.execute('SELECT document FROM ticket_policy_recoveries').fetchone()[0]),broken)

if __name__=='__main__':unittest.main()
