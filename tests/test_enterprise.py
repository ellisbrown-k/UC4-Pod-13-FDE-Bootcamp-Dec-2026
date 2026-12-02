import sys,tempfile,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'.vendor'))
from fastapi.testclient import TestClient
import server,identity,audit
from organization import Workspace

class EnterpriseTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.original=(server.workspace,identity.workspace,audit.ROOT)
  server.workspace=identity.workspace=Workspace(Path(self.temp.name)/'workspace.sqlite3');server.workspace.seed_tickets(server.data);audit.ROOT=Path(self.temp.name)
  server.verification_policies.seed(server.workspace)
  self.headers={'X-Console-Request':'1'}
 def tearDown(self):
  server.workspace,identity.workspace,audit.ROOT=self.original;self.temp.cleanup()
 def client(self,uid):
  client=TestClient(server.app);response=client.post('/api/auth/sign-in',json={'user_id':uid},headers=self.headers);self.assertEqual(response.status_code,200);return client
 def post(self,client,path,body):return client.post(path,json=body,headers=self.headers)
 def user(self,uid):return server.workspace.user(uid)
 def access_body(self,user,**values):return dict(role=user['role'],groups=user['groups'],primary_group=user['primary_group'],active=user['active'],version=user['version'],**values)
 def test_named_accounts_and_role_defaults(self):
  # Every role now lands on its persona Dashboard; only the queue scope differs by role.
  for uid,home,scope in [('luis.ortega','dashboard','mine'),('dana.whitfield','dashboard','group'),('jordan.lee','dashboard','group'),('priya.shah','dashboard','all'),('morgan.chen','dashboard','all')]:
   client=self.client(uid);user=client.get('/api/bootstrap').json()['identity'];self.assertEqual(user['id'],uid);self.assertEqual(user['defaults']['home'],home);self.assertEqual(user['defaults']['queue'],scope)
  response=TestClient(server.app).post('/api/auth/sign-in',json={'user_id':'unknown','permissions':['access:manage']},headers=self.headers);self.assertEqual(response.status_code,422)
 def test_auditor_can_read_but_cannot_mutate(self):
  client=self.client('priya.shah')
  for path,body in [('/api/sessions',{'call_id':'CALL-1385626'}),('/api/suite',{}),('/api/tickets/CALL-1385626/assignment',{'version':1,'priority':'High'}),('/api/tickets/CALL-1385626/notes',{'text':'unauthorized','note_id':'00000000-0000-0000-0000-000000000000'})]:self.assertEqual(self.post(client,path,body).status_code,403,path)
  view=client.get('/api/tickets/CALL-1385626/view').json();self.assertTrue(view['read_only']);self.assertIsNone(view['session_id']);self.assertTrue(view['evidence']['call']['caller_number'].startswith('•••'))
  self.assertEqual(client.get('/api/directory').status_code,200)
 def test_direct_account_switch_replaces_identity_and_ticket_session(self):
  client=self.client('luis.ortega');old_cookie=client.cookies.get(identity.COOKIE)
  session=self.post(client,'/api/sessions',{'call_id':'CALL-1385626'}).json()
  self.assertEqual(self.post(client,'/api/auth/sign-in',{'user_id':'dana.whitfield'}).status_code,200)
  self.assertIsNone(identity.lookup(old_cookie));self.assertNotIn(session['session_id'],server.sessions)
  self.assertEqual(client.get('/api/bootstrap').json()['identity']['id'],'dana.whitfield')
  new_session=self.post(client,'/api/sessions',{'call_id':'CALL-1385626'}).json()
  run=self.post(client,'/api/sessions/'+new_session['session_id']+'/run',{}).json()
  self.assertEqual(run['result']['receipt']['analyst'],'Dana Whitfield')
  self.assertEqual(self.post(client,'/api/auth/sign-in',{'user_id':'morgan.chen'}).status_code,200)
  self.assertEqual(self.post(client,'/api/sessions',{'call_id':'CALL-1385626'}).status_code,403)
  self.assertEqual(client.get('/api/bootstrap').json()['identity']['role'],'governance')
 def test_failed_switch_keeps_current_identity(self):
  client=self.client('luis.ortega');cookie=client.cookies.get(identity.COOKIE)
  self.assertEqual(self.post(client,'/api/auth/sign-in',{'user_id':'missing.account'}).status_code,403)
  self.assertEqual(client.cookies.get(identity.COOKIE),cookie)
  self.assertEqual(client.get('/api/bootstrap').json()['identity']['id'],'luis.ortega')
 def test_non_admin_cannot_change_roles(self):
  client=self.client('luis.ortega');user=self.user('jordan.lee');body=self.access_body(user);body['role']='iam_lead'
  self.assertEqual(self.post(client,'/api/directory/users/jordan.lee',body).status_code,403)
 def test_security_role_cannot_confirm_exception(self):
  client=self.client('jordan.lee');session=self.post(client,'/api/sessions',{'call_id':'CALL-1385626'}).json();base='/api/sessions/'+session['session_id'];self.post(client,base+'/run',{})
  self.assertEqual(self.post(client,base+'/acknowledge',{'analyst_confirmed':True,'callback_confirmed':True}).status_code,403)
  self.assertFalse(server.outbox_rows('exceptions'))
 def test_access_change_revokes_sessions_and_unassigns_work(self):
  old=self.client('luis.ortega');admin=self.client('dana.whitfield');user=self.user('luis.ortega');body=self.access_body(user);body['role']='auditor'
  response=self.post(admin,'/api/directory/users/luis.ortega',body);self.assertEqual(response.status_code,200)
  self.assertEqual(old.get('/api/audit').status_code,401)
  self.assertIsNone(server.workspace.ticket('CALL-1385626')['assigned_to'])
  new=self.client('luis.ortega');self.assertEqual(new.get('/api/bootstrap').json()['identity']['role'],'auditor')
  self.assertEqual(self.post(new,'/api/sessions',{'call_id':'CALL-1385626'}).status_code,403)
  self.assertEqual(self.post(admin,'/api/directory/users/luis.ortega',body).status_code,409)
  self.assertEqual(server.workspace.events()[0]['actor_id'],'dana.whitfield')
 def test_self_access_is_protected(self):
  client=self.client('dana.whitfield');body=self.access_body(self.user('dana.whitfield'));body['active']=False
  self.assertEqual(self.post(client,'/api/directory/users/dana.whitfield',body).status_code,403)
 def test_handoff_skips_group_members_without_work_permission(self):
  admin=self.user('dana.whitfield');security=self.user('jordan.lee')
  server.workspace.update_user(admin,security['id'],'auditor',['soc'],'soc',True,security['version'])
  result=server.data.evaluate('CALL-1273833');self.assertEqual(result['decision'],'soc')
  server.workspace.record_verification(result,confirmed=True)
  self.assertIsNone(server.workspace.ticket(result['call_id'])['assigned_to'])
  analyst=self.user('luis.ortega')
  server.workspace.update_user(admin,analyst['id'],'analyst',['service_desk','soc'],'service_desk',True,analyst['version'])
  server.workspace.record_verification(result,confirmed=True)
  self.assertEqual(server.workspace.ticket(result['call_id'])['assigned_to'],'luis.ortega')
 def test_assignment_membership_permissions_and_version(self):
  path='/api/tickets/CALL-1385626/assignment';analyst=self.client('luis.ortega');admin=self.client('dana.whitfield');security=self.client('jordan.lee');item=server.workspace.ticket('CALL-1385626')
  self.assertEqual(self.post(analyst,path,{'version':item['version'],'group_id':'iam','assigned_to':'dana.whitfield'}).status_code,403)
  self.assertEqual(self.post(security,path,{'version':item['version'],'assigned_to':'luis.ortega'}).status_code,403)
  self.assertEqual(self.post(admin,path,{'version':item['version'],'group_id':'iam','assigned_to':'luis.ortega'}).status_code,422)
  changed=self.post(admin,path,{'version':item['version'],'group_id':'iam','assigned_to':'dana.whitfield','priority':'High'});self.assertEqual(changed.status_code,200)
  self.assertEqual(self.post(admin,path,{'version':item['version'],'priority':'Urgent'}).status_code,409)
  reopened=Workspace(server.workspace.path);self.assertEqual(reopened.ticket('CALL-1385626')['assigned_to'],'dana.whitfield');self.assertEqual(reopened.ticket('CALL-1385626')['priority'],'High')
 def test_performance_scopes_are_derived_from_assignments(self):
  client=self.client('dana.whitfield');report=client.get('/api/performance').json();self.assertEqual(report['workspace']['scope'],'group')
  count=sum(row['group_id']=='iam' and server.data.call_map[cid]['request_type'] in {'mfa_reset','enrollment_exception'} for cid,row in server.workspace.tickets().items());self.assertEqual(report['workspace']['total'],count)
  self.assertEqual(client.get('/api/performance?scope=all').json()['workspace']['total'],154)
  self.assertEqual(client.get('/api/performance?scope=invalid').status_code,422)

if __name__=='__main__':unittest.main()
