import copy,json,tempfile,unittest
from pathlib import Path
import server,identity,audit,confidence
from organization import Workspace
from fastapi.testclient import TestClient

class ConfidenceTests(unittest.TestCase):
 @classmethod
 def setUpClass(cls):cls.data=server.data;cls.profile={'version':1,'name':'Test weights','weights':dict(confidence.DEFAULT_WEIGHTS)}
 def test_human_outcomes_do_not_leak_into_precheck(self):
  result=self.data.evaluate('CALL-1385626');before=confidence.score(result,self.profile);self.assertEqual(before['score'],65)
  for factor in before['factors']:
   if factor['id'] in {'callbacks','manager'}:self.assertEqual(factor['state'],'pending');self.assertEqual(factor['contribution'],0)
  during=confidence.score(result,self.profile,['identity','alerts','okta','contacts','callbacks']);self.assertEqual(during['score'],70)
  complete=confidence.score(result,self.profile,result['visited']);self.assertEqual(complete['score'],100);self.assertFalse(complete['calibrated'])
 def test_disabled_weights_cannot_erase_a_failed_security_signal(self):
  weights={key:0 for key in confidence.FACTORS};weights['contacts']=100;profile={**self.profile,'weights':weights}
  result=self.data.evaluate('CALL-1273833');score=confidence.score(result,profile,result['visited']);self.assertLessEqual(score['score'],10);self.assertTrue(any(ceiling['reference']=='R2' for ceiling in score['ceilings']))
 def test_identity_contact_and_proxy_ceilings(self):
  for cid,maximum in [('CALL-2766786',15),('CALL-4452235',25),('CALL-3255197',45)]:
   result=self.data.evaluate(cid);score=confidence.score(result,self.profile,result['visited']);self.assertLessEqual(score['score'],maximum,cid)
 def test_manager_denial_and_late_approval_are_not_positive_evidence(self):
  for reply in [{'response':'deny','response_after_minutes':1},{'response':'approve','response_after_minutes':16}]:
   result=self.data.evaluate('CALL-1385626',overrides={'manager_reply':reply});score=confidence.score(result,self.profile,result['visited']);factor=next(item for item in score['factors'] if item['id']=='manager');self.assertEqual(factor['state'],'fail');self.assertEqual(factor['contribution'],0);self.assertLessEqual(score['score'],35)
 def test_missing_activity_is_unknown_not_invented(self):
  result=self.data.evaluate('CALL-1385626');result['evidence']['pre_events']=[];score=confidence.score(result,self.profile,result['visited']);factor=next(item for item in score['factors'] if item['id']=='okta');self.assertEqual(factor['state'],'unknown');self.assertEqual(factor['contribution'],0)
 def test_weights_validation(self):
  for weights in [{},dict(confidence.DEFAULT_WEIGHTS,identity=-1),dict(confidence.DEFAULT_WEIGHTS,identity=True),dict(confidence.DEFAULT_WEIGHTS,identity=99),dict(confidence.DEFAULT_WEIGHTS,extra=0)]:
   with self.assertRaises(ValueError):confidence.validate_weights(weights)
 def test_factor_activity_and_failed_signins_do_not_earn_signin_points(self):
  for event_type,outcome in [('user.mfa.factor.reset_all','SUCCESS'),('user.session.start','FAILURE')]:
   result=self.data.evaluate('CALL-1385626')
   result['evidence']['pre_events']=[{'eventType':event_type,'published':result['evidence']['call']['ts'],'outcome':{'result':outcome}}]
   factor=next(item for item in confidence.score(result,self.profile,result['visited'])['factors'] if item['id']=='okta')
   self.assertEqual(factor['state'],'unknown');self.assertEqual(factor['contribution'],0)
 def test_scoring_is_bounded_and_does_not_mutate_decisions(self):
  for result in server.confidence_sources.values():
   before=copy.deepcopy(result);score=confidence.score(result,self.profile,result['visited']);self.assertGreaterEqual(score['score'],0);self.assertLessEqual(score['score'],100);self.assertEqual(result,before)
 def test_out_of_scope_is_not_scored(self):
  call=next(call for call in self.data.calls if call['request_type'] not in {'mfa_reset','enrollment_exception'});self.assertIsNone(confidence.score(self.data.evaluate(call['call_id']),self.profile)['score'])

class ConfidenceApiTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.original=(server.workspace,identity.workspace,audit.ROOT);server.workspace=identity.workspace=Workspace(Path(self.temp.name)/'workspace.sqlite3');server.workspace.seed_tickets(server.data);audit.ROOT=Path(self.temp.name);self.headers={'X-Console-Request':'1'}
 def tearDown(self):server.workspace,identity.workspace,audit.ROOT=self.original;self.temp.cleanup()
 def client(self,uid):
  client=TestClient(server.app);self.assertEqual(client.post('/api/auth/sign-in',json={'user_id':uid},headers=self.headers).status_code,200);return client
 def post(self,client,path,body):return client.post(path,json=body,headers=self.headers)
 def publish_body(self):return {'weights':dict(confidence.DEFAULT_WEIGHTS,identity=25,contacts=10),'name':'Governance review v2','note':'Increase identity weight after reviewing the complete source pre-check comparison.','version':1}
 def test_governance_permissions_and_versioned_activation(self):
  analyst=self.client('luis.ortega');lead=self.client('dana.whitfield');board=self.client('morgan.chen');body=self.publish_body()
  self.assertEqual(self.post(analyst,'/api/confidence/preview',{'weights':body['weights']}).status_code,403)
  self.assertEqual(self.post(lead,'/api/confidence/preview',{'weights':body['weights']}).status_code,200)
  self.assertEqual(self.post(lead,'/api/confidence/publish',body).status_code,403)
  result=self.post(board,'/api/confidence/publish',body);self.assertEqual(result.status_code,200);self.assertEqual(result.json()['active']['version'],2);self.assertEqual(len(result.json()['history']),2)
  self.assertEqual(self.post(board,'/api/confidence/publish',body).status_code,409)
  self.assertEqual(server.workspace.events()[0]['actor_id'],'morgan.chen')
 def test_preview_stages_and_routing_independence(self):
  lead=self.client('dana.whitfield');body={'weights':self.publish_body()['weights'],'call_id':'CALL-1385626'}
  before=self.post(lead,'/api/confidence/preview',body).json();after=self.post(lead,'/api/confidence/preview',dict(body,stage='completed')).json();self.assertEqual(before['experiment']['score'],65);self.assertEqual(after['experiment']['score'],100);self.assertEqual(before['summary']['policy_outcomes_changed'],0);self.assertEqual(before['summary']['total'],154)
 def test_receipt_preserves_profile_and_observed_snapshot(self):
  client=self.client('luis.ortega');session=self.post(client,'/api/sessions',{'call_id':'CALL-1385626'}).json();self.assertEqual(session['confidence']['score'],65)
  result=self.post(client,'/api/sessions/'+session['session_id']+'/run',{}).json();self.assertEqual(result['result']['receipt']['confidence']['score'],100)
  board=self.client('morgan.chen');self.post(board,'/api/confidence/publish',self.publish_body())
  refreshed=client.get('/api/sessions/'+session['session_id']).json();self.assertEqual(refreshed['confidence']['profile_version'],2);self.assertEqual(refreshed['result']['receipt']['confidence']['profile_version'],1)
  queue=client.get('/api/confidence/queue').json()['scores'];self.assertEqual(queue['CALL-1385626']['score'],100);self.assertEqual(queue['CALL-1385626']['profile_version'],2)

if __name__=='__main__':unittest.main()
