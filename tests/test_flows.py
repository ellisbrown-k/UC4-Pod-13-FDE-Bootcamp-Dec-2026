import copy,tempfile,unittest
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'.vendor'))
import server,identity,audit,flow_lab
from fastapi.testclient import TestClient
from organization import Workspace,Conflict,Denied

class FlowTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.store=Workspace(Path(self.temp.name)/'flows.sqlite3');self.flow=flow_lab.starter()
 def tearDown(self):self.temp.cleanup()
 def result(self,cid='CALL-1385626',flow=None,**kwargs):return flow_lab.simulate(flow or self.flow,server.data.evaluate(cid),self.store,**kwargs)
 def node(self,id):return next(n for n in self.flow['nodes'] if n['id']==id)
 def target(self,source,port,target):
  next(e for e in self.flow['edges'] if e['source']==source and e['port']==port)['target']=target
 def test_spec_template_matches_all_source_outcomes(self):
  self.assertTrue(flow_lab.validate(self.flow)['valid'])
  for cid,expected in server.confidence_sources.items():
   run=self.result(cid);self.assertEqual(run['decision'],expected['decision'],cid);self.assertFalse(run['guardrails']['unsafe_candidate'],cid);self.assertEqual(run['external_actions'],0)
 def test_branch_routes_stop_before_human_checks(self):
  for cid,last in [('CALL-1273833','alerts'),('CALL-4452235','contacts')]:
   run=self.result(cid);self.assertEqual(run['trace'][-2]['node_id'],last);self.assertFalse(any(r['node_id']=='callback' for r in run['trace']))
 def test_source_failure_follows_explicit_error_branch(self):
  run=self.result(source_errors=['crowdstrike_alerts']);self.assertEqual(run['decision'],'dana');self.assertEqual(run['trace'][-2]['port'],'error');self.assertFalse(any(r['node_id']=='callback' for r in run['trace']))
 def test_missing_source_fields_do_not_become_false_conditions(self):
  self.target('hr','matched','proxy');self.target('hr','unresolved','alerts');run=self.result();self.assertEqual(run['decision'],'dana');self.assertEqual(run['trace'][-2]['port'],'error');self.assertIn('Missing evidence',run['trace'][-2]['summary'])
 def test_named_approver_waits_for_an_explicit_response(self):
  self.node('manager')['config'].update(approver_type='user',approver_id='dana.whitfield')
  waiting=self.result();self.assertEqual(waiting['decision'],'pending');self.assertEqual(waiting['trace'][-1]['node_id'],'manager')
  denied=self.result(scenarios={'manager':'denied'});self.assertEqual(denied['decision'],'soc')
  approved=self.result(scenarios={'manager':'approved'});self.assertEqual(approved['decision'],'grant');self.assertTrue(approved['guardrails']['unsafe_candidate']);self.assertIn('manager',approved['guardrails']['missing_checks'])
 def test_groups_respect_active_members_and_timeouts(self):
  self.node('manager')['config'].update(approver_type='group',approver_id='iam')
  self.assertEqual(self.result(scenarios={'manager':'timeout'})['decision'],'dana')
  self.node('manager')['config']['approver_id']='does-not-exist';self.assertEqual(self.result(scenarios={'manager':'approved'})['trace'][-2]['port'],'unavailable')
 def test_condition_all_and_any_match_typed_values(self):
  condition=self.node('limits')['config'];condition['rules']=[{'field':'hr.department','operator':'eq','value':'Does not exist'},{'field':'hr.verified','operator':'eq','value':True}]
  self.assertEqual(self.result()['decision'],'dana');condition['match']='any';self.assertEqual(self.result()['decision'],'grant')
 def test_cycles_duplicate_ports_and_unreachable_nodes_are_rejected(self):
  for mutate in [lambda:self.target('hr','matched','hr'),lambda:self.flow['edges'].append(copy.deepcopy(self.flow['edges'][0])),lambda:self.flow['nodes'].append({'id':'orphan','type':'route','label':'Unused','x':0,'y':0,'config':{'destination':'dana'}})]:
   self.flow=flow_lab.starter();mutate();self.assertFalse(flow_lab.validate(self.flow)['valid']);self.assertEqual(self.result()['trace'],[])
 def test_unsafe_review_path_is_flagged(self):
  self.target('hr','matched','review');self.target('hr','unresolved','alerts');run=self.result();self.assertTrue(run['guardrails']['unsafe_candidate']);self.assertIn('callbacks',run['guardrails']['missing_checks'])
 def test_draft_is_template_only_and_does_not_send(self):
  self.node('proxy').update(type='draft',config={'kind':'teams'});self.flow['edges']=[e for e in self.flow['edges'] if e['source']!='proxy'];self.flow['edges'].append({'id':'draft-next','source':'proxy','port':'ready','target':'review'});run=self.result();self.assertEqual(len(run['drafts']),1);self.assertIn('INC5002338',run['drafts'][0]['subject']);self.assertEqual(run['external_actions'],0)
 def test_flow_versions_and_ownership(self):
  luis=self.store.user('luis.ortega');dana=self.store.user('dana.whitfield');saved=flow_lab.save(self.store,luis,self.flow);self.assertEqual(saved['version'],1)
  self.assertEqual(flow_lab.save(self.store,luis,self.flow,saved['id'],1)['version'],2)
  with self.assertRaises(Conflict):flow_lab.save(self.store,luis,self.flow,saved['id'],1)
  with self.assertRaises(Denied):flow_lab.save(self.store,dana,self.flow,saved['id'],2)
  self.assertEqual(flow_lab.drafts(Workspace(self.store.path))[0]['version'],2)
 def test_invalid_component_shapes_return_validation_errors(self):
  for node in [None,{'id':'x','type':'source','config':[]},{'id':'x','type':'approval','label':'Approval','x':0,'y':0,'config':{'timeout':'many','approver_type':'hr_manager'}}]:
   bad=flow_lab.blank();bad['nodes'].append(node);self.assertFalse(flow_lab.validate(bad)['valid'])
  for key,value in [('connector',[]),('connector',{})]:
   self.node('hr')['config'][key]=value;self.assertFalse(flow_lab.validate(self.flow)['valid'])
   with self.assertRaises(ValueError):flow_lab.save(self.store,self.store.user('luis.ortega'),self.flow)
  self.flow=flow_lab.starter();self.flow['edges'][0]['source']=[];self.assertFalse(flow_lab.validate(self.flow)['valid'])

class FlowApiTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.original=(server.workspace,identity.workspace,audit.ROOT);server.workspace=identity.workspace=Workspace(Path(self.temp.name)/'workspace.sqlite3');audit.ROOT=Path(self.temp.name);self.headers={'X-Console-Request':'1'}
 def tearDown(self):server.workspace,identity.workspace,audit.ROOT=self.original;self.temp.cleanup()
 def client(self,uid):
  c=TestClient(server.app);c.post('/api/auth/sign-in',json={'user_id':uid},headers=self.headers);return c
 def test_roles_and_simulation_isolation(self):
  auditor=self.client('priya.shah');board=self.client('morgan.chen');body={'document':flow_lab.starter()}
  self.assertEqual(auditor.get('/api/flows').status_code,200)
  for path in ['validate','test','impact','save']:self.assertEqual(auditor.post('/api/flows/'+path,json=body,headers=self.headers).status_code,403)
  before=len(server.sessions);response=board.post('/api/flows/test',json=body,headers=self.headers);self.assertEqual(response.status_code,200);self.assertEqual(response.json()['decision'],'grant');self.assertEqual(len(server.sessions),before);self.assertFalse(server.outbox_rows('decisions'))
  self.assertEqual(board.post('/api/flows/save',json=body,headers=self.headers).status_code,200)
  self.assertEqual(board.post('/api/flows/test',json={**body,'scenarios':{'manager':'invented'}},headers=self.headers).status_code,422)

if __name__=='__main__':unittest.main()
