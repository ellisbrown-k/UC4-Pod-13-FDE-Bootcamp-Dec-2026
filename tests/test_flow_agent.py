import json,os,tempfile,unittest
from pathlib import Path
from unittest.mock import patch,MagicMock
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'.vendor'))
import server,identity,audit,flow_lab,flow_agent,actions
from organization import Workspace,Conflict
from fastapi.testclient import TestClient

class AgentTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.store=Workspace(Path(self.temp.name)/'test.sqlite3');self.actor=self.store.user('luis.ortega');self.flow=flow_lab.agent_demo('manager');self.call='CALL-1385626'
 def tearDown(self):self.temp.cleanup()
 def generate(self):
  with patch.dict(os.environ,{'ANTHROPIC_API_KEY':''}):return flow_agent.generate(self.store,server.data,self.actor,self.flow,'ask-agent',self.call)
 def test_template_scope_context_and_delivery(self):
  record=self.generate();self.assertIn('Demo template',record['mode'])
  text=json.dumps(record['context']);self.assertNotIn('approval.approved',text);self.assertIn('callback.confirmed',text)
  config={'connection_id':'teams','body':'Context:\n{{agentResponse}}','agent_response_id':record['id']}
  preview=actions.prepare(self.store,server.data,'message',config,self.call);self.assertIn(record['body'],preview['payload']['body'])
  result=actions.execute(self.store,server.data,self.actor,kind='message',config=config,call_id=self.call,fingerprint=preview['fingerprint'],request_id='agent-test-request-0001',confirmed=True)
  self.assertEqual(result['status'],'succeeded');self.assertFalse(result['external_delivery'])
  with self.assertRaises(ValueError):flow_agent.load_response(self.store,record['id'],'OTHER','message')
  with self.assertRaises(ValueError):flow_agent.load_response(self.store,record['id'],self.call,'email')
 def test_simulation_and_dataset_never_call_provider(self):
  with patch('urllib.request.urlopen') as network:
   for task in flow_agent.PROMPTS:
    flow=flow_lab.agent_demo(task);self.assertTrue(flow_lab.validate(flow)['valid'])
    for result in server.confidence_sources.values():self.assertEqual(flow_lab.simulate(flow,result,self.store)['external_actions'],0)
   network.assert_not_called()
 def test_provider_output_and_failure(self):
  reply=MagicMock();reply.__enter__.return_value.read.return_value=json.dumps({'stop_reason':'end_turn','content':[{'type':'text','text':'Please review this request.'}]}).encode()
  with patch.dict(os.environ,{'ANTHROPIC_API_KEY':'test-secret'}),patch('urllib.request.urlopen',return_value=reply) as provider:
   record=flow_agent.generate(self.store,server.data,self.actor,self.flow,'ask-agent',self.call)
   self.assertIn('Anthropic',record['mode']);payload=json.loads(provider.call_args.args[0].data);self.assertNotIn('tools',payload);self.assertNotIn('test-secret',json.dumps(record))
  with patch.dict(os.environ,{'ANTHROPIC_API_KEY':'test-secret'}),patch('urllib.request.urlopen',side_effect=RuntimeError('secret')):
   with self.assertRaisesRegex(ValueError,'No response was inserted'):flow_agent.generate(self.store,server.data,self.actor,self.flow,'ask-agent',self.call)
 def test_bad_config_and_unreached_node(self):
  self.flow['nodes'][-2]['config']['task']=[];self.assertFalse(flow_lab.validate(self.flow)['valid'])
  self.flow=flow_lab.agent_demo('escalation')
  with self.assertRaisesRegex(ValueError,'does not reach'):self.generate()
 def test_endpoint_permissions(self):
  # Signing in writes the outbox and the append-only audit log, and a context-managed client runs the startup handler (legacy import,
  # system.started): use this test's own workspace and folder so nothing reaches the default (live) ones.
  original=(server.workspace,identity.workspace,audit.ROOT);server.workspace=identity.workspace=self.store;audit.ROOT=Path(self.temp.name)
  try:
   with TestClient(server.app) as client:
    client.post('/api/auth/sign-in',json={'user_id':'priya.shah'},headers={'X-Console-Request':'1'})
    response=client.post('/api/flows/agent',json={'document':self.flow,'node_id':'ask-agent','call_id':self.call},headers={'X-Console-Request':'1'})
    self.assertEqual(response.status_code,403)
  finally:server.workspace,identity.workspace,audit.ROOT=original

if __name__=='__main__':unittest.main()
