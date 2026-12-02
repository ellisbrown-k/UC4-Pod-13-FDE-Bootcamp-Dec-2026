"""The enabled policy is re-checked against every in-scope ticket in the background (server.background_sweep): shortly after the real
server starts and after a policy is enabled, so the dashboards and the audit log always have a current answer. Tests and tools that import
the module never start it (server.AUTO_SWEEP is only switched on by `python server.py`). The sweep itself is tested in
test_policy_process.py and test_audit_integration.py; here it is replaced by a recorder that can be held and released.

Every test uses a temporary workspace database and audit root; nothing touches the live runtime/, outbox/ or traces/ folders."""
import os,shutil,sys,tempfile,threading,time,unittest
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'.vendor'))
from fastapi.testclient import TestClient
import server,identity,audit,policy_process
import verification_policies as policies
from organization import Workspace

HEADERS={'X-Console-Request':'1'}
_TEMPLATE=[]

def template_database():
    if not _TEMPLATE:
        folder=tempfile.TemporaryDirectory();path=Path(folder.name)/'template.sqlite3';store=Workspace(path);store.seed_tickets(server.data);policies.seed(store);_TEMPLATE.extend([folder,path])
    return _TEMPLATE[1]

class BackgroundSweepTests(unittest.TestCase):
    def setUp(self):
        self.provider=patch.dict(os.environ,{'ANTHROPIC_API_KEY':''});self.provider.start()
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
        self.original=(server.workspace,identity.workspace,audit.ROOT,server.EVENT_SINK,server.AUTO_SWEEP);self.session_keys=set(server.sessions)
        shutil.copy(template_database(),self.root/'workspace.sqlite3')
        server.workspace=identity.workspace=self.store=Workspace(self.root/'workspace.sqlite3');audit.ROOT=self.root;server.EVENT_SINK=server.audit_sink;server.AUTO_SWEEP=False
        server.SWEEP_STATE.update(running=False,again=False);policy_process.clear_cache();self.flow=policies.state(self.store)['active']      # remembered: disabling leaves no active policy to read it from
        self.calls=[];self.gate=threading.Event();self.gate.set();self.fail_next=False
        def recorder(force=False,call_ids=None,actor=None):
            self.calls.append(actor['id'] if actor else None);self.gate.wait(10)
            if self.fail_next:self.fail_next=False;raise RuntimeError('the sweep failed')
            return {'status':'ok'}
        self.recorder=patch.object(server,'conformance_sweep',recorder);self.recorder.start()
    def tearDown(self):
        self.gate.set();self.wait_idle();self.recorder.stop()
        for key in set(server.sessions)-self.session_keys:server.sessions.pop(key,None)
        (server.workspace,identity.workspace,audit.ROOT,server.EVENT_SINK,server.AUTO_SWEEP)=self.original;server.SWEEP_STATE.update(running=False,again=False)
        self.temp.cleanup();self.provider.stop()
    def wait_idle(self,limit=10.0):
        end=time.time()+limit
        while server.SWEEP_STATE['running'] and time.time()<end:time.sleep(0.02)
        self.assertFalse(server.SWEEP_STATE['running'],'the background sweep did not finish')
    def wait_for_calls(self,count,limit=10.0):
        end=time.time()+limit
        while len(self.calls)<count and time.time()<end:time.sleep(0.02)
        self.assertGreaterEqual(len(self.calls),count)
    def dana(self):
        client=TestClient(server.app);response=client.post('/api/auth/sign-in',json={'user_id':'dana.whitfield'},headers=HEADERS);self.assertEqual(response.status_code,200,response.text);return client
    def toggle(self,client,enabled):
        state=policies.state(self.store);flow=self.flow
        return client.post('/api/flows/enable',json={'id':flow['flow_id'],'version':flow['version'],'revision':state['revision'],'enabled':enabled},headers=HEADERS)

    def test_a_sweep_runs_once_on_its_own_thread_and_is_attributed(self):
        self.assertTrue(server.background_sweep(actor={'id':'dana.whitfield'}));self.wait_idle()
        self.assertEqual(self.calls,['dana.whitfield'])
        self.assertTrue(server.background_sweep());self.wait_idle()
        self.assertEqual(self.calls,['dana.whitfield',None])

    def test_requests_during_a_sweep_schedule_exactly_one_more(self):
        self.gate.clear()
        self.assertTrue(server.background_sweep());self.wait_for_calls(1)
        self.assertFalse(server.background_sweep());self.assertFalse(server.background_sweep());self.assertFalse(server.background_sweep())
        self.gate.set();self.wait_idle()
        self.assertEqual(len(self.calls),2,'three requests during one sweep must collapse into one more sweep')

    def test_a_failing_sweep_does_not_wedge_later_ones(self):
        self.fail_next=True
        self.assertTrue(server.background_sweep());self.wait_idle();self.assertEqual(len(self.calls),1)
        self.assertTrue(server.background_sweep());self.wait_idle();self.assertEqual(len(self.calls),2)

    def test_importing_the_module_and_starting_it_start_no_background_work_by_default(self):
        self.assertFalse(server.AUTO_SWEEP)
        with TestClient(server.app):time.sleep(0.3)
        self.assertEqual(self.calls,[])
        dana=self.dana();self.assertEqual(self.toggle(dana,False).status_code,200);self.assertEqual(self.toggle(dana,True).status_code,200);time.sleep(0.3)
        self.assertEqual(self.calls,[],'enabling a policy must not start a background sweep unless the real server switched it on')

    def test_the_real_server_checks_the_policy_shortly_after_it_starts(self):
        server.AUTO_SWEEP=True
        with patch.object(server.time,'sleep',lambda seconds:None):
            with TestClient(server.app):self.wait_for_calls(1);self.wait_idle()
        self.assertEqual(self.calls,[None],'one background check after start, attributed to the system')

    def test_enabling_a_policy_starts_a_background_check_attributed_to_the_user_but_disabling_does_not(self):
        server.AUTO_SWEEP=True;dana=self.dana()
        self.assertEqual(self.toggle(dana,False).status_code,200);time.sleep(0.3);self.assertEqual(self.calls,[])
        self.assertEqual(self.toggle(dana,True).status_code,200);self.wait_for_calls(1);self.wait_idle()
        self.assertEqual(self.calls,['dana.whitfield'])

    def test_a_refused_activation_starts_nothing(self):
        server.AUTO_SWEEP=True;dana=self.dana()
        state=policies.state(self.store);active=self.flow
        response=dana.post('/api/flows/enable',json={'id':active['flow_id'],'version':active['version'],'revision':state['revision']+99,'enabled':True},headers=HEADERS)
        self.assertGreaterEqual(response.status_code,400);time.sleep(0.3);self.assertEqual(self.calls,[])

if __name__=='__main__':unittest.main()
