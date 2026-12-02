"""Server integration of the audit log: every instrumented action records exactly one event with the right actor, denials are
recorded once and 401s never, the audit routes, permissions and shapes, startup import, inline AI drafts in the audit trail,
golden-source isolation, and the guarantee that an audit failure never breaks a request.

Every test uses a temporary workspace database and a temporary audit root; nothing touches the live runtime/, outbox/ or traces/
folders, and no test makes a network call (no model key is set)."""
import csv,hashlib,io,json,os,re,shutil,sqlite3,sys,tempfile,threading,time,unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'.vendor'))
from fastapi.testclient import TestClient
from starlette.requests import Request
import server,identity,audit,audit_store,connectors,flow_lab,confidence,policy_process,golden_api,dashboard_api
import verification_policies as policies
from claims import PERSONAL
from organization import Workspace,ROLES

HEADERS={'X-Console-Request':'1'}
KIM='CALL-1385626'
KIM_TICKET='INC5002338'
KIM_PATH=['start','hr','alerts','okta','contacts','callback','draft-manager','manager','limits','proxy','draft-grant','approve-grant','log-grant','review']   # the December 1 policy's path for Kim
ROLE_IDS=['analyst','iam_lead','security_analyst','auditor','governance']

_TEMPLATE=[]
def template_database():
    """A seeded workspace (tickets and the December 1 policy), built once and copied per test."""
    if not _TEMPLATE:
        folder=tempfile.TemporaryDirectory();path=Path(folder.name)/'template.sqlite3';store=Workspace(path);store.seed_tickets(server.data);policies.seed(store);_TEMPLATE.extend([folder,path])
    return _TEMPLATE[1]

class AuditCase(unittest.TestCase):
    def setUp(self):
        self.provider=patch.dict(os.environ,{'ANTHROPIC_API_KEY':''});self.provider.start()
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
        self.original=(server.workspace,identity.workspace,audit.ROOT,server.EVENT_SINK,server.AUDIT_EXPORT_CAP,server.INTEGRITY_MIN_INTERVAL,server.INTEGRITY_TTL);self.session_keys=set(server.sessions)
        shutil.copy(template_database(),self.root/'workspace.sqlite3')
        server.workspace=identity.workspace=self.store=Workspace(self.root/'workspace.sqlite3');audit.ROOT=self.root;server.EVENT_SINK=server.audit_sink
        server.BATCH_TAGS.clear();server.INTEGRITY.update(result=None,at=0.0,cost=0.0);policy_process.clear_cache();self.clients={};self.throttle=server.THROTTLE;server.THROTTLE=server.Throttle()
    def tearDown(self):
        for key in set(server.sessions)-self.session_keys:server.sessions.pop(key,None)
        (server.workspace,identity.workspace,audit.ROOT,server.EVENT_SINK,server.AUDIT_EXPORT_CAP,server.INTEGRITY_MIN_INTERVAL,server.INTEGRITY_TTL)=self.original;server.THROTTLE=self.throttle
        self.temp.cleanup();self.provider.stop()
    # -- requests
    def client(self,uid='luis.ortega'):
        if uid not in self.clients:
            client=TestClient(server.app);response=client.post('/api/auth/sign-in',json={'user_id':uid},headers=HEADERS);self.assertEqual(response.status_code,200,response.text);self.clients[uid]=client
        return self.clients[uid]
    def post(self,client,path,body=None):return client.post(path,json={} if body is None else body,headers=HEADERS)
    def start(self,client,call=KIM):
        response=self.post(client,'/api/sessions',{'call_id':call});self.assertEqual(response.status_code,200,response.text);view=response.json();return '/api/sessions/'+view['session_id'],view
    # -- the audit log
    def head(self):return audit_store.verify(self.store)['head_seq']
    def events(self,**filters):return audit_store.query(self.store,limit=200,**filters)['events']       # newest first
    def since(self,seq):return sorted((event for event in self.events() if event['seq']>seq),key=lambda event:event['seq'])   # oldest first
    def actions(self,events):return [event['action'] for event in events]
    def one(self,events,action=None):
        self.assertEqual(len(events),1,'expected exactly one audit event, got '+str(self.actions(events)))
        if action:self.assertEqual(events[0]['action'],action)
        return events[0]
    def count(self,action):return audit_store.query(self.store,action=action,limit=1)['total']
    def workspace_event_count(self):
        with self.store.connect() as db:return db.execute('SELECT COUNT(*) FROM workspace_events').fetchone()[0]
    def bulk(self,count,**overrides):
        """Append `count` events in one transaction (fast), for the tests that need many."""
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            for index in range(count):audit_store.append(db,**{**dict(actor={'id':'luis.ortega'},action='ticket.note_added',summary=f'Bulk note {index}',call_id=KIM),**overrides})
    def assertChainValid(self):
        result=audit_store.verify(self.store);self.assertTrue(result['valid'],result['first_break']);return result

# =====================================================================================================================
# Sign-in and sign-out
# =====================================================================================================================
class SignInTests(AuditCase):
    def test_first_launch_bootstrap_audits_the_automatic_sign_in(self):
        before=self.head();client=TestClient(server.app);client.get('/api/bootstrap')
        event=self.one(self.since(before),'auth.sign_in')
        self.assertEqual((event['actor_id'],event['outcome'],event['source'],event['category']),('luis.ortega','success','live','authentication'));self.assertEqual(event['details']['method'],'automatic first launch')
        client.get('/api/bootstrap');client.get('/api/tickets');self.assertEqual(self.head(),before+1,'a session that already exists is not a new sign-in')
    def test_sign_in_is_one_event_for_the_signed_in_account(self):
        before=self.head();client=TestClient(server.app);self.assertEqual(self.post(client,'/api/auth/sign-in',{'user_id':'dana.whitfield'}).status_code,200)
        event=self.one(self.since(before),'auth.sign_in')
        self.assertEqual((event['actor_id'],event['actor_name'],event['actor_role'],event['outcome'],event['source'],event['category'],event['target_type']),('dana.whitfield','Dana Whitfield','IAM lead','success','live','authentication','session'))
        self.assertEqual(event['details']['role'],'iam_lead');self.assertIn('Dana Whitfield',event['summary'])
        record=[row for row in server.outbox_rows('identity_events') if row['analyst_id']=='dana.whitfield' and row['action']=='sign_in'][-1]
        self.assertEqual(event['legacy_key'],audit_store.legacy_key('identity_events',record['_record_key']),'tied to the legacy outbox row, so a later import cannot duplicate it')
    def test_switching_accounts_records_the_new_actor_and_the_replaced_session(self):
        luis=self.client('luis.ortega');before=self.head();self.assertEqual(self.post(luis,'/api/auth/sign-in',{'user_id':'dana.whitfield'}).status_code,200)
        event=self.one(self.since(before),'auth.sign_in');self.assertEqual(event['actor_id'],'dana.whitfield');self.assertEqual(event['details']['replaced_session_user'],'luis.ortega');self.assertIn('replacing the session of Luis Ortega',event['summary'])
        before=self.head();self.post(luis,'/api/auth/sign-in',{'user_id':'dana.whitfield'});self.assertNotIn('replacing',self.one(self.since(before))['summary'],'signing in again as the same account is not a switch')
    def test_sign_out_is_one_event_under_the_signing_out_account(self):
        luis=self.client('luis.ortega');before=self.head();self.assertEqual(self.post(luis,'/api/auth/sign-out').status_code,200)
        event=self.one(self.since(before),'auth.sign_out');self.assertEqual((event['actor_id'],event['actor_role'],event['outcome'],event['category']),('luis.ortega','Help desk analyst','success','authentication'))
        before=self.head();self.post(luis,'/api/auth/sign-out');self.assertEqual(self.head(),before,'signing out without a session changes nothing')
    def test_denied_sign_in_for_an_unknown_account_is_one_denied_event(self):
        before=self.head();client=TestClient(server.app);response=self.post(client,'/api/auth/sign-in',{'user_id':'ghost'})
        self.assertEqual((response.status_code,response.json()),(403,{'detail':'Choose an active demo account.'}),'the response does not reveal why')
        event=self.one(self.since(before),'auth.sign_in')   # not also access.denied
        self.assertEqual((event['outcome'],event['actor_id'],event['actor_role'],event['target_type'],event['target_id'],event['category']),('denied','anonymous','No session','account','ghost','authentication'))
        self.assertEqual((event['details']['attempted_user_id'],event['details']['reason'],event['details']['signed_in_as']),('ghost','no such account',None))
    def test_denied_sign_in_for_an_inactive_account_says_so(self):
        dana=self.store.user('dana.whitfield');jordan=self.store.user('jordan.lee');self.store.update_user(dana,'jordan.lee','security_analyst',jordan['groups'],jordan['primary_group'],False,jordan['version'])
        before=self.head();response=self.post(TestClient(server.app),'/api/auth/sign-in',{'user_id':'jordan.lee'});self.assertEqual(response.status_code,403)
        event=self.one(self.since(before),'auth.sign_in');self.assertEqual((event['outcome'],event['details']['reason'],event['target_id']),('denied','the account is inactive','jordan.lee'))
    def test_failed_switch_is_attributed_to_the_signed_in_account(self):
        luis=self.client('luis.ortega');before=self.head();self.assertEqual(self.post(luis,'/api/auth/sign-in',{'user_id':'ghost'}).status_code,403)
        event=self.one(self.since(before),'auth.sign_in');self.assertEqual((event['outcome'],event['actor_id'],event['details']['signed_in_as']),('denied','luis.ortega','luis.ortega'))
        self.assertEqual(luis.get('/api/bootstrap').json()['identity']['id'],'luis.ortega')
    def test_a_malformed_sign_in_is_a_validation_error_and_not_audited(self):
        before=self.head();response=self.post(TestClient(server.app),'/api/auth/sign-in',{'user_id':'luis.ortega','permissions':['access:manage']})
        self.assertEqual(response.status_code,422);self.assertEqual(self.head(),before)

# =====================================================================================================================
# Notes and exports
# =====================================================================================================================
class NoteAndExportTests(AuditCase):
    def note(self,client,text='Called the manager; waiting for the Teams reply.',note_id=None):
        return self.post(client,f'/api/tickets/{KIM}/notes',{'text':text,'note_id':note_id or 'note-'+os.urandom(6).hex()})
    def test_a_note_is_one_event_that_records_size_and_hash_but_not_the_text(self):
        luis=self.client();before=self.head();text='Called the manager; waiting for the Teams reply.';response=self.note(luis,text,'note-for-audit-1');self.assertEqual(response.status_code,200)
        event=self.one(self.since(before),'ticket.note_added')
        self.assertEqual((event['actor_id'],event['ticket'],event['call_id'],event['target_type'],event['target_id'],event['source'],event['category']),('luis.ortega',KIM_TICKET,KIM,'ticket',KIM,'live','ticket'))
        self.assertEqual(event['details'],{'note_id':'note-for-audit-1','chars':len(text),'text_sha256':hashlib.sha256(text.encode()).hexdigest(),'redacted':False})
        self.assertNotIn(text,json.dumps(event));self.assertEqual(event['legacy_key'],audit_store.legacy_key('ticket_notes','note-for-audit-1'))
    def test_replaying_a_note_id_never_records_a_second_event(self):
        luis=self.client();before=self.head();failures=audit_store.failure_count();first=self.note(luis,note_id='note-replay-0001');second=self.note(luis,note_id='note-replay-0001')
        self.assertEqual((first.status_code,second.status_code),(200,200));self.assertEqual(len([n for n in second.json()['notes'] if n['note_id']=='note-replay-0001']),1)
        self.one(self.since(before),'ticket.note_added');self.assertEqual(audit_store.failure_count(),failures,'a replay is recognised, not rejected by the unique legacy key and counted as a write failure')
        before=self.head();self.note(luis,note_id='note-another-0002');self.one(self.since(before),'ticket.note_added')
    def test_the_note_hash_is_of_the_stored_redacted_text(self):
        luis=self.client();before=self.head();self.note(luis,'Caller gave +1-816-555-0142 as a callback number.','note-redacted-0001')
        event=self.one(self.since(before),'ticket.note_added');stored=next(row for row in server.outbox_rows('ticket_notes') if row['note_id']=='note-redacted-0001')['text']
        self.assertIn('[redacted]',stored);self.assertTrue(event['details']['redacted']);self.assertEqual(event['details']['text_sha256'],hashlib.sha256(stored.encode()).hexdigest());self.assertNotIn('555-0142',json.dumps(event))
    def test_a_note_by_a_role_without_note_permission_is_a_denial_not_a_note(self):
        priya=self.client('priya.shah');before=self.head();self.assertEqual(self.note(priya).status_code,403)
        event=self.one(self.since(before),'access.denied');self.assertEqual((event['details']['required_permission'],event['actor_id']),('tickets:note','priya.shah'))
    def test_the_validation_export_records_report_exported(self):
        luis=self.client();before=self.head();response=self.post(luis,'/api/export');self.assertEqual((response.status_code,response.headers['content-type']),(200,'application/zip'))
        event=self.one(self.since(before),'report.exported')
        self.assertEqual((event['actor_id'],event['category'],event['target_id'],event['source'],event['outcome']),('luis.ortega','report','golden-cases-and-traces.zip','live','success'))
        self.assertEqual((event['details']['bytes'],event['details']['golden_cases'],event['details']['batch_cases'],event['details']['spec_matches']),(len(response.content),25,154,154))
    def test_a_rejected_export_records_nothing(self):
        luis=self.client();before=self.head();self.assertEqual(self.post(luis,'/api/export',{'policy':{'bogus':True}}).status_code,422);self.assertEqual(self.head(),before)

# =====================================================================================================================
# The verification flow in the audit trail
# =====================================================================================================================
class VerificationTrailTests(AuditCase):
    def test_a_complete_verification_is_one_ordered_policy_faithful_trail(self):
        luis=self.client();before=self.head();failures=audit_store.failure_count()
        base,view=self.start(luis);view=self.post(luis,base+'/run').json();run=view['result']['receipt']['run_id'];drafts=view['drafts']
        self.assertEqual(set(drafts),{'draft-manager','draft-grant'})
        reviewed={'node_id':'draft-manager','subject':'Reviewed subject','body':'Reviewed wording for the manager.'};self.assertEqual(self.post(luis,base+'/drafts/review',reviewed).status_code,200)
        self.assertEqual(self.post(luis,base+'/grant',{'analyst_confirmed':True,'callback_confirmed':True}).status_code,200)
        events=self.since(before);actions=self.actions(events)
        # every event belongs to this run, this ticket and this actor, as a live event
        for event in events:self.assertEqual((event['run_id'],event['ticket'],event['call_id'],event['actor_id'],event['source'],event['category'],event['outcome']),(run,KIM_TICKET,KIM,'luis.ortega','live','verification','success'),event['action'])
        self.assertEqual(actions.count('verification.started'),1);self.assertEqual(actions[0],'verification.started')
        steps=[event for event in events if event['action']=='verification.step_completed']
        self.assertEqual([event['details']['node_id'] for event in steps],KIM_PATH,'the audited steps are exactly the enabled policy graph path')
        self.assertEqual([event['details']['step_index'] for event in steps],list(range(len(KIM_PATH))))
        position=lambda action,**match:next(i for i,event in enumerate(events) if event['action']==action and all(event['details'].get(k)==v for k,v in match.items()))
        step=lambda node:position('verification.step_completed',node_id=node)
        # AI drafts happen inline: the Teams request just before the manager step, the close notes after the checks and before analyst review
        teams,notes=position('verification.draft_generated',kind='teams'),position('verification.draft_generated',kind='close_notes')
        self.assertEqual(actions.count('verification.draft_generated'),2,'two drafts, one per draft step, not a bundle of four')
        self.assertTrue(step('callback')<teams==step('draft-manager')-1<step('manager'));self.assertTrue(step('proxy')<notes==step('draft-grant')-1<step('approve-grant'))
        self.assertEqual([events[i]['details']['node_id'] for i in (teams,notes)],['draft-manager','draft-grant']);self.assertEqual([events[i]['details']['model_calls'] for i in (teams,notes)],[0,0])
        # callbacks are dialed one HR number at a time, before the callbacks step completes
        dials=[event['details']['number_type'] for event in events if event['action']=='verification.callback_dialed'];self.assertEqual(dials,['mobile_phone','alternate_phone'])
        self.assertTrue(position('verification.callback_dialed',number_type='alternate_phone')<step('callback'))
        # completion is recorded where the process first rests: after the last automatic step, before analyst review, with its conformance verdict
        completed=position('verification.completed');self.assertTrue(step('draft-grant')<completed<step('approve-grant'));detail=events[completed]['details']
        self.assertEqual((detail['conformance'],detail['decision'],detail['rule'],detail['human_decision'],detail['awaiting_analyst']),('conforms','grant','PASS','pending',True));self.assertEqual(detail['policy']['name'],'12-01-2026 Verification Exception Policy')
        # review, then the approval's consequences in graph order, then the proposal and the confirmation
        reviewed_at=position('verification.draft_reviewed');self.assertTrue(completed<reviewed_at<step('approve-grant'))
        self.assertTrue(step('approve-grant')<step('log-grant')<step('review')<position('verification.exception_proposed')==position('verification.confirmed')-1)
        proposal=events[position('verification.exception_proposed')]['details'];self.assertEqual((proposal['minutes'],proposal['authenticators'],proposal['simulated']),(60,1,True))
        self.assertEqual(events[position('verification.confirmed')]['details']['conformance'],'conforms')
        # privacy: no draft wording, no session handle, no personal data
        blob=json.dumps(events);self.assertNotIn(view['session_id'],blob);self.assertNotIn(reviewed['body'],blob)
        for draft in drafts.values():self.assertNotIn(draft['body'],blob)
        self.assertIsNone(PERSONAL.search(json.dumps([[event['summary'],event['details']] for event in events])))
        # the chain is intact and nothing failed to record
        self.assertChainValid();self.assertEqual(audit_store.failure_count(),failures)
    def test_drafts_are_audited_at_their_own_step_one_at_a_time(self):
        luis=self.client();base,view=self.start(luis);batches=[]
        for _ in range(25):
            if view['awaiting_analyst']:break
            mark=self.head();view=self.post(luis,base+'/step').json();batches.append(self.since(mark))
        with_drafts=[batch for batch in batches if 'verification.draft_generated' in self.actions(batch)];self.assertEqual(len(with_drafts),2)
        for batch,(node,kind) in zip(with_drafts,[('draft-manager','teams'),('draft-grant','close_notes')]):
            self.assertEqual(self.actions(batch)[:2],['verification.draft_generated','verification.step_completed'],'one draft, then its own step, in one operation')
            self.assertEqual((batch[0]['details']['node_id'],batch[0]['details']['kind'],batch[1]['details']['node_id']),(node,kind,node))
        self.assertEqual(self.actions(with_drafts[0]),['verification.draft_generated','verification.step_completed'])
        self.assertEqual(self.actions(with_drafts[1])[2:],['verification.completed'],'the run is recorded as completed right after its last automatic step')
        first=batches.index(with_drafts[0]);earlier=[event['details'].get('node_id') for batch in batches[:first] for event in batch if event['action']=='verification.step_completed']
        self.assertNotIn('manager',earlier,'the Teams draft exists before the manager step runs and never as a later outcome')
        self.assertEqual(sum(self.actions(batch).count('verification.draft_generated') for batch in batches),2)
    def test_reviewing_a_draft_records_a_hash_never_the_wording(self):
        luis=self.client();base,view=self.start(luis);view=self.post(luis,base+'/run').json();before=self.head()
        body={'node_id':'draft-manager','subject':'Manager request','body':'Please approve this simulated request.'};response=self.post(luis,base+'/drafts/review',body);self.assertEqual(response.status_code,200)
        event=self.one(self.since(before),'verification.draft_reviewed');draft=view['drafts']['draft-manager']
        self.assertEqual((event['actor_id'],event['target_type'],event['target_id'],event['details']['kind'],event['details']['chars'],event['details']['draft_id']),('luis.ortega','draft',draft['draft_id'],'teams',len(body['body']),draft['draft_id']))
        sha=lambda text:hashlib.sha256(text.encode()).hexdigest()
        self.assertEqual((event['details']['body_sha256'],event['details']['subject_sha256'],event['details']['edited']),(sha(body['body']),sha(body['subject']),True),'body_sha256 is the hash of the body alone, as in draft_generated');self.assertNotIn(body['body'],json.dumps(event))
    def test_regenerating_a_draft_is_its_own_event(self):
        luis=self.client();base,view=self.start(luis);self.post(luis,base+'/run');before=self.head()
        again=self.post(luis,base+'/drafts',{'node_id':'draft-manager'}).json();event=self.one(self.since(before),'verification.draft_generated')
        self.assertEqual((again['revision'],event['details']['revision'],event['details']['node_id'],event['details']['explicit']),(2,2,'draft-manager',False))
    def test_a_refused_confirmation_is_one_denied_event_and_not_also_access_denied(self):
        jordan=self.client('jordan.lee');base,view=self.start(jordan);self.post(jordan,base+'/run');before=self.head()
        self.assertEqual(self.post(jordan,base+'/acknowledge',{'analyst_confirmed':True,'callback_confirmed':True}).status_code,403)
        event=self.one(self.since(before),'verification.confirmation_refused')
        self.assertEqual((event['outcome'],event['actor_id'],event['category'],event['source']),('denied','jordan.lee','verification','live'));self.assertIn('cannot confirm',event['details']['reason']);self.assertEqual(event['details']['status_code'],403)
        luis=self.client();base,view=self.start(luis);self.post(luis,base+'/run');before=self.head()
        self.assertEqual(self.post(luis,base+'/grant',{}).status_code,403)   # explicit analyst confirmation is missing
        event=self.one(self.since(before),'verification.confirmation_refused');self.assertFalse(event['details']['analyst_confirmed']);self.assertEqual(self.count('access.denied'),0)
    def test_escalation_is_audited_with_the_new_run_linked_to_the_old(self):
        luis=self.client();base,view=self.start(luis);before=self.head();receipt=self.post(luis,base+'/escalate').json()['result']['receipt'];events=self.since(before)
        event=next(event for event in events if event['action']=='verification.escalated');started=self.events(action='verification.started')[0]
        self.assertEqual((event['actor_id'],event['details']['rule'],event['details']['decision']),('luis.ortega','ANALYST','dana'));self.assertEqual(event['details']['previous_run_id'],started['run_id']);self.assertEqual(event['run_id'],receipt['run_id']);self.assertNotEqual(event['run_id'],started['run_id'])
    def test_a_refused_dial_is_an_access_denied_event_without_the_session_key(self):
        luis=self.client();base,view=self.start(luis)
        for gate in ('identity','alerts','okta','contacts'):self.post(luis,base+'/check',{'gate':gate})
        before=self.head();self.assertEqual(self.post(luis,base+'/check',{'gate':'callbacks','number':'+1-816-555-0142'}).status_code,403)
        event=self.one(self.since(before),'access.denied');detail=event['details']
        self.assertEqual((event['actor_id'],event['outcome'],event['category'],detail['method'],detail['path'],detail['required_permission'],detail['permission_held']),('luis.ortega','denied','security','POST','/api/sessions/{key}/check','tickets:work',True))
        self.assertIn('HR-record number',detail['reason']);self.assertNotIn(view['session_id'],json.dumps(event))
    def test_live_runs_appear_in_the_decision_log_as_live(self):
        # (GoldenSourceTests covers the other direction: golden runs never appear there.)
        luis=self.client();base,view=self.start(luis);self.post(luis,base+'/run');records=self.client('priya.shah').get('/api/audit').json()['records']
        self.assertTrue(records);self.assertEqual({row['source'] for row in records},{'live'})

# =====================================================================================================================
# Denials
# =====================================================================================================================
class DenialTests(AuditCase):
    def test_a_missing_permission_is_recorded_with_method_path_and_required_permission(self):
        priya=self.client('priya.shah');before=self.head();response=self.post(priya,'/api/sessions',{'call_id':KIM});self.assertEqual((response.status_code,response.json()['detail']),(403,'Your account cannot perform this action.'))
        event=self.one(self.since(before),'access.denied')
        self.assertEqual((event['actor_id'],event['actor_name'],event['actor_role'],event['category'],event['outcome'],event['source'],event['target_type'],event['target_id']),('priya.shah','Priya Shah','Auditor','security','denied','live','endpoint','POST /api/sessions'))
        self.assertEqual(event['details'],{'method':'POST','path':'/api/sessions','required_permission':'tickets:work','permission_held':False,'reason':'Your account cannot perform this action.','status_code':403})
        self.assertIn('requires tickets:work',event['summary'])
    def test_denied_raised_through_workspace_error_is_recorded_once(self):
        dana=self.client('dana.whitfield');user=self.store.user('dana.whitfield');before=self.head()
        response=self.post(dana,'/api/directory/users/dana.whitfield',dict(role=user['role'],groups=user['groups'],primary_group=user['primary_group'],active=False,version=user['version']));self.assertEqual(response.status_code,403)
        event=self.one(self.since(before),'access.denied');self.assertEqual((event['actor_id'],event['details']['required_permission'],event['details']['permission_held'],event['details']['path']),('dana.whitfield','access:manage',True,'/api/directory/users/dana.whitfield'))
        self.assertIn('cannot change your own access',event['details']['reason'])
        luis=self.client();item=self.store.ticket(KIM);before=self.head()   # a claim-only role reassigning work is Denied too
        response=self.post(luis,f'/api/tickets/{KIM}/assignment',{'version':item['version'],'group_id':'iam','assigned_to':'dana.whitfield'});self.assertEqual(response.status_code,403)
        event=self.one(self.since(before),'access.denied');self.assertEqual((event['details']['required_permission'],event['details']['permission_held']),('tickets:claim',True))
    def test_a_spoofed_analyst_name_is_a_recorded_refusal(self):
        luis=self.client();before=self.head();response=self.post(luis,'/api/sessions',{'call_id':KIM,'analyst':'someone.else'});self.assertEqual(response.status_code,403)
        event=self.one(self.since(before),'access.denied');self.assertIn('Analyst identity comes from the signed-in account',event['details']['reason'])
    def test_401_is_never_recorded(self):
        before=self.head();anonymous=TestClient(server.app)
        for call in (lambda:anonymous.get('/api/audit/events'),lambda:anonymous.get('/api/audit'),lambda:self.post(anonymous,'/api/sessions',{'call_id':KIM}),lambda:anonymous.get('/api/policy/conformance'),lambda:anonymous.get('/api/dashboard')):self.assertEqual(call().status_code,401)
        self.assertEqual(self.head(),before,'requests without a session leave no trace')
        luis=self.client();self.post(luis,'/api/auth/sign-out');before=self.head();self.assertEqual(luis.get('/api/audit/events').status_code,401);self.assertEqual(self.post(luis,'/api/sessions',{'call_id':KIM}).status_code,401);self.assertEqual(self.head(),before,'nor does a signed-out session')
    def test_request_hygiene_rejections_come_before_identity_and_are_not_audited(self):
        luis=self.client();before=self.head()
        self.assertEqual(luis.get('/api/health',headers={'Host':'evil.example'}).status_code,403)                      # not a loopback host
        self.assertEqual(luis.post('/api/sessions',json={'call_id':KIM}).status_code,403)                               # missing console header
        self.assertEqual(luis.post('/api/sessions',json={'call_id':KIM},headers={**HEADERS,'Origin':'http://evil.example'}).status_code,403)   # cross-origin
        self.assertEqual(self.head(),before)
    def test_golden_run_needs_golden_run_and_the_refusal_is_recorded(self):
        for uid in ('luis.ortega','jordan.lee'):
            client=self.client(uid);before=self.head();self.assertEqual(self.post(client,'/api/golden/run',{}).status_code,403)
            event=self.one(self.since(before),'access.denied');self.assertEqual((event['actor_id'],event['details']['required_permission'],event['details']['path']),(uid,'golden:run','/api/golden/run'))
    def test_the_middleware_permission_map_for_the_new_routes(self):
        expected={('/api/golden/run','POST'):'golden:run',('/api/golden/latest','GET'):'audit:read',('/api/golden/batches','GET'):'audit:read',('/api/golden/batches/abc','GET'):'audit:read',('/api/dashboard','GET'):'reports:read',
                  ('/api/audit/events','GET'):'audit:read',('/api/audit/events/abc','GET'):'audit:read',('/api/audit/integrity','GET'):'audit:read',('/api/audit/export','GET'):'audit:read',('/api/audit','GET'):'audit:read',
                  ('/api/policy/conformance','GET'):'audit:read',('/api/export','POST'):'reports:export',('/api/performance','GET'):'reports:read',('/api/sessions','POST'):'tickets:work',('/api/sessions/k/step','POST'):'tickets:work',
                  ('/api/sessions/k/drafts/review','POST'):'drafts:review',('/api/flows/enable','POST'):'policy:activate',('/api/directory','GET'):'access:read',('/api/tickets/CALL-1/notes','POST'):'tickets:note'}
        for (path,method),permission in expected.items():self.assertEqual(server.required_permission(path,method),permission,f'{method} {path}')
    def test_each_new_route_refuses_an_account_that_lacks_its_permission(self):
        cases=[('POST','/api/golden/run','golden:run','auditor'),('GET','/api/golden/latest','audit:read','auditor'),('GET','/api/golden/batches','audit:read','analyst'),('GET','/api/dashboard','reports:read','analyst'),('GET','/api/audit/events','audit:read','analyst'),
               ('GET',f'/api/audit/events/{"0"*8}','audit:read','analyst'),('GET','/api/audit/integrity','audit:read','analyst'),('GET','/api/audit/export','audit:read','analyst'),('GET','/api/policy/conformance','audit:read','analyst')]
        for method,path,permission,role in cases:
            uid={'auditor':'priya.shah','analyst':'luis.ortega'}[role];client=TestClient(server.app);client.post('/api/auth/sign-in',json={'user_id':uid},headers=HEADERS)
            actor=identity.lookup(client.cookies.get(identity.COOKIE));self.assertIn(permission,actor['user']['permissions'])
            actor['user']['permissions'].remove(permission);before=self.head()
            response=client.get(path) if method=='GET' else self.post(client,path,{});self.assertEqual(response.status_code,403,f'{method} {path}')
            event=self.one(self.since(before),'access.denied');self.assertEqual((event['details']['required_permission'],event['details']['permission_held']),(permission,False),path)

# =====================================================================================================================
# Exactly one audit event per Workspace._event-backed action
# =====================================================================================================================
class NoDuplicateTests(AuditCase):
    def exactly_one(self,action,actor,call,**checks):
        before,workspace_before=self.head(),self.workspace_event_count();response=call();self.assertEqual(response.status_code,200,response.text)
        events=self.since(before);event=self.one(events,action);self.assertEqual(self.workspace_event_count()-workspace_before,1,'the legacy workspace_events row is still written once')
        self.assertEqual((event['actor_id'],event['outcome'],event['source']),(actor,'success','live'));self.assertTrue(event['legacy_key'].startswith('workspace_events:'));self.assertChainValid()
        for key,value in checks.items():self.assertEqual(event[key],value,key)
        return event
    def test_ticket_assignment(self):
        dana=self.client('dana.whitfield');item=self.store.ticket(KIM)
        self.exactly_one('ticket.assignment_updated','dana.whitfield',lambda:self.post(dana,f'/api/tickets/{KIM}/assignment',{'version':item['version'],'priority':'High'}),call_id=KIM,ticket=KIM_TICKET)
    def test_access_update(self):
        dana=self.client('dana.whitfield');user=self.store.user('jordan.lee')
        self.exactly_one('access.updated','dana.whitfield',lambda:self.post(dana,'/api/directory/users/jordan.lee',dict(role=user['role'],groups=sorted(user['groups']+['assurance']),primary_group=user['primary_group'],active=True,version=user['version'])),target_id='jordan.lee')
    def test_policy_disable_enable_and_save(self):
        dana=self.client('dana.whitfield');state=policies.state(self.store);active=state['active']
        self.exactly_one('policy.disabled','dana.whitfield',lambda:self.post(dana,'/api/flows/enable',{'id':active['flow_id'],'version':active['version'],'revision':state['revision'],'enabled':False}))
        self.exactly_one('policy.enabled','dana.whitfield',lambda:self.post(dana,'/api/flows/enable',{'id':active['flow_id'],'version':active['version'],'revision':policies.state(self.store)['revision'],'enabled':True}))
        document=flow_lab.starter();document['name']='Audit integration test policy'
        self.exactly_one('policy.saved','dana.whitfield',lambda:self.post(dana,'/api/flows/save',{'document':document}),target_type='policy')
    def test_connector_update_and_check(self):
        dana=self.client('dana.whitfield');config=connectors.snapshot(self.store)['web'];body={key:config[key] for key in ['name','owner_group','description','enabled','operations','version','settings']};body['name']='Audit test connection'
        self.exactly_one('connector.updated','dana.whitfield',lambda:self.post(dana,'/api/connectors/web/save',body),target_id='web')
        self.exactly_one('connector.checked','dana.whitfield',lambda:self.post(dana,'/api/connectors/peoplesoft/check',{'version':1}),target_id='peoplesoft')
    def test_confidence_profile_activation(self):
        morgan=self.client('morgan.chen');body={'weights':dict(confidence.DEFAULT_WEIGHTS,identity=25,contacts=10),'name':'Governance review v2','note':'Increase identity weight after reviewing the complete source pre-check comparison.','version':1}
        self.exactly_one('confidence.profile_activated','morgan.chen',lambda:self.post(morgan,'/api/confidence/publish',body))
    def test_reviewed_action_execution(self):
        luis=self.client();action={'kind':'email','config':{'to':'analyst@example.com','subject':'Review {{ticket.number}}','body':'Hello {{ticket.name}}, please review this request.'},'call_id':KIM}
        before=self.head();preview=self.post(luis,'/api/actions/preview',action).json();self.assertEqual(self.head(),before,'a preview is not an action')
        mark,workspace_before=self.head(),self.workspace_event_count();response=self.post(luis,'/api/actions/run',{**action,'fingerprint':preview['fingerprint'],'request_id':'audit-request-0001','confirmed':True});self.assertEqual(response.status_code,200,response.text)
        events=self.since(mark);self.assertEqual(self.actions(events),['action.requested','action.executed'],'written ahead of the delivery, then its result');self.assertEqual(self.workspace_event_count()-workspace_before,2)
        requested,executed=events;self.assertEqual((requested['actor_id'],executed['actor_id'],requested['target_id']),('luis.ortega','luis.ortega',executed['target_id']));self.assertTrue(all(e['legacy_key'].startswith('workspace_events:') for e in events));self.assertChainValid()
    def test_agent_draft_generation(self):
        luis=self.client();self.exactly_one('policy.agent_generated','luis.ortega',lambda:self.post(luis,'/api/flows/agent',{'document':flow_lab.agent_demo('manager'),'node_id':'ask-agent','call_id':KIM}),call_id=KIM,ticket=KIM_TICKET)
    def test_read_state_and_simulations_record_nothing(self):
        luis=self.client();item=self.store.ticket(KIM);before=self.head()
        self.assertEqual(self.post(luis,f'/api/tickets/{KIM}/read',{'version':item['version']}).status_code,200)
        self.assertEqual(self.post(luis,'/api/flows/validate',{'document':flow_lab.starter()}).status_code,200)
        self.assertEqual(self.post(luis,'/api/flows/test',{'document':flow_lab.starter()}).status_code,200)
        self.assertEqual(luis.get('/api/tickets').status_code,200);self.assertEqual(luis.get('/api/directory').status_code,200);self.assertEqual(self.head(),before)

# =====================================================================================================================
# The audit routes
# =====================================================================================================================
class AuditRouteTests(AuditCase):
    def test_events_shape_catalog_filters_and_paging(self):
        luis=self.client();priya=self.client('priya.shah')
        base,view=self.start(luis);run=self.post(luis,base+'/run').json()['result']['receipt']['run_id'];self.post(priya,'/api/sessions',{'call_id':KIM})   # a live run and one denial
        page=luis.get('/api/audit/events?limit=5').json()
        self.assertEqual(set(page),{'events','total','facets','next_before_seq','catalog','categories'});self.assertEqual(len(page['events']),5);self.assertEqual(page['total'],audit_store.verify(self.store)['events'])
        self.assertEqual(page['catalog']['access.denied'],{'label':'Access denied','category':'security'});self.assertEqual(page['categories']['verification'],'Verification');self.assertEqual(set(page['facets']),{'category','action','actor','outcome','source'})
        self.assertEqual([event['seq'] for event in page['events']],sorted((event['seq'] for event in page['events']),reverse=True),'newest first')
        for facet in ('category','action','actor','outcome','source'):self.assertEqual(sum(item['count'] for item in page['facets'][facet]),page['total'],facet)
        get=lambda query:luis.get('/api/audit/events?limit=200&'+query).json()
        verification=get('category=verification');self.assertTrue(verification['events']);self.assertEqual({event['category'] for event in verification['events']},{'verification'})
        self.assertEqual({event['action'] for event in get('action=verification.callback_dialed')['events']},{'verification.callback_dialed'});self.assertEqual(get('action=verification.callback_dialed')['total'],2)
        self.assertEqual(get('outcome=denied')['total'],1);self.assertEqual({event['actor_id'] for event in get('actor_id=priya.shah')['events']},{'priya.shah'})
        both=get('category=verification&category=security');self.assertEqual(both['total'],verification['total']+1,'repeated parameters mean any of');self.assertEqual(get('category=verification,security')['total'],both['total'],'comma separated values do too')
        self.assertEqual({event['run_id'] for event in get(f'call_id={KIM}&category=verification')['events']},{run});self.assertEqual(get(f'ticket={KIM_TICKET}&category=verification')['total'],verification['total']);self.assertEqual(get(f'run_id={run}')['total'],verification['total'])
        self.assertEqual(get('q=employee+confirmed')['total'],1,'free text: every word must match');self.assertEqual(get('q=NO-SUCH-TEXT')['total'],0)
        self.assertEqual(get('source=golden')['total'],0);self.assertEqual(get('source=live')['total'],get('')['total']-get('source=system')['total'])
        self.assertEqual(get('since=2999-01-01')['total'],0);self.assertEqual(get('until=2000-01-01')['total'],0);self.assertEqual(get('since=2000-01-01&until=2999-12-31')['total'],get('')['total'])
        seen=[];cursor=None   # keyset paging walks every event exactly once
        while True:
            chunk=luis.get('/api/audit/events?limit=7'+(f'&before_seq={cursor}' if cursor else '')).json();seen+=[event['seq'] for event in chunk['events']];cursor=chunk['next_before_seq']
            if cursor is None:break
        self.assertEqual(seen,sorted(set(seen),reverse=True));self.assertEqual(len(seen),page['total'])
    def test_events_reject_bad_input_with_422(self):
        luis=self.client()
        for query in ('since=yesterday-ish','until=2026-13-45','limit=many','before_seq=abc'):self.assertEqual(luis.get('/api/audit/events?'+query).status_code,422,query)
        self.assertEqual(luis.get('/api/audit/events?limit=0').status_code,200,'out-of-range limits are clamped by the store')
        blank=luis.get('/api/audit/events?limit=&before_seq=&q=&category=');self.assertEqual(blank.status_code,200,'blank values mean "not given"');self.assertEqual(len(blank.json()['events']),min(50,blank.json()['total']))
    def test_event_detail_returns_the_event_and_its_run(self):
        luis=self.client();base,view=self.start(luis);self.post(luis,base+'/run')
        started=self.events(action='verification.started')[0];detail=luis.get('/api/audit/events/'+started['event_id']).json()
        self.assertEqual(set(detail),{'event','related'});self.assertEqual(detail['event']['event_id'],started['event_id'])
        related=detail['related'];self.assertEqual({event['run_id'] for event in related},{started['run_id']});self.assertEqual([event['seq'] for event in related],sorted(event['seq'] for event in related),'oldest first')
        self.assertEqual(len(related),audit_store.query(self.store,run_id=started['run_id'],limit=1)['total']);self.assertEqual(related[0]['event_id'],started['event_id'])
        loose=self.events(action='auth.sign_in')[0];self.assertEqual(luis.get('/api/audit/events/'+loose['event_id']).json()['related'],[],'an event without a run has no related run events')
        self.assertEqual(luis.get('/api/audit/events/'+'0'*8).status_code,404)
    def test_integrity_is_cached_throttled_live_for_failures_and_detects_tampering(self):
        luis=self.client();server.INTEGRITY_MIN_INTERVAL=3600;first=luis.get('/api/audit/integrity').json()
        self.assertTrue({'valid','events','head_seq','head_hash','first_break','checked_at','write_failures','sink_failures','cached','age_seconds'}<=set(first));self.assertTrue(first['valid']);self.assertFalse(first['cached']);self.assertEqual((first['events'],first['head_seq'],first['first_break']),(self.head(),self.head(),None))
        second=luis.get('/api/audit/integrity').json();self.assertTrue(second['cached']);self.assertEqual(second['checked_at'],first['checked_at'])
        self.assertTrue(luis.get('/api/audit/integrity?refresh=1').json()['cached'],'a forced refresh cannot re-verify more often than INTEGRITY_MIN_INTERVAL')
        server.INTEGRITY_MIN_INTERVAL=0;before=audit_store.failure_count()
        with patch.object(audit_store,'append',side_effect=sqlite3.OperationalError('disk full')):self.assertEqual(self.post(luis,f'/api/tickets/{KIM}/notes',{'text':'note while the audit store is failing','note_id':'note-failing-0001'}).status_code,200)
        live=luis.get('/api/audit/integrity').json();self.assertTrue(live['cached']);self.assertGreater(live['write_failures'],before,'write_failures is live even when the verification is cached')
        refreshed=luis.get('/api/audit/integrity?refresh=1').json();self.assertFalse(refreshed['cached']);self.assertTrue(refreshed['valid'])
        victim=self.events()[-1];db=sqlite3.connect(self.store.path)
        try:
            with db:
                for name in [row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='trigger' AND name LIKE 'audit_%'")]:db.execute(f'DROP TRIGGER {name}')
                db.execute('UPDATE audit_events SET summary=? WHERE seq=?',('Edited after the fact.',victim['seq']))
        finally:db.close()
        broken=luis.get('/api/audit/integrity?refresh=1').json();self.assertFalse(broken['valid']);self.assertEqual((broken['first_break']['seq'],broken['first_break']['reason']),(victim['seq'],'hash mismatch'))
    def test_csv_export_is_complete_filtered_and_recorded_after_the_stream(self):
        luis=self.client();base,view=self.start(luis);self.post(luis,base+'/run');total=audit_store.query(self.store,category='verification',limit=1)['total']
        response=luis.get('/api/audit/export?format=csv&category=verification&ticket='+KIM_TICKET)
        self.assertEqual(response.status_code,200);self.assertTrue(response.headers['content-type'].startswith('text/csv'));self.assertRegex(response.headers['content-disposition'],r'^attachment; filename="calderwick-audit-\d{8}-\d{6}\.csv"$')
        self.assertEqual((response.headers['x-audit-matching'],response.headers['x-audit-truncated'],response.headers['x-audit-cap']),(str(total),'false','50000'))
        rows=list(csv.DictReader(io.StringIO(response.text)));self.assertEqual(list(rows[0]),audit_store.EXPORT_COLUMNS);self.assertEqual(len(rows),total)
        self.assertEqual({row['category'] for row in rows},{'verification'});self.assertEqual([int(row['seq']) for row in rows],sorted((int(row['seq']) for row in rows),reverse=True))
        self.assertTrue(all(isinstance(json.loads(row['details']),dict) for row in rows))
        event=self.events(action='audit.exported')[0]
        self.assertEqual((event['actor_id'],event['category'],event['outcome'],event['source'],event['target_type']),('luis.ortega','report','success','live','audit_log'))
        self.assertEqual((event['details']['format'],event['details']['rows'],event['details']['matching'],event['details']['completed'],event['details']['truncated']),('csv',total,total,True,False));self.assertEqual(event['details']['filters'],{'category':['verification'],'ticket':KIM_TICKET})
        self.assertGreater(event['seq'],max(int(row['seq']) for row in rows),'the file never contains its own export');self.assertEqual((event['details']['first_seq_sent'],event['details']['last_seq_sent']),(int(rows[0]['seq']),int(rows[-1]['seq'])))
    def test_jsonl_export_rows_verify_against_the_hash_chain(self):
        luis=self.client();self.bulk(5);total=self.head();response=luis.get('/api/audit/export?format=jsonl');self.assertEqual(response.status_code,200);self.assertTrue(response.headers['content-type'].startswith('application/x-ndjson'))
        rows=[json.loads(line) for line in response.text.splitlines()];self.assertEqual(len(rows),total);self.assertGreaterEqual(len(rows),7)
        for row in rows:self.assertEqual(audit_store.compute_hash({**row,'details':audit_store.canonical_json(row['details'])}),row['hash'],'every exported row re-verifies')
        for newer,older in zip(rows,rows[1:]):self.assertEqual(newer['prev_hash'],older['hash'],'consecutive rows link')
    def test_export_is_capped_at_the_newest_events_and_says_so(self):
        luis=self.client();self.bulk(12);server.AUDIT_EXPORT_CAP=5;total=self.head();response=luis.get('/api/audit/export?format=csv')
        rows=list(csv.DictReader(io.StringIO(response.text)));self.assertEqual([int(row['seq']) for row in rows],list(range(total,total-5,-1)));self.assertEqual((response.headers['x-audit-matching'],response.headers['x-audit-truncated'],response.headers['x-audit-cap']),(str(total),'true','5'))
        event=self.events(action='audit.exported')[0];self.assertEqual((event['details']['rows'],event['details']['matching'],event['details']['cap'],event['details']['truncated']),(5,total,5,True));self.assertIn('the newest 5 of',event['summary'])
    def test_export_neutralises_spreadsheet_formulas_in_csv_only(self):
        luis=self.client();audit_store.record(self.store,actor={'id':'luis.ortega'},action='ticket.note_added',summary='=HYPERLINK("http://example.test","click")')
        rows=list(csv.DictReader(io.StringIO(luis.get('/api/audit/export?format=csv&q=hyperlink').text)));self.assertEqual(len(rows),1);self.assertEqual(rows[0]['summary'],'\'=HYPERLINK("http://example.test","click")')
        self.assertEqual(json.loads(luis.get('/api/audit/export?format=jsonl&q=hyperlink').text.splitlines()[0])['summary'],'=HYPERLINK("http://example.test","click")')
    def test_export_rejects_bad_requests_before_recording_anything(self):
        luis=self.client();before=self.head()
        for query in ('format=xml','format=csv&since=never','format=jsonl&until=2026-99-99'):self.assertEqual(luis.get('/api/audit/export?'+query).status_code,422,query)
        self.assertEqual(self.head(),before)
    def test_an_export_that_stops_early_is_still_recorded_as_unfinished(self):
        self.bulk(450);request=Request({'type':'http','method':'GET','path':'/api/audit/export','headers':[],'query_string':b'','state':{'identity':{'id':'session','user':self.store.user('luis.ortega')}}})
        with patch.object(server,'StreamingResponse',side_effect=lambda content,**kwargs:SimpleNamespace(content=content,kwargs=kwargs)):response=server.audit_export(request,format='csv',filters={})
        stream=response.content;next(stream);next(stream);next(stream);stream.close()   # header, a chunk of 200 rows, a second chunk, then the client goes away
        event=self.events(action='audit.exported')[0];self.assertFalse(event['details']['completed']);self.assertEqual(event['details']['rows'],200);self.assertIn('did not finish',event['summary'])
    def test_conformance_endpoint_sweeps_once_records_it_and_serves_the_cache(self):
        luis=self.client();before=self.head();response=luis.get('/api/policy/conformance');self.assertEqual(response.status_code,200,response.text);result=response.json()
        self.assertEqual((result['status'],result['total'],result['conforms'],result['deviates'],result['errors'],result['cached'],result['unsafe_grants']),('ok',154,154,0,0,False,[]));self.assertEqual(result['policy']['name'],'12-01-2026 Verification Exception Policy')
        event=self.one(self.since(before),'conformance.sweep_completed')
        self.assertEqual((event['actor_id'],event['category'],event['outcome'],event['source'],event['target_type']),('luis.ortega','evaluation','success','live','policy'));self.assertEqual((event['details']['total'],event['details']['conforms'],event['details']['deviates'],event['details']['forced']),(154,154,0,False))
        self.assertIn('154 of 154 tickets follow the policy',event['summary']);self.assertEqual(event['details']['policy']['publication_id'],result['policy']['publication_id'])
        before=self.head();cached=luis.get('/api/policy/conformance').json();self.assertTrue(cached['cached']);self.assertEqual(self.head(),before,'a cached answer ran nothing and records nothing')
        forced=luis.get('/api/policy/conformance?refresh=1').json();self.assertFalse(forced['cached']);event=self.one(self.since(before),'conformance.sweep_completed');self.assertTrue(event['details']['forced'])
    def test_conformance_with_no_enabled_policy_is_unavailable_and_not_recorded(self):
        dana=self.client('dana.whitfield');state=policies.state(self.store);active=state['active'];self.post(dana,'/api/flows/enable',{'id':active['flow_id'],'version':active['version'],'revision':state['revision'],'enabled':False})
        before=self.head();result=dana.get('/api/policy/conformance').json();self.assertEqual(result['status'],'unavailable');self.assertEqual(self.head(),before)
    def test_a_sweep_with_deviations_is_recorded_as_a_failed_control(self):
        result={'status':'ok','policy':{'flow_id':'f','name':'Test policy','version':3,'publication_id':'pub-1'},'total':154,'conforms':150,'deviates':4,'errors':1,'unsafe_grants':['CALL-9'],'by_decision':{'grant':140,'dana':14},
                'deviations':[{'call_id':'CALL-1'},{'call_id':'CALL-2'}],'duration_ms':4321,'cached':False}
        event=server.audit_sweep(result,None,True,['CALL-1','CALL-2']);self.assertEqual((event['outcome'],event['source'],event['actor_id']),('failure','system','system'))
        self.assertIn('150 of 154 tickets follow the policy, 4 deviate, 1 could not be checked, 1 unsafe grant',event['summary']);self.assertEqual((event['details']['deviating_cases'],event['details']['unsafe_grant_cases'],event['details']['subset']),(['CALL-1','CALL-2'],['CALL-9'],2))
    def test_decision_log_keeps_its_shape_and_adds_a_source(self):
        luis=self.client();base,view=self.start(luis);self.post(luis,base+'/run');records=luis.get('/api/audit').json()
        self.assertEqual(list(records),['records']);row=records['records'][0];self.assertTrue({'run_id','ticket','analyst','rule','outcome','human_decision','recorded_at','policy','call_id'}<=set(row));self.assertEqual(row['source'],'live')
    def test_health_keeps_its_keys_and_reports_the_audit_store(self):
        anonymous=TestClient(server.app);health=anonymous.get('/api/health').json()
        self.assertTrue({'status','mode','spec','data_loaded'}<=set(health));self.assertEqual((health['status'],health['mode'],health['spec'],health['data_loaded']),('ok','simulation','v2',804))
        self.assertEqual(health['audit'],{'available':True},'an unauthenticated caller learns whether the audit trail is available, never its counters')
        luis=self.client();trusted=luis.get('/api/health').json()['audit'];self.assertEqual(trusted['events'],self.head());self.assertEqual((trusted['available'],trusted['write_failures'],trusted['sink_failures']),(True,audit_store.failure_count(),server.SINK_FAILURES))
        self.client('dana.whitfield');self.assertEqual(luis.get('/api/health').json()['audit']['events'],self.head(),'the count follows new events')
        with patch.object(server,'workspace',SimpleNamespace(connect=lambda:(_ for _ in ()).throw(sqlite3.OperationalError('gone')))):self.assertEqual(anonymous.get('/api/health').json()['audit']['available'],False)

# =====================================================================================================================
# Stubs for the other workstreams
# =====================================================================================================================
class StubTests(AuditCase):
    def test_dashboard_persona_is_decided_by_the_server_from_the_role(self):
        personas={}
        for role,uid in zip(ROLE_IDS,['luis.ortega','dana.whitfield','jordan.lee','priya.shah','morgan.chen']):
            client=self.client(uid);response=client.get('/api/dashboard');self.assertEqual(response.status_code,200,uid);envelope=response.json()
            self.assertTrue({'persona','generated_at','scenario_now','user','headline','policy','kpis','sections'}<=set(envelope));self.assertEqual(envelope['user']['id'],uid)
            self.assertTrue(envelope['headline']['title'] and envelope['headline']['subtitle']);self.assertEqual(envelope['scenario_now'],server.data.stats['scenario_now']);self.assertIsInstance(envelope['kpis'],list);self.assertIsInstance(envelope['sections'],dict)
            self.assertEqual(client.get('/api/dashboard?persona=auditor&role=auditor').json()['persona'],envelope['persona'],'a client cannot choose the persona');personas[role]=envelope['persona']
        self.assertEqual(len(set(personas.values())),5,'five roles, five personas')
    def test_golden_reads_need_audit_read_and_return_json_for_every_role(self):
        for uid in ('luis.ortega','dana.whitfield','jordan.lee','priya.shah','morgan.chen'):
            client=self.client(uid)
            for path in ('/api/golden/latest','/api/golden/batches'):self.assertEqual(client.get(path).status_code,200,(uid,path))
        self.assertEqual(self.client().get('/api/golden/batches/does-not-exist').status_code,404)
    def test_golden_run_is_granted_to_iam_governance_and_auditor_only(self):
        for uid,permitted in (('luis.ortega',False),('jordan.lee',False),('priya.shah',True),('dana.whitfield',True),('morgan.chen',True)):
            self.assertEqual('golden:run' in ROLES[self.store.user(uid)['role']]['permissions'],permitted,uid)
    def test_the_routers_are_configured_with_late_bound_dependencies(self):
        for deps in (server.golden_deps(),server.dashboard_deps()):
            self.assertIs(deps['workspace'](),self.store,'accessors read the CURRENT server.workspace');self.assertIs(deps['data'](),server.data);self.assertIs(deps['confidence_sources'](),server.confidence_sources)
            self.assertEqual(deps['policy_state']()['active']['name'],'12-01-2026 Verification Exception Policy');self.assertIn('document',deps['policy_state'](include_document=True)['active']);self.assertTrue(deps['integrity']()['valid'])
        golden=server.golden_deps();self.assertTrue({'begin_session','advance','run_to_pause','confirm','escalate_session','generate_draft','review_draft_text','session_view','discard_session','conformance_sweep','process_error','record','tag_batch','untag_batch','harness_actor'}<=set(golden))
        self.assertIs(golden['process_error'],server.ProcessError)
        with patch.object(server,'begin_session',return_value='patched-key'):self.assertEqual(golden['begin_session']({}, 'CALL-1'),'patched-key','internal functions are looked up when called')
        event=golden['record'](actor=None,action='system.started',outcome='info',source='system',summary='probe');self.assertEqual(event['action'],'system.started');harness=golden['harness_actor']()
        self.assertEqual((harness['id'],harness['role_label']),('golden.harness','Automated harness'));self.assertIn('exceptions:confirm',harness['permissions']);self.assertIn('tickets:work',harness['permissions'])
        dashboard=server.dashboard_deps();self.assertEqual(dashboard['scenario_now'](),server.data.stats['scenario_now']);self.assertEqual(dashboard['audit_query'](limit=1)['total'],self.head());self.assertEqual(dashboard['imported_runs'](),set())
        self.assertTrue(hasattr(golden_api,'router') and hasattr(golden_api,'configure') and hasattr(dashboard_api,'router') and hasattr(dashboard_api,'configure'))

# =====================================================================================================================
# Startup
# =====================================================================================================================
class StartupTests(AuditCase):
    def legacy(self):
        """Records written before the audit store existed: a workspace event, a sign-in and a completed, approved run."""
        outbox=self.root/'outbox';outbox.mkdir(exist_ok=True)
        def write(stream,row):
            with (outbox/f'{stream}.jsonl').open('a',encoding='utf-8') as file:file.write(json.dumps(row)+'\n')
        write('identity_events',{'run_id':'legacy-signin-1','analyst':'Luis Ortega','analyst_id':'luis.ortega','action':'sign_in','recorded_at':'2026-10-20T14:00:00Z','_record_key':'legacy-signin-1'})
        write('decisions',{'run_id':'legacy-run-1','call_id':KIM,'ticket':KIM_TICKET,'analyst':'Luis Ortega','analyst_id':'luis.ortega','request_type':'mfa_reset','rule':'PASS','outcome':'grant_1h: PASS — legacy decision','human_decision':'approved','review_required':True,'recorded_at':'2026-10-20T14:05:00Z','callback_evidence':[],'_record_key':'legacy-run-1'})
        with self.store.connect() as db:db.execute('INSERT INTO workspace_events(recorded_at,actor_id,action,target,before_value,after_value) VALUES(?,?,?,?,?,?)',('2026-10-20T13:00:00Z','dana.whitfield','ticket.assignment_updated',KIM,json.dumps({'priority':'Normal'}),json.dumps({'priority':'High'})))
    def test_nothing_is_written_at_import_or_by_a_client_that_did_not_start_the_app(self):
        before=self.head();client=TestClient(server.app);client.get('/api/health');client.get('/api/auth/accounts')
        self.assertEqual(self.count('system.started'),0);self.assertEqual(self.count('audit.imported'),0);self.assertEqual(self.head(),before,'the startup handler runs only with the application lifespan, never at import')
    def test_startup_imports_legacy_records_once_then_records_system_started(self):
        self.legacy();before=self.head()
        with TestClient(server.app) as client:
            client.post('/api/auth/sign-in',json={'user_id':'priya.shah'},headers=HEADERS)
            imported=self.events(source='imported');self.assertEqual(sorted(event['action'] for event in imported),['auth.sign_in','ticket.assignment_updated','verification.completed'])
            self.assertEqual(next(event for event in imported if event['action']=='auth.sign_in')['recorded_at'],'2026-10-20T14:00:00.000000Z','original timestamps are kept')
            summary=self.one(self.events(action='audit.imported'));started=self.one(self.events(action='system.started'))
            self.assertEqual((summary['source'],summary['outcome'],summary['details']['imported']),('system','info',3));self.assertEqual((started['source'],started['outcome'],started['actor_id'],started['category']),('system','info','system','system'))
            self.assertGreater(started['seq'],summary['seq']);self.assertGreater(summary['seq'],before,'the import ran before the first live event of this process');self.assertEqual((started['details']['legacy_import']['imported'],started['details']['legacy_import']['already_run']),(3,False))
            self.assertEqual(audit_store.record(self.store,actor=None,action='ticket.note_added',call_id=KIM)['ticket'],KIM_TICKET,'events that only know the call id get their INC number from the registered resolver')
            records=client.get('/api/audit').json()['records'];self.assertEqual({row['run_id']:row['source'] for row in records}['legacy-run-1'],'imported')
        count=audit_store.query(self.store,limit=1)['total']
        with TestClient(server.app) as client:client.get('/api/health')
        self.assertEqual(self.count('audit.imported'),1,'the import never repeats');self.assertEqual(self.count('system.started'),2,'every start is recorded');self.assertEqual(audit_store.query(self.store,source='imported',limit=1)['total'],3)
        self.assertEqual(audit_store.query(self.store,limit=1)['total'],count+1);self.assertChainValid();self.assertEqual(audit_store.backfill(self.store,audit.ROOT)['already_run'],True)
    def test_a_live_run_after_startup_is_live_in_the_decision_log(self):
        self.legacy()
        with TestClient(server.app) as app:
            app.post('/api/auth/sign-in',json={'user_id':'luis.ortega'},headers=HEADERS);session=self.post(app,'/api/sessions',{'call_id':KIM}).json();self.post(app,'/api/sessions/'+session['session_id']+'/run')
            sources={row['run_id']:row['source'] for row in app.get('/api/audit').json()['records']};live=[run for run,source in sources.items() if source=='live']
            self.assertEqual((sources['legacy-run-1'],len(live)),('imported',1))
    def test_a_failed_import_never_prevents_the_server_from_starting(self):
        with patch.object(audit_store,'backfill',side_effect=sqlite3.OperationalError('database is locked')),TestClient(server.app) as client:
            self.assertEqual(client.get('/api/health').status_code,200)
        started=self.one(self.events(action='system.started'));self.assertIn('database is locked',started['details']['legacy_import']['error']);self.assertEqual(self.count('audit.imported'),0)
        with TestClient(server.app):pass
        self.assertEqual(self.count('audit.imported'),1,'the next start retries and succeeds');self.assertChainValid()

# =====================================================================================================================
# Golden sessions
# =====================================================================================================================
class GoldenSourceTests(AuditCase):
    CASE={'batch_id':'batch-audit-test','case_id':'UC4-TC-TEST'}
    def test_golden_events_are_source_golden_tagged_and_never_a_live_decision(self):
        harness=server.harness_actor();trigger={'id':'dana.whitfield','name':'Dana Whitfield','role':'iam_lead'};server.tag_batch('batch-audit-test',triggered_by=trigger)
        luis=self.client();base,view=self.start(luis);self.post(luis,base+'/run');priya=self.client('priya.shah');live_runs=priya.get('/api/audit').json()['records'];self.assertEqual(len(live_runs),1)   # one live run exists
        before=self.head();key=server.begin_session(harness,KIM,golden=dict(self.CASE),use_model=False);view=server.run_to_pause(key);self.assertTrue(view['awaiting_analyst'])
        server.confirm(harness,key,analyst_confirmed=True,callback_confirmed=True);view=server.session_view(key);run=view['result']['receipt']['run_id'];server.discard_session(key)
        events=self.since(before);golden=[event for event in events if event['source']=='golden']
        self.assertEqual(len(golden),len(events),'a golden session produces golden events only')
        self.assertTrue({'verification.started','verification.step_completed','verification.callback_dialed','verification.draft_generated','verification.completed','verification.exception_proposed','verification.confirmed'}<={event['action'] for event in golden})
        for event in golden:
            self.assertEqual((event['source'],event['case_id'],event['batch_id'],event['actor_id'],event['actor_name'],event['actor_role'],event['run_id'],event['ticket']),('golden','UC4-TC-TEST','batch-audit-test','golden.harness','Golden-case harness','Automated harness',run,KIM_TICKET),event['action'])
            self.assertEqual(event['details']['triggered_by'],trigger,event['action'])
        self.assertEqual([event['details']['node_id'] for event in golden if event['action']=='verification.step_completed'],KIM_PATH)
        # none of it is a live decision
        self.assertEqual(audit_store.query(self.store,run_id=run,source='live',limit=1)['total'],0)
        self.assertEqual(priya.get('/api/audit').json()['records'],live_runs,'GET /api/audit is unchanged by a golden run');self.assertNotIn(run,[row['run_id'] for row in priya.get('/api/audit').json()['records']])
        with self.store.connect() as db:self.assertIsNone(db.execute('SELECT 1 FROM verification_runs WHERE run_id=?',(run,)).fetchone())
        page=priya.get('/api/audit/events?source=golden&batch_id=batch-audit-test&limit=200').json();self.assertEqual(page['total'],len(golden));self.assertEqual(priya.get('/api/audit/events?source=live&batch_id=batch-audit-test').json()['total'],0)
        self.assertEqual(priya.get('/api/audit/events?case_id=UC4-TC-TEST').json()['total'],len(golden))
        server.untag_batch('batch-audit-test');key=server.begin_session(harness,KIM,golden=dict(self.CASE),use_model=False);server.discard_session(key)
        self.assertNotIn('triggered_by',self.events()[0]['details'],'an untagged batch carries no tag');self.assertChainValid()
    def test_a_refused_golden_confirmation_is_a_denied_golden_event(self):
        harness=server.harness_actor();key=server.begin_session(harness,KIM,golden=dict(self.CASE),use_model=False);server.run_to_pause(key,view=False);before=self.head()
        with self.assertRaises(server.ProcessError) as refused:server.confirm(harness,key,analyst_confirmed=False,callback_confirmed=True)
        server.discard_session(key);self.assertEqual(refused.exception.status_code,403)
        event=self.one(self.since(before),'verification.confirmation_refused');self.assertEqual((event['source'],event['outcome'],event['case_id'],event['actor_id']),('golden','denied','UC4-TC-TEST','golden.harness'))
    def test_the_conformance_sweep_is_silent_per_ticket(self):
        before=self.head();result=server.conformance_sweep(call_ids=[KIM,'CALL-4452235'],actor=None);self.assertEqual((result['total'],result['conforms']),(2,2))
        event=self.one(self.since(before),'conformance.sweep_completed');self.assertEqual((event['source'],event['actor_id'],event['details']['subset']),('system','system',2))
        self.assertEqual(self.count('verification.started'),0,'sweep sessions emit no per-ticket events')

# =====================================================================================================================
# The sink mapping and the audited lock, in isolation
# =====================================================================================================================
class SinkMappingTests(AuditCase):
    def payload(self,kind,**overrides):
        return {**{'kind':kind,'actor':{'id':'luis.ortega','name':'Luis Ortega','role':'analyst'},'session_key':'SECRET-SESSION-KEY','run_id':'run-1','call_id':KIM,'ticket':KIM_TICKET,'source':'live','case_id':None,'batch_id':None,'summary':'A sentence.','details':{'n':1}},**overrides}
    def test_every_sink_kind_maps_to_its_taxonomy_action(self):
        expected={'started':'verification.started','step_completed':'verification.step_completed','callback_dialed':'verification.callback_dialed','draft_generated':'verification.draft_generated','draft_reviewed':'verification.draft_reviewed',
                  'completed':'verification.completed','confirmed':'verification.confirmed','confirmation_refused':'verification.confirmation_refused','escalated':'verification.escalated'}
        for kind,action in expected.items():
            [fields]=server.sink_events(self.payload(kind));self.assertEqual((fields['action'],fields['category'],fields['source'],fields['run_id'],fields['ticket'],fields['call_id'],fields['summary']),(action,'verification','live','run-1',KIM_TICKET,KIM,'A sentence.'),kind)
            self.assertNotIn('SECRET-SESSION-KEY',json.dumps(fields,default=str));self.assertIn(action,audit_store.CATALOG)
        self.assertEqual(set(expected),set(server.SINK_ACTIONS))
    def test_outcomes_follow_the_meaning_of_the_event(self):
        outcome=lambda kind,**details:server.sink_events(self.payload(kind,details=details))[-1]['outcome']
        self.assertEqual(outcome('confirmation_refused',reason='x'),'denied');self.assertEqual(outcome('completed',rule='PASS',conformance='conforms'),'success');self.assertEqual(outcome('completed',rule='PASS',conformance='deviates'),'failure','a run that does not follow the policy is a failure')
        self.assertEqual(outcome('completed',rule='ERROR',conformance='conforms'),'failure','failing closed is recorded as a failure');self.assertEqual(outcome('step_completed'),'success');self.assertEqual(outcome('escalated'),'success')
    def test_a_confirmation_with_an_exception_also_records_the_proposal_first(self):
        exception={'minutes':60,'authenticators':1,'starts':'2026-12-01T10:00:00Z','expires':'2026-12-01T11:00:00Z'};events=server.sink_events(self.payload('confirmed',details={'human_decision':'approved','exception':exception}))
        self.assertEqual([event['action'] for event in events],['verification.exception_proposed','verification.confirmed']);self.assertEqual(events[0]['details'],{**exception,'simulated':True});self.assertIn('no real exception was applied',events[0]['summary'])
        self.assertEqual(len(server.sink_events(self.payload('confirmed',details={'exception':None}))),1)
    def test_golden_payloads_keep_case_batch_harness_label_and_batch_tags(self):
        harness={'id':'golden.harness','name':'Golden-case harness','role':'analyst'};server.tag_batch('b-1',triggered_by={'id':'priya.shah'},note='kept');golden=self.payload('started',actor=harness,source='golden',case_id='UC4-TC-01',batch_id='b-1',details={'note':'payload wins'})
        [fields]=server.sink_events(golden);self.assertEqual((fields['source'],fields['case_id'],fields['batch_id'],fields['actor']['role_label']),('golden','UC4-TC-01','b-1','Automated harness'));self.assertEqual(fields['details'],{'note':'payload wins','triggered_by':{'id':'priya.shah'}})
        [live]=server.sink_events(self.payload('started',batch_id='b-1'));self.assertNotIn('triggered_by',live['details'],'tags apply to golden events only')
        for index in range(120):server.tag_batch(f'bound-{index}',x=index)
        self.assertLessEqual(len(server.BATCH_TAGS),100);self.assertNotIn('b-1',server.BATCH_TAGS,'the oldest tags are dropped')
    def test_an_unknown_future_kind_is_still_recorded_under_verification(self):
        [fields]=server.sink_events(self.payload('something_new'));self.assertEqual((fields['action'],fields['category']),('verification.something_new','verification'))
        event=audit_store.record(self.store,**fields);self.assertEqual((event['action'],event['category']),('verification.something_new','verification'))
    def test_the_audited_lock_writes_one_batch_when_the_outermost_hold_ends(self):
        lock=server.AuditedLock();written=[]
        with patch.object(server,'write_audit_batch',side_effect=written.append):
            self.assertFalse(lock.held())
            with lock:
                with lock:lock.defer({'n':1});lock.defer({'n':2})
                self.assertEqual(written,[],'nothing is written while an outer hold remains');self.assertTrue(lock.held());lock.defer({'n':3})
            self.assertEqual(written,[[{'n':1},{'n':2},{'n':3}]]);self.assertFalse(lock.held())
            with lock:pass
            self.assertEqual(len(written),1,'an empty hold writes nothing')
            with self.assertRaises(RuntimeError),lock:
                lock.defer({'n':4});raise RuntimeError('boom')
            self.assertEqual(written[-1],[{'n':4}],'events are written even when the operation fails')
            with self.assertRaises(RuntimeError):lock.release()
    def test_audited_lock_buffers_are_per_thread_and_the_lock_still_excludes(self):
        lock=server.AuditedLock();written=[];order=[];entered=threading.Event();proceed=threading.Event()
        def holder():
            with lock:
                lock.defer({'who':'holder'});entered.set();proceed.wait(5);order.append('holder done')
        def waiter():
            entered.wait(5)
            with lock:order.append('waiter in');lock.defer({'who':'waiter'})
        with patch.object(server,'write_audit_batch',side_effect=lambda batch:written.append(list(batch))):
            threads=[threading.Thread(target=holder),threading.Thread(target=waiter)];[thread.start() for thread in threads];entered.wait(5);self.assertFalse(lock.held(),'this thread holds nothing');proceed.set();[thread.join(5) for thread in threads]
        self.assertEqual(order,['holder done','waiter in']);self.assertEqual(written,[[{'who':'holder'}],[{'who':'waiter'}]])
    def test_the_sink_buffers_inside_the_lock_and_records_at_once_outside_it(self):
        with patch.object(server,'audit_event') as record,patch.object(server,'write_audit_batch') as batch:
            server.audit_sink(self.payload('started'));self.assertEqual(record.call_count,1,'outside the session lock an event is recorded immediately')
            with server.lock:server.audit_sink(self.payload('started'));server.audit_sink(self.payload('confirmed',details={'exception':{'minutes':60,'authenticators':1}}));self.assertEqual(record.call_count,1)
            self.assertEqual(len(batch.call_args.args[0]),3,'one operation, one batch');self.assertEqual([fields['action'] for fields in batch.call_args.args[0]],['verification.started','verification.exception_proposed','verification.confirmed'])
    def test_each_http_operation_is_one_audit_transaction(self):
        luis=self.client();batches=[];real=server.write_audit_batch
        with patch.object(server,'write_audit_batch',side_effect=lambda batch:(batches.append([fields['action'] for fields in batch]),real(batch))[1]):
            base,view=self.start(luis);self.post(luis,base+'/run');self.post(luis,base+'/grant',{'analyst_confirmed':True,'callback_confirmed':True})
        self.assertEqual(len(batches),3,'start, run and confirm are one batch each');self.assertEqual(batches[0],['verification.started','verification.step_completed']);self.assertGreater(len(batches[1]),10);self.assertEqual(batches[2][-2:],['verification.exception_proposed','verification.confirmed'])

# =====================================================================================================================
# An audit failure never breaks a request
# =====================================================================================================================
class FailureTests(AuditCase):
    def test_a_failing_audit_store_never_breaks_a_request_and_every_loss_is_counted(self):
        luis=self.client();failures=audit_store.failure_count();before=self.head()
        with patch.object(audit_store,'append',side_effect=sqlite3.OperationalError('disk full')):
            self.assertEqual(self.post(luis,'/api/auth/sign-in',{'user_id':'luis.ortega'}).status_code,200)
            self.assertEqual(self.post(luis,f'/api/tickets/{KIM}/notes',{'text':'a note','note_id':'note-while-failing-1'}).status_code,200)
            base,view=self.start(luis);run=self.post(luis,base+'/run');self.assertEqual(run.status_code,200);self.assertTrue(run.json()['awaiting_analyst'])
            self.assertEqual(self.post(self.client('priya.shah'),'/api/sessions',{'call_id':KIM}).status_code,403,'the refusal itself still happens')
        self.assertEqual(self.head(),before,'nothing was recorded');self.assertGreater(audit_store.failure_count()-failures,15,'the sign-in, the note, every session event and the denial were each counted')
        self.assertTrue(any(row['note_id']=='note-while-failing-1' for row in server.outbox_rows('ticket_notes')),'the business action itself was kept')
        verified=audit_store.verify(self.store);self.assertTrue(verified['valid']);self.assertEqual(verified['write_failures'],audit_store.failure_count())
        self.assertEqual(self.client().get('/api/audit/integrity?refresh=1').json()['write_failures'],audit_store.failure_count())
    def test_one_failing_event_does_not_take_its_operations_other_events_down(self):
        luis=self.client();real=audit_store.append;failures=audit_store.failure_count();before=self.head()
        def selective(db,**fields):
            if fields['action']=='verification.draft_generated':raise sqlite3.OperationalError('this one event cannot be written')
            return real(db,**fields)
        with patch.object(audit_store,'append',side_effect=selective):
            base,view=self.start(luis);run=self.post(luis,base+'/run');self.assertEqual(run.status_code,200);self.assertEqual(set(run.json()['drafts']),{'draft-manager','draft-grant'},'both drafts were generated')
        events=self.since(before);self.assertNotIn('verification.draft_generated',self.actions(events));self.assertEqual(audit_store.failure_count()-failures,2,'exactly the two lost events were counted')
        self.assertEqual([event['details']['node_id'] for event in events if event['action']=='verification.step_completed'],KIM_PATH[:11],'every other event of the operation was kept, in order');self.assertIn('verification.completed',self.actions(events));self.assertChainValid()
    def test_workspace_changes_stay_atomic_with_their_audit_event(self):
        # Workspace._event is fail-closed by design: a change whose audit event cannot be written is rolled back with it.
        item=self.store.ticket(KIM)
        with patch.object(audit_store,'append',side_effect=sqlite3.OperationalError('disk full')):
            with self.assertRaises(sqlite3.OperationalError):self.store.assign(self.store.user('dana.whitfield'),KIM,{'priority':'Urgent'},item['version'])
        self.assertEqual(self.store.ticket(KIM)['priority'],item['priority']);self.assertEqual(self.store.ticket(KIM)['version'],item['version'])
    def test_concurrent_requests_keep_the_chain_gapless_and_complete(self):
        errors=[];before=self.head()
        def work(index):
            try:
                client=TestClient(server.app);uid=['luis.ortega','dana.whitfield','jordan.lee'][index%3]
                if client.post('/api/auth/sign-in',json={'user_id':uid},headers=HEADERS).status_code!=200:errors.append('sign-in')
                if uid!='dana.whitfield' and client.post(f'/api/tickets/{KIM}/notes',json={'text':f'note {index}','note_id':f'note-concurrent-{index:04d}'},headers=HEADERS).status_code!=200:errors.append('note')
            except Exception as error:errors.append(repr(error))
        threads=[threading.Thread(target=work,args=(index,)) for index in range(9)];[thread.start() for thread in threads];[thread.join(60) for thread in threads]
        self.assertEqual(errors,[]);events=self.since(before);self.assertEqual(self.actions(events).count('auth.sign_in'),9);self.assertEqual(self.actions(events).count('ticket.note_added'),6);self.assertEqual([event['seq'] for event in events],list(range(before+1,before+1+len(events))));self.assertChainValid()

# =====================================================================================================================
# The app shell (source-level: the browser suites need a running app and Playwright)
# =====================================================================================================================
class ShellWiringTests(unittest.TestCase):
    def source(self,name):return (ROOT/'frontend'/name).read_text(encoding='utf-8')
    def test_every_role_lands_on_the_dashboard(self):
        self.assertEqual({role:ROLES[role]['home'] for role in ROLE_IDS},{role:'dashboard' for role in ROLE_IDS})
    def test_dashboard_is_the_first_workspace_with_tab_id_one(self):
        shell=self.source('workspace-shell.jsx');first=re.search(r'WORKSPACES=\[\s*\{([^}]*)\}',shell).group(1)
        self.assertRegex(first,r"id:1,title:'Dashboard',icon:'\w+',group:'Workspace'");self.assertIn("dashboard:1",re.search(r'TAB_IDS=\{([^}]*)\}',shell).group(1));self.assertRegex(shell,r'export const homeTab=')
        for name,tab in {'tickets':0,'policy':2,'audit':3,'performance':4,'people':5,'connectors':6}.items():self.assertIn(f'{name}:{tab}',re.search(r'TAB_IDS=\{([^}]*)\}',shell).group(1))
    def test_the_app_renders_the_dashboard_and_passes_the_navigation_contract(self):
        app=self.source('app.jsx')
        self.assertRegex(app,r"import \{Dashboard\} from './dashboard\.jsx'");self.assertRegex(app,r'tab===1&&<Dashboard [^>]*api=\{api\}[^>]*boot=\{boot\}[^>]*user=\{boot\.identity\}[^>]*onNavigate=\{navigate\}[^>]*onOpenTicket=\{openTicket\}[^>]*onOpenAudit=\{openAudit\}')
        self.assertIn('setTab(homeTab(boot.identity.defaults.home))',app);self.assertIn("1:'Dashboard'",app);self.assertRegex(app,r'\[auditIntent,setAuditIntent\]=useState\(null\)')
        self.assertRegex(app,r'<AuditRecords [^>]*user=\{boot\.identity\}[^>]*ticketFilter=\{auditTicket\}[^>]*intent=\{auditIntent\}')
        self.assertIn("{dashboard:'Dashboard'",self.source('enterprise.jsx'));self.assertIn("boot.identity.role==='governance'",self.source('confidence.jsx'),"Morgan's Policy Lab view no longer depends on the role home")
    def test_the_stub_components_export_the_contract_names(self):
        self.assertRegex(self.source('dashboard.jsx'),r'export (?:function|const) Dashboard\b|export \{[^}]*\bDashboard\b');self.assertRegex(self.source('golden-cases.jsx'),r'export (?:function|const) GoldenCases\b|export \{[^}]*\bGoldenCases\b')
        self.assertIn("export {AuditRecords} from './audit-log.jsx'",self.source('tickets.jsx'))

# =====================================================================================================================
# Fixes for the tester findings: floods, side-effect audit, write-ahead audit, integrity coverage, hostile input, health, notes
# =====================================================================================================================
class FloodTests(AuditCase):
    """An unauthenticated or repeating client cannot grow the append-only log without bound."""
    def setUp(self):
        super().setUp()
        self.now=[0.0];server.THROTTLE=server.Throttle(limit=5,window=60.0,clock=lambda:self.now[0])
    def test_a_flood_of_denied_sign_ins_is_bounded_and_summarised_once(self):
        client=TestClient(server.app);before=self.head()
        for index in range(40):self.assertEqual(self.post(client,'/api/auth/sign-in',{'user_id':f'probe-{index}'}).status_code,403)
        self.assertEqual(len([e for e in self.since(before) if e['action']=='auth.sign_in']),5,'the first five are recorded, the other 35 only counted')
        self.assertEqual(self.count('audit.throttled'),0,'the summary is written when the window is over')
        self.now[0]+=61;self.client()
        summary=self.one([e for e in self.since(before) if e['action']=='audit.throttled']);details=summary['details']
        self.assertEqual((details['kind'],details['suppressed'],details['recorded'],summary['source'],summary['outcome']),('auth.sign_in.denied',35,5,'system','info'));self.assertLessEqual(len(details['examples']),5);self.assertIn('35 more refused sign-in attempts',summary['summary'])
        self.assertChainValid()
    def test_a_flood_of_forbidden_requests_from_one_account_is_bounded_per_endpoint(self):
        priya=self.client('priya.shah');before=self.head()
        for _ in range(40):self.assertEqual(self.post(priya,'/api/sessions',{'call_id':KIM}).status_code,403)
        denied=[e for e in self.since(before) if e['action']=='access.denied'];self.assertEqual(len(denied),5)
        self.assertEqual(self.post(priya,'/api/sessions',{'call_id':KIM}).status_code,403)            # the 41st, still inside the window
        self.now[0]+=61;self.client('dana.whitfield');summary=self.one([e for e in self.since(before) if e['action']=='audit.throttled']);self.assertEqual((summary['details']['kind'],summary['details']['suppressed']),('access.denied',36))
        recorded=len([e for e in self.since(before) if e['action']=='access.denied']);self.assertEqual(self.post(priya,'/api/sessions',{'call_id':KIM}).status_code,403);self.assertEqual(len([e for e in self.since(before) if e['action']=='access.denied']),recorded+1,'a new window records again')
    def test_a_flood_of_cookie_less_first_launches_does_not_exhaust_sign_in_and_never_returns_a_500(self):
        original=(identity.AUTOMATIC_CAP,identity.MAX_SESSIONS);automatic=sum(1 for held in identity.SESSIONS.values() if held.get('automatic'));identity.AUTOMATIC_CAP=automatic+3;identity.MAX_SESSIONS=len(identity.SESSIONS)+6
        try:
            before=self.head();statuses=[];identities=[]
            for _ in range(12):
                response=TestClient(server.app).get('/api/bootstrap');statuses.append(response.status_code);identities.append(response.json().get('identity'))
            self.assertEqual(set(statuses),{200},'a refused automatic session is the account picker, never a 500')
            self.assertEqual(len([i for i in identities if i]),3);self.assertEqual(identities.count(None),9)
            self.assertEqual(self.post(TestClient(server.app),'/api/auth/sign-in',{'user_id':'dana.whitfield'}).status_code,200,'explicit sign-in keeps working under the flood')
            self.assertLessEqual(len([e for e in self.since(before) if e['action']=='auth.sign_in']),3+1)
        finally:identity.AUTOMATIC_CAP,identity.MAX_SESSIONS=original
    def test_an_ordinary_amount_of_activity_is_never_throttled(self):
        server.THROTTLE=server.Throttle();before=self.head()
        for index in range(3):self.assertEqual(self.post(TestClient(server.app),'/api/auth/sign-in',{'user_id':f'nobody-{index}'}).status_code,403)
        self.assertEqual(len([e for e in self.since(before) if e['action']=='auth.sign_in']),3)
    def test_the_throttle_itself_is_bounded(self):
        throttle=server.Throttle(limit=1,window=60.0,clock=lambda:0.0)
        for index in range(5000):throttle.allow(('k',index))
        self.assertLessEqual(len(throttle.keys),2000)

class SideEffectAuditTests(AuditCase):
    def moves_since(self,seq):
        """Every ticket.assignment_updated after `seq` (events() is capped at 200 newest, a deactivation can move hundreds)."""
        return [e for e in audit_store.export_rows(self.store,order='asc',flatten=False,action='ticket.assignment_updated') if e['seq']>seq]
    def test_deactivating_a_user_audits_every_ticket_that_lost_its_assignee(self):
        dana=self.client('dana.whitfield');user=self.store.user('luis.ortega');assigned=sorted(c for c,t in self.store.tickets().items() if t['assigned_to']=='luis.ortega');self.assertGreater(len(assigned),100)
        before,workspace_before=self.head(),self.workspace_event_count()
        response=self.post(dana,'/api/directory/users/luis.ortega',dict(role=user['role'],groups=user['groups'],primary_group=user['primary_group'],active=False,version=user['version']));self.assertEqual(response.status_code,200,response.text)
        events=self.since(before);moves=self.moves_since(before);self.assertEqual(sorted(e['call_id'] for e in moves),assigned,'one event per ticket, filterable by call id')
        move=moves[0];self.assertEqual((move['actor_id'],move['details']['before'],move['details']['after'],move['details']['cause'],move['details']['user_id']),('dana.whitfield',{'assigned_to':'luis.ortega'},{'assigned_to':None},'access change','luis.ortega'));self.assertIn('Luis Ortega',move['summary']);self.assertIn('nobody',move['summary'])
        self.assertEqual(len([e for e in events if e['action']=='access.updated']),1);self.assertEqual(self.workspace_event_count()-workspace_before,1,'Access history still records one access change, not hundreds')
        self.assertGreaterEqual(audit_store.query(self.store,call_id=assigned[0])['total'],1);self.assertChainValid()
    def test_a_hand_off_that_moves_the_ticket_names_the_new_group_and_owner(self):
        luis=self.client();base,view=self.start(luis);self.post(luis,base+'/step');before=self.head()
        response=self.post(luis,base+'/escalate');self.assertEqual(response.status_code,200);rid=response.json()['result']['receipt']['run_id'];events=self.since(before)
        move=self.one([e for e in events if e['action']=='ticket.assignment_updated']);self.assertEqual((move['actor_id'],move['call_id'],move['ticket'],move['run_id']),('luis.ortega',KIM,KIM_TICKET,rid))
        self.assertEqual((move['details']['before'],move['details']['after']),({'group_id':'service_desk','assigned_to':'luis.ortega'},{'group_id':'iam','assigned_to':'dana.whitfield'}));self.assertEqual((move['details']['cause'],move['details']['rule']),('verification hand-off','ANALYST'))
        self.assertIn('Identity & Access Management',move['summary']);self.assertIn('Dana Whitfield',move['summary'])
        escalated=next(e for e in events if e['action']=='verification.escalated');self.assertEqual((escalated['details']['ticket_assignment']['group_id'],escalated['details']['ticket_assignment']['assigned_to']),('iam','dana.whitfield'))
        self.assertEqual(self.store.ticket(KIM)['assigned_to'],'dana.whitfield')
    def test_an_approved_k5_hand_off_is_audited_with_the_new_assignee_too(self):
        dana=self.client('dana.whitfield');document=policies.dated_flow();document['name']='Strict manager response';next(n for n in document['nodes'] if n['id']=='manager')['config']['timeout']=3      # Kim then needs IAM review (R6)
        saved=self.post(dana,'/api/flows/save',{'document':document}).json();self.assertEqual(self.post(dana,'/api/flows/enable',{'id':saved['id'],'version':saved['version'],'revision':policies.state(self.store)['revision'],'enabled':True}).status_code,200)
        luis=self.client();base,view=self.start(luis);view=self.post(luis,base+'/run').json();self.assertEqual((view['result']['decision'],view['result']['rule']),('dana','R6'));before=self.head()
        self.assertEqual(self.store.ticket(KIM)['group_id'],'service_desk');self.assertEqual(self.post(luis,base+'/acknowledge',{'analyst_confirmed':True}).status_code,200);events=self.since(before)
        move=self.one([e for e in events if e['action']=='ticket.assignment_updated']);self.assertEqual((move['details']['before']['group_id'],move['details']['after']['group_id'],move['details']['after']['assigned_to'],move['details']['rule']),('service_desk','iam','dana.whitfield','R6'))
        confirmed=next(e for e in events if e['action']=='verification.confirmed');self.assertEqual(confirmed['details']['ticket_assignment']['group_id'],'iam')
    def test_a_settled_run_that_does_not_move_the_ticket_records_no_assignment_event(self):
        luis=self.client();base,view=self.start(luis,'CALL-8364776');self.post(luis,base+'/run');self.assertEqual(self.count('ticket.assignment_updated'),0)

class WriteAheadAuditTests(AuditCase):
    ACTION={'kind':'email','config':{'to':'analyst@example.com','subject':'Review {{ticket.number}}','body':'Hello {{ticket.name}}, please review this request.'},'call_id':KIM}
    def run_action(self,luis,request_id):
        preview=self.post(luis,'/api/actions/preview',self.ACTION).json();return self.post(luis,'/api/actions/run',{**self.ACTION,'fingerprint':preview['fingerprint'],'request_id':request_id,'confirmed':True})
    def runs(self):
        with self.store.connect() as db:return [dict(row) for row in db.execute('SELECT id,status,result FROM action_runs')]
    def test_an_action_whose_request_cannot_be_audited_is_never_delivered_and_can_be_retried(self):
        luis=self.client();real=audit_store.workspace_event
        def failing(db,actor,action,*args,**kwargs):
            if action=='action.requested':raise sqlite3.OperationalError('disk full')
            return real(db,actor,action,*args,**kwargs)
        with patch.object(audit_store,'workspace_event',side_effect=failing),self.assertRaises(sqlite3.OperationalError):self.run_action(luis,'write-ahead-0001')
        self.assertEqual(self.runs(),[],'no running row was left behind: nothing was attempted');self.assertEqual(self.count('action.executed'),0)
        retry=self.run_action(luis,'write-ahead-0001');self.assertEqual(retry.status_code,200,'the same request id is not stuck as already running');self.assertEqual(retry.json()['status'],'succeeded')
    def test_a_crash_after_the_request_leaves_a_request_with_no_result_in_the_log(self):
        luis=self.client();real=audit_store.workspace_event
        def dies_at_the_result(db,actor,action,*args,**kwargs):
            if action=='action.executed':raise sqlite3.OperationalError('the process was killed')
            return real(db,actor,action,*args,**kwargs)
        with patch.object(audit_store,'workspace_event',side_effect=dies_at_the_result),self.assertRaises(sqlite3.OperationalError):self.run_action(luis,'write-ahead-0002')
        requested=self.events(action='action.requested');self.assertEqual(len(requested),1,'the attempt is in the log although the process died before the result');self.assertEqual(self.count('action.executed'),0)
        self.assertEqual([row['status'] for row in self.runs()],['running']);self.assertEqual(self.run_action(luis,'write-ahead-0002').status_code,409,'an unknown outcome is never blindly retried')
        self.assertEqual((requested[0]['actor_id'],requested[0]['category'],requested[0]['details']['after']['kind']),('luis.ortega','connector','email'))
    def test_an_export_is_recorded_before_the_first_byte_leaves(self):
        self.bulk(450);request=Request({'type':'http','method':'GET','path':'/api/audit/export','headers':[],'query_string':b'','state':{'identity':{'id':'session','user':self.store.user('luis.ortega')}}})
        with patch.object(server,'StreamingResponse',side_effect=lambda content,**kwargs:SimpleNamespace(content=content,kwargs=kwargs)):response=server.audit_export(request,format='csv',filters={})
        started=self.events(action='audit.export_started');self.assertEqual(len(started),1,'recorded as soon as the export is accepted, before anything is read');self.assertEqual(self.count('audit.exported'),0)
        stream=response.content;next(stream);next(stream);stream.close()          # the connection drops after one chunk
        finished=self.events(action='audit.exported')[0];self.assertEqual((finished['details']['started_event_id'],finished['details']['completed']),(started[0]['event_id'],False));self.assertLess(started[0]['seq'],finished['seq'])
        self.assertEqual((started[0]['category'],started[0]['details']['matching']),('report',finished['details']['matching']),'the file never contains its own start event')
    def test_an_export_that_cannot_be_recorded_is_not_started(self):
        luis=self.client();self.bulk(3)
        with patch.object(audit_store,'record',return_value=None):response=luis.get('/api/audit/export?format=csv')
        self.assertEqual(response.status_code,503);self.assertEqual(self.count('audit.exported'),0)

class IntegrityCoverageTests(AuditCase):
    def tamper(self,*statements):
        db=sqlite3.connect(self.store.path)
        try:
            with db:
                for statement in statements:db.execute(statement)
        finally:db.close()
    def test_the_integrity_report_covers_the_read_model_triggers_reconciliation_and_policy_evidence(self):
        luis=self.client();server.INTEGRITY_MIN_INTERVAL=0;report=luis.get('/api/audit/integrity?refresh=1').json()
        self.assertEqual((report['valid'],report['healthy'],report['read_model']['consistent'],report['triggers']['present'],report['reconciliation']['consistent'],report['policy_evidence']['consistent']),(True,True,True,True,True,True))
        self.assertGreaterEqual(report['policy_evidence']['publications'],1);self.assertEqual(report['anchor']['ok'],True);self.assertTrue(Path(str(self.store.path)+'.audit-anchors.jsonl').exists(),'the verified head is anchored in a file outside the database')
    def test_a_hidden_event_is_reported_healed_and_recorded_when_the_integrity_check_runs(self):
        luis=self.client();self.bulk(5);server.INTEGRITY_MIN_INTERVAL=0;victim=self.events()[2];self.tamper(f"DELETE FROM audit_search WHERE seq={victim['seq']}")
        self.assertNotIn(victim['seq'],[e['seq'] for e in self.events()],'the symptom: the event is not listed')
        report=luis.get('/api/audit/integrity?refresh=1').json();self.assertTrue(report['read_model']['consistent'],'rebuilt by the check');self.assertIn(victim['seq'],[e['seq'] for e in self.events()])
        rebuilt=self.events(action='audit.read_model_rebuilt');self.assertEqual(len(rebuilt),1);self.assertEqual(rebuilt[0]['details']['first_mismatch']['seq'],victim['seq'])
    def test_a_policy_document_edited_in_place_is_reported_while_the_chain_stays_valid(self):
        luis=self.client();server.INTEGRITY_MIN_INTERVAL=0;active=policies.state(self.store,True)['active']
        document=dict(active['document']);document['nodes']=[dict(n,label=n['label']+' (edited)') if n['id']=='review' else n for n in document['nodes']]
        self.tamper("UPDATE ticket_policy_publications SET document='"+json.dumps(document).replace("'","''")+"'")
        report=luis.get('/api/audit/integrity?refresh=1').json();self.assertEqual((report['valid'],report['policy_evidence']['consistent']),(True,False));self.assertEqual(report['policy_evidence']['problems'][0]['publication_id'],active['id'])
    def test_forged_legacy_history_views_are_reported_by_the_reconciliation(self):
        dana=self.client('dana.whitfield');user=self.store.user('jordan.lee');server.INTEGRITY_MIN_INTERVAL=0
        self.assertEqual(self.post(dana,'/api/directory/users/jordan.lee',dict(role=user['role'],groups=sorted(user['groups']+['assurance']),primary_group=user['primary_group'],active=True,version=user['version'])).status_code,200)
        self.assertTrue(dana.get('/api/audit/integrity?refresh=1').json()['reconciliation']['consistent']);self.tamper("UPDATE workspace_events SET actor_id='priya.shah' WHERE action='access.updated'")
        report=dana.get('/api/audit/integrity?refresh=1').json();self.assertEqual((report['valid'],report['reconciliation']['consistent'],report['reconciliation']['workspace_events']['mismatched']),(True,False,1))
    def test_the_forced_refresh_interval_scales_with_what_a_verification_costs(self):
        luis=self.client();server.INTEGRITY_MIN_INTERVAL=2.0;luis.get('/api/audit/integrity?refresh=1');server.INTEGRITY['cost']=1000.0;server.INTEGRITY['at']=time.monotonic()-5
        self.assertTrue(luis.get('/api/audit/integrity?refresh=1').json()['cached'],'a verification that took 1000 s is not repeated after 5 s however politely it is asked')
    def test_a_policy_enable_and_every_run_carry_the_policy_content_fingerprint(self):
        dana=self.client('dana.whitfield');state=policies.state(self.store);active=state['active'];publication=policies.state(self.store,True)['active']
        self.post(dana,'/api/flows/enable',{'id':active['flow_id'],'version':active['version'],'revision':state['revision'],'enabled':False});disabled=self.events(action='policy.disabled')[0]
        self.assertEqual((disabled['details']['after']['fingerprint'],disabled['details']['after']['publication_id']),(publication['fingerprint'],publication['id']))
        self.post(dana,'/api/flows/enable',{'id':active['flow_id'],'version':active['version'],'revision':policies.state(self.store)['revision'],'enabled':True});enabled=self.events(action='policy.enabled')[0];fingerprint=policies.fingerprint(publication['document'])
        self.assertEqual(enabled['details']['after']['fingerprint'],fingerprint);self.assertNotEqual(enabled['details']['after']['publication_id'],publication['id'],'a new publication of the same content');self.assertEqual(len(fingerprint),64)
        document=flow_lab.starter();document['name']='Fingerprinted draft';self.post(dana,'/api/flows/save',{'document':document});self.assertEqual(self.events(action='policy.saved')[0]['details']['after']['fingerprint'],flow_lab.fingerprint(document))
        luis=self.client();base,view=self.start(luis);self.post(luis,base+'/run');new=policies.state(self.store,True)['active']
        for action in ('verification.started','verification.completed'):self.assertEqual(self.events(action=action,ticket=KIM_TICKET)[0]['details']['policy']['fingerprint'],new['fingerprint'],action)
        migrated=self.events(action='policy.bootcamp_migrated')[0];self.assertEqual(migrated['details']['after']['fingerprint'],policies.fingerprint(next(d for d in flow_lab.drafts(self.store) if d['name']==policies.NEW_NAME)['document']))

class HostileInputTests(AuditCase):
    def test_a_sign_in_with_a_lone_surrogate_account_is_a_refusal_not_a_500(self):
        client=TestClient(server.app,raise_server_exceptions=False);before=self.head()
        response=client.post('/api/auth/sign-in',content='{"user_id":"\\ud800"}',headers={**HEADERS,'Content-Type':'application/json'})
        self.assertEqual(response.status_code,422,response.text);self.assertEqual(response.json()['detail'][0]['loc'],['body','user_id']);self.assertNotIn('input',response.text,'a validation error never echoes what was sent')
        response=client.post('/api/auth/sign-in',json={'user_id':'luis.ortega','x':'jane.doe@corp.example.com'},headers=HEADERS);self.assertEqual(response.status_code,422);self.assertNotIn('jane.doe',response.text)
    def test_the_sign_in_handler_records_an_unreadable_account_as_a_denied_attempt(self):
        before=self.head();request=Request({'type':'http','method':'POST','path':'/api/auth/sign-in','headers':[],'query_string':b'','state':{'identity':None}})
        with self.assertRaises(server.HTTPException) as caught:server.sign_in(request,server.SignInBody.model_construct(user_id='\ud800'))
        self.assertEqual(caught.exception.status_code,403);event=self.one(self.since(before),'auth.sign_in');self.assertEqual((event['outcome'],event['target_id'],event['details']['reason']),('denied','?','no such account'))
    def test_personal_data_and_secrets_in_hostile_requests_never_reach_the_log_or_the_search_index(self):
        priya=self.client('priya.shah');before=self.head();probe='jane.doe@corp.example.com'
        self.assertEqual(self.post(priya,f'/api/tickets/{probe}/notes',{'text':'x','note_id':'note-0000000001'}).status_code,403)
        self.assertEqual(self.post(TestClient(server.app),'/api/auth/sign-in',{'user_id':'sk-ant-api03-ABCDEFGHIJKLMNOPQRSTUV'}).status_code,403)
        dump=json.dumps(self.since(before));self.assertNotIn(probe,dump);self.assertNotIn('ABCDEFGHIJKLMNOPQRSTUV',dump)
        self.assertEqual(audit_store.query(self.store,q='jane.doe')['total'],0);self.assertEqual(audit_store.query(self.store,q='corp.example')['total'],0)
    def test_an_audit_search_that_would_be_silently_shortened_is_a_422(self):
        luis=self.client();self.assertEqual(luis.get('/api/audit/events?q=a+b+c+d+e+f+g+h+i').status_code,422);self.assertEqual(luis.get('/api/audit/events?q='+'x'*81).status_code,422);self.assertEqual(luis.get('/api/audit/events?q=a+b+c+d+e+f+g+h').status_code,200)
    def test_reusing_a_note_id_for_a_different_note_is_a_conflict_not_a_silent_drop(self):
        luis=self.client();dana=self.client('dana.whitfield');note=lambda client,call,text:self.post(client,f'/api/tickets/{call}/notes',{'text':text,'note_id':'shared-note-id-001'})
        self.assertEqual(note(luis,KIM,'First note').status_code,200);before=self.head()
        self.assertEqual(note(luis,KIM,'First note').status_code,200,'an exact replay is idempotent');self.assertEqual(self.head(),before)
        other=[c for c in server.data.call_map if c!=KIM][0];collision=note(dana,other,'A different note');self.assertEqual(collision.status_code,409);self.assertIn('already used',collision.json()['detail'])
        self.assertEqual(note(luis,KIM,'Edited text').status_code,409,'the same id with other text is not a replay');self.assertEqual(self.head(),before);self.assertEqual([n['text'] for n in server.outbox_rows('ticket_notes')],['First note'])
    def test_a_review_of_an_unchanged_draft_has_the_same_body_hash_as_the_draft_and_an_edited_one_does_not(self):
        luis=self.client();base,view=self.start(luis);view=self.post(luis,base+'/run').json();draft=view['drafts']['draft-grant']
        before=self.head();self.post(luis,base+'/drafts/review',{'node_id':'draft-grant','subject':draft['subject'],'body':draft['body']});unchanged=self.one(self.since(before),'verification.draft_reviewed')
        generated=next(e for e in self.events(action='verification.draft_generated') if e['details']['node_id']=='draft-grant')
        self.assertEqual((unchanged['details']['body_sha256'],unchanged['details']['edited']),(generated['details']['body_sha256'],False),'the same wording hashes the same in both events')
        before=self.head();self.post(luis,base+'/drafts/review',{'node_id':'draft-grant','subject':draft['subject'],'body':draft['body']+' Edited.'});edited=self.one(self.since(before),'verification.draft_reviewed')
        self.assertEqual((edited['details']['edited'],edited['details']['body_sha256']!=generated['details']['body_sha256'],edited['details']['generated_body_sha256']),(True,True,generated['details']['body_sha256']))
        self.assertEqual(edited['details']['subject_sha256'],hashlib.sha256(draft['subject'].encode()).hexdigest())

class StartupFixTests(AuditCase):
    def test_startup_switches_an_existing_database_to_write_ahead_logging_and_records_repairs(self):
        def pragma(sql):
            db=sqlite3.connect(self.store.path)
            try:return db.execute(sql).fetchone()[0]
            finally:db.close()
        pragma('PRAGMA journal_mode=DELETE');self.assertEqual(pragma('PRAGMA journal_mode'),'delete')
        db=sqlite3.connect(self.store.path)
        try:
            with db:
                for name in [row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='trigger' AND name LIKE 'audit_%'")]:db.execute(f'DROP TRIGGER {name}')
        finally:db.close()
        server.workspace=identity.workspace=self.store=Workspace(self.store.path);self.assertEqual(self.count('audit.triggers_restored'),0,'importing writes nothing')
        server.startup_audit();self.assertEqual(pragma('PRAGMA journal_mode'),'wal')
        self.assertEqual(self.count('audit.triggers_restored'),1);started=self.events(action='system.started')[0];self.assertEqual(started['details']['journal_mode'],'wal');self.assertTrue(audit_store.verify(self.store)['healthy'])

if __name__=='__main__':unittest.main(verbosity=2)
