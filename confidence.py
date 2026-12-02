"""Explainable evidence confidence. Never imported by the decision engine.

This is an advisory evidence index, not P(legitimate). Numerical weights and
ceilings are documented product assumptions, not requirements in SPEC v2.
"""
import json
from datetime import timedelta
from engine import dt,SCOPE
from organization import Denied,Conflict

FACTORS={
 'identity':{'label':'Active HR identity','source':'hr_directory.csv','spec':'FR-3 · R1','description':'One active HR record matches the claimed employee identity.'},
 'alerts':{'label':'No open security alerts','source':'crowdstrike_alerts.json','spec':'FR-4 · R2','description':'No new or in-progress CrowdStrike alerts on the matched account.'},
 'contacts':{'label':'Stable HR contact details','source':'hr_contact_changes.csv','spec':'FR-5 · R3','description':'No HR phone change outside the corporate network in the preceding 30 days.'},
 'okta':{'label':'Sign-in context','source':'okta_system_log.jsonl','spec':'FR-6 · R8','description':'A successful sign-in is present and no proxy activity appears in the seven-day window.'},
 'callbacks':{'label':'Employee callback confirmation','source':'HR callback record','spec':'FR-7 · R4–R5','description':'The employee confirmed the request on an HR-listed callback number.'},
 'manager':{'label':'Manager approval','source':'Teams approval record + HR directory','spec':'FR-8 · R6','description':'The active HR manager approved within the permitted response window.'}
}
DEFAULT_WEIGHTS={'identity':20,'alerts':20,'contacts':15,'okta':10,'callbacks':25,'manager':10}
METHOD_VERSION='evidence-index-v1'

def validate_weights(weights):
 if not isinstance(weights,dict) or set(weights)!=set(FACTORS):raise ValueError('Provide a weight for each of the six evidence factors.')
 if any(type(value) is not int or not 0<=value<=100 for value in weights.values()):raise ValueError('Weights must be whole numbers from 0 to 100.')
 if sum(weights.values())!=100:raise ValueError('Factor weights must total 100.')
 return dict(weights)

def ensure_profiles(store):
 with store.connect() as db:
  db.execute('CREATE TABLE IF NOT EXISTS confidence_profiles(version INTEGER PRIMARY KEY,name TEXT NOT NULL,weights TEXT NOT NULL,note TEXT NOT NULL,actor_id TEXT NOT NULL,created_at TEXT NOT NULL)')
  db.execute('INSERT OR IGNORE INTO confidence_profiles VALUES(1,?,?,?,?,?)',('Evidence confidence v1',json.dumps(DEFAULT_WEIGHTS),'Initial advisory weights. Product assumptions; not calibrated probabilities.','system',store.now()))

def profiles(store):
 ensure_profiles(store)
 with store.connect() as db:
  rows=[dict(row,weights=json.loads(row['weights'])) for row in db.execute('SELECT * FROM confidence_profiles ORDER BY version DESC')]
 return {'active':rows[0],'history':rows,'factors':FACTORS,'method_version':METHOD_VERSION,'calibrated':False,'direction':'Higher scores indicate stronger supporting evidence.','purpose':'Prioritization and explanation only. SPEC v2 determines every disposition.'}

def publish(store,actor,weights,name,note,version):
 if 'confidence:publish' not in actor['permissions']:raise Denied('Only the Governance Board role can activate a weighting profile.')
 weights=validate_weights(weights)
 if not name.strip() or len(note.strip())<20:raise ValueError('Name the profile and provide a rationale of at least 20 characters.')
 ensure_profiles(store)
 with store.connect() as db:
  db.execute('BEGIN IMMEDIATE');latest=db.execute('SELECT * FROM confidence_profiles ORDER BY version DESC LIMIT 1').fetchone()
  if latest['version']!=version:raise Conflict('A newer weighting profile is active. Reload it before publishing your changes.')
  next_version=version+1
  db.execute('INSERT INTO confidence_profiles VALUES(?,?,?,?,?,?)',(next_version,name.strip(),json.dumps(weights),note.strip(),actor['id'],store.now()))
  store._event(db,actor,'confidence.profile_activated',str(next_version),{'version':version,'weights':json.loads(latest['weights'])},{'version':next_version,'weights':weights,'rationale':note.strip()})
 return profiles(store)

def score(result,profile,observed=()):
 e=result['evidence'];weights=validate_weights(profile['weights']);observed=set(observed)
 if e['call']['request_type'] not in SCOPE:return {'score':None,'band':'Outside scope','stage':'Not applicable','profile_version':profile['version'],'factors':[],'ceilings':[],'calibrated':False}
 limits=result.get('policy',{});days=limits.get('contact_days',30);manager_limit=limits.get('manager_sla',15)
 when=dt(e['call']['ts']);employee=e.get('employee');identity=bool(employee and employee.get('status')=='Active' and not e.get('identity_issue'))
 recent=[change for change in e.get('changes',[]) if timedelta(0)<=when-dt(change['changed_at'])<=timedelta(days=days)]
 changed=[change for change in recent if change['network']!='corporate']
 events=[event for event in e.get('pre_events',[]) if timedelta(0)<=when-dt(event['published'])<=timedelta(days=7)]
 signins=[event for event in events if event.get('eventType') in {'user.session.start','user.authentication.sso'} and event.get('outcome',{}).get('result')=='SUCCESS']
 proxies=[event for event in events if event.get('securityContext',{}).get('isProxy') is True]
 callback_records=result['receipt'].get('callback_evidence',[]) if 'callbacks' in observed else []
 callback_confirmed=any(row.get('confirmed') for row in callback_records)
 callback_denied=any(row.get('denied') for row in callback_records)
 manager=e.get('manager');reply=e.get('manager_reply') or {};wait=reply.get('response_after_minutes')
 manager_valid=bool('manager' in observed and manager and manager.get('status')=='Active' and not e.get('manager_absent') and reply.get('response')=='approve' and wait is not None and wait<=manager_limit)
 states={
  'identity':('pass' if identity else 'fail','Matched active HR record.' if identity else e.get('identity_issue') or 'No matching active HR identity.'),
  'alerts':('pending' if not identity else 'fail' if e.get('alerts') else 'pass','Identity must be resolved first.' if not identity else f"{len(e.get('alerts',[]))} open security alert(s)." if e.get('alerts') else 'No open alert on the matched account.'),
  'contacts':('pending' if not identity else 'fail' if changed else 'pass','Identity must be resolved first.' if not identity else f'{len(changed)} off-corporate phone change(s) in {days} days.' if changed else f'No qualifying off-corporate phone change in {days} days.'),
  'okta':('pending' if not identity else 'fail' if proxies else 'pass' if signins else 'unknown','Identity must be resolved first.' if not identity else f'{len(proxies)} proxy event(s) in seven days.' if proxies else 'Recent successful sign-in; no proxy activity.' if signins else 'No successful sign-in in the seven-day window.'),
  'callbacks':('pending' if 'callbacks' not in observed else 'pass' if callback_confirmed else 'fail','Callback has not been completed.' if 'callbacks' not in observed else 'Employee confirmed on an HR-listed number.' if callback_confirmed else 'Employee denied the request.' if callback_denied else 'No HR callback confirmed the request.'),
  'manager':('pending' if 'manager' not in observed else 'pass' if manager_valid else 'fail','Manager approval has not been collected.' if 'manager' not in observed else f'Active HR manager approved within {manager_limit} minutes.' if manager_valid else 'Valid manager approval is unavailable.')
 }
 factors=[dict(id=key,**FACTORS[key],weight=weights[key],state=states[key][0],reason=states[key][1],contribution=weights[key] if states[key][0]=='pass' else 0) for key in FACTORS]
 raw=sum(factor['contribution'] for factor in factors);ceilings=[]
 def ceiling(value,label,reference):ceilings.append({'maximum':value,'reason':label,'reference':reference})
 if not identity:ceiling(15,'Active identity is not verified.','R1')
 if identity and e.get('alerts'):ceiling(10,'An open security alert requires SOC routing.','R2')
 if identity and changed:ceiling(25,'A recent off-corporate HR phone change requires IAM review.','R3')
 if identity and proxies:ceiling(45,'Proxy activity requires IAM review after the remaining checks.','R8')
 if callback_denied:ceiling(5,'The employee denied making the request.','R4')
 elif 'callbacks' in observed and not callback_confirmed:ceiling(25,'No callback verified the request.','R5')
 if 'manager' in observed and not manager_valid:ceiling(10 if reply.get('response')=='deny' else 35,'Manager approval did not satisfy the policy.','R6')
 if (e.get('requested_minutes') or 0)>60 or (e.get('requested_authenticators') or 0)>1:ceiling(40,'The requested exception exceeds policy limits.','R7')
 if e.get('claim_extraction',{}).get('error') or result.get('rule')=='ERROR':ceiling(0,'Required evidence could not be processed.','NFR-7')
 if not callback_confirmed or not manager_valid:ceiling(70,'Human verification is incomplete or unsuccessful.','FR-7 · FR-8')
 value=min([raw]+[item['maximum'] for item in ceilings]);band='Strong evidence' if value>=85 else 'Supporting evidence' if value>=60 else 'Limited evidence' if value>=25 else 'High concern'
 return {'score':value,'raw_score':raw,'risk_index':100-value,'band':band,'stage':'Verified evidence' if 'callbacks' in observed or 'manager' in observed else 'Source pre-check','profile_version':profile['version'],'profile_name':profile['name'],'method_version':METHOD_VERSION,'factors':factors,'ceilings':ceilings,'evidence_count':sum(f['state'] in {'pass','fail'} for f in factors),'factor_count':6,'pending':[f['label'] for f in factors if f['state'] in {'pending','unknown'}],'calibrated':False,'decision_authority':'Enabled policy with SPEC v2 guardrails; this score cannot authorize or override a disposition.'}

def compact(value):return {key:value.get(key) for key in ['score','band','stage','profile_version','evidence_count','factor_count','calibrated']}
