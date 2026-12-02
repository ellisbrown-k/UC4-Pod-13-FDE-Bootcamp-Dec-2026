"""Durable local workspace, membership, and ticket ownership for the demo.

Roles are server-owned. The demo account picker is not an identity provider.
"""
import json
import os
import sqlite3
from pathlib import Path
from datetime import datetime,timezone,timedelta
from contextlib import contextmanager
import audit_store

PERMISSIONS={
 'tickets:read':'View service tickets','tickets:work':'Run verification checks',
 'tickets:note':'Add internal notes','tickets:claim':'Claim work in your groups',
 'tickets:assign':'Assign work to group members','exceptions:confirm':'Confirm eligible exception proposals',
 'drafts:review':'Prepare and review message drafts','audit:read':'Read verification audit records',
 'policy:read':'Read the policy specification','policy:simulate':'Run policy experiments','policy:activate':'Enable a validated ticket verification policy',
 'reports:read':'View Performance Center','reports:export':'Export validation evidence',
 'access:read':'View users, groups, and roles','access:manage':'Manage workspace access',
 'confidence:tune':'Preview confidence-factor weights','confidence:publish':'Activate confidence weighting profiles',
 'connectors:read':'Inspect workspace connectors','connectors:test':'Check local connector adapters','connectors:manage':'Configure workspace connectors','actions:execute':'Execute explicitly reviewed workflow actions',
 'golden:run':'Run golden-case control tests'
}
BASE=['tickets:read','audit:read','policy:read','reports:read','access:read','connectors:read']
WORK=BASE+['tickets:work','tickets:note','tickets:claim','drafts:review','policy:simulate','reports:export','connectors:test','actions:execute']
ROLES={
 'analyst':{'label':'Help desk analyst','description':'Verify callers, document work, and confirm eligible exception proposals.','permissions':WORK+['exceptions:confirm'],'home':'dashboard','queue':'mine','performance':'mine'},
 'iam_lead':{'label':'IAM lead','description':'Review IAM handoffs, manage team assignments, and administer workspace access and connectors.','permissions':WORK+['exceptions:confirm','tickets:assign','access:manage','confidence:tune','connectors:manage','policy:activate','golden:run'],'home':'dashboard','queue':'group','performance':'group'},
 'security_analyst':{'label':'Security analyst','description':'Review security handoffs and supporting evidence. Cannot confirm enrollment exceptions.','permissions':WORK+['tickets:assign'],'home':'dashboard','queue':'group','performance':'group'},
 'auditor':{'label':'Auditor','description':'Inspect tickets, decisions, access, and validation evidence without changing them.','permissions':BASE+['reports:export','golden:run'],'home':'dashboard','queue':'all','performance':'all'},
 'governance':{'label':'Governance Board','description':'Review score impact and activate versioned confidence weights. Cannot execute ticket or exception actions.','permissions':BASE+['policy:simulate','reports:export','confidence:tune','confidence:publish','connectors:test','policy:activate','golden:run'],'home':'dashboard','queue':'all','performance':'all'}
}
GROUPS={
 'service_desk':{'name':'Service Desk','description':'Caller verification and standard identity requests.'},
 'iam':{'name':'Identity & Access Management','description':'Video-verification handoffs and policy ownership.'},
 'soc':{'name':'Security Operations','description':'Suspected account compromise and security handoffs.'},
 'assurance':{'name':'Assurance','description':'Independent review of controls and evidence.'},
 'governance':{'name':'Governance Board','description':'Advisory score methodology, weighting review, and version approval.'}
}
SEEDS=[('luis.ortega','Luis Ortega','LO','analyst','service_desk'),('dana.whitfield','Dana Whitfield','DW','iam_lead','iam'),('jordan.lee','Jordan Lee','JL','security_analyst','soc'),('priya.shah','Priya Shah','PS','auditor','assurance'),('morgan.chen','Morgan Chen','MC','governance','governance')]

class Conflict(ValueError):pass
class Denied(ValueError):pass

class Workspace:
 def __init__(self,path=None):
  self.path=Path(path or os.getenv('CALDERWICK_DB',Path(__file__).parent/'runtime'/'workspace.sqlite3'))
  self.path.parent.mkdir(parents=True,exist_ok=True);fresh=not self.path.exists()
  with self.connect() as db:
   # A brand-new database starts in write-ahead logging, so a long read (the audit chain verification, an export) never blocks a writer.
   # An existing database is switched by enable_wal(), which the server calls at startup (opening a Workspace never rewrites a live file).
   if fresh:db.execute('PRAGMA journal_mode=WAL')
   db.executescript('''CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY,name TEXT NOT NULL,initials TEXT NOT NULL,role TEXT NOT NULL,primary_group TEXT NOT NULL,active INTEGER NOT NULL DEFAULT 1,version INTEGER NOT NULL DEFAULT 1);
    CREATE TABLE IF NOT EXISTS memberships(user_id TEXT NOT NULL REFERENCES users(id),group_id TEXT NOT NULL,PRIMARY KEY(user_id,group_id));
    CREATE TABLE IF NOT EXISTS tickets(call_id TEXT PRIMARY KEY,group_id TEXT NOT NULL,assigned_to TEXT REFERENCES users(id),priority TEXT NOT NULL DEFAULT 'Normal',verification_state TEXT NOT NULL DEFAULT 'Not started',latest_rule TEXT,last_run_id TEXT,version INTEGER NOT NULL DEFAULT 1,updated_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS workspace_events(id INTEGER PRIMARY KEY AUTOINCREMENT,recorded_at TEXT NOT NULL,actor_id TEXT NOT NULL,action TEXT NOT NULL,target TEXT NOT NULL,before_value TEXT NOT NULL,after_value TEXT NOT NULL);''')
   if 'verified_gates' not in {row['name'] for row in db.execute('PRAGMA table_info(tickets)')}:
    db.execute("ALTER TABLE tickets ADD COLUMN verified_gates TEXT NOT NULL DEFAULT '[]'")
   columns={row['name'] for row in db.execute('PRAGMA table_info(tickets)')}
   for column in ['created_at','subject','request_type','requester','source_status','resolved_at','sla_due_at','policy_id','policy_name','policy_publication_id']:
    if column not in columns:db.execute(f'ALTER TABLE tickets ADD COLUMN {column} TEXT')
   if 'status' not in columns:db.execute("ALTER TABLE tickets ADD COLUMN status TEXT NOT NULL DEFAULT 'Open'")
   db.execute('CREATE TABLE IF NOT EXISTS ticket_reads(user_id TEXT NOT NULL REFERENCES users(id),call_id TEXT NOT NULL REFERENCES tickets(call_id),seen_version INTEGER NOT NULL,PRIMARY KEY(user_id,call_id))')
   for uid,name,initials,role,group in SEEDS:
    inserted=db.execute('INSERT OR IGNORE INTO users(id,name,initials,role,primary_group) VALUES(?,?,?,?,?)',(uid,name,initials,role,group)).rowcount
    if inserted:db.execute('INSERT INTO memberships VALUES(?,?)',(uid,group))
  audit_store.ensure_store(self)
 @contextmanager
 def connect(self):
  db=sqlite3.connect(self.path,timeout=10);db.row_factory=sqlite3.Row;db.execute('PRAGMA foreign_keys=ON')
  try:
   with db:yield db
  finally:db.close()
 def enable_wal(self):
  """Switch an existing database to write-ahead logging (idempotent). Readers, such as the audit verification, then never block writers.
  Returns the journal mode in force."""
  db=sqlite3.connect(self.path,timeout=10)
  try:return db.execute('PRAGMA journal_mode=WAL').fetchone()[0]
  finally:db.close()
 @staticmethod
 def now():return datetime.now(timezone.utc).isoformat().replace('+00:00','Z')
 def _user(self,db,uid):
  row=db.execute('SELECT * FROM users WHERE id=?',(uid,)).fetchone()
  if not row:return None
  user=dict(row);role=ROLES[user['role']];groups=[r['group_id'] for r in db.execute('SELECT group_id FROM memberships WHERE user_id=? ORDER BY group_id',(uid,))]
  user.update(active=bool(user['active']),role_label=role['label'],permissions=list(role['permissions']),groups=groups,group_names=[GROUPS[g]['name'] for g in groups],team=GROUPS[user['primary_group']]['name'],mode='Demo account',defaults={'home':role['home'],'queue':role['queue'],'performance':role['performance']})
  return user
 def user(self,uid):
  with self.connect() as db:return self._user(db,uid)
 def users(self):
  with self.connect() as db:return [self._user(db,row['id']) for row in db.execute('SELECT id FROM users ORDER BY name')]
 def read_versions(self,user_id):
  with self.connect() as db:return {row['call_id']:row['seen_version'] for row in db.execute('SELECT call_id,seen_version FROM ticket_reads WHERE user_id=?',(user_id,))}
 def mark_read(self,user_id,call_id,version):
  with self.connect() as db:
   row=db.execute('SELECT version FROM tickets WHERE call_id=?',(call_id,)).fetchone()
   if not row:raise ValueError('Ticket not found.')
   if version>row['version']:raise Conflict('Ticket version is not available. Refresh the ticket.')
   db.execute('INSERT INTO ticket_reads VALUES(?,?,?) ON CONFLICT(user_id,call_id) DO UPDATE SET seen_version=CASE WHEN excluded.seen_version=0 THEN 0 ELSE MAX(ticket_reads.seen_version,excluded.seen_version) END',(user_id,call_id,version))
   seen=db.execute('SELECT seen_version FROM ticket_reads WHERE user_id=? AND call_id=?',(user_id,call_id)).fetchone()['seen_version']
  return {'call_id':call_id,'version':seen}
 def accounts(self):return [{key:user[key] for key in ['id','name','initials','role_label','team']} for user in self.users() if user['active']]
 def directory(self):
  users=self.users()
  return {'users':users,'groups':[dict(id=gid,**group,members=[u['id'] for u in users if gid in u['groups']]) for gid,group in GROUPS.items()],'roles':[dict(id=rid,**role) for rid,role in ROLES.items()],'permission_labels':PERMISSIONS,'authentication':'Local demo accounts'}
 def _event(self,db,actor,action,target,before,after,**context):
  # Every workspace mutation is audited on the same connection: a rollback removes the audit event with the change.
  # `context` (run_id, extra) only enriches the audit event; the workspace_events row keeps its shape.
  now=self.now();cursor=db.execute('INSERT INTO workspace_events(recorded_at,actor_id,action,target,before_value,after_value) VALUES(?,?,?,?,?,?)',(now,actor['id'],action,target,json.dumps(before),json.dumps(after)))
  audit_store.workspace_event(db,actor,action,target,before,after,recorded_at=now,workspace_event_id=cursor.lastrowid,**context)
 def update_user(self,actor,uid,role,groups,primary_group,active,version):
  if 'access:manage' not in actor['permissions']:raise Denied('Your role cannot manage workspace access.')
  if uid==actor['id']:raise Denied('You cannot change your own access. Another access administrator must review it.')
  if role not in ROLES or not groups or any(g not in GROUPS for g in groups) or primary_group not in groups:raise ValueError('Choose a valid role, at least one group, and a primary group from that membership.')
  with self.connect() as db:
   db.execute('BEGIN IMMEDIATE');before=self._user(db,uid)
   if not before:raise ValueError('Unknown user.')
   if before['version']!=version:raise Conflict('This user was updated elsewhere. Refresh the directory and try again.')
   db.execute('UPDATE users SET role=?,primary_group=?,active=?,version=version+1 WHERE id=?',(role,primary_group,int(active),uid))
   db.execute('DELETE FROM memberships WHERE user_id=?',(uid,));db.executemany('INSERT INTO memberships VALUES(?,?)',[(uid,g) for g in sorted(set(groups))])
   # An inactive user or someone removed from a group must not retain its work.
   assigned=list(db.execute('SELECT * FROM tickets WHERE assigned_to=?',(uid,)))
   for ticket in assigned:
    if not active or ticket['group_id'] not in groups or 'tickets:work' not in ROLES[role]['permissions']:
     db.execute('UPDATE tickets SET assigned_to=NULL,version=version+1,updated_at=? WHERE call_id=?',(self.now(),ticket['call_id']))
     # One audit event per ticket that lost its assignee, in the same transaction (the audit log can be filtered by ticket). No workspace_events
     # row: Access history stays about access, and one deactivation can move hundreds of tickets.
     audit_store.append(db,**audit_store.workspace_event_fields(db,actor,'ticket.assignment_updated',ticket['call_id'],{'assigned_to':uid},{'assigned_to':None},extra={'cause':'access change','user_id':uid,'new_role':role,'account_active':bool(active)}))
   after=self._user(db,uid);self._event(db,actor,'access.updated',uid,{'role':before['role'],'groups':before['groups'],'active':before['active']},{'role':role,'groups':sorted(set(groups)),'active':active});return after
 def seed_tickets(self,data):
  with self.connect() as db:existing={r['call_id'] for r in db.execute('SELECT call_id FROM tickets')}
  rows=[]
  for call in data.calls:
   if call['call_id'] in existing:continue
   outcome=data.evaluate(call['call_id'])['decision'] if call['request_type'] in {'mfa_reset','enrollment_exception'} else 'out_of_scope'
   group={'dana':'iam','soc':'soc'}.get(outcome,'service_desk');owner={'iam':'dana.whitfield','soc':'jordan.lee','service_desk':'luis.ortega'}[group]
   rows.append((call['call_id'],group,owner,self.now()))
  with self.connect() as db:db.executemany('INSERT OR IGNORE INTO tickets(call_id,group_id,assigned_to,updated_at) VALUES(?,?,?,?)',rows)
  metadata=[]
  for call in data.calls:
   source=data.tickets[call['call_id']];created=source.get('opened_at') or call['ts'];due=(datetime.fromisoformat(created.replace('Z','+00:00'))+timedelta(minutes=10)).isoformat().replace('+00:00','Z')
   metadata.append((created,source.get('short_description') or call['request_type'].replace('_',' '),call['request_type'],call['claimed_name'],source.get('state'),source.get('resolved_at'),due,call['call_id']))
  with self.connect() as db:db.executemany('UPDATE tickets SET created_at=?,subject=?,request_type=?,requester=?,source_status=?,resolved_at=?,sla_due_at=? WHERE call_id=? AND created_at IS NULL',metadata)
 def tickets(self):
  with self.connect() as db:return {r['call_id']:dict(r,group_name=GROUPS[r['group_id']]['name']) for r in db.execute('SELECT t.*,u.name AS assignee_name FROM tickets t LEFT JOIN users u ON u.id=t.assigned_to')}
 def ticket(self,call_id):
  with self.connect() as db:
   row=db.execute('SELECT t.*,u.name AS assignee_name FROM tickets t LEFT JOIN users u ON u.id=t.assigned_to WHERE call_id=?',(call_id,)).fetchone();return dict(row,group_name=GROUPS[row['group_id']]['name']) if row else None
 def assign(self,actor,call_id,changes,version):
  with self.connect() as db:
   db.execute('BEGIN IMMEDIATE');row=db.execute('SELECT * FROM tickets WHERE call_id=?',(call_id,)).fetchone()
   if not row:raise ValueError('Unknown ticket.')
   before=dict(row)
   if before['version']!=version:raise Conflict('This ticket changed elsewhere. Refresh the ticket and try again.')
   if not changes or any(k not in {'group_id','assigned_to','priority'} for k in changes):raise ValueError('Choose an assignment or priority to update.')
   after={**before,**changes};target=self._user(db,after['assigned_to']) if after['assigned_to'] else None
   if after['group_id'] not in GROUPS:raise ValueError('Unknown assignment group.')
   if after['priority'] not in {'Normal','High','Urgent'}:raise ValueError('Unknown priority.')
   if after['assigned_to'] and (not target or not target['active'] or after['group_id'] not in target['groups'] or 'tickets:work' not in target['permissions']):raise ValueError('The assignee must be an active verification worker in the assignment group.')
   assignment=any(k in changes for k in ('group_id','assigned_to'))
   if assignment:
    if 'tickets:assign' in actor['permissions']:
     if 'access:manage' not in actor['permissions'] and (before['group_id'] not in actor['groups'] or after['group_id'] not in actor['groups']):raise Denied('You can assign work only within your groups.')
    elif not ('tickets:claim' in actor['permissions'] and after['group_id']==before['group_id'] and after['group_id'] in actor['groups'] and after['assigned_to']==actor['id']):raise Denied('You can claim work in your groups. Reassignment requires a team lead.')
   if 'priority' in changes and 'tickets:work' not in actor['permissions']:raise Denied('Your role cannot change ticket priority.')
   db.execute('UPDATE tickets SET group_id=?,assigned_to=?,priority=?,version=version+1,updated_at=? WHERE call_id=?',(after['group_id'],after['assigned_to'],after['priority'],self.now(),call_id))
   self._event(db,actor,'ticket.assignment_updated',call_id,{k:before[k] for k in changes},{k:after[k] for k in changes})
  return self.ticket(call_id)
 def record_verification(self,result,confirmed=False,interim=False,actor=None):
  """Record a verification outcome on the ticket. `confirmed` is a hand-off or approval, `interim` a run whose checks finished but whose
  disposition needs no analyst review (it is 'In progress' until its route step); otherwise the ticket awaits review. A hand-off that moves
  the ticket to another group or owner is one audited ticket.assignment_updated event. Returns {group_id, assigned_to, status, verification_state}."""
  receipt=result['receipt'];group={'dana':'iam','soc':'soc'}.get(result['decision']) if confirmed else None
  with self.connect() as db:
   row=db.execute('SELECT * FROM tickets WHERE call_id=?',(result['call_id'],)).fetchone()
   if not row:return None
   owner=row['assigned_to'];target_group=group or row['group_id']
   user=self._user(db,owner) if owner else None
   if group and (not user or not user['active'] or group not in user['groups'] or 'tickets:work' not in user['permissions']):
    candidates=db.execute('SELECT u.id,u.role FROM users u JOIN memberships m ON m.user_id=u.id WHERE u.active=1 AND m.group_id=? ORDER BY u.id',(group,)).fetchall()
    owner=next((candidate['id'] for candidate in candidates if 'tickets:work' in ROLES[candidate['role']]['permissions']),None)
   state='Confirmed' if confirmed else 'In progress' if interim else 'Review required'
   db.execute('UPDATE tickets SET verification_state=?,latest_rule=?,last_run_id=?,group_id=?,assigned_to=?,verified_gates=?,version=version+1,updated_at=? WHERE call_id=?',(state,result['rule'],receipt['run_id'],target_group,owner,json.dumps(result['visited']),self.now(),result['call_id']))
   policy=receipt.get('policy',{});status=('Escalated' if result['decision'] in {'dana','soc'} else 'Resolved') if confirmed else row['status'] if interim else 'Awaiting review'
   db.execute('UPDATE tickets SET status=?,policy_id=?,policy_name=?,policy_publication_id=? WHERE call_id=?',(status,policy.get('flow_id'),policy.get('name'),policy.get('id'),result['call_id']))
   if (target_group,owner)!=(row['group_id'],row['assigned_to']):
    self._event(db,actor or {'id':'system'},'ticket.assignment_updated',result['call_id'],{'group_id':row['group_id'],'assigned_to':row['assigned_to']},{'group_id':target_group,'assigned_to':owner},run_id=receipt['run_id'],extra={'cause':'verification hand-off','rule':result['rule'],'decision':result['decision']})
   return {'group_id':target_group,'assigned_to':owner,'status':status,'verification_state':state}
 def events(self):
  with self.connect() as db:return [dict(row,before=json.loads(row['before_value']),after=json.loads(row['after_value'])) for row in db.execute('SELECT * FROM workspace_events ORDER BY id DESC LIMIT 100')]
 def overview(self,user,calls,scope):
  if scope not in {'mine','group','all'}:raise ValueError('Unknown reporting scope.')
  relevant={call['call_id']:call for call in calls if call['request_type'] in {'mfa_reset','enrollment_exception'}}
  rows=[dict(ticket,claimed_name=relevant[cid]['claimed_name'],ticket_number=relevant[cid].get('ticket_number')) for cid,ticket in self.tickets().items() if cid in relevant and (scope=='all' or scope=='mine' and ticket['assigned_to']==user['id'] or scope=='group' and ticket['group_id'] in user['groups'])]
  return {'scope':scope,'total':len(rows),'assigned_to_me':sum(row['assigned_to']==user['id'] for row in rows),'unassigned':sum(not row['assigned_to'] for row in rows),'awaiting_review':sum(row['verification_state']=='Review required' for row in rows),'confirmed':sum(row['verification_state']=='Confirmed' for row in rows),'high_priority':sum(row['priority'] in {'High','Urgent'} for row in rows),'groups':[{'id':gid,'name':group['name'],'tickets':sum(row['group_id']==gid for row in rows)} for gid,group in GROUPS.items()],'tickets':sorted(rows,key=lambda row:(row['priority']!='Urgent',row['priority']!='High',row['verification_state']!='Review required',row['call_id']))[:8]}

workspace=Workspace()
