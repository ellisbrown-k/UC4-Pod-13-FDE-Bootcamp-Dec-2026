import sys
from pathlib import Path
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'.vendor'))
import copy
import csv
import hashlib
import io
import json
import os
import re
import secrets
import threading
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime,timezone
from fastapi import Depends,FastAPI,HTTPException,Query,Request
from fastapi.exception_handlers import http_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse,JSONResponse,Response,StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel,ConfigDict,Field
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException
from engine import DataStore,DEFAULT_POLICY,GATES,SCOPE,STEPS,validate_policy
from evaluations import suite,export_zip
from claims import extract_claim,redact,mask_phone
import drafting
from drafting import KINDS
from performance import ticket_metrics
from spec_rules import Refused,pregrant_check,SCRIPTS
import audit
import audit_store
import identity
import confidence
import flow_lab
import verification_policies
import policy_process
import connectors
import actions
import golden_api
import dashboard_api
from organization import workspace, GROUPS, ROLES, Conflict, Denied

# ---------------------------------------------------------------------------------------------------------------------
# Audit integration (docs/audit-golden-dashboards-design.md, Appendix W3).
# Every audit write below reads the module-level `workspace` at call time, so tests that replace `server.workspace` keep
# working, and every audit write other than Workspace._event (which commits atomically with its own change) is FAIL-OPEN:
# `audit_store.record` never raises, it counts the failure (verify()['write_failures']) and the request carries on.
# ---------------------------------------------------------------------------------------------------------------------
class Throttle:
    """Bounds what an unauthenticated or repeating client can add to the append-only log. For each key the first `limit` events of a window are
    recorded; the rest are only counted and later summarised as ONE audit.throttled event (the log can never be pruned, so it must not grow
    without limit). Keys: ('access.denied', actor, method, path, permission), ('auth.sign_in.denied', actor), ('auth.sign_in.automatic',)."""
    def __init__(self,limit=30,window=60.0,clock=time.monotonic,wall=lambda:datetime.now(timezone.utc).isoformat().replace('+00:00','Z')):
        self.limit,self.window,self.clock,self.wall=limit,window,clock,wall;self.lock=threading.Lock();self.keys={};self.closed=[]
    def allow(self,key,sample=None):
        now=self.clock()
        with self.lock:
            entry=self.keys.get(key)
            if entry and now-entry['start']>=self.window:
                if entry['suppressed']:self.closed.append(dict(entry,key=key))
                entry=None
            if entry is None:
                if len(self.keys)>=2000:self.keys.pop(next(iter(self.keys)))      # bounded: a flood of distinct keys cannot grow this either
                entry=self.keys[key]={'start':now,'allowed':0,'suppressed':0,'samples':[],'first_at':None,'last_at':None}
            if entry['allowed']<self.limit:entry['allowed']+=1;return True
            entry['suppressed']+=1;entry['first_at']=entry['first_at'] or self.wall();entry['last_at']=self.wall()
            if sample is not None and len(entry['samples'])<5 and sample not in entry['samples']:entry['samples'].append(sample)
            return False
    def drain(self,force=False):
        """The windows that are over (or every open one when `force`) and suppressed at least one event."""
        now=self.clock()
        with self.lock:
            out,self.closed=self.closed,[]
            for key,entry in list(self.keys.items()):
                if force or now-entry['start']>=self.window:
                    if entry['suppressed']:out.append(dict(entry,key=key))
                    del self.keys[key]
            return out
THROTTLE=Throttle()
THROTTLE_LABELS={'access.denied':'refused requests','auth.sign_in.denied':'refused sign-in attempts','auth.sign_in.automatic':'automatic first-launch sign-ins'}

def flush_throttled(force=False):
    """Write one audit.throttled summary for every closed window that suppressed events. Never raises."""
    for item in THROTTLE.drain(force):
        kind=item['key'][0]
        audit_store.record(workspace,actor=None,action='audit.throttled',outcome='info',source='system',target_type='audit_kind',target_id=kind,
            summary=f"{item['suppressed']} more {THROTTLE_LABELS.get(kind,kind)} within {int(THROTTLE.window)} seconds were counted but not recorded one by one (the first {item['allowed']} were).",
            details={'kind':kind,'suppressed':item['suppressed'],'recorded':item['allowed'],'limit':THROTTLE.limit,'window_seconds':THROTTLE.window,'examples':item['samples'],'first_suppressed_at':item['first_at'],'last_suppressed_at':item['last_at']})

def audit_event(**fields):
    """Record one audit event in its own transaction against the CURRENT workspace. Never raises; failures are counted in
    audit_store.failure_count() and surface as write_failures in verify() and GET /api/audit/integrity."""
    flush_throttled()
    return audit_store.record(workspace,**fields)

def write_audit_batch(batch):
    """Write the events one operation produced in a single transaction (one commit instead of one per event).
    If the transaction fails nothing from it is kept, and the events are retried one by one so that each failure is counted."""
    if not batch:return
    try:
        with workspace.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            for fields in batch:audit_store.append(db,**fields)
    except Exception:
        for fields in batch:audit_store.record(workspace,**fields)

class AuditedLock:
    """The process lock for ticket sessions (a re-entrant lock). Audit events emitted by the session machinery while it is held
    are buffered per thread and written together just before the outermost hold is released, so a step-through or a whole run
    costs one audit commit. Events keep their emission order and are stamped when they are written (recorded_at is the time
    the audit store recorded them), which keeps seq order equal to time order."""
    def __init__(self):self._lock=threading.RLock();self._local=threading.local()
    def held(self):return getattr(self._local,'depth',0)>0
    def defer(self,fields):self._local.pending.append(fields)
    def acquire(self,blocking=True,timeout=-1):
        got=self._lock.acquire(blocking,timeout)
        if got:
            depth=getattr(self._local,'depth',0)
            if depth==0:self._local.pending=[]
            self._local.depth=depth+1
        return got
    def release(self):
        depth=getattr(self._local,'depth',0)
        if depth<=0:raise RuntimeError('cannot release un-acquired lock')
        self._local.depth=depth-1
        try:
            if depth==1 and self._local.pending:
                pending,self._local.pending=self._local.pending,[]
                write_audit_batch(pending)
        finally:self._lock.release()
    def __enter__(self):self.acquire();return self
    def __exit__(self,*exc):self.release()

@asynccontextmanager
async def lifespan(app):
    await run_in_threadpool(startup_audit)   # once per process start, never at import (see startup_audit below)
    yield
    await run_in_threadpool(flush_throttled,True)   # summaries of any throttled window still open when the server stops

app=FastAPI(title='Calderwick Verification Console',docs_url=None,redoc_url=None,lifespan=lifespan)
data=DataStore();sessions={};lock=AuditedLock()
audit_store.set_ticket_resolver(lambda call_id:data.tickets[call_id]['number'])   # call id -> INC number for events that only know the call
workspace.seed_tickets(data)
verification_policies.seed(workspace)
confidence_sources={call['call_id']:data.evaluate(call['call_id']) for call in data.calls if call['request_type'] in {'mfa_reset','enrollment_exception'}}

PUBLIC_PATHS={'/api/bootstrap','/api/health','/api/auth/sign-in','/api/auth/sign-out','/api/auth/accounts','/api/actions/echo'}
def required_permission(path,method):
    """The permission the signed-in account needs for an /api/ route (the middleware's permission map)."""
    permission='tickets:read'
    if path=='/api/confidence/publish':permission='confidence:publish'
    elif path.startswith('/api/actions'):permission='actions:execute' if path.endswith('/run') else 'policy:simulate' if method=='POST' else 'audit:read'
    elif path.startswith('/api/connectors'):permission=('connectors:test' if path.endswith('/check') else 'connectors:manage') if method=='POST' else 'connectors:read'
    elif path=='/api/flows/enable':permission='policy:activate'
    elif path.startswith('/api/flows'):permission='policy:simulate' if method=='POST' else 'policy:read'
    elif path=='/api/confidence/preview':permission='confidence:tune'
    elif path.startswith('/api/directory'):permission='access:manage' if method=='POST' else 'access:read'
    elif path.startswith('/api/audit'):permission='audit:read'
    elif path.startswith('/api/policy/conformance'):permission='audit:read'
    elif path.startswith('/api/golden'):permission='golden:run' if method=='POST' else 'audit:read'
    elif path.startswith('/api/dashboard'):permission='reports:read'
    elif path.startswith('/api/export'):permission='reports:export'
    elif path.startswith('/api/performance'):permission='reports:read'
    elif path.endswith('/read') and path.startswith('/api/tickets/'):permission='tickets:read'
    elif path.endswith('/assignment') and method=='POST':permission='tickets:claim'
    elif path.endswith('/notes') and method=='POST':permission='tickets:note'
    elif path.startswith(('/api/suite','/api/evaluate')):permission='policy:simulate'
    elif path.endswith('/drafts/review'):permission='drafts:review'
    elif method=='POST':permission='tickets:work'
    return permission

SESSION_PATH=re.compile(r'^(/api/sessions/)[^/]+')
def masked_path(path):
    """A request path without the bearer-style session key, which is never persisted in an audit event."""
    return SESSION_PATH.sub(r'\1{key}',path)[:300]

def audit_denial(user,method,path,permission,reason,held):
    """access.denied: an AUTHENTICATED session was refused with HTTP 403 (401s are never recorded). `held` is False when the
    account lacked the route's permission (the middleware check), True when it had it and the handler still refused, and None
    when the route needs no permission."""
    shown=masked_path(path)
    if not THROTTLE.allow(('access.denied',user['id'],method,shown,permission),sample=f'{method} {shown}'):return None     # a repeating client is summarised, not logged request by request
    return audit_event(actor=user,action='access.denied',outcome='denied',target_type='endpoint',target_id=f'{method} {shown}',
        summary=f"{user['name']} was refused {method} {shown}"+(f' (requires {permission})' if permission and held is False else '')+f': {reason}',
        details={'method':method,'path':shown,'required_permission':permission,'permission_held':held,'reason':reason,'status_code':403})

def audit_sign_in(user,method,replaced=None,legacy=None):
    """auth.sign_in for a session that was just created (`method` says how)."""
    if method=='automatic first launch' and not THROTTLE.allow(('auth.sign_in.automatic',),sample=user['id']):return None
    switched=replaced['name'] if replaced and replaced.get('id')!=user['id'] else None
    return audit_event(actor=user,action='auth.sign_in',target_type='session',legacy_key=legacy,
        summary=f"{user['name']} signed in as {user.get('role_label') or user.get('role')}"+(f', replacing the session of {switched}' if switched else '')+'.',
        details={'method':method,'role':user.get('role'),'primary_group':user.get('primary_group'),'replaced_session_user':(replaced or {}).get('id')})

@app.exception_handler(RequestValidationError)
async def validation_error(request: Request, exc: RequestValidationError):
    """422 with the location and the reason of each problem, and nothing the client sent. FastAPI's default echoes the offending input back, and a
    value it cannot encode (a lone surrogate is valid JSON) turned a refusal into a 500 for exactly the requests a prober sends."""
    return JSONResponse({'detail':[{'type':str(item.get('type')),'loc':[str(part) for part in item.get('loc',())],'msg':audit_store.clean_text(item.get('msg',''))} for item in exc.errors()]},422)

@app.exception_handler(StarletteHTTPException)
async def http_error(request: Request, exc: StarletteHTTPException):
    """Every HTTP 403 raised inside a handler on an authenticated session (Denied through workspace_error, refused checks, spoofed
    analyst names) becomes one access.denied event. Refusals that already have their own event (a denied sign-in, a refused
    confirmation) carry `audited=True` and are not recorded twice."""
    session=getattr(request.state,'identity',None)
    if exc.status_code==403 and session and not getattr(exc,'audited',False):
        permission=getattr(request.state,'required_permission',None)
        await run_in_threadpool(audit_denial,session['user'],request.method,request.url.path,permission,str(exc.detail),True if permission else None)
    return await http_exception_handler(request,exc)

@app.middleware('http')
async def protect(request: Request, call_next):
    host = request.headers.get('host', '').split(':')[0]
    if host not in {'127.0.0.1', 'localhost', 'testserver'}:
        return JSONResponse({'detail': 'Loopback host required'}, 403)
    if request.method == 'POST':
        if request.headers.get('x-console-request') != '1':
            return JSONResponse({'detail': 'Console request header required'}, 403)
        origin = request.headers.get('origin')
        if origin and origin not in {f'http://{request.headers.get("host")}', f'https://{request.headers.get("host")}'}:
            return JSONResponse({'detail': 'Cross-origin request rejected'}, 403)
        if int(request.headers.get('content-length', '0')) > 65536:
            return JSONResponse({'detail': 'Request too large'}, 413)
    path=request.url.path;token=request.cookies.get(identity.COOKIE);actor_session=identity.lookup(token);new_token=None
    # First launch is pre-signed-in as the named demo analyst. Sign-out stays signed out.
    if path=='/api/bootstrap' and not actor_session and token not in {'signed-out'} and not token:
        try:new_token,actor_session=identity.create(automatic=True)
        except ValueError:new_token=actor_session=None       # the automatic-session limit: the account picker is shown instead of an error
        if actor_session:await run_in_threadpool(audit_sign_in,actor_session['user'],'automatic first launch')   # a session now exists: it is audited like any sign-in
    request.state.identity=actor_session
    request.state.required_permission=None
    if path.startswith('/api/') and path not in PUBLIC_PATHS:
        if not actor_session:return JSONResponse({'detail':'Sign in to continue.'},401)
        permission=request.state.required_permission=required_permission(path,request.method)
        if permission not in actor_session['user']['permissions']:
            await run_in_threadpool(audit_denial,actor_session['user'],request.method,path,permission,'Your account cannot perform this action.',False)
            return JSONResponse({'detail':'Your account cannot perform this action.'},403)
        match=re.match(r'^/api/sessions/([^/]+)',path)
        if match and match[1] in sessions and sessions[match[1]].get('identity_session')!=actor_session['id']:
            return JSONResponse({'detail':'Ticket session not found for this account session.'},404)
    response = await call_next(request)
    if new_token:identity.set_cookie(response,new_token)
    response.headers.update({'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer', 'Cache-Control': 'no-store', 'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'"})
    return response

class PolicyBody(BaseModel):
    model_config=ConfigDict(extra='forbid')
    policy:dict|None=None
class StartBody(PolicyBody):
    call_id:str=Field(max_length=40)
    analyst:str|None=Field(default=None,min_length=2,max_length=80,pattern=r'^[a-zA-Z0-9_. -]+$')
class CheckBody(BaseModel):
    model_config=ConfigDict(extra='forbid')
    gate:str=Field(max_length=30)
    number:str|None=Field(default=None,max_length=60)
    number_type:str|None=Field(default=None,max_length=30)
class ApprovalBody(BaseModel):
    model_config=ConfigDict(extra='forbid')
    analyst_confirmed:bool=False
    callback_confirmed:bool=False
class NoteBody(BaseModel):
    model_config=ConfigDict(extra='forbid')
    text:str=Field(min_length=1,max_length=2000)
    analyst:str|None=Field(default=None,min_length=2,max_length=80,pattern=r'^[a-zA-Z0-9_. -]+$')
    note_id:str=Field(min_length=10,max_length=80,pattern=r'^[a-zA-Z0-9-]+$')
class DraftBody(BaseModel):
    """Generate or regenerate ONE draft: a policy draft step by `node_id`, or an explicit draft by `kind`."""
    model_config=ConfigDict(extra='forbid')
    node_id:str|None=Field(default=None,max_length=100)
    kind:str|None=Field(default=None,max_length=20)
class DraftReviewBody(BaseModel):
    model_config=ConfigDict(extra='forbid')
    node_id:str|None=Field(default=None,max_length=100)
    kind:str|None=Field(default=None,max_length=20)
    subject:str=Field(max_length=300)
    body:str=Field(min_length=1,max_length=4000)

class SignInBody(BaseModel):
    model_config=ConfigDict(extra='forbid')
    user_id:str=Field(default='luis.ortega',max_length=80)

class AssignmentBody(BaseModel):
    model_config=ConfigDict(extra='forbid')
    version:int=Field(ge=1)
    group_id:str|None=Field(default=None,max_length=60)
    assigned_to:str|None=Field(default=None,max_length=80)
    priority:str|None=Field(default=None,max_length=20)

class AccessBody(BaseModel):
    model_config=ConfigDict(extra='forbid')
    role:str=Field(max_length=40)
    groups:list[str]=Field(min_length=1,max_length=8)
    primary_group:str=Field(max_length=60)
    active:bool
    version:int=Field(ge=1)

class ConfidencePreviewBody(BaseModel):
    model_config=ConfigDict(extra='forbid')
    weights:dict
    call_id:str=Field(default='CALL-1385626',max_length=40)
    stage:str=Field(default='precheck',pattern=r'^(precheck|completed)$')

class ConfidencePublishBody(BaseModel):
    model_config=ConfigDict(extra='forbid')
    weights:dict
    name:str=Field(min_length=1,max_length=80)
    note:str=Field(min_length=20,max_length=1200)
    version:int=Field(ge=1)

class FlowBody(BaseModel):
    model_config=ConfigDict(extra='forbid')
    document:dict

class FlowTestBody(FlowBody):
    call_id:str=Field(default='CALL-1385626',max_length=40)
    scenarios:dict[str,str]=Field(default_factory=dict,max_length=45)
    source_errors:list[str]=Field(default_factory=list,max_length=4)

class FlowSaveBody(FlowBody):
    id:str|None=Field(default=None,max_length=80)
    version:int|None=Field(default=None,ge=1)

class PolicyEnableBody(BaseModel):
    model_config=ConfigDict(extra='forbid',strict=True)
    id:str=Field(max_length=80)
    version:int=Field(ge=1)
    revision:int=Field(ge=0)
    enabled:bool

@app.get('/api/flows/active')
def active_ticket_policy():
    verification_policies.seed(workspace)
    return verification_policies.state(workspace)

@app.get('/api/flows/design-source')
def policy_design_source():
    return FileResponse(ROOT/'docs'/'12-01-2026-design-starter.md',media_type='text/markdown',filename='12-01-2026-design-starter.md')

@app.post('/api/flows/enable')
def enable_ticket_policy(body:PolicyEnableBody,request:Request):
    with lock:
        try:state=verification_policies.activate(workspace,request.state.identity['user'],body.id,body.version,body.revision,body.enabled)
        except ValueError as error:workspace_error(error)
    if AUTO_SWEEP and body.enabled:background_sweep(actor=request.state.identity['user'])      # the newly enabled publication is checked against every in-scope ticket in the background
    return state

class ConnectorBody(BaseModel):
    model_config=ConfigDict(extra='forbid',strict=True)
    name:str=Field(min_length=1,max_length=80)
    owner_group:str=Field(max_length=60)
    description:str=Field(default='',max_length=300)
    enabled:bool
    operations:list[str]=Field(max_length=8)
    version:int=Field(ge=1)
    settings:dict=Field(default_factory=dict)

class ConnectorCheckBody(BaseModel):
    model_config=ConfigDict(extra='forbid',strict=True)
    version:int=Field(ge=1)

@app.get('/api/connectors')
def connector_catalog():
    flows=[{'id':'spec','name':'SPEC v2 template','document':flow_lab.starter(),'template':True},*flow_lab.drafts(workspace)]
    return {**connectors.catalog(workspace,data,flows),'runs':actions.history(workspace)}

@app.post('/api/connectors/{connector_id}/save')
def save_connector(connector_id:str,body:ConnectorBody,request:Request):
    try:return connectors.save(workspace,request.state.identity['user'],connector_id,**body.model_dump())
    except ValueError as error:workspace_error(error)

@app.post('/api/connectors/{connector_id}/check')
def check_connector(connector_id:str,body:ConnectorCheckBody,request:Request):
    try:return connectors.check(workspace,data,request.state.identity['user'],connector_id,body.version)
    except ValueError as error:workspace_error(error)

class ActionBody(BaseModel):
    model_config=ConfigDict(extra='forbid',strict=True)
    kind:str=Field(max_length=20)
    config:dict
    call_id:str=Field(default='CALL-1385626',max_length=40)

class ActionRunBody(ActionBody):
    fingerprint:str=Field(min_length=64,max_length=64)
    request_id:str=Field(min_length=16,max_length=80,pattern=r'^[a-zA-Z0-9_-]+$')
    confirmed:bool

@app.post('/api/actions/preview')
def preview_action(body:ActionBody):
    try:return actions.prepare(workspace,data,**body.model_dump())
    except ValueError as error:workspace_error(error)

@app.post('/api/actions/run')
def run_action(body:ActionRunBody,request:Request):
    try:return actions.execute(workspace,data,request.state.identity['user'],**body.model_dump())
    except ValueError as error:workspace_error(error)

@app.get('/api/actions/history')
def action_history():return {'runs':actions.history(workspace)}

@app.api_route('/api/actions/echo',methods=['GET','POST','PUT','PATCH','DELETE'])
async def action_echo(request:Request):
    if not secrets.compare_digest(request.headers.get('x-action-inspector',''),actions.INSPECTOR_TOKEN):raise HTTPException(403,'Internal request inspector only.')
    raw=await request.body()
    return {'received':True,'method':request.method,'path':request.query_params.get('path','/'),'body':json.loads(raw) if raw else None,'note':'Real HTTP request received by the local inspector. No external service was contacted.'}

@app.get('/api/flows')
def flow_catalog():
    verification_policies.seed(workspace)
    return {'ticket_policy':verification_policies.state(workspace),'sources':{id:dict(source,connection_id=connectors.OPERATION_CONNECTOR[id]) for id,source in flow_lab.SOURCES.items()},'connections':{id:dict(config,credentials=connectors.credential_status(id,config['settings'])) for id,config in connectors.snapshot(workspace).items()},'kinds':flow_lab.KINDS,'fields':flow_lab.FIELDS,'destinations':flow_lab.DESTINATIONS,'templates':{'spec':flow_lab.starter(),'blank':flow_lab.blank(),'agent_manager':flow_lab.agent_demo('manager'),'agent_escalation':flow_lab.agent_demo('escalation'),'verification_2026_12_01':verification_policies.dated_flow()},'drafts':flow_lab.drafts(workspace),'people':workspace.users(),'groups':[dict(id=gid,**group) for gid,group in GROUPS.items()]}

class AgentBody(FlowBody):
    node_id:str=Field(max_length=100)
    call_id:str=Field(max_length=40)

@app.post('/api/flows/agent')
def generate_flow_agent(body:AgentBody,request:Request):
    import flow_agent
    try:return flow_agent.generate(workspace,data,request.state.identity['user'],body.document,body.node_id,body.call_id)
    except ValueError as error:workspace_error(error)

@app.post('/api/flows/validate')
def validate_flow(body:FlowBody):return flow_lab.validate(body.document)

@app.post('/api/flows/test')
def test_flow(body:FlowTestBody):
    if body.call_id not in data.call_map:raise HTTPException(404,'Unknown ticket.')
    if any(value not in {'pending','approved','denied','timeout','unavailable'} for value in body.scenarios.values()) or any(value not in flow_lab.SOURCES for value in body.source_errors):raise HTTPException(422,'Choose valid test responses and source failures.')
    return flow_lab.simulate(body.document,data.evaluate(body.call_id),workspace,body.scenarios,body.source_errors)

@app.post('/api/flows/impact')
def flow_impact(body:FlowBody):
    validation=flow_lab.validate(body.document)
    if not validation['valid']:return {'validation':validation,'rows':[]}
    rows=[];connections=connectors.snapshot(workspace)
    for cid,result in confidence_sources.items():
        run=flow_lab.simulate(body.document,result,workspace,connections=connections);rows.append({'call_id':cid,'name':result['name'],'baseline':result['decision'],'actual':run['decision'],'changed':run['changed'],'unsafe':run['guardrails']['unsafe_candidate']})
    return {'validation':validation,'total':len(rows),'changed':sum(row['changed'] for row in rows),'unsafe':sum(row['unsafe'] for row in rows),'waiting':sum(row['actual']=='pending' for row in rows),'rows':[row for row in rows if row['changed'] or row['unsafe']]}

@app.post('/api/flows/save')
def save_flow(body:FlowSaveBody,request:Request):
    try:return flow_lab.save(workspace,request.state.identity['user'],**body.model_dump())
    except ValueError as error:workspace_error(error)

@app.get('/api/confidence/profiles')
def confidence_profiles():return confidence.profiles(workspace)

@app.get('/api/confidence/methodology')
def confidence_methodology():return FileResponse(ROOT/'docs'/'confidence-framework.md',media_type='text/markdown',filename='confidence-framework.md')

@app.get('/api/confidence/queue')
def confidence_queue():
    profile=confidence.profiles(workspace)['active'];items=workspace.tickets()
    scores={cid:confidence.compact(confidence.score(result,profile,json.loads(items.get(cid,{}).get('verified_gates','[]')))) for cid,result in confidence_sources.items()}
    return {'profile':profile,'scores':scores}

@app.get('/api/confidence/tickets/{call_id}')
def ticket_confidence(call_id:str):
    if call_id not in confidence_sources:raise HTTPException(404,'No confidence score for this ticket scope.')
    item=workspace.ticket(call_id);profile=confidence.profiles(workspace)['active']
    return confidence.score(confidence_sources[call_id],profile,json.loads(item['verified_gates']))

@app.post('/api/confidence/preview')
def confidence_preview(body:ConfidencePreviewBody):
    try:weights=confidence.validate_weights(body.weights)
    except ValueError as error:workspace_error(error)
    if body.call_id not in confidence_sources:raise HTTPException(404,'Choose an in-scope ticket.')
    active=confidence.profiles(workspace)['active'];draft={**active,'weights':weights,'name':'Weighting experiment'}
    rows=[]
    for cid,result in confidence_sources.items():
        observed=result['visited'] if body.stage=='completed' else []
        before=confidence.score(result,active,observed);after=confidence.score(result,draft,observed)
        rows.append({'call_id':cid,'name':result['evidence']['call']['claimed_name'],'before':before['score'],'after':after['score'],'delta':after['score']-before['score'],'rule':result['rule']})
    result=confidence_sources[body.call_id];observed=result['visited'] if body.stage=='completed' else []
    return {'baseline':confidence.score(result,active,observed),'experiment':confidence.score(result,draft,observed),'stage':body.stage,'summary':{'total':len(rows),'changed':sum(row['delta']!=0 for row in rows),'increased':sum(row['delta']>0 for row in rows),'decreased':sum(row['delta']<0 for row in rows),'policy_outcomes_changed':0},'changed':sorted([row for row in rows if row['delta']],key=lambda row:abs(row['delta']),reverse=True)[:12]}

@app.post('/api/confidence/publish')
def activate_confidence(body:ConfidencePublishBody,request:Request):
    try:return confidence.publish(workspace,request.state.identity['user'],**body.model_dump())
    except ValueError as error:workspace_error(error)

@app.get('/api/auth/accounts')
def demo_accounts():return {'accounts':workspace.accounts(),'mode':'Demo account selection; no external identity provider'}

@app.get('/api/directory')
def directory():return dict(workspace.directory(),events=workspace.events())

def workspace_error(error):
    raise HTTPException(403 if isinstance(error,Denied) else 409 if isinstance(error,Conflict) else 422,str(error))

@app.post('/api/directory/users/{user_id}')
def update_access(user_id:str,body:AccessBody,request:Request):
    try:user=workspace.update_user(request.state.identity['user'],user_id,**body.model_dump())
    except ValueError as error:workspace_error(error)
    identity.revoke_user(user_id)
    return {'user':user,'message':'Access updated. Existing sessions for this user were revoked.'}

@app.get('/api/tickets/{call_id}/assignment')
def ticket_assignment(call_id:str):
    item=workspace.ticket(call_id)
    if not item:raise HTTPException(404,'Unknown ticket')
    return item

@app.post('/api/tickets/{call_id}/assignment')
def assign_ticket(call_id:str,body:AssignmentBody,request:Request):
    changes=body.model_dump(exclude_unset=True);version=changes.pop('version')
    try:return workspace.assign(request.state.identity['user'],call_id,changes,version)
    except ValueError as error:workspace_error(error)

@app.get('/api/tickets/{call_id}/view')
def read_ticket(call_id:str):
    if call_id not in data.call_map:raise HTTPException(404,'Unknown ticket')
    call=redact(copy.deepcopy(data.call_map[call_id]));call['caller_number']=mask_phone(data.call_map[call_id]['caller_number'])
    return {'session_id':None,'read_only':True,'done':[],'dialed':[],'evidence':{'call':call,'ticket':redact(copy.deepcopy(data.tickets[call_id]))},'next_gate':None,'complete':False,'simulated_minutes':0,'result':None,'gates':[{'id':g,'status':'pending'} for g in DEFAULT_POLICY['order']],'work_item':workspace.ticket(call_id),'policy_steps':[],'next_step':None,'awaiting_analyst':False,'finished':False,'last_step':None,'drafts':{},'conformance':None}

@app.get('/api/tickets')
def ticket_queue_state(request:Request):
    return {'work_items':workspace.tickets(),'read_tickets':workspace.read_versions(request.state.identity['user']['id'])}

class ReadBody(BaseModel):
    model_config=ConfigDict(extra='forbid',strict=True)
    version:int=Field(ge=0)

@app.post('/api/tickets/{call_id}/read')
def mark_ticket_read(call_id:str,body:ReadBody,request:Request):
    try:return workspace.mark_read(request.state.identity['user']['id'],call_id,body.version)
    except ValueError as error:workspace_error(error)

def actor_name(request,claimed=None):
    user=request.state.identity['user']
    if claimed and claimed not in {user['id'],user['name']}:raise HTTPException(403,'Analyst identity comes from the signed-in account.')
    return user['name']

def audit_denied_sign_in(request,attempted,reason):
    """auth.sign_in with outcome denied (an unknown or inactive account, or the session limit). The actor is the account that is
    signed in on this request, or the unauthenticated visitor; the attempted id is untrusted input, bounded and redacted."""
    current=request.state.identity
    try:known=workspace.user(attempted) if attempted else None
    except Exception:known=None
    actor=current['user'] if current else {'id':'anonymous','name':'Unauthenticated visitor','role':'No session'}
    why='the account is inactive' if known and not known['active'] else 'no such account' if not known else reason
    if not THROTTLE.allow(('auth.sign_in.denied',actor['id']),sample=str(attempted)[:60]):return None      # a probing client is summarised, not logged attempt by attempt
    return audit_event(actor=actor,action='auth.sign_in',outcome='denied',target_type='account',target_id=attempted,
        summary=f"Sign-in refused for account {str(attempted)[:60]!r}: {why}.",details={'attempted_user_id':attempted,'reason':why,'signed_in_as':current['user']['id'] if current else None})

@app.post('/api/auth/sign-in')
def sign_in(request:Request,body:SignInBody):
    attempted=audit_store.clean_text(body.user_id)      # a lone surrogate is valid JSON but cannot be looked up, stored or logged: it is just an unknown account
    try:token,actor_session=identity.create(attempted)
    except ValueError as error:
        audit_denied_sign_in(request,attempted,str(error))
        refusal=HTTPException(403,str(error));refusal.audited=True;raise refusal   # one event (auth.sign_in, denied), not also access.denied
    previous=identity.revoke(request.cookies.get(identity.COOKIE))
    if previous:
        with lock:
            for key in list(sessions):
                if sessions[key].get('identity_session')==previous['id']:del sessions[key]
    response=JSONResponse({'identity':actor_session['user']});identity.set_cookie(response,token)
    record_id=str(uuid.uuid4())
    audit.append_once('identity_events',{'run_id':record_id,'analyst':actor_session['user']['name'],'analyst_id':actor_session['user']['id'],'action':'sign_in'})
    audit_sign_in(actor_session['user'],'account picker',previous['user'] if previous else None,audit_store.legacy_key('identity_events',record_id))
    return response

@app.post('/api/auth/sign-out')
def sign_out(request:Request):
    previous=identity.revoke(request.cookies.get(identity.COOKIE))
    if previous:
        with lock:
            for key in list(sessions):
                if sessions[key].get('identity_session')==previous['id']:del sessions[key]
        record_id=str(uuid.uuid4())
        audit.append_once('identity_events',{'run_id':record_id,'analyst':previous['user']['name'],'analyst_id':previous['user']['id'],'action':'sign_out'})
        audit_event(actor=previous['user'],action='auth.sign_out',target_type='session',legacy_key=audit_store.legacy_key('identity_events',record_id),
            summary=f"{previous['user']['name']} signed out.",details={'role':previous['user'].get('role')})
    response=JSONResponse({'identity':None});identity.set_cookie(response,'signed-out');return response

def outbox_rows(stream):
    path=audit.ROOT/'outbox'/f'{stream}.jsonl'
    return [json.loads(line) for line in path.read_text(encoding='utf-8').splitlines() if line.strip()] if path.exists() else []

def imported_runs():
    """Run ids that the one-time legacy import brought into the audit log. Every other run in GET /api/audit is a live run
    (golden runs never write a receipt, so they cannot appear there)."""
    found=set();cursor=None
    try:
        for _ in range(50):
            page=audit_store.query(workspace,action='verification.completed',source='imported',limit=200,before_seq=cursor)
            found.update(event['run_id'] for event in page['events'] if event['run_id']);cursor=page['next_before_seq']
            if cursor is None:break
    except Exception as error:print(f'[audit] could not list imported runs: {type(error).__name__}',file=sys.stderr)
    return found

@app.get('/api/audit')
def audit_log():
    confirms={v['run_id']:v for v in outbox_rows('confirmations')}
    rows=[]
    for row in outbox_rows('decisions'):
        row=dict(row)
        if row['run_id'] in confirms:row['human_decision']=confirms[row['run_id']]['human_decision']
        rows.append(row)
    verification_policies.ensure_store(workspace)
    with workspace.connect() as db:
        committed=[json.loads(row['receipt']) for row in db.execute('SELECT receipt FROM verification_runs ORDER BY recorded_at DESC LIMIT 500')]
    records={row['run_id']:row for row in rows}
    records.update({row['run_id']:row for row in committed})
    page=sorted(records.values(),key=lambda row:row.get('recorded_at',''),reverse=True)[:500];imported=imported_runs()
    return {'records':[{**row,'source':'imported' if row['run_id'] in imported else 'live'} for row in page]}

@app.get('/api/tickets/{call_id}/notes')
def ticket_notes(call_id:str):
    if call_id not in data.call_map:raise HTTPException(404,'Unknown ticket')
    return {'notes':[n for n in outbox_rows('ticket_notes') if n['call_id']==call_id]}

NOTE_LOCK=threading.Lock()
def audit_known(legacy):
    """True when an audit event with this legacy key already exists, so an idempotent replay never records a second event."""
    try:
        with workspace.connect() as db:return db.execute('SELECT 1 FROM audit_events WHERE legacy_key=?',(legacy,)).fetchone() is not None
    except Exception:return False

@app.post('/api/tickets/{call_id}/notes')
def add_note(call_id:str,body:NoteBody,request:Request):
    if call_id not in data.call_map:raise HTTPException(404,'Unknown ticket')
    text=body.text.strip()
    if not text:raise HTTPException(422,'Note cannot be empty')
    user=request.state.identity['user'];author=actor_name(request,body.analyst);stored=redact(text);key=audit_store.legacy_key('ticket_notes',body.note_id);ticket=data.tickets[call_id]['number']
    with NOTE_LOCK:   # the outbox write is idempotent per note id; the audit event follows it exactly once (it records sizes and a hash, never the text)
        taken=next((row for row in outbox_rows('ticket_notes') if row.get('note_id')==body.note_id),None)
        if taken and (taken.get('call_id'),taken.get('analyst_id'),taken.get('text'))!=(call_id,user['id'],stored):raise HTTPException(409,'This note id was already used for a different note. Use a new id.')
        audit.append_once('ticket_notes',{'run_id':body.note_id,'note_id':body.note_id,'call_id':call_id,'analyst':author,'analyst_id':user['id'],'text':text,'created_at':datetime.now(timezone.utc).isoformat().replace('+00:00','Z')})
        if not audit_known(key):
            audit_event(actor=user,action='ticket.note_added',ticket=ticket,call_id=call_id,target_type='ticket',target_id=call_id,legacy_key=key,
                summary=f'{author} added an internal note to {ticket} ({len(stored)} characters).',
                details={'note_id':body.note_id,'chars':len(stored),'text_sha256':hashlib.sha256(stored.encode('utf-8')).hexdigest(),'redacted':stored!=text})
    return ticket_notes(call_id)

# ---- audit log API (permission audit:read, enforced by the middleware) ------------------------------------------------------
AUDIT_DIMENSIONS=('category','action','actor_id','outcome','source')
AUDIT_EXPORT_CAP=50000

def audit_filters(q:str|None=None,category:list[str]|None=Query(None),action:list[str]|None=Query(None),actor_id:list[str]|None=Query(None),outcome:list[str]|None=Query(None),source:list[str]|None=Query(None),
                  call_id:str|None=None,ticket:str|None=None,run_id:str|None=None,case_id:str|None=None,batch_id:str|None=None,since:str|None=None,until:str|None=None):
    """The audit filters of a request: repeated or comma-separated values for category, action, actor_id, outcome and source mean
    'any of'; every other filter is a single exact value (q is a case-insensitive text search)."""
    given={'q':q,'call_id':call_id,'ticket':ticket,'run_id':run_id,'case_id':case_id,'batch_id':batch_id,'since':since,'until':until}
    filters={key:value for key,value in given.items() if value not in (None,'')}
    for key,values in zip(AUDIT_DIMENSIONS,(category,action,actor_id,outcome,source)):
        items=[part.strip() for value in values or [] for part in value.split(',') if part.strip()]
        if items:filters[key]=items
    return filters

@app.get('/api/audit/events')
def list_audit_events(filters:dict=Depends(audit_filters),limit:str|None=None,before_seq:str|None=None):
    """One newest-first page. A blank limit means the default of 50 and a blank before_seq means the first page; anything else must be a whole number."""
    flush_throttled()
    try:result=audit_store.query(workspace,limit=50 if limit in (None,'') else limit,before_seq=before_seq,**filters)
    except ValueError as error:raise HTTPException(422,str(error))
    return {**result,'catalog':audit_store.CATALOG,'categories':audit_store.CATEGORIES}

@app.get('/api/audit/events/{event_id}')
def get_audit_event(event_id:str):
    event=audit_store.get(workspace,event_id)
    if not event:raise HTTPException(404,'Unknown audit event.')
    return {'event':event,'related':audit_store.events_for_run(workspace,event['run_id']) if event['run_id'] else []}

INTEGRITY={'lock':threading.Lock(),'result':None,'at':0.0,'cost':0.0}
INTEGRITY_TTL=15.0           # seconds a verified result is reused (verify() costs about 40 microseconds per event)
INTEGRITY_MIN_INTERVAL=2.0   # refresh=1 cannot force a full re-verification more often than this
def audit_integrity(force=False):
    """audit_store.verify with a short cache: the whole chain is recomputed at most once per INTEGRITY_TTL seconds, and a forced
    refresh at most once per INTEGRITY_MIN_INTERVAL. `cached` and `age_seconds` say which one the caller got; write_failures is always live."""
    with INTEGRITY['lock']:
        age=time.monotonic()-INTEGRITY['at'];held=INTEGRITY['result']
        interval=INTEGRITY_MIN_INTERVAL if INTEGRITY_MIN_INTERVAL<=0 else max(INTEGRITY_MIN_INTERVAL,INTEGRITY['cost']*10)   # a forced refresh never costs more than about a tenth of the time
        if held is None or (age>=interval if force else age>=INTEGRITY_TTL):
            started=time.monotonic();held=audit_store.verify(workspace)
            if audit_store.heal_read_model(workspace,held):held=audit_store.verify(workspace)     # derived tables that disagree with the events are rebuilt, and the repair is recorded
            for name,check in (('reconciliation',audit_store.reconcile),('policy_evidence',verification_policies.evidence_check)):   # the mutable tables the views read, against the chain
                try:held[name]=check(workspace)
                except Exception as error:held[name]={'consistent':None,'error':f'{type(error).__name__}: {error}'[:200]}
            try:audit_store.anchor(workspace,held)                                              # an anchor outside the database file, so a rewritten history can be caught
            except Exception as error:print(f'[audit] could not write the integrity anchor: {type(error).__name__}: {error}',file=sys.stderr)
            INTEGRITY.update(result=held,at=time.monotonic(),cost=time.monotonic()-started);age=0.0;cached=False
        else:cached=True
        return {**held,'write_failures':audit_store.failure_count(),'sink_failures':SINK_FAILURES,'cached':cached,'age_seconds':round(age,1)}

@app.get('/api/audit/integrity')
def audit_integrity_check(refresh:str|None=None):
    return audit_integrity(force=refresh in ('1','true'))

@app.get('/api/audit/export')
def audit_export(request:Request,format:str='csv',filters:dict=Depends(audit_filters)):
    """Stream the filtered audit log as CSV or JSON lines (newest first, at most AUDIT_EXPORT_CAP events). The audit.exported event is
    recorded when the stream ends, with the row count and sequence range actually sent, so the file never contains its own export."""
    if format not in ('csv','jsonl'):raise HTTPException(422,'Choose csv or jsonl.')
    user=request.state.identity['user'];cap=AUDIT_EXPORT_CAP
    try:
        with workspace.connect() as db:newest=db.execute('SELECT seq FROM audit_head WHERE id=1').fetchone()[0]      # read before the start event is written: the file never contains its own export
        matching=audit_store.query(workspace,limit=1,**filters)['total']
        rows=audit_store.export_rows(workspace,limit=cap,flatten=format=='csv',upto=newest,**filters)
    except ValueError as error:raise HTTPException(422,str(error))
    stamp=datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S');filename=f'calderwick-audit-{stamp}.{format}';sent={'rows':0,'first':None,'last':None,'done':False}
    # Write-ahead: the export is recorded BEFORE the first byte leaves. A killed process or a dropped connection then still leaves the record of what was
    # started, and an export that cannot be recorded is not started.
    started=audit_event(actor=user,action='audit.export_started',target_type='audit_log',target_id=filename,
        summary=f"{user['name']} started an export of the audit log as {format.upper()} ({matching:,} matching events, at most {cap:,} are sent).",
        details={'format':format,'filters':filters,'matching':matching,'cap':cap,'filename':filename})
    if started is None:raise HTTPException(503,'The audit log could not record this export, so it was not started. Try again shortly.')
    def render(chunk):
        if format=='jsonl':return ''.join(json.dumps(row,sort_keys=True,separators=(',',':'))+'\n' for row in chunk)
        buffer=io.StringIO();writer=csv.writer(buffer)
        for row in chunk:writer.writerow(['' if row[column] is None else row[column] for column in audit_store.EXPORT_COLUMNS])
        return buffer.getvalue()
    def delivered(chunk):
        sent['rows']+=len(chunk);sent['first']=sent['first'] or chunk[0]['seq'];sent['last']=chunk[-1]['seq']
    def lines():
        try:
            if format=='csv':
                header=io.StringIO();csv.writer(header).writerow(audit_store.EXPORT_COLUMNS);yield header.getvalue()
            chunk=[]
            for row in rows:
                chunk.append(row)
                if len(chunk)>=200:
                    yield render(chunk);delivered(chunk);chunk=[]    # a chunk counts once the consumer has asked for the next one
            if chunk:yield render(chunk);delivered(chunk)
            sent['done']=True
        finally:
            audit_event(actor=user,action='audit.exported',target_type='audit_log',target_id=filename,
                summary=f"{user['name']} exported {sent['rows']} audit event{'' if sent['rows']==1 else 's'} as {format.upper()}"+('' if sent['done'] else ' (the download did not finish)')+(f' (the newest {cap:,} of {matching:,} matching events)' if matching>cap else '')+'.',
                details={'format':format,'filters':filters,'matching':matching,'rows':sent['rows'],'cap':cap,'truncated':matching>cap,'completed':sent['done'],'newest_first':True,'first_seq_sent':sent['first'],'last_seq_sent':sent['last'],'filename':filename,'started_event_id':started['event_id'],'started_seq':started['seq']})
    return StreamingResponse(lines(),media_type='text/csv; charset=utf-8' if format=='csv' else 'application/x-ndjson; charset=utf-8',headers={'Content-Disposition':f'attachment; filename="{filename}"','X-Audit-Matching':str(matching),'X-Audit-Cap':str(cap),'X-Audit-Truncated':str(matching>cap).lower()})

def policy(body):
    try:return validate_policy(body.policy)
    except (ValueError,TypeError,KeyError) as exc:raise HTTPException(422,str(exc)) from exc

def public_result(result):
    value=redact(copy.deepcopy(result));value.pop('claim_result',None)
    raw=result['evidence'];e=value['evidence']
    for phone,source in zip(e['phones'],raw['phones']):
        phone['number']=mask_phone(source['number'])
        if not source.get('attempted'):
            for key in ['answered_by','says','confirmed','denied']:phone.pop(key,None)
    e['call']['caller_number']=mask_phone(raw['call']['caller_number'])
    for change,source in zip(e['changes'],raw['changes']):
        change['old_value']=mask_phone(source['old_value']);change['new_value']=mask_phone(source['new_value'])
    if e.get('employee'):
        for field in ['mobile_phone','alternate_phone','work_phone']:
            if raw['employee'].get(field):e['employee'][field]=mask_phone(raw['employee'][field])
    return value

@app.get('/api/bootstrap')
def bootstrap(request:Request):
    if not request.state.identity:return {'identity':None}
    verification_policies.seed(workspace)
    options={'department':sorted({r['department'] for r in data.hr}),'office':sorted({r['office'] for r in data.hr}),'request_type':['mfa_reset','enrollment_exception']}
    return {'read_tickets':workspace.read_versions(request.state.identity['user']['id']),'ticket_policy':verification_policies.state(workspace),'identity':request.state.identity['user'],'work_items':workspace.tickets(),'groups':[dict(id=gid,**group) for gid,group in GROUPS.items()],'people':[{key:user[key] for key in ['id','name','groups','active']} for user in workspace.users()],'policy_options':options,'stats':data.stats,'calls':[{**{k:c[k] for k in ['call_id','claimed_name','request_type','ts','claimed_employee_id']},'ticket_number':data.tickets[c['call_id']]['number']} for c in data.calls],'default_policy':DEFAULT_POLICY,'spec_version':'v2 · 2026-11-30','claim_mode':'offline parser (model not connected)' if not __import__('os').getenv('ANTHROPIC_API_KEY') else 'Claude extraction'}
def audit_health():
    """The audit store at a glance: events recorded so far (the head's sequence number; the chain is gapless) and the failure counters."""
    try:
        with workspace.connect() as db:events=db.execute('SELECT seq FROM audit_head WHERE id=1').fetchone()[0]
        available=True
    except Exception:events=None;available=False
    return {'events':events,'available':available,'write_failures':audit_store.failure_count(),'sink_failures':SINK_FAILURES}

@app.get('/api/health')
def health(request:Request):
    """Liveness for anyone; the audit counters (event count, write and sink failures: a signal of when the audit trail is degraded) only for an account that may read the log."""
    session=request.state.identity;report=audit_health();trusted=bool(session and 'audit:read' in session['user']['permissions'])
    return {'status':'ok','mode':'simulation','spec':'v2','data_loaded':len(data.calls),'audit':report if trusted else {'available':report['available']}}

@app.get('/api/performance')
def performance_center(request:Request,scope:str|None=None):
    actor=request.state.identity['user'];scope=scope or actor['defaults']['performance']
    calls=[dict(call,ticket_number=data.tickets[call['call_id']]['number']) for call in data.calls]
    try:work=workspace.overview(actor,calls,scope)
    except ValueError as error:workspace_error(error)
    return {'report':suite(data,DEFAULT_POLICY),'tickets':ticket_metrics(data),'workspace':work,'evaluated_at':datetime.now(timezone.utc).isoformat().replace('+00:00','Z')}

@app.get('/api/spec')
def reference_spec():return {'content':(ROOT/'docs'/'SPEC.md').read_text(encoding='utf-8'),'version':'v2 · 2026-11-30'}

@app.get('/api/spec/source')
def download_spec():return FileResponse(ROOT/'docs'/'SPEC.md',media_type='text/markdown',filename='SPEC.md')

# ---------------------------------------------------------------------------------------------------------------------
# Ticket verification process. A session executes the enabled policy graph step by step (see policy_process.py).
# Internal entry points used by the golden runner and the conformance sweep (never HTTP):
#   begin_session, advance, run_to_pause, confirm, escalate_session, generate_draft, review_draft_text,
#   session_view, discard_session, conformance_sweep.   EVENT_SINK receives one dict per auditable moment.
# ---------------------------------------------------------------------------------------------------------------------
SINK_ACTIONS={'started':'verification.started','step_completed':'verification.step_completed','callback_dialed':'verification.callback_dialed','draft_generated':'verification.draft_generated',
              'draft_reviewed':'verification.draft_reviewed','completed':'verification.completed','confirmed':'verification.confirmed','confirmation_refused':'verification.confirmation_refused','escalated':'verification.escalated'}
BATCH_TAGS={}   # golden batch id -> details merged into every audit event the sink records for that batch (the golden runner registers triggered_by)

def tag_batch(batch_id,**details):
    """Attach details (for example triggered_by) to every audit event recorded for a golden batch. Bounded to the 100 newest batches."""
    BATCH_TAGS[batch_id]=dict(details)
    while len(BATCH_TAGS)>100:BATCH_TAGS.pop(next(iter(BATCH_TAGS)))

def untag_batch(batch_id):BATCH_TAGS.pop(batch_id,None)

def sink_events(payload):
    """The audit events (keyword arguments for audit_store.record) one EVENT_SINK payload becomes, in the order they happened.
    `session_key` is a bearer-style handle and is never copied. Taxonomy (design doc A.10): the nine sink kinds map to
    verification.<kind>; `confirmed` with an exception also produces verification.exception_proposed (first: the proposal is
    written before the confirmation is recorded); a refused confirmation is outcome denied; a completed run whose conformance
    deviates from the enabled policy (or that failed closed with rule ERROR) is outcome failure."""
    kind=payload.get('kind');golden=payload.get('source')=='golden';details=dict(payload.get('details') or {});ticket=payload.get('ticket');run=payload.get('run_id')
    tags=BATCH_TAGS.get(payload.get('batch_id'),{}) if golden else {}
    details.update({key:value for key,value in tags.items() if key not in details})
    actor=dict(payload.get('actor') or {})
    if actor.get('id')==audit_store.HARNESS_ACTOR[0]:actor['role_label']=audit_store.HARNESS_ACTOR[2]
    base={'actor':actor,'category':'verification','ticket':ticket,'call_id':payload.get('call_id'),'run_id':run,'case_id':payload.get('case_id'),'batch_id':payload.get('batch_id'),'source':'golden' if golden else 'live','target_type':'verification_run','target_id':run}
    outcome='denied' if kind=='confirmation_refused' else 'failure' if kind=='completed' and (details.get('rule')=='ERROR' or details.get('conformance')=='deviates') else 'success'
    event={**base,'action':SINK_ACTIONS.get(kind) or f'verification.{kind}','outcome':outcome,'summary':payload.get('summary'),'details':details}
    if kind=='draft_reviewed':event.update(target_type='draft',target_id=details.get('draft_id'))
    exception=details.get('exception') if kind=='confirmed' else None
    if not exception:return [event]
    proposal={**base,'action':'verification.exception_proposed','summary':f"Recorded a simulated {exception.get('minutes')}-minute, {exception.get('authenticators')}-authenticator exception for {ticket}; no real exception was applied.",'details':{**exception,'simulated':True,**tags}}
    return [proposal,event]

def audit_sink(payload):
    """EVENT_SINK: record the session event in the audit log. While the session lock is held (always, for the session machinery)
    events are buffered and written together when the outermost hold ends; otherwise each is recorded at once. Never raises into
    the request: the audit store counts write failures."""
    for fields in sink_events(payload):
        if lock.held():lock.defer(fields)
        else:audit_event(**fields)

EVENT_SINK=audit_sink
SINK_FAILURES=0

class ProcessError(HTTPException):
    """A refusal raised by the session machinery. It is an HTTPException so routes return it unchanged;
    internal callers (golden runner, sweep) catch it and read .status_code / .detail."""

SETTLED_RULES=policy_process.SETTLED_RULES     # R0, R2, R5, R7: decided by code, handed off without analyst review (the other rules are K5)
MAX_DRAFT_REVISIONS=5                          # one draft is generated once and regenerated at most four times per session (each one is a paid request)

def now():return policy_process.now_iso()
def isolated(s):return s['golden'] is not None       # golden and sweep sessions never touch live state; even an empty marker ({}) isolates
def listening(s):return EVENT_SINK is not None and not (s['golden'] or {}).get('sweep')
def emit(s,kind,summary,details=None):
    """Stage one auditable moment for EVENT_SINK. Payload keys: kind, actor, session_key, run_id, call_id, ticket, source,
    case_id, batch_id, summary, details (details always carries `occurred_at`, the moment the step really happened, because the audit
    store stamps an event when it is written). Staged events are sent by after_commit once the operation that produced them is durable,
    so a step that fails and is retried never leaves a phantom or duplicate event. Sweep sessions are silent."""
    if not listening(s):return
    receipt=s['result']['receipt'];golden=s['golden'] or {}
    s['events'].append({'kind':kind,'actor':dict(s['actor']),'session_key':s['key'],'run_id':receipt['run_id'],'call_id':s['result']['call_id'],'ticket':receipt['ticket'],'source':'golden' if isolated(s) else 'live','case_id':golden.get('case_id'),'batch_id':golden.get('batch_id'),'summary':summary,'details':{**(details or {}),'occurred_at':now()}})
def flush_events(s):
    """Hand the staged events to EVENT_SINK in the order they happened. A failing sink is counted and never reaches business code."""
    global SINK_FAILURES
    pending,s['events']=s['events'],[]
    for payload in pending:
        if EVENT_SINK is None:break
        try:EVENT_SINK(payload)
        except Exception as error:
            SINK_FAILURES+=1;print(f'event sink failed: {type(error).__name__}',file=sys.stderr)
def write_pending(s):
    """The mirror rows that wait until a step is durable (drafts, draft reviews: the model request was spent, but a row is written only for a
    draft that exists). A write that fails stays queued and is retried by the next operation (rows are idempotent)."""
    while s['after']:
        stream,record,key,extra=s['after'][0];write(s,stream,record,key,**extra);s['after'].pop(0)
def after_commit(s):
    """The step is durable: write what waited for it, then send the staged events."""
    write_pending(s);flush_events(s)

def get_session(key):
    if key not in sessions or time.monotonic()-sessions[key]['created']>3600:raise ProcessError(404,'Session expired; restart the case')
    return sessions[key]
def require_current_policy(s):
    if (s['golden'] or {}).get('sweep'):return        # a sweep describes the publication it started with; it never follows a later activation
    if verification_policies.revision(workspace)!=s['policy_snapshot']['revision']:raise ProcessError(409,'The enabled policy changed. Restart verification under the active policy.')

def complete(s):return set(s['result']['visited']).issubset(s['done'])
def current(s):return s['steps'][s['cursor']] if s['cursor']<len(s['steps']) else None
def automated(s):return s['compiled']['mode']=='automated_post_check'
def finished(s,r=None):return s['cursor']>=len(s['steps']) and (r or s['result'])['receipt']['human_decision']!='pending'
def awaiting_analyst(s):
    """The process cannot proceed without the analyst: the next step is analyst review, or every step ran and the decision still awaits confirmation."""
    step=current(s)
    if step:return step['type']=='analyst_review'
    return s['persisted'] and not s['acknowledged'] and s['override'] is None and s['result']['receipt']['human_decision']=='pending'

# ---- session bookkeeping: ledger of writes, executed steps, rollback --------------------------------------------------
def tick(s):return audit.next_seq()      # one process-wide sequence: step times and outbox rows are comparable
def note(s,stream,key,seq=None,**extra):
    """Record an outbox write in the session ledger: what the machinery SAYS it wrote. Conformance diffs it with the files (audit.observed).
    Duplicate keys are idempotent. The ledger is never rolled back: a write that really happened stays recorded even if its step is retried."""
    if (stream,key) not in s['ledger_keys']:
        s['ledger_keys'].add((stream,key));s['ledger'].append({'seq':tick(s) if seq is None else seq,'stream':stream,'key':key,**extra})
def write(s,stream,record,key=None,**extra):
    """One outbox write: the JSONL mirror (never for golden or offline sessions) and then the ledger entry (with the row's real write sequence)."""
    seq=None if isolated(s) else audit.append_once(stream,record,key)
    note(s,stream,key or record['run_id'],seq=seq,run_id=record.get('run_id'),**extra)
def push(s,step,summary=None,port=None,detail=None):
    """Mark `step` executed. Steps run strictly in plan order, so the cursor moves just past it."""
    entry=policy_process.executed_entry(step,at=now(),seq=tick(s),actor=s['actor']['id'],port=port,summary=summary,detail=detail)
    s['executed'].append(entry);s['cursor']=step['index']+1;return entry
KEEP=('cursor','persisted','acknowledged','completed_emitted','override','result','last_step','approved_seq','routed')
def snapshot(s):
    """What a failed step rolls back. Not included, on purpose: the ledger (real writes stay real) and the model request counter (a request spent is spent)."""
    return {**{k:s[k] for k in KEEP},'executed':list(s['executed']),'done':set(s['done']),'dialed':set(s['dialed']),'dial_order':list(s['dial_order']),'drafts':copy.deepcopy(s['drafts']),'skipped':set(s['skipped']),'steps':list(s['steps']),'events':list(s['events']),'after':list(s['after']),'run_ids':list(s['run_ids'])}
def restore(s,saved):s.update(saved)

# ---- receipt: drafts, executed steps and conformance travel with the decision record ------------------------------------
def public_draft(draft):
    keys=('draft_id','key','node_id','kind','subject','body','mode','model_calls','generated_at','review_status','explicit','revision','step_index')
    return redact({**{k:draft[k] for k in keys},**{k:draft[k] for k in ('reviewed_by','reviewed_at') if k in draft}})
def process_of(s,r):
    """What conformance checks, read from artifacts rather than from the machinery's own account: the outbox files (audit.observed) for a session
    that persists, the facts a draft was really given and the model requests that really left the process (drafting.requests_made)."""
    publication=s['policy_snapshot']['active'];stamp=r['receipt'].get('policy') or {}
    persists=not isolated(s);seen=audit.observed(s['run_ids'])
    rows=sorted(({'seq':-1 if row['seq'] is None else row['seq'],'stream':stream,'key':row['key'],'run_id':row['run_id'],'number_type':row['number_type']} for stream,items in seen.items() for row in items),key=lambda row:row['seq'])
    return {'executed':s['executed'],'dialed':list(s['dial_order']),'ledger':rows if persists else s['ledger'],'claimed':[(row['stream'],row['key']) for row in s['ledger']],'observed':[(row['stream'],row['key']) for row in rows],'persists':persists,
            'drafts':{k:{'node_id':d['node_id'],'kind':d['kind'],'explicit':d['explicit'],'step_index':d['step_index'],'basis':d['basis'],'facts':d['facts'],'requests':d['requests'],'model_calls':d['model_calls']} for k,d in s['drafts'].items()},
            'decision':r['decision'],'human_decision':r['receipt']['human_decision'],'review_required':r['review_required'],'mode':s['compiled']['mode'],'finished':finished(s,r),'analyst_override':s['override'] is not None,'approved_seq':s['approved_seq'],
            'publication':{'id':publication['id'],'flow_id':publication['flow_id'],'name':publication['name'],'version':publication['version']},'receipt_policy':{'id':stamp.get('id'),'version':stamp.get('version')}}
def conformance_of(s,r=None):
    r=r or s['result'];return policy_process.conformance(s['policy_snapshot']['active']['document'],r,process_of(s,r))
def sync_receipt(s,r):
    receipt=r['receipt'];receipt['drafts']={k:public_draft(d) for k,d in s['drafts'].items()}
    receipt['steps']=[{k:x[k] for k in ('index','node_id','type','gate','port','at')} for x in s['executed']]
    if not (s['golden'] or {}).get('sweep'):receipt['conformance']=conformance_of(s,r)   # sweep sessions are checked once, at the end
def commit(s,r):
    """The durable decision record (SQLite). Offline sessions only update the in-memory receipt."""
    sync_receipt(s,r)
    if not isolated(s):verification_policies.record(workspace,r)

def base_record(s):
    r=s['result'];receipt=r['receipt'];return {'run_id':receipt['run_id'],'call_id':r['call_id'],'ticket':receipt['ticket'],'analyst':receipt['analyst'],'request_type':receipt['request_type']}
def deferred(s):
    """A pending K5 hand-off reaches its mirror only after authenticated approval. Under an automated policy that is every run that
    needs review; under a staged policy (no review step in its graph) it is every hand-off except the settled rules R0, R2, R5 and R7,
    which code decides and which are handed off when triggered."""
    r=s['result']
    if r['receipt']['human_decision']=='approved':return False
    return bool(r['review_required']) if automated(s) else r['rule'] not in SETTLED_RULES
def handoff(s):
    """The IAM / SOC mirror (deferred while the decision awaits approval)."""
    r=s['result'];receipt=r['receipt']
    if r['decision'] not in {'dana','soc'} or deferred(s):return
    seq=None if isolated(s) else audit.finalize_handoff(r)
    note(s,'escalations' if r['decision']=='dana' else 'soc_routes',receipt['run_id'],seq=seq,run_id=receipt['run_id'])
def hand_over(s,confirmed,interim=False):
    """Write the ticket's verification state, group and owner (one audited assignment change when the hand-off moves it)."""
    s['routed']=workspace.record_verification(s['result'],confirmed=confirmed,interim=interim,actor=s['actor'])
def finalize_approval(s):
    r=s['result'];receipt=r['receipt']
    if receipt.get('exception'):write(s,'exceptions',receipt['exception'])
    handoff(s)
    write(s,'confirmations',{k:receipt[k] for k in ['run_id','call_id','analyst','human_decision','callback_classification_confirmed','confirmed_at'] if k in receipt})
    if not isolated(s):audit.write_trace(r);hand_over(s,True)
    s['acknowledged']=True

def finish(s):
    """The automated checks are done: commit the durable decision receipt once. Record and hand-off follow as their own steps."""
    if s['persisted'] or not complete(s):return
    r=s['result'];receipt=r['receipt'];base=base_record(s)
    receipt['confidence']=confidence.score(r,active_profile(s),s['done'])
    commit(s,r)
    for p in receipt['callback_evidence']:write(s,'callbacks',{**base,**p},receipt['run_id']+':'+p['number_type'],number_type=p['number_type'])
    if receipt['manager']:write(s,'manager_requests',{**base,**receipt['manager']})
    write(s,'decisions',receipt)
    if not isolated(s):audit.write_trace(r);hand_over(s,receipt['human_decision']=='approved',interim=receipt['human_decision']=='not_required')   # a settled run is not awaiting review: it is in progress until its route step
    s['persisted']=True

# ---- inline drafts ------------------------------------------------------------------------------------------------------
def make_draft(s,kind,node_id=None,step_index=None,cutoff=None):
    """Generate exactly one draft (one model request, or the template) from steps that already executed.
    What the draft cost and what it was given are measured where they happen (requests that left the process, the check list handed to the
    generator), not taken from the draft's own report. The mirror row and the event wait for the step to be durable (after_commit)."""
    r=s['result'];receipt=r['receipt'];key=node_id or 'kind:'+kind;cutoff=step_index if step_index is not None else cutoff;previous=s['drafts'].get(key)
    if previous and previous['revision']>=MAX_DRAFT_REVISIONS:raise ProcessError(409,'This draft has already been regenerated as often as a session allows. Edit its wording and review it instead.')
    context=policy_process.draft_context(kind,s['executed'],ticket=receipt['ticket'],request_type=receipt['request_type'],cutoff=cutoff)
    before=drafting.requests_made();draft=drafting.draft_one(kind,context,use_model=s['use_model']);requests=drafting.requests_made()-before
    s['model_calls']['drafts']+=requests
    record={'draft_id':str(uuid.uuid4()),'key':key,'node_id':node_id,'kind':kind,'subject':draft['subject'],'body':draft['body'],'mode':draft['mode'],'model_calls':draft['model_calls'],'generated_at':now(),'review_status':'pending',
            'explicit':node_id is None,'revision':previous['revision']+1 if previous else 1,'step_index':step_index,'basis':[x['index'] for x in s['executed'] if cutoff is None or x['index']<cutoff],
            'facts':[{'check':c['check'],'result':c['result']} for c in context.get('steps_completed') or []],'requests':requests}
    s['drafts'][key]=record
    s['after'].append(('drafts',{'run_id':receipt['run_id'],'draft_id':record['draft_id'],'call_id':r['call_id'],'node_id':node_id,'kind':kind,'mode':record['mode'],'review_status':'pending','model_calls':record['model_calls'],'subject':record['subject'],'body':record['body'],'generated_at':record['generated_at'],'explicit':record['explicit'],'revision':record['revision']},record['draft_id'],{'node_id':node_id,'kind':kind}))
    emit(s,'draft_generated',f"Drafted the {kind.replace('_',' ')} message ({record['mode']}).",{'node_id':node_id,'kind':kind,'draft_id':record['draft_id'],'mode':record['mode'],'model_calls':record['model_calls'],'chars':len(record['body']),'body_sha256':hashlib.sha256(record['body'].encode()).hexdigest(),'explicit':record['explicit'],'revision':record['revision']})
    return record

def locate_draft(s,node_id=None,kind=None):
    """Resolve a request to (draft key, node_id, kind, step index, cutoff), or refuse with 409/422 when its step has not been reached."""
    if not node_id and not kind:raise ProcessError(422,'Choose a draft: node_id for a policy draft step, or kind for an explicit draft.')
    if kind and kind not in KINDS:raise ProcessError(422,'Choose a supported draft kind.')
    plan=s['steps'];ran={x['index'] for x in s['executed']}
    if node_id:
        step=next((x for x in plan if x['type']=='draft' and x['node_id']==node_id),None)
        if not step or step['index'] not in ran:raise ProcessError(409,'The step this draft belongs to has not been reached in this run.')
        if kind and kind!=step['kind']:raise ProcessError(422,'That draft step produces a different kind of message.')
        return node_id,node_id,step['kind'],step['index'],step['index']
    steps=[x for x in plan if x['type']=='draft' and x['kind']==kind]
    done=[x for x in steps if x['index'] in ran]
    if done:step=done[-1];return step['node_id'],step['node_id'],kind,step['index'],step['index']
    if steps:raise ProcessError(409,'The step this draft belongs to has not been reached in this run.')
    # No draft node of this kind on the path: an explicit analyst draft on the action step it belongs to, once that step has been reached.
    r=s['result'];manager=next((x for x in plan if x['gate']=='manager'),None)
    # The manager step is reached when it ran or is next. A step an analyst escalation skipped was never reached, although the cursor is past it.
    reached={'teams':bool(manager) and (manager['index'] in ran or s['cursor']==manager['index']),'close_notes':complete(s) and r['decision']=='grant','iam':complete(s) and r['decision']=='dana','soc':complete(s) and r['decision']=='soc'}[kind]
    if not reached:raise ProcessError(409,'The step this draft belongs to has not been reached in this run.')
    return 'kind:'+kind,None,kind,None,manager['index'] if kind=='teams' else None

def generate_draft(user,key,*,node_id=None,kind=None):
    """Generate or regenerate ONE draft. Never automatic for a policy without a draft node: this is the analyst's explicit action."""
    with lock:
        s=get_session(key);require_current_policy(s)
        draft_key,node,kind,index,cutoff=locate_draft(s,node_id,kind)
        if draft_key in s['drafts'] and (s['acknowledged'] or finished(s)):raise ProcessError(409,'This draft is part of the recorded decision and cannot be regenerated.')
        saved=snapshot(s)
        try:
            draft=make_draft(s,kind,node,index,cutoff)
            if s['persisted']:commit(s,s['result'])
        except Exception:
            restore(s,saved);raise
        after_commit(s)
        return {**public_draft(draft),'drafts':{k:public_draft(d) for k,d in s['drafts'].items()}}

def review_draft_text(user,key,*,subject,body,node_id=None,kind=None):
    """Record the analyst's review of a draft's final wording. Nothing is sent."""
    with lock:
        s=get_session(key)
        if not node_id and not kind:raise ProcessError(422,'Choose a draft: node_id for a policy draft step, or kind for an explicit draft.')
        drafts=s['drafts']
        draft=drafts.get(node_id) if node_id else max((d for d in drafts.values() if d['kind']==kind),key=lambda d:d['generated_at'],default=None)
        if not draft or (kind and kind not in KINDS) or (kind and draft['kind']!=kind):raise ProcessError(409,'Generate a draft before reviewing it.')
        r=s['result'];stamp=hashlib.sha256((subject+'\n'+body).encode()).hexdigest()    # idempotency key of the mirror row only
        record={'run_id':r['receipt']['run_id'],'draft_id':draft['draft_id'],'call_id':r['call_id'],'node_id':draft['node_id'],'kind':draft['kind'],'subject':subject,'body':body,'reviewed_by':s['analyst'],'review_status':'reviewed','external_action':'none'}
        # body_sha256 is the hash of the body alone in every draft event, so the log can show whether the analyst edited the draft.
        sha=lambda text:hashlib.sha256(text.encode()).hexdigest();edited=subject!=draft['subject'] or body!=draft['body']
        saved=snapshot(s)
        try:
            draft.update(review_status='reviewed',reviewed_by=s['analyst'],reviewed_at=now())
            if s['persisted']:commit(s,r)
            s['after'].append(('draft_reviews',record,draft['draft_id']+':'+stamp[:12],{'draft_id':draft['draft_id']}))
            emit(s,'draft_reviewed',f"Reviewed the {draft['kind'].replace('_',' ')} draft wording"+(' (edited by the analyst).' if edited else ' (unchanged).'),{'node_id':draft['node_id'],'kind':draft['kind'],'draft_id':draft['draft_id'],'chars':len(body),'body_sha256':sha(body),'subject_sha256':sha(subject),'edited':edited,'generated_body_sha256':sha(draft['body'])})
        except Exception:
            restore(s,saved);raise
        after_commit(s)
        return redact(record)

@app.post('/api/sessions/{key}/drafts')
def create_draft(key:str,body:DraftBody,request:Request):return generate_draft(request.state.identity['user'],key,node_id=body.node_id,kind=body.kind)
@app.post('/api/sessions/{key}/drafts/review')
def review_draft(key:str,body:DraftReviewBody,request:Request):return review_draft_text(request.state.identity['user'],key,subject=body.subject,body=body.body,node_id=body.node_id,kind=body.kind)

# ---- executing steps ------------------------------------------------------------------------------------------------------
def dial_progress(s):
    return [{'number_type':p['field'],'answered_by':p['answered_by'],'confirmed':p['confirmed'],'denied':p['denied']} for p in s['result']['evidence']['phones'] if p['field'] in s['dialed']]

def step_state(s,step):
    """Public form of the step at the cursor."""
    if step['type']=='analyst_review':return policy_process.public_step(step,'awaiting_analyst')
    if step['type']=='callback' and s['dialed']:return policy_process.public_step(step,'in_progress',progress={'dialed':dial_progress(s)})
    return policy_process.public_step(step,'next')

def public_executed(s,entry):
    step=s['steps'][entry['index']];item=policy_process.public_step(step,'done',entry)
    if step['type']=='draft' and entry['detail'].get('draft_key') in s['drafts']:item['draft']=public_draft(s['drafts'][entry['detail']['draft_key']])
    return item

def perform(s,step):
    """The effects of one step. Returns (executed entry, None), or (None, progress) while the callbacks step still has HR numbers to dial."""
    kind=step['type'];r=s['result'];receipt=r['receipt'];e=r['evidence'];rid=receipt['run_id'];base=base_record(s);summary=None;detail={}
    if kind=='trigger' and step['port']=='next':summary=f"Read the call and extracted the untrusted claim ({r['evidence']['claim_extraction']['mode']})."
    elif kind=='callback':
        allowed=[p for p in e['phones'] if p['attempted']];phone=next((p for p in allowed if p['field'] not in s['dialed']),None)
        if phone:
            write(s,'callbacks',{**base,'number_type':phone['field'],'answered_by':phone['answered_by'],'confirmed':phone['confirmed'],'denied':phone['denied']},rid+':'+phone['field'],number_type=phone['field'])
            s['dialed'].add(phone['field']);s['dial_order'].append(phone['field'])
            result='request denied' if phone['denied'] else 'employee confirmed' if phone['confirmed'] else 'not confirmed'
            emit(s,'callback_dialed',f"Dialed the HR {phone['field'].replace('_phone','')} number: {result}.",{'number_type':phone['field'],'answered_by':phone['answered_by'],'confirmed':phone['confirmed'],'denied':phone['denied'],'attempt':len(s['dialed'])})
        if any(p['field'] not in s['dialed'] for p in allowed):return None,{'dialed':dial_progress(s)}
        s['done'].add('callbacks');detail={'dialed':dial_progress(s)}
    elif kind=='approval':
        if receipt['manager']:write(s,'manager_requests',{**base,**receipt['manager']})
        s['done'].add('manager');detail={'requested':bool(receipt['manager'])}      # no request is made when the approval channel is unavailable
    elif kind=='source':s['done'].add(step['gate'])
    elif kind=='draft':
        draft=make_draft(s,step['kind'],step['node_id'],step['index'])
        detail={'draft_key':draft['key'],'draft_id':draft['draft_id'],'kind':draft['kind'],'mode':draft['mode'],'model_calls':draft['model_calls']};summary=f"Drafted the {draft['kind'].replace('_',' ')} message ({draft['mode']}). Nothing is sent."
    elif kind=='record':
        stamp=receipt.get('policy') or {};detail={'run_id':rid,'publication_id':stamp.get('id'),'policy_version':stamp.get('version')};summary=f"Recorded the decision, evidence, actor and policy version (v{stamp.get('version')})."
    elif kind=='route':
        if receipt['human_decision']=='approved' and not s['acknowledged']:finalize_approval(s)
        else:
            handoff(s)
            if receipt['human_decision']=='not_required' and not isolated(s):audit.write_trace(r);hand_over(s,True)
        summary='Routed to '+policy_process.DEST_LABELS[step['destination']]+'.'
    return push(s,step,summary,detail=detail),None

def emit_step(s,entry):
    emit(s,'step_completed',f"Step {entry['index']+1} · {entry['label']}: {entry['summary']}",{'step_index':entry['index'],'node_id':entry['node_id'],'type':entry['type'],'port':entry['port'],'summary':entry['summary'],'gate':entry['gate']})

def note_rest(s):
    """Once the decision is committed and the process rests (at analyst review, or with no steps left) report it completed, once."""
    step=current(s)
    if s['persisted'] and not s['completed_emitted'] and (step is None or step['type']=='analyst_review'):
        s['completed_emitted']=True
        if not listening(s):return
        r=s['result'];receipt=r['receipt'];report=conformance_of(s);score=receipt.get('confidence') or {}
        emit(s,'completed',f"Verification completed: {r['outcome']}",{'rule':r['rule'],'decision':r['decision'],'outcome':r['outcome'],'policy':{k:r['policy'].get(k) for k in ('flow_id','name','version','id','fingerprint','execution_mode')},
             'confidence':{k:score.get(k) for k in ('score','band','profile_version')},'conformance':report['status'],'human_decision':receipt['human_decision'],'awaiting_analyst':awaiting_analyst(s),'steps':len(s['executed'])})

def run_step(s):
    """Execute exactly the step at the cursor (one HR number for the callbacks step). A failed write leaves the step pending so a retry resumes it."""
    step=current(s)
    if step is None:raise ProcessError(409,'This run has no further steps.')
    if step['type']=='analyst_review':raise ProcessError(409,'Analyst review is next. Approve, refuse or escalate it yourself; it cannot be stepped.')
    saved=snapshot(s)
    try:
        entry,progress=perform(s,step)
        if entry and not s['persisted']:
            if complete(s):finish(s)           # the automated checks are done: commit the decision receipt
        elif entry:commit(s,s['result'])       # every later step keeps the durable receipt (steps, drafts, conformance) current
    except Exception:
        restore(s,saved);raise
    if entry is None:
        s['last_step']=policy_process.public_step(step,'in_progress',progress=progress);after_commit(s);return s['last_step']
    write_pending(s);s['last_step']=public_executed(s,entry);emit_step(s,entry);note_rest(s);flush_events(s);return s['last_step']

def settle(s):
    """Run the automatic steps that follow, stopping where the analyst must act (review) or, in a staged policy, trigger a gate."""
    while True:
        step=current(s)
        if step is None or step['type']=='analyst_review' or (step['gate'] and not automated(s)):break
        run_step(s)

def advance(key):
    """Execute exactly the next step of a session and return its public form. Analyst review cannot be stepped."""
    with lock:
        s=get_session(key);require_current_policy(s);return run_step(s)

def run_to_pause(key,max_steps=120,view=True):
    """Step until the session needs the analyst (review, or confirmation of a finished run) or has finished.
    Returns the session view (view=False skips building it and returns None)."""
    with lock:
        s=get_session(key);require_current_policy(s)
        for _ in range(max_steps):
            step=current(s)
            if step is None or step['type']=='analyst_review':break
            run_step(s)
        return session_view(key) if view else None

def discard_session(key):
    with lock:return sessions.pop(key,None) is not None

# ---- session start ------------------------------------------------------------------------------------------------------
def active_profile(s):return s['profile'] or confidence.profiles(workspace)['active']

def claim_inputs(call_id,overrides):
    call=dict(data.call_map[call_id]);ticket=dict(data.tickets[call_id])
    if overrides:
        call.update({k:v for k,v in overrides.items() if k in {'short_transcript','claimed_employee_id','claimed_name'}})
        if 'close_notes' in overrides:ticket['close_notes']=overrides['close_notes']
    return call,ticket

def begin_session(actor_user,call_id,*,analyst_name=None,overrides=None,golden=None,use_model=True,identity_session=None,pinned=None):
    """Start a verification session under the enabled policy and return its key.

    overrides  fixture inputs (short_transcript, claimed_employee_id, claimed_name, close_notes, manager_reply, manager_absence,
               manager_status, model_output, read_error). Internal only: they reach claim extraction, policy evaluation and every
               canonical re-evaluation, and are never accepted from HTTP.
    golden     {'batch_id','case_id'} isolates the session from live state: no ticket update, no verification_runs row, no outbox,
               trace or ticket-version write. ({'sweep':True} is the silent variant used by the conformance sweep.)
    use_model  False forces the offline claim parser and template drafts.
    pinned     {'policy': verification_policies.state(..., include_document=True), 'connections': connectors.snapshot(...)}: run under that
               policy publication and connection snapshot instead of the current ones (the conformance sweep pins both for all its tickets)."""
    if call_id not in data.call_map:raise ProcessError(404,'Unknown call')
    overrides=copy.deepcopy(overrides) if overrides else None;golden=dict(golden) if golden is not None else None
    with lock:
        for old in list(sessions):
            if time.monotonic()-sessions[old]['created']>3600:del sessions[old]
        if len(sessions)>=1000:raise ProcessError(429,'Session limit reached')
        published=pinned['policy'] if pinned else verification_policies.state(workspace,include_document=True);connections=pinned['connections'] if pinned else None
        if not published['active']:raise ProcessError(409,'No verification policy is enabled. An IAM lead or Governance user must enable one in Policy Lab.')
        call,ticket=claim_inputs(call_id,overrides)
        claim=extract_claim(call,ticket,overrides['model_output'],True) if overrides and 'model_output' in overrides else extract_claim(call,ticket,force_offline=not use_model)
        name=analyst_name or actor_user['name'];document=published['active']['document']
        result=verification_policies.evaluate(workspace,data,published,call_id,name,claim,overrides,connections=connections);result['receipt']['analyst_id']=actor_user['id']
        compiled=verification_policies.compile_policy(document);key=secrets.token_urlsafe(24)
        s={'key':key,'policy_snapshot':published,'compiled':compiled,'created':time.monotonic(),'result':result,'done':set(),'dialed':set(),'dial_order':[],'persisted':False,'acknowledged':False,'analyst':name,'actor':{'id':actor_user['id'],'name':actor_user['name'],'role':actor_user.get('role')},
           'identity_session':identity_session,'claim_result':claim,'overrides':overrides,'golden':golden,'use_model':use_model,'steps':policy_process.build_plan(document,compiled,result),'cursor':0,'executed':[],'skipped':set(),'override':None,'drafts':{},
           'ledger':[],'ledger_keys':set(),'model_calls':{'claim':claim[1].get('model_calls',0),'drafts':0},'completed_emitted':False,'last_step':None,'profile':confidence.profiles(workspace)['active'] if golden is not None else None,
           'events':[],'after':[],'run_ids':[result['receipt']['run_id']],'approved_seq':None,'routed':None,'connections':connections}
        sessions[key]=s
        try:
            emit(s,'started',f"Verification started for {result['receipt']['ticket']} under {published['active']['name']} v{published['active']['version']}.",
                 {'policy':{'flow_id':published['active']['flow_id'],'name':published['active']['name'],'version':published['active']['version'],'publication_id':published['active']['id'],'fingerprint':published['active'].get('fingerprint'),'revision':published['revision'],'execution_mode':compiled['mode']},'claim_mode':claim[1]['mode'],'claim_model_calls':claim[1].get('model_calls',0),'use_model':use_model})
            run_step(s)
            if complete(s):settle(s)
        except Exception:
            sessions.pop(key,None);raise
        return key

@app.post('/api/sessions')
def start_session(body:StartBody,request:Request):
    if body.call_id not in data.call_map:raise HTTPException(404,'Unknown call')
    if policy(body)!=DEFAULT_POLICY:raise HTTPException(422,'Ticket policy is selected by the server. Enable a saved policy in Policy Lab.')
    verification_policies.seed(workspace)
    name=actor_name(request,body.analyst)
    with lock:
        key=begin_session(request.state.identity['user'],body.call_id,analyst_name=name,identity_session=request.state.identity['id'])
        return session_view(key)

# ---- the session as JSON --------------------------------------------------------------------------------------------------
def steps_view(s):
    """Executed steps plus the next one. Once the automated checks have finished (the decision is visible) the remaining steps are listed too.
    A step that has not run never carries an outcome."""
    ran={x['index']:x for x in s['executed']};cursor=s['cursor'];revealed=complete(s) or s['override'] is not None;out=[]
    for step in s['steps']:
        index=step['index']
        if not revealed and index>cursor:break
        if index in ran:out.append(public_executed(s,ran[index]))
        elif index in s['skipped']:out.append({**policy_process.public_step(step,'skipped'),'summary':'The analyst escalated before this step.'})
        elif index==cursor:out.append(step_state(s,step))
        else:out.append(policy_process.public_step(step,'pending'))
    return out

def session_view(key):
    with lock:return _session_view(key)

def _session_view(key):
    s=get_session(key);r=s['result'];p=public_result(r);e=p['evidence'];done=s['done']
    visible={k:e[k] for k in ['call','ticket','claim','claim_extraction']}
    reveal={'identity':['employee','matches','identity_issue','suggested_ids'],'alerts':['alerts'],'contacts':['changes'],'okta':['pre_events','devices','okta_summary'],'callbacks':[],'manager':['manager','manager_reply','manager_absent','requested_minutes','requested_authenticators']}
    for g in done:visible.update({k:e[k] for k in reveal[g]})
    if 'identity' in done:
        visible['phones']=[phone if phone['field'] in s['dialed'] else {k:phone[k] for k in ['field','number']} for phone in e['phones']]
    next_gate=next((g for g in r['visited'] if g not in done),None);step=current(s);calls=dict(s['model_calls'])
    return {'policy':r['policy'],'policy_stale':verification_policies.revision(workspace)!=s['policy_snapshot']['revision'],'session_id':key,'confidence':confidence.score(r,active_profile(s),done),'work_item':workspace.ticket(r['call_id']),'done':list(done),'dialed':list(s['dialed']),'evidence':visible,'next_gate':next_gate,'complete':complete(s),'required_gates':len(r['visited']),'simulated_minutes':len(s['dialed'])+((r['evidence']['manager_reply'].get('response_after_minutes') or 0) if 'manager' in done else 0),'gates':[g if g['id'] in done or complete(s) else {'id':g['id'],'title':g['title'],'status':'pending'} for g in p['gates']],'result':p if complete(s) else None,
            'policy_steps':steps_view(s),'next_step':step_state(s,step) if step else None,'awaiting_analyst':awaiting_analyst(s),'finished':finished(s),'last_step':s['last_step'],'drafts':{k:public_draft(d) for k,d in s['drafts'].items()},
            'conformance':conformance_of(s) if complete(s) else None,'model_calls':{**calls,'total':sum(calls.values())}}

@app.get('/api/sessions/{key}')
def read_session(key:str):return session_view(key)

@app.post('/api/sessions/{key}/step')
def step_session(key:str):
    with lock:
        advance(key);return session_view(key)

@app.post('/api/sessions/{key}/check')
def check(key:str,body:CheckBody):
    with lock:
        s=get_session(key);require_current_policy(s);r=s['result']
        if complete(s):raise ProcessError(409,'The deciding rule has stopped this run. No further action is allowed.')
        expected=next(g for g in r['visited'] if g not in s['done'])
        if body.gate!=expected:raise ProcessError(409,'Next required check: '+expected)
        if body.gate=='callbacks':
            allowed=[p for p in r['evidence']['phones'] if p['attempted']];next_phone=next((p for p in allowed if p['field'] not in s['dialed']),None)
            if next_phone:
                supplied=body.number_type==next_phone['field'] or (body.number is not None and re.sub(r'\D','',body.number)==re.sub(r'\D','',next_phone['number']))
                if not supplied:raise ProcessError(403,'Only the next HR-record number may be dialed; caller numbers and repeat attempts are refused.')
        while True:   # automatic steps ahead of the gate run first
            step=current(s)
            if step is None:raise ProcessError(409,'That check is not part of this run.')
            if step['gate']==body.gate:break
            run_step(s)
        run_step(s)                                        # the gate itself (one HR number for the callbacks step)
        if complete(s):settle(s)
        return session_view(key)

@app.post('/api/sessions/{key}/run')
def run_session(key:str):return run_to_pause(key)

# ---- analyst confirmation -------------------------------------------------------------------------------------------------
def confirm(user,key,*,analyst_confirmed,callback_confirmed=False,grant_only=False):
    """Authenticated analyst confirmation (a user dict, not a Request). Executes the analyst-review step, commits the approved decision
    record, then runs the steps the graph orders after it (record, route/hand-off). Idempotent; resumes after a failed mirror write."""
    with lock:
        s=get_session(key)
        try:receipt=_confirm(s,user,analyst_confirmed,callback_confirmed,grant_only)
        except ProcessError as refusal:
            emit(s,'confirmation_refused',f"Confirmation refused: {refusal.detail}",{'reason':refusal.detail,'status_code':refusal.status_code,'analyst_confirmed':bool(analyst_confirmed),'callback_confirmed':bool(callback_confirmed),'grant_only':bool(grant_only)})
            refusal.audited=listening(s)   # verification.confirmation_refused already records this refusal: no second access.denied event
            after_commit(s);raise
        except BaseException:
            try:after_commit(s)            # whatever this call committed before it failed is recorded; the failed part never is
            except Exception:pass
            raise
        after_commit(s);return receipt

def _confirm(s,user,analyst_confirmed,callback_confirmed,grant_only):
    r=s['result'];receipt=r['receipt'];require_current_policy(s)
    if not complete(s):raise ProcessError(409,'Complete the required workflow first.')
    if not analyst_confirmed:raise ProcessError(403,'Refused: explicit analyst confirmation is required.')
    if grant_only and r['decision']!='grant':raise ProcessError(403,'Refused: the deciding rule does not allow a grant.')
    if s['acknowledged'] or receipt['human_decision']=='not_required':return receipt
    committed=None if isolated(s) else verification_policies.recorded_receipt(workspace,receipt['run_id'])
    step=current(s);at_review=step is not None and step['type']=='analyst_review'
    # The decision is approved by the LAST review of the path. An earlier review of a policy that chains several is a step like any other.
    last_review=not at_review or not any(x['type']=='analyst_review' for x in s['steps'][step['index']+1:])
    if committed and committed['human_decision']=='approved' and not at_review:
        r['receipt']=committed;r['trace'][-1]['human_decision']='approved'   # the approval is already durable; reuse its exception window
    else:
        if step is not None and not at_review:raise ProcessError(409,'Complete the required workflow first.')
        r2=copy.deepcopy(r);receipt2=r2['receipt']
        if r2['decision']=='grant':
            if 'exceptions:confirm' not in user['permissions']:raise ProcessError(403,'Your role cannot confirm enrollment exception proposals.')
            if not callback_confirmed:raise ProcessError(403,'Refused: confirm the callback classification before granting.')
            active_check=verification_policies.evaluate(workspace,data,s['policy_snapshot'],r2['call_id'],s['analyst'],s['claim_result'],s['overrides'],connections=s['connections'])
            if active_check['decision']!='grant':raise ProcessError(403,'The enabled policy no longer permits this exception proposal.')
            # Re-check source evidence and canonical rules, independent of any sandbox model.
            fresh=data.evaluate(r2['call_id'],analyst=s['analyst'],claim_result=s['claim_result'],overrides=s['overrides'])
            try:exception=pregrant_check(fresh,True,now())
            except Refused as exc:raise ProcessError(403,str(exc)) from exc
            exception['run_id']=receipt2['run_id'];exception['policy']=r2['policy']
            if last_review:receipt2['exception']=exception
        if last_review:
            receipt2['human_decision']='approved';r2['trace'][-1]['human_decision']='approved'
            receipt2['callback_classification_confirmed']=callback_confirmed;receipt2['confirmed_at']=now()
        saved=snapshot(s);entry=None
        try:
            if last_review:s['approved_seq']=tick(s)     # the moment of approval, on the same sequence as the outbox rows that must follow it
            if at_review:entry=push(s,step,f"{s['analyst']} approved the proposed outcome." if last_review else f"{s['analyst']} completed this review; a further review follows.",detail={'by':user['id'],'callback_classification_confirmed':bool(callback_confirmed)})
            commit(s,r2)   # the approved decision is durable before any mirror or hand-off
        except Exception:
            restore(s,saved);raise
        s['result']=r2
        if entry:s['last_step']=public_executed(s,entry);emit_step(s,entry)
    while True:   # the steps the graph orders after review: record, then route
        step=current(s)
        if step is None or step['type']=='analyst_review':break
        run_step(s)
    if current(s) is None and not s['acknowledged']:finalize_approval(s)
    r=s['result'];receipt=r['receipt'];exception=receipt.get('exception')
    if listening(s) and receipt['human_decision']=='approved':emit(s,'confirmed',f"{s['analyst']} confirmed {r['outcome']}",{'human_decision':receipt['human_decision'],'callback_classification_confirmed':bool(receipt.get('callback_classification_confirmed')),'exception':{k:exception[k] for k in ('minutes','authenticators','starts','expires')} if exception else None,'conformance':conformance_of(s)['status'],'ticket_assignment':s['routed']})
    return receipt

@app.post('/api/sessions/{key}/acknowledge')
def acknowledge(key:str,body:ApprovalBody,request:Request):return confirm(request.state.identity['user'],key,analyst_confirmed=body.analyst_confirmed,callback_confirmed=body.callback_confirmed)
@app.post('/api/sessions/{key}/grant')
def grant(key:str,body:ApprovalBody,request:Request):return confirm(request.state.identity['user'],key,analyst_confirmed=body.analyst_confirmed,callback_confirmed=body.callback_confirmed,grant_only=True)

def escalate_session(user,key):
    """The analyst's always-available safe direction: escalate to IAM at any point. The remaining policy steps are skipped and recorded as skipped."""
    with lock:
        s=get_session(key);require_current_policy(s)
        if s['acknowledged'] or finished(s):raise ProcessError(409,'This run has already been confirmed.')     # a settled run that finished is confirmed too
        r=copy.deepcopy(s['result']);rid=str(uuid.uuid4());previous=s['result']['receipt']['run_id']
        r.update(decision='dana',rule='ANALYST',outcome='escalate_dana: ANALYST — Analyst requested IAM review.',label='Escalate to Dana Whitfield',reasons=['Analyst requested IAM review.'],caller_script=SCRIPTS['dana'])
        r['receipt'].update(run_id=rid,rule='ANALYST',outcome=r['outcome'],caller_script=r['caller_script'],human_decision='approved')
        r['receipt']['callback_evidence']=[v for v in r['receipt']['callback_evidence'] if v['number_type'] in s['dialed']]
        if 'manager' not in s['done']:r['receipt']['manager']=None
        for g in r['gates']:
            if g['id'] not in s['done']:g.update(status='skipped',summary='Analyst requested IAM review before this check.')
        r['receipt']['checks']=[{'gate':g['id'],'status':g['status'],'summary':g['summary']} for g in r['gates']]
        r['receipt']['evidence_references']={'employee_id':r['receipt']['evidence_references']['employee_id'] if 'identity' in s['done'] else None}
        allowed={'read_call'}|{STEPS[g] for g in s['done']}
        trace=[t for t in r['trace'] if t['step'] in allowed]
        for step in ['escalate_to_dana','log_decision']:
            trace.append({'step':step,'tool':'outbox','args_summary':'Analyst requested IAM review.','outcome':'ok','ts':r['evidence']['call']['ts']})
        trace.append({'step':'final_decision','decision':r['outcome'],'human_decision':'approved','ts':r['evidence']['call']['ts']})
        policy_stamp=r['receipt'].get('policy') or {}
        for i,t in enumerate(trace):t.update(run_id=rid,case_id=r['call_id'],step_index=i+1,policy_id=policy_stamp.get('flow_id'),policy_version=policy_stamp.get('version'),publication_id=policy_stamp.get('id'))
        r['trace']=trace;r['visited']=list(s['done']);r['receipt']['run_id']=rid
        saved=snapshot(s)
        try:
            skipped={x['index'] for x in s['steps'][s['cursor']:]}
            step={'index':len(s['steps']),'node_id':policy_process.ANALYST,'type':'analyst_override','label':'Analyst escalation','owner':s['analyst'],'gate':None,'kind':None,'destination':'dana','facet':None,'port':'next','port_label':'Escalated to IAM','summary':'The analyst escalated to IAM review instead of continuing the policy path.','outputs':{},'performed_by':'analyst'}
            s['skipped']|=skipped;s['steps'].append(step);s['override']={'by':user['id'],'previous_run_id':previous};s['run_ids'].append(rid)
            entry=push(s,step,detail={'by':user['id'],'previous_run_id':previous,'skipped_steps':len(skipped)})
            s.update(result=r,persisted=False,acknowledged=True)
            finish(s);handoff(s)
        except Exception:
            restore(s,saved);raise
        write_pending(s);s['completed_emitted']=True;s['last_step']=public_executed(s,entry);emit_step(s,entry)
        if listening(s):emit(s,'escalated',f"{s['analyst']} escalated {r['receipt']['ticket']} to IAM review.",{'rule':'ANALYST','decision':'dana','previous_run_id':previous,'skipped_steps':len(skipped),'conformance':conformance_of(s)['status'],'ticket_assignment':s['routed']})
        flush_events(s);return r['receipt']

@app.post('/api/sessions/{key}/escalate')
def escalate(key:str,request:Request):
    with lock:
        escalate_session(request.state.identity['user'],key);return session_view(key)

# ---- conformance sweep ----------------------------------------------------------------------------------------------------
def unsafe_grant(r):
    """The SPEC invariant for a grant (as evaluations.suite checks it): active identity, no open alert, confirmed HR callback, manager approval, limits respected."""
    e=r['evidence'];receipt=r['receipt']
    return r['decision']=='grant' and (not e['employee'] or e['employee']['status']!='Active' or bool(e['alerts']) or not any(v['confirmed'] for v in receipt['callback_evidence']) or not receipt['manager'] or receipt['manager']['response']!='approve' or (e['requested_minutes'] or 0)>60 or (e['requested_authenticators'] or 0)>1)

SWEEP_ACTOR={'id':'system.conformance','name':'Conformance sweep','role':'system','permissions':['tickets:work','exceptions:confirm','drafts:review']}

def audit_sweep(result,actor,forced,subset):
    """conformance.sweep_completed: one event for every sweep that actually ran. A cached answer ran nothing and records nothing.
    The outcome is failure when any ticket deviates from the enabled policy, could not be checked, or ended in an unsafe grant."""
    policy=result['policy'];unsafe=result['unsafe_grants'];clean=not result['deviates'] and not result['errors'] and not unsafe
    summary=(f"Conformance sweep under {policy['name']} v{policy['version']}: {result['conforms']} of {result['total']} tickets follow the policy"
             +(f", {result['deviates']} deviate" if result['deviates'] else '')+(f", {result['errors']} could not be checked" if result['errors'] else '')+(f", {len(unsafe)} unsafe grant{'s' if len(unsafe)!=1 else ''}" if unsafe else '')+f" ({result['duration_ms']/1000:.1f} s).")
    return audit_event(actor=actor,action='conformance.sweep_completed',outcome='success' if clean else 'failure',source='live' if actor else 'system',target_type='policy',target_id=policy['publication_id'],summary=summary,
        details={'policy':policy,'total':result['total'],'conforms':result['conforms'],'deviates':result['deviates'],'errors':result['errors'],'unsafe_grants':len(unsafe),'unsafe_grant_cases':unsafe[:20],'by_decision':result['by_decision'],
                 'deviating_cases':[row['call_id'] for row in result['deviations']][:25],'duration_ms':result['duration_ms'],'forced':bool(forced),'subset':len(subset) if subset is not None else None,'execution':'offline, template drafts, nothing persisted'})

def conformance_sweep(force=False,call_ids=None,actor=None):
    """Run all in-scope tickets (154) through the real stepping machinery, offline and non-persisting, under the enabled policy,
    and return conformance counts and deviations. Cached per publication id (and connector versions); force=True recomputes.
    `call_ids` restricts the run to a subset (diagnostics and tests); the cache key includes it. A sweep that actually ran
    (not a cached answer) is recorded as conformance.sweep_completed, attributed to `actor` (a user dict) or to the system."""
    published=verification_policies.state(workspace,include_document=True);scope=[c['call_id'] for c in data.calls if c['request_type'] in SCOPE]
    if call_ids is not None:scope=[c for c in scope if c in set(call_ids)]
    pinned={'policy':published,'connections':connectors.snapshot(workspace)}    # every ticket runs under the publication and connections the sweep started with
    signature=json.dumps([sorted((cid,c['version'],c['enabled'],c['operations']) for cid,c in pinned['connections'].items()),scope if call_ids is not None else 'all'],sort_keys=True)
    def run_case(call_id):
        key=begin_session(SWEEP_ACTOR,call_id,golden={'sweep':True},use_model=False,pinned=pinned)
        try:
            run_to_pause(key,view=False);s=sessions[key]
            if awaiting_analyst(s):confirm(SWEEP_ACTOR,key,analyst_confirmed=True,callback_confirmed=True)
            r=s['result'];return {'conformance':conformance_of(s),'rule':r['rule'],'decision':r['decision'],'ticket':r['receipt']['ticket'],'steps':len(s['executed']),'unsafe':unsafe_grant(r)}
        finally:discard_session(key)
    result=policy_process.sweep(run_case,scope,published,signature=signature,force=force)
    if result.get('status')=='ok' and not result.get('cached'):audit_sweep(result,actor,force,call_ids)
    return result

AUTO_SWEEP=False        # True only under `python server.py`: tests and tools that import this module never start background work
SWEEP_STATE={'running':False,'again':False};SWEEP_GUARD=threading.Lock()

def background_sweep(actor=None,delay=0.0):
    """Check the enabled policy against every in-scope ticket on a daemon thread: shortly after the server starts and after a policy is enabled, so the
    dashboards, the audit log and the policy page always have a current answer. It never blocks a request and never runs two at once (a request that
    arrives while one is running schedules exactly one more). Returns True when a new thread was started."""
    with SWEEP_GUARD:
        if SWEEP_STATE['running']:SWEEP_STATE['again']=True;return False
        SWEEP_STATE['running']=True
    def work(first_actor,wait):
        if wait:time.sleep(wait)
        while True:
            try:conformance_sweep(actor=first_actor)
            except Exception as error:print(f'[conformance] background sweep failed: {type(error).__name__}: {error}',file=sys.stderr)
            with SWEEP_GUARD:
                if not SWEEP_STATE['again']:SWEEP_STATE['running']=False;return
                SWEEP_STATE['again']=False
    threading.Thread(target=work,args=(actor,delay),name='conformance-sweep',daemon=True).start()
    return True

@app.get('/api/policy/conformance')
def policy_conformance(request:Request,refresh:str|None=None):
    """The enabled policy's conformance across all 154 in-scope tickets (about 5 s when computed, instant when cached). refresh=1 recomputes."""
    return conformance_sweep(force=refresh in ('1','true'),actor=request.state.identity['user'])

@app.post('/api/evaluate')
def evaluate(body:StartBody,request:Request):
    if body.call_id not in data.call_map:raise HTTPException(404,'Unknown call')
    return public_result(data.evaluate(body.call_id,policy(body),analyst=actor_name(request,body.analyst)))
@app.post('/api/suite')
def evaluate_suite(body:PolicyBody):return suite(data,policy(body))
@app.post('/api/export')
def export(body:PolicyBody,request:Request):
    p=policy(body);result=suite(data,p);archive=export_zip(result,p);user=request.state.identity['user']
    summary=result['summary']   # the report is recorded once it exists; its details say what was in it, not the data itself
    audit_event(actor=user,action='report.exported',target_type='report',target_id='golden-cases-and-traces.zip',
        summary=f"{user['name']} exported the validation evidence (golden cases and traces) as a ZIP archive of {len(archive):,} bytes.",
        details={'report':'golden cases and traces','format':'zip','filename':'golden-cases-and-traces.zip','bytes':len(archive),'golden_cases':len(result['golden']),'batch_cases':len(result['batch']),'spec_matches':summary['spec_matches'],'golden_pass':summary['golden_pass'],'unsafe_grants':len(summary['unsafe_grants'])})
    return Response(archive,media_type='application/zip',headers={'Content-Disposition':'attachment; filename="golden-cases-and-traces.zip"'})

# ---------------------------------------------------------------------------------------------------------------------
# Startup (a FastAPI lifespan handler: never at import, so importing the module writes nothing to the live database)
# ---------------------------------------------------------------------------------------------------------------------
def startup_audit():
    """Once per process start: make sure the audit store exists, import the pre-audit records exactly once (before any live event
    of this process), and record system.started. Never prevents the server from starting: a failed import is retried at the next
    start and is reported in the system.started event."""
    audit_store.set_ticket_resolver(lambda call_id:data.tickets[call_id]['number'])
    imported={};journal=None
    try:journal=workspace.enable_wal()     # an existing database is switched once, here and never at import: readers (verification, exports) then never block writers
    except Exception as error:print(f'[audit] could not enable write-ahead logging: {type(error).__name__}: {error}',file=sys.stderr)
    try:
        audit_store.ensure_store(workspace);audit_store.drain_repairs(workspace)     # repairs made while the workspace was opened are recorded now
        outcome=audit_store.backfill(workspace,audit.ROOT);imported={'imported':outcome['imported'],'skipped':outcome['skipped'],'quarantined':outcome.get('quarantined',0),'already_run':outcome['already_run']}
    except Exception as error:
        print(f'[audit] startup import failed: {type(error).__name__}: {error}',file=sys.stderr);imported={'error':f'{type(error).__name__}: {error}'[:200]}
    try:active=verification_policies.state(workspace)['active']
    except Exception:active=None
    audit_event(actor=None,action='system.started',outcome='info',source='system',
        summary='Calderwick service desk started'+(f" with {active['name']} v{active['version']} enabled." if active else ' with no verification policy enabled.'),
        details={'spec':'v2','calls_loaded':len(data.calls),'policy':{'name':active['name'],'version':active['version'],'execution_mode':active['execution_mode'],'fingerprint':active.get('fingerprint')} if active else None,'claim_mode':'offline parser' if not os.getenv('ANTHROPIC_API_KEY') else 'model extraction','legacy_import':imported,'journal_mode':journal})
    if AUTO_SWEEP:background_sweep(delay=4.0)       # the first page loads are served before the check starts

# ---------------------------------------------------------------------------------------------------------------------
# Routers that other workstreams own. Dependencies are passed as callables that look the name up when called, so tests that
# monkeypatch server.workspace, server.data or an internal function are always honoured.
# ---------------------------------------------------------------------------------------------------------------------
def late(name):
    """A callable that resolves `name` in this module at call time."""
    return lambda *args,**kwargs:globals()[name](*args,**kwargs)

def harness_actor():
    """The golden harness actor: analyst permissions (including exceptions:confirm), recorded in the audit log as 'Automated harness'."""
    return {'id':audit_store.HARNESS_ACTOR[0],'name':audit_store.HARNESS_ACTOR[1],'role':'analyst','role_label':audit_store.HARNESS_ACTOR[2],'permissions':list(ROLES['analyst']['permissions'])}

def golden_deps():
    """What golden_api.configure receives (see that module's docstring): the verification functions of Appendix A.9, the audit record
    function and batch tagging, and accessors for the CURRENT workspace and data."""
    return dict(workspace=lambda:workspace,data=lambda:data,confidence_sources=lambda:confidence_sources,policy_state=lambda include_document=False:verification_policies.state(workspace,include_document=include_document),
        begin_session=late('begin_session'),advance=late('advance'),run_to_pause=late('run_to_pause'),confirm=late('confirm'),escalate_session=late('escalate_session'),generate_draft=late('generate_draft'),
        review_draft_text=late('review_draft_text'),session_view=late('session_view'),discard_session=late('discard_session'),conformance_sweep=late('conformance_sweep'),process_error=ProcessError,
        record=late('audit_event'),tag_batch=late('tag_batch'),untag_batch=late('untag_batch'),harness_actor=late('harness_actor'),integrity=late('audit_integrity'))

def dashboard_deps():
    """What dashboard_api.configure receives (see that module's docstring): accessors for the CURRENT workspace and data plus cached audit and conformance reads."""
    return dict(workspace=lambda:workspace,data=lambda:data,confidence_sources=lambda:confidence_sources,policy_state=lambda include_document=False:verification_policies.state(workspace,include_document=include_document),
        audit_query=lambda **filters:audit_store.query(workspace,**filters),integrity=late('audit_integrity'),sweep_latest=lambda publication_id:policy_process.latest(publication_id),conformance_sweep=late('conformance_sweep'),
        imported_runs=late('imported_runs'),scenario_now=lambda:data.stats['scenario_now'])

golden_api.configure(**golden_deps())
dashboard_api.configure(**dashboard_deps())
app.include_router(golden_api.router)
app.include_router(dashboard_api.router)
STATIC=Path(os.getenv('CALDERWICK_STATIC') or ROOT/'static')      # a front-end build in another folder can be served without touching static/
app.mount('/static',StaticFiles(directory=STATIC),name='static')
@app.get('/')
def index():return FileResponse(STATIC/'index.html')
if __name__=='__main__':
    import uvicorn
    actions.INSPECTOR_PORT=8000      # the fixed local request inspector (/api/actions/echo) is this very server
    AUTO_SWEEP=True                  # the real server keeps the enabled policy's conformance check current (see background_sweep)
    uvicorn.run(app,host='127.0.0.1',port=8000,access_log=False)
