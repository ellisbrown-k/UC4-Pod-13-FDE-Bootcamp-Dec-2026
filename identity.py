"""Server-owned demo analyst sessions. No external identity provider is implied."""
import copy
import secrets
import threading
import time
from organization import workspace

COOKIE='calderwick_identity'
TTL=8*60*60
LUIS={'id':'luis.ortega','name':'Luis Ortega','initials':'LO','role':'analyst','role_label':'Help desk analyst','team':'Identity Operations','mode':'Demo account','permissions':['tickets:read','tickets:work','drafts:review','audit:read','policy:simulate','reports:read']}
SESSIONS={}
LOCK=threading.RLock()
MAX_SESSIONS=1000
AUTOMATIC_CAP=800     # automatic first-launch sessions (no credential at all) can never use the last 200: explicit sign-ins keep working under a flood

def create(user_id='luis.ortega',automatic=False):
    with LOCK:
        user=workspace.user(user_id)
        if not user or not user['active']:raise ValueError('Choose an active demo account.')
        for token in list(SESSIONS):
            if SESSIONS[token]['expires_at']<=time.time():del SESSIONS[token]
        if automatic and sum(1 for held in SESSIONS.values() if held.get('automatic'))>=AUTOMATIC_CAP:raise ValueError('Automatic sign-in limit reached; choose an account.')
        if len(SESSIONS)>=MAX_SESSIONS:raise ValueError('Identity session limit reached')
        token=secrets.token_urlsafe(32)
        session={'id':secrets.token_hex(16),'user':user,'expires_at':time.time()+TTL,'automatic':automatic}
        SESSIONS[token]=session
        return token,session

def lookup(token):
    with LOCK:
        session=SESSIONS.get(token)
        current=workspace.user(session['user']['id']) if session else None
        if session and current and current['active'] and current['version']==session['user']['version'] and session['expires_at']>time.time():return session
        SESSIONS.pop(token,None)
        return None

def revoke(token):
    with LOCK:return SESSIONS.pop(token,None)

def revoke_user(user_id):
    with LOCK:
        for token in list(SESSIONS):
            if SESSIONS[token]['user']['id']==user_id:del SESSIONS[token]

def set_cookie(response,token):
    response.set_cookie(COOKIE,token,max_age=TTL,httponly=True,samesite='strict',path='/')
