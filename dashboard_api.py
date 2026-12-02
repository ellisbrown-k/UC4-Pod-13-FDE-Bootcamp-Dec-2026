"""Persona dashboard API: a STUB installed by the server-integration workstream (W3) so the dashboard UI and the dashboard backend
can be built in parallel. Workstream W5 replaces this file and keeps two things:

* ``router``: an ``APIRouter`` that ``server.py`` includes. ``GET /api/dashboard`` needs ``reports:read`` (enforced by the server's
  middleware). The persona comes from the signed-in role (``request.state.identity['user']['role']``); a client can never choose it.
* ``configure(**deps)``: called once by ``server.py`` at import. Every dependency is a callable that looks the live server state up
  *when it is called* (tests monkeypatch ``server.workspace``). This module must never import ``server`` (circular import).

Dependencies passed by ``server.py`` (all late-bound):

  workspace()                  the CURRENT organization.Workspace
  data()                       the CURRENT engine.DataStore (CrowdStrike alerts, Okta, HR, tickets, stats)
  confidence_sources()         {call_id: evaluated result} for the 154 in-scope tickets
  policy_state(include_document=False)   verification_policies.state(workspace, ...): {revision, active}
  audit_query(**filters)       audit_store.query(workspace, ...): {events, total, facets, next_before_seq}
  integrity(force=False)       cached audit_store.verify result plus {cached, age_seconds, sink_failures}; use this, not verify()
  sweep_latest(publication_id) the cached conformance sweep for a publication without computing anything (or None)
  conformance_sweep(force=False, call_ids=None, actor=None)   compute (about 5 s) or reuse the cached sweep
  imported_runs()              run ids brought in by the one-time legacy import (every other receipt is a live run)
  scenario_now()               the historical scenario clock (``engine.NOW``) for SLA math
"""
from datetime import datetime, timezone

from fastapi import APIRouter, Request

router = APIRouter(tags=['dashboard'])
DEPS = {}

# Persona id == the server-side role id. (title, the question the persona's dashboard answers; design doc section 7)
PERSONAS = {
    'analyst': ('My work', 'What do I work on next?'),
    'iam_lead': ('IAM hand-offs and policy health', 'What is waiting on IAM and is my team and policy healthy?'),
    'security_analyst': ('Security holds', 'Which security holds need review?'),
    'auditor': ('Control assurance', 'Are controls operating and can I prove it?'),
    'governance': ('Policy governance', 'Is the policy and score doing what we intend, and is anything stale?'),
}


def configure(**deps):
    """Replace the dependency set (called once by ``server.py``)."""
    DEPS.clear()
    DEPS.update(deps)


def dep(name):
    """One configured dependency; a clear error when the server did not provide it."""
    try:
        return DEPS[name]
    except KeyError:
        raise RuntimeError(f'dashboard_api was not configured with {name!r}') from None


@router.get('/api/dashboard')
def dashboard(request: Request):
    user = request.state.identity['user']
    persona = user['role']
    title, question = PERSONAS.get(persona, ('Dashboard', 'What needs attention?'))
    active = dep('policy_state')()['active']
    return {
        'persona': persona,
        'generated_at': datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'),
        'scenario_now': dep('scenario_now')(),
        'user': {key: user.get(key) for key in ('id', 'name', 'role', 'role_label')},
        'headline': {'title': title, 'subtitle': question},
        'policy': ({'active': True, 'name': active['name'], 'version': active['version'], 'execution_mode': active.get('execution_mode')}
                   if active else {'active': False, 'name': None, 'version': None, 'execution_mode': None}),
        'kpis': [],
        'sections': {},
    }
