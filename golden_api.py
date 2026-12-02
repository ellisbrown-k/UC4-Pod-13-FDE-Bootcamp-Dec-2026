"""Golden-case API: a STUB installed by the server-integration workstream (W3) so the audit page, the golden UI and the golden
runner can be built in parallel. Workstream W4 replaces this file and keeps two things:

* ``router``: an ``APIRouter`` that ``server.py`` includes (prefix ``/api/golden``). The server's middleware already enforces the
  permissions: ``POST /api/golden/run`` needs ``golden:run``, every GET needs ``audit:read``. The signed-in account is
  ``request.state.identity['user']``.
* ``configure(**deps)``: called once by ``server.py`` at import. Every dependency is a callable (or the ``process_error`` class)
  that looks the live server state up *when it is called*, so tests that monkeypatch ``server.workspace``, ``server.data`` or an
  internal function are always honoured. This module must never import ``server`` (circular import); use ``dep(name)``.

Dependencies passed by ``server.py`` (all late-bound):

  workspace()                  the CURRENT organization.Workspace (``server.workspace``)
  data()                       the CURRENT engine.DataStore (``server.data``)
  confidence_sources()         {call_id: evaluated result} for the in-scope tickets
  policy_state(include_document=False)   verification_policies.state(workspace, ...): {revision, active}
  begin_session, advance, run_to_pause, confirm, escalate_session, generate_draft, review_draft_text,
  session_view, discard_session, conformance_sweep     the internal verification functions (design doc, Appendix A.9)
  process_error                the ``server.ProcessError`` class (an HTTPException with .status_code / .detail)
  record(**fields)             audit_store.record against the current workspace; never raises, returns the event or None
  tag_batch(batch_id, **details) / untag_batch(batch_id)
                               details (for example ``triggered_by={'id','name','role'}``) merged into the ``details`` of every
                               audit event the session machinery records for that golden batch
  harness_actor()              the ``golden.harness`` user dict (analyst permissions including exceptions:confirm)
  integrity(force=False)       cached audit_store.verify result

Recipe for one case (design doc A.9): ``key = begin_session(harness, call_id, overrides=..., golden={'batch_id': b, 'case_id': c},
use_model=False)``; ``view = run_to_pause(key)``; if ``view['awaiting_analyst']``: ``confirm(harness, key, analyst_confirmed=...,
callback_confirmed=True)`` (a ``process_error`` with status 403 is the refusal); ``view = session_view(key)``; ``discard_session(key)``.
Session events reach the audit log by themselves with ``source='golden'`` and the ``case_id`` / ``batch_id`` of the golden dict.
"""
from fastapi import APIRouter, HTTPException

router = APIRouter(prefix='/api/golden', tags=['golden'])
DEPS = {}


def configure(**deps):
    """Replace the dependency set (called once by ``server.py``)."""
    DEPS.clear()
    DEPS.update(deps)


def dep(name):
    """One configured dependency; a clear error when the server did not provide it."""
    try:
        return DEPS[name]
    except KeyError:
        raise RuntimeError(f'golden_api was not configured with {name!r}') from None


@router.post('/run')
def run_batch():
    raise HTTPException(501, 'The golden-case runner is not installed yet.')


@router.get('/batches')
def list_batches(limit: int = 20):
    return {'batches': []}


@router.get('/batches/{batch_id}')
def get_batch(batch_id: str):
    raise HTTPException(404, 'Unknown golden batch.')


@router.get('/latest')
def latest_batch():
    return {'batch': None}
