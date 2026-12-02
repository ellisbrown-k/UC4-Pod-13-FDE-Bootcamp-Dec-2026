"""Append-only, hash-chained audit event store (design: docs/audit-golden-dashboards-design.md, section 4).

Every meaningful action (sign-in, each verification step, confirmations and refusals, drafts, notes, assignments,
policy / connector / confidence / access changes, exports, denied attempts, golden runs) becomes one row in
``audit_events``. The store is *tamper-evident*, not tamper-proof:

* ``seq`` is explicit and gapless. ``append`` takes the SQLite write lock with its very first statement (a no-op
  UPDATE of ``audit_head``) and only then reads the last hash, so concurrent threads or processes can never fork
  the chain. The whole append runs inside a SAVEPOINT, so a failed append leaves no partial state behind.
* ``hash = sha256(prev_hash + canonical_json(every column except hash))`` with
  ``json.dumps(..., sort_keys=True, separators=(',', ':'))``. ``details`` enters the payload as the exact stored
  canonical-JSON text. The genesis ``prev_hash`` is 64 zeros. ``audit_head(id=1, seq, hash)`` records the chain end.
* SQLite triggers abort UPDATE and DELETE of ``audit_events`` (and block INSERT OR REPLACE / out-of-order inserts and
  head rewinds). Anyone who owns the file can drop the triggers, so ``verify`` recomputes the whole chain and reports
  the first break (``hash mismatch``, ``prev_hash mismatch``, ``seq gap`` or ``head mismatch``).
* Honest limit: a local SQLite file has no external anchor or WORM storage. Someone who can rewrite the file *and*
  recompute every later hash and the head row can forge history. Copy ``head_hash`` from ``verify`` somewhere else if
  you need protection against that.

``audit_events`` is the only source of truth. ``audit_combo`` and ``audit_search`` are a derived read model (a
dictionary of distinct category/action/actor/outcome/source tuples and a compact per-event search row) that keeps
``query`` (filters, total and facets) in the tens of milliseconds at 100,000 events. They are maintained inside the
same transaction as the event and can always be rebuilt with ``reindex``; ``ensure_store`` rebuilds them when the row
counts disagree.

Legacy import (``backfill``) skips, deliberately:

* ``outbox/escalations.jsonl`` and ``outbox/soc_routes.jsonl``: hand-off mirrors that duplicate the committed
  decision (``verification.completed``) and, for approved paths, ``verification.confirmed``.
* ``outbox/manager_requests.jsonl``: the manager response is part of the decision receipt; it is folded into the
  ``verification.completed`` details because the taxonomy has no separate manager action.
* ``outbox/decisions.jsonl`` rows whose run is already in ``verification_runs`` (duplicates; the committed receipt wins).
* Unknown streams and unparsable lines (counted in the return value and the ``audit.imported`` event).
Legacy runs have no per-step, started or conformance events because those were never recorded.
"""
import hashlib
import hmac
import json
import math
import os
import re
import sqlite3
import sys
import threading
import time
import uuid
from collections import Counter
from contextlib import contextmanager
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from claims import redact

GENESIS_HASH = '0' * 64
MAX_DETAILS_BYTES = 16 * 1024
MAX_SUMMARY_CHARS = 500
MAX_PAGE = 200
MAX_SEARCH_WORDS = 8
MAX_SEARCH_WORD_CHARS = 80
MIGRATION_BACKFILL = 'backfill-v1'
OUTCOMES = ('success', 'denied', 'failure', 'info')
SOURCES = ('live', 'golden', 'imported', 'system')

CATEGORIES = {
    'authentication': 'Authentication', 'verification': 'Verification', 'ticket': 'Tickets', 'policy': 'Policies',
    'connector': 'Connectors and actions', 'access': 'Access', 'governance': 'Governance',
    'report': 'Reports and exports', 'evaluation': 'Control tests', 'security': 'Security', 'system': 'System',
}

_ACTIONS = [
    ('auth.sign_in', 'authentication', 'Signed in'),
    ('auth.sign_out', 'authentication', 'Signed out'),
    ('verification.started', 'verification', 'Verification started'),
    ('verification.step_completed', 'verification', 'Policy step completed'),
    ('verification.callback_dialed', 'verification', 'Callback dialed'),
    ('verification.draft_generated', 'verification', 'Draft generated'),
    ('verification.draft_reviewed', 'verification', 'Draft reviewed'),
    ('verification.completed', 'verification', 'Verification completed'),
    ('verification.confirmed', 'verification', 'Analyst confirmed'),
    ('verification.confirmation_refused', 'verification', 'Confirmation refused'),
    ('verification.escalated', 'verification', 'Escalated to IAM'),
    ('verification.exception_proposed', 'verification', 'Exception proposed'),
    ('ticket.assignment_updated', 'ticket', 'Assignment updated'),
    ('ticket.note_added', 'ticket', 'Note added'),
    ('policy.saved', 'policy', 'Policy saved'),
    ('policy.enabled', 'policy', 'Policy enabled'),
    ('policy.disabled', 'policy', 'Policy disabled'),
    ('policy.bootcamp_migrated', 'policy', 'Policy migrated'),
    ('policy.baseline_recovered', 'policy', 'Baseline policy recovered'),
    ('policy.agent_generated', 'policy', 'Agent draft generated'),
    ('connector.updated', 'connector', 'Connector updated'),
    ('connector.checked', 'connector', 'Connector checked'),
    ('action.executed', 'connector', 'Action executed'),
    ('access.updated', 'access', 'Access updated'),
    ('confidence.profile_activated', 'governance', 'Confidence profile activated'),
    ('report.exported', 'report', 'Report exported'),
    ('audit.exported', 'report', 'Audit log exported'),
    ('golden.run_started', 'evaluation', 'Golden run started'),
    ('golden.case_completed', 'evaluation', 'Golden case completed'),
    ('golden.run_completed', 'evaluation', 'Golden run completed'),
    ('golden.run_failed', 'evaluation', 'Golden run failed'),
    ('conformance.sweep_completed', 'evaluation', 'Conformance sweep completed'),
    ('access.denied', 'security', 'Access denied'),
    ('system.started', 'system', 'System started'),
    ('audit.imported', 'system', 'Legacy records imported'),
    ('audit.triggers_restored', 'system', 'Audit protection restored'),
    ('audit.read_model_rebuilt', 'system', 'Audit search index rebuilt'),
    ('audit.gap', 'system', 'Audit events lost'),
    ('audit.throttled', 'system', 'Repeated attempts summarised'),
    ('audit.export_started', 'report', 'Audit export started'),
    ('action.requested', 'connector', 'Action requested'),
]
CATALOG = {action: {'label': label, 'category': category} for action, category, label in _ACTIONS}

# Names written by Workspace._event -> (taxonomy action, target type). Every _event call in the repository is listed
# here (tests grep the source to keep it that way). Unknown names are still recorded (category system).
WORKSPACE_ACTIONS = {
    'access.updated': ('access.updated', 'user'),
    'ticket.assignment_updated': ('ticket.assignment_updated', 'ticket'),
    'action.executed': ('action.executed', 'action_run'),
    'action.requested': ('action.requested', 'action_run'),
    'connector.updated': ('connector.updated', 'connector'),
    'connector.checked': ('connector.checked', 'connector'),
    'confidence.profile_activated': ('confidence.profile_activated', 'confidence_profile'),
    'policy.bootcamp_migrated': ('policy.bootcamp_migrated', 'policy'),
    'policy.baseline_recovered': ('policy.baseline_recovered', 'policy'),
    'policy.enabled': ('policy.enabled', 'policy'),
    'policy.disabled': ('policy.disabled', 'policy'),
    'policy.saved': ('policy.saved', 'policy'),
    'policy.agent_generated': ('policy.agent_generated', 'agent_response'),
    'flow.draft_saved': ('policy.saved', 'policy'),
    'flow.agent_generated': ('policy.agent_generated', 'agent_response'),
}

HASHED_COLUMNS = ('seq', 'event_id', 'recorded_at', 'actor_id', 'actor_name', 'actor_role', 'category', 'action',
                  'outcome', 'summary', 'target_type', 'target_id', 'ticket', 'call_id', 'run_id', 'case_id',
                  'batch_id', 'source', 'details', 'legacy_key', 'prev_hash')
COLUMNS = HASHED_COLUMNS + ('hash',)
EXPORT_COLUMNS = list(COLUMNS)
FILTERS = ('q', 'category', 'action', 'actor_id', 'outcome', 'source', 'call_id', 'ticket', 'run_id', 'case_id',
           'batch_id', 'since', 'until')
_DIMENSIONS = ('category', 'action', 'actor_id', 'outcome', 'source')
_ID_FILTERS = ('ticket', 'call_id', 'run_id', 'case_id', 'batch_id')

SYSTEM_ACTOR = ('system', 'System', 'System')
HARNESS_ACTOR = ('golden.harness', 'Golden-case harness', 'Automated harness')

_SCHEMA = '''
CREATE TABLE IF NOT EXISTS audit_events(
 seq INTEGER PRIMARY KEY,
 event_id TEXT NOT NULL UNIQUE,
 recorded_at TEXT NOT NULL,
 actor_id TEXT NOT NULL, actor_name TEXT NOT NULL, actor_role TEXT NOT NULL,
 category TEXT NOT NULL, action TEXT NOT NULL,
 outcome TEXT NOT NULL CHECK(outcome IN ('success','denied','failure','info')),
 summary TEXT NOT NULL,
 target_type TEXT, target_id TEXT, ticket TEXT, call_id TEXT, run_id TEXT, case_id TEXT, batch_id TEXT,
 source TEXT NOT NULL CHECK(source IN ('live','golden','imported','system')),
 details TEXT NOT NULL,
 legacy_key TEXT UNIQUE,
 prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_head(id INTEGER PRIMARY KEY CHECK(id=1), seq INTEGER NOT NULL, hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_migrations(name TEXT PRIMARY KEY, applied_at TEXT NOT NULL, detail TEXT);
CREATE TABLE IF NOT EXISTS audit_combo(
 id INTEGER PRIMARY KEY,
 category TEXT NOT NULL, action TEXT NOT NULL, actor_id TEXT NOT NULL, actor_name TEXT NOT NULL,
 outcome TEXT NOT NULL, source TEXT NOT NULL,
 UNIQUE(category, action, actor_id, actor_name, outcome, source));
CREATE TABLE IF NOT EXISTS audit_search(seq INTEGER PRIMARY KEY, combo INTEGER NOT NULL, ts TEXT NOT NULL, text TEXT NOT NULL);
'''
_INDEXES = '''
CREATE INDEX IF NOT EXISTS audit_events_ticket ON audit_events(ticket) WHERE ticket IS NOT NULL;
CREATE INDEX IF NOT EXISTS audit_events_call ON audit_events(call_id) WHERE call_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS audit_events_run ON audit_events(run_id) WHERE run_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS audit_events_case ON audit_events(case_id) WHERE case_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS audit_events_batch ON audit_events(batch_id) WHERE batch_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS audit_search_combo ON audit_search(combo, ts);
CREATE INDEX IF NOT EXISTS audit_search_ts ON audit_search(ts, combo);
'''
_TRIGGERS = '''
CREATE TRIGGER IF NOT EXISTS audit_events_no_update BEFORE UPDATE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit_events is append-only: updates are not allowed'); END;
CREATE TRIGGER IF NOT EXISTS audit_events_no_delete BEFORE DELETE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit_events is append-only: deletes are not allowed'); END;
CREATE TRIGGER IF NOT EXISTS audit_events_sequential_insert BEFORE INSERT ON audit_events
WHEN NEW.seq <> (SELECT seq FROM audit_head WHERE id=1) + 1
BEGIN SELECT RAISE(ABORT, 'audit_events accepts only the next sequential event'); END;
CREATE TRIGGER IF NOT EXISTS audit_events_unique_insert BEFORE INSERT ON audit_events
WHEN NEW.seq = (SELECT seq FROM audit_head WHERE id=1) + 1
 AND (EXISTS(SELECT 1 FROM audit_events WHERE event_id=NEW.event_id) OR (NEW.legacy_key IS NOT NULL AND EXISTS(SELECT 1 FROM audit_events WHERE legacy_key=NEW.legacy_key)))
BEGIN SELECT RAISE(ABORT, 'audit_events accepts only new events: replacing or upserting an existing event is not allowed'); END;
CREATE TRIGGER IF NOT EXISTS audit_events_advance_head AFTER INSERT ON audit_events
BEGIN UPDATE audit_head SET seq=NEW.seq, hash=NEW.hash WHERE id=1; END;
CREATE TRIGGER IF NOT EXISTS audit_head_no_delete BEFORE DELETE ON audit_head
BEGIN SELECT RAISE(ABORT, 'audit_head cannot be deleted'); END;
CREATE TRIGGER IF NOT EXISTS audit_head_single_row BEFORE INSERT ON audit_head
WHEN EXISTS(SELECT 1 FROM audit_head)
BEGIN SELECT RAISE(ABORT, 'audit_head already exists'); END;
CREATE TRIGGER IF NOT EXISTS audit_head_forward_only BEFORE UPDATE ON audit_head
WHEN NEW.id <> OLD.id OR NEW.seq < OLD.seq OR NEW.seq > OLD.seq + 1
BEGIN SELECT RAISE(ABORT, 'audit_head can only move forward by one event'); END;
'''

_TRIGGER_NAMES = frozenset(re.findall(r'CREATE TRIGGER IF NOT EXISTS (\w+)', _TRIGGERS))
_REPAIRS = []              # (database path, action, details): repairs made while opening a store, recorded by drain_repairs (never at import)
_failures = {'count': 0}
_failure_lock = threading.Lock()
_ticket_resolver = None


class AuditStoreError(RuntimeError):
    """The audit tables are missing or damaged; the event was not written."""


# ---------------------------------------------------------------------------------------------------------------
# Small pure helpers
# ---------------------------------------------------------------------------------------------------------------

def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'))


def compute_hash(row):
    """Hash of one event row (a mapping holding every column; ``details`` is the stored JSON text)."""
    payload = {column: row[column] for column in HASHED_COLUMNS}
    return hashlib.sha256((row['prev_hash'] + canonical_json(payload)).encode('utf-8')).hexdigest()


def legacy_key(stream, key):
    """Idempotency key used for imported records, e.g. ``legacy_key('identity_events', run_id)``."""
    return f'{stream}:{key}'


def _now():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')


def _iso(value, upper_bound=False):
    """Normalise a timestamp to ``YYYY-MM-DDTHH:MM:SS.ffffffZ`` so text comparison equals time comparison."""
    if isinstance(value, datetime):
        moment = value
    else:
        text = str(value).strip()
        if not text:
            raise ValueError('Enter a valid date or time.')
        date_only = bool(re.fullmatch(r'\d{4}-\d{2}-\d{2}', text))
        try:
            moment = datetime.fromisoformat(text[:-1] + '+00:00' if text.endswith(('Z', 'z')) else text)
        except ValueError:
            raise ValueError('Enter a valid date or time (ISO 8601, for example 2026-12-01 or 2026-12-01T09:30:00Z).') from None
        if date_only and upper_bound:
            moment = moment + timedelta(days=1) - timedelta(microseconds=1)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')


def _clean(text):
    """Replace lone surrogates (valid in a JSON escape, impossible to store) so a hostile identifier can never make an event unwritable."""
    return text.encode('utf-8', 'replace').decode('utf-8')


def clean_text(value):
    """``str(value)`` with lone surrogates replaced: safe to hand to SQLite, JSON and the audit log (for untrusted request input)."""
    return _clean(str(value))


def _text(value, limit=200):
    if value is None:
        return None
    text = _clean(str(value)).strip()
    return text[:limit] if text else None


def _jsonable(value, depth=0):
    """Coerce anything into plain JSON types so details can always be stored and redacted."""
    if depth > 12:
        return '[nested too deeply]'
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, dict):
        return {str(key): _jsonable(item, depth + 1) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item, depth + 1) for item in value]
    if isinstance(value, (set, frozenset)):
        return [_jsonable(item, depth + 1) for item in sorted(value, key=str)]
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, bytes):
        return f'[{len(value)} bytes]'
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, BaseException):
        return f'{type(value).__name__}: {value}'
    return str(value)


_CREDENTIAL_KEY = re.compile(r'password|passwd|pwd|passphrase|token|authorization|bearer|cookie|api[_-]?key|private[_-]?key|credential|secret|jwt|session[_-]?(?:id|key)|^pass$', re.I)
_METRIC_KEY = re.compile(r'(?:^|_)(?:count|total|used|limit|max|min|ms|bytes|chars|seconds|length|size|age)$', re.I)


def _scrub(value):
    """Defence in depth: nothing stored under a credential-looking key survives, whatever its type (a nested object, a list, a number).
    ``*_ref`` names (references to environment variables), flags, nulls and numeric metrics such as ``tokens_used`` are kept."""
    if isinstance(value, dict):
        clean = {}
        for key, item in value.items():
            secret = (_CREDENTIAL_KEY.search(key) and not key.endswith('_ref') and item is not None and not isinstance(item, bool)
                      and not (_METRIC_KEY.search(key) and isinstance(item, (int, float))))
            clean[key] = '[credential redacted]' if secret else _scrub(item)
        return clean
    if isinstance(value, list):
        return [_scrub(item) for item in value]
    return value


_LONG_RUN = re.compile(r'[\w.+-]{257,}')
MAX_TEXT_CHARS = 20_000
_SHORTENED = '... [value shortened]'


def _safe_text(text):
    """Bound a string before ``claims.redact`` sees it. Its email pattern is quadratic on long unbroken runs of word
    characters (16,000 characters take 2.5 s, 200,000 take minutes), which would let one long URL or blob stall a request."""
    if len(text) > MAX_TEXT_CHARS:
        text = text[:MAX_TEXT_CHARS] + _SHORTENED
    return _LONG_RUN.sub(lambda match: match.group()[:256] + _SHORTENED, text)


_SECRET_PATTERNS = (
    (re.compile(r'\bsk-ant-[A-Za-z0-9_-]{8,}'), '[secret redacted]'),
    (re.compile(r'\bsk-[A-Za-z0-9]{20,}'), '[secret redacted]'),
    (re.compile(r'\bgh[pousr]_[A-Za-z0-9]{20,}'), '[secret redacted]'),
    (re.compile(r'\bgithub_pat_[A-Za-z0-9_]{20,}'), '[secret redacted]'),
    (re.compile(r'\b(?:AKIA|ASIA)[A-Z0-9]{16}\b'), '[secret redacted]'),
    (re.compile(r'\bxox[abprs]-[A-Za-z0-9-]{10,}'), '[secret redacted]'),
    (re.compile(r'\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*'), '[secret redacted]'),          # a JSON web token
    (re.compile(r'(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}'), 'Bearer [secret redacted]'),
    (re.compile(r'(?i)\b([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@'), r'\1[secret redacted]@'),                    # credentials inside a URL
    (re.compile(r'(?i)((?:^|[?&;,\s])(?:api[_-]?key|access[_-]?token|token|secret|password|passwd|pwd|auth|sig|signature)=)[^&\s#"\']+'), r'\1[secret redacted]'),
)
_PII_PATTERNS = (       # on top of claims.redact (dashed US phones, SSNs with dashes, e-mails with a dotted host)
    (re.compile(r'[\w.+-]+@[\w-]+(?:\.[\w-]+)*'), '[redacted]'),                                                  # bob@localhost
    (re.compile(r'\(\d{3}\)\s?\d{3}[\s.-]?\d{4}'), '[redacted]'),                                                # (555)123-4567
    (re.compile(r'(?<![\w.+])\+\d{1,3}[\s.-]?\(?\d{1,4}\)?(?:[\s.-]?\d{2,4}){2,4}(?!\w)'), '[redacted]'),       # +44 20 7946 0958
    (re.compile(r'\b\d{3} \d{2} \d{4}\b'), '[redacted]'),                                                         # 123 45 6789
    (re.compile(r'\b\d{9,10}\b'), '[redacted]'),                                                                 # 123456789, 5551234567
)
_CARD = re.compile(r'\b(?:\d{4}[ -]){3}\d{1,7}\b|\b\d{13,19}\b')
_IBAN = re.compile(r'\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b')


def _luhn(digits):
    total = 0
    for index, char in enumerate(reversed(digits)):
        number = int(char) * (2 if index % 2 else 1)
        total += number - 9 if number > 9 else number
    return total % 10 == 0


def _card(match):
    digits = re.sub(r'\D', '', match.group())
    return '[redacted]' if 13 <= len(digits) <= 19 and _luhn(digits) else match.group()


def _iban(match):
    text = match.group()
    moved = (text[4:] + text[:4]).upper()
    number = ''.join(str(int(char, 36)) for char in moved)
    return '[redacted]' if int(number) % 97 == 1 else text


def _scrub_text(value):
    """The one sanitiser for every free-text value, dictionary key and identifier column that can carry caller-supplied text: lone surrogates
    replaced, bounded, secrets (API keys, tokens, JWTs, Bearer headers, URL credentials, key=value secrets) and personal data (e-mail, phone
    numbers in the common formats, SSNs, cards, IBANs) redacted. An append-only, hash-chained log cannot be scrubbed afterwards."""
    text = _safe_text(_clean(str(value)))
    for pattern, replacement in _SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    text = redact(text)
    for pattern, replacement in _PII_PATTERNS:
        text = pattern.sub(replacement, text)
    return _IBAN.sub(_iban, _CARD.sub(_card, text))


def _sanitize(value):
    """``_scrub_text`` applied to every string in a JSON value, dictionary keys included (colliding keys get a numeric suffix)."""
    if isinstance(value, str):
        return _scrub_text(value)
    if isinstance(value, list):
        return [_sanitize(item) for item in value]
    if isinstance(value, dict):
        clean = {}
        for key, item in value.items():
            base = _scrub_text(key) or '_'
            name, number = base, 1
            while name in clean:
                number += 1
                name = f'{base}#{number}'
            clean[name] = _sanitize(item)
        return clean
    return value


def _free(value):
    """A text column that may carry caller-supplied text (target type and id): cleaned like any identifier, then sanitised."""
    text = _text(value)
    return _scrub_text(text) or None if text else None


def _bound(value):
    """Linear-time pre-limits (string length, unbroken runs, list length, key count and length) applied before redaction."""
    if isinstance(value, str):
        return _safe_text(value)
    if isinstance(value, list):
        return [_bound(item) for item in value[:1000]]
    if isinstance(value, dict):
        return {key[:200]: _bound(item) for key, item in list(value.items())[:500]}
    return value


def _shrink(value, max_text, max_items):
    if isinstance(value, str):
        return value if len(value) <= max_text else value[:max_text] + f'... [truncated {len(value) - max_text} characters]'
    if isinstance(value, list):
        items = [_shrink(item, max_text, max_items) for item in value[:max_items]]
        if len(value) > max_items:
            items.append(f'... [{len(value) - max_items} more items truncated]')
        return items
    if isinstance(value, dict):
        keys = list(value)
        shrunk = {key: _shrink(value[key], max_text, max_items) for key in keys[:max_items]}
        if len(keys) > max_items:
            shrunk['_truncated_keys'] = len(keys) - max_items
        return shrunk
    return value


def _size(text):
    return len(text.encode('utf-8'))


def _details_text(details):
    """Canonical JSON text for the details column: coerced, credential-scrubbed, redacted and size-capped."""
    if details is None:
        details = {}
    elif not isinstance(details, dict):
        details = {'value': details}
    coerced = _scrub(_jsonable(details))
    cleaned = _sanitize(_bound(coerced))
    text = canonical_json(cleaned)
    if _size(text) <= MAX_DETAILS_BYTES:
        return text
    marker = {'original_bytes': _size(canonical_json(coerced)), 'limit_bytes': MAX_DETAILS_BYTES,
              'note': 'Details exceeded 16 KB; long values were shortened.'}
    for max_text, max_items in ((4000, 100), (1000, 40), (300, 15), (100, 6), (40, 3)):
        shrunk = _shrink(cleaned, max_text, max_items)
        shrunk['_truncated'] = marker
        candidate = canonical_json(shrunk)
        if _size(candidate) <= MAX_DETAILS_BYTES:
            return candidate
    preview = text
    while True:
        preview = preview[:max(0, int(len(preview) * 0.8))]
        candidate = canonical_json({'_truncated': marker, 'preview': preview})
        if _size(candidate) <= MAX_DETAILS_BYTES or not preview:
            return candidate


def _summary_text(summary, action, target_id):
    text = ' '.join(_scrub_text(summary).split()) if summary is not None else ''
    if not text:
        label = CATALOG.get(action, {}).get('label') or action
        text = ' '.join(_scrub_text(f'{label} ({target_id}).' if target_id else f'{label}.').split())
    return text if len(text) <= MAX_SUMMARY_CHARS else text[:MAX_SUMMARY_CHARS - 3] + '...'


def _search_text(row):
    """Lower-cased text searched by ``q``. Parts already present in the summary are not repeated."""
    text = (row['summary'] or '').lower()
    label = CATALOG.get(row['action'], {}).get('label') or ''
    for part in (row['action'], label, row['actor_id'], row['actor_name'], row['ticket'], row['call_id'],
                 row['run_id'], row['case_id'], row['batch_id'], row['target_id']):
        if part:
            low = str(part).lower()
            if low not in text:
                text += ' ' + low
    return text


def _roles():
    module = sys.modules.get('organization')
    return getattr(module, 'ROLES', {}) if module else {}


def _groups():
    module = sys.modules.get('organization')
    return getattr(module, 'GROUPS', {}) if module else {}


def set_ticket_resolver(function):
    """Optional ``call_id -> INC number`` callable; fills the ticket column when a caller only knows the call id."""
    global _ticket_resolver
    _ticket_resolver = function


def get_ticket_resolver():
    """The installed ``call_id -> INC number`` callable (or None), so a caller can restore it after a temporary replacement."""
    return _ticket_resolver


def failure_count():
    with _failure_lock:
        return _failures['count']


# ---------------------------------------------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------------------------------------------

_OBJECTS = frozenset(re.findall(r'CREATE (?:TABLE|INDEX|TRIGGER) IF NOT EXISTS (\w+)', _SCHEMA + _INDEXES + _TRIGGERS))
# The single head row is inserted only when absent; the audit_head_single_row trigger rejects any other insert.
_HEAD_ROW = f"INSERT INTO audit_head(id, seq, hash) SELECT 1, 0, '{GENESIS_HASH}' WHERE NOT EXISTS(SELECT 1 FROM audit_head);"


def _create_schema(db):
    """Create whatever is missing. Returns the names of the protection triggers that were missing from an EXISTING store (None when nothing was)."""
    present = {row[0] for row in db.execute('SELECT name FROM sqlite_master')}
    if _OBJECTS <= present:
        return None  # already initialised: read-only, so opening a Workspace never waits for a writer
    restored = sorted(_TRIGGER_NAMES - present) if 'audit_events' in present else []
    # One transaction: a new database costs one commit, and a half-created store is never visible.
    db.executescript('BEGIN IMMEDIATE;' + _SCHEMA + _INDEXES + _TRIGGERS + _HEAD_ROW + 'COMMIT;')
    return restored


def ensure_store(store):
    """Create the audit tables, indexes and triggers. Idempotent; never alters or removes existing rows. A repair of an existing store (protection
    triggers that were missing, a search index that disagreed with the events) is queued here and written to the log by ``drain_repairs``: opening a
    Workspace (importing the server) never writes an event."""
    with store.connect() as db:
        restored = _create_schema(db)
        events, indexed = db.execute('SELECT (SELECT COUNT(*) FROM audit_events), (SELECT COUNT(*) FROM audit_search)').fetchone()
    path = str(store.path)
    if restored:
        _REPAIRS.append((path, 'audit.triggers_restored', {'restored': restored, 'note': 'These protection triggers were missing from the audit store and were created again.'}))
    if events != indexed:
        reindex(store)
        _REPAIRS.append((path, 'audit.read_model_rebuilt', {'events': events, 'indexed_before': indexed, 'reason': 'row counts disagreed'}))
    del _REPAIRS[:-50]


def drain_repairs(store):
    """Record the repairs ``ensure_store`` made to this database (the server calls this at startup). Returns how many events were written."""
    path, mine = str(store.path), []
    for entry in list(_REPAIRS):
        if entry[0] == path:
            mine.append(entry)
            _REPAIRS.remove(entry)
    written = drain_gaps(store) and 1 or 0       # events lost by an earlier process
    for _, action, details in mine:
        summary = ('Re-created audit protection triggers that were missing: ' + ', '.join(details['restored']) + '.' if action == 'audit.triggers_restored'
                   else f"Rebuilt the audit search index from the events ({details['events']} events, {details['indexed_before']} index rows before).")
        written += record(store, actor=None, action=action, outcome='info', source='system', summary=summary, details=details) is not None
    return written


def heal_read_model(store, report):
    """Rebuild the derived read model after ``verify`` found it disagreeing with the events (the events themselves are the truth), and record
    why. Returns True when it rebuilt. Safe to call repeatedly."""
    if report['read_model']['consistent']:
        return False
    reindex(store)
    record(store, actor=None, action='audit.read_model_rebuilt', outcome='info', source='system',
           summary=f"Rebuilt the audit search index: {report['read_model']['mismatches']} entries disagreed with the events.",
           details={'mismatches': report['read_model']['mismatches'], 'first_mismatch': report['read_model']['first_mismatch'], 'reason': 'verification found the index disagreeing with the events'})
    return True


def reindex(store):
    """Rebuild the derived read model (``audit_combo`` / ``audit_search``) from ``audit_events``."""
    with store.connect() as db:
        db.row_factory = sqlite3.Row
        db.execute('BEGIN IMMEDIATE')
        db.execute('DELETE FROM audit_search')
        db.execute('DELETE FROM audit_combo')
        combos = {}
        batch = []
        cursor = db.execute('SELECT seq, category, action, actor_id, actor_name, outcome, source, recorded_at, summary, '
                            'ticket, call_id, run_id, case_id, batch_id, target_id FROM audit_events ORDER BY seq')
        while True:
            rows = cursor.fetchmany(2000)
            if not rows:
                break
            for row in rows:
                key = (row['category'], row['action'], row['actor_id'], row['actor_name'], row['outcome'], row['source'])
                if key not in combos:
                    combos[key] = len(combos) + 1
                    db.execute('INSERT INTO audit_combo(id, category, action, actor_id, actor_name, outcome, source) VALUES(?,?,?,?,?,?,?)', (combos[key],) + key)
                batch.append((row['seq'], combos[key], row['recorded_at'], _search_text(row)))
            db.executemany('INSERT INTO audit_search(seq, combo, ts, text) VALUES(?,?,?,?)', batch)
            batch = []


@contextmanager
def _reader(store):
    with store.connect() as db:
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA query_only=ON')
        db.execute('PRAGMA temp_store=MEMORY')
        yield db


# ---------------------------------------------------------------------------------------------------------------
# Writing
# ---------------------------------------------------------------------------------------------------------------

def _resolve_actor(db, actor):
    """Return (id, name, role label). Names and roles missing from the actor come from the users table."""
    if actor is None:
        return SYSTEM_ACTOR
    if isinstance(actor, str):
        actor = {'id': actor}
    if not isinstance(actor, dict) or not actor.get('id'):
        return SYSTEM_ACTOR
    actor_id = _clean(str(actor['id']))[:200]
    name = actor.get('name')
    name = _clean(str(name)) if name else name
    role = actor.get('role_label') or actor.get('role')
    if actor_id == SYSTEM_ACTOR[0]:
        return actor_id, str(name or SYSTEM_ACTOR[1]), str(role or SYSTEM_ACTOR[2])
    if actor_id == HARNESS_ACTOR[0]:
        return actor_id, str(name or HARNESS_ACTOR[1]), str(role or HARNESS_ACTOR[2])
    if not name or not role:
        try:
            row = db.execute('SELECT name, role FROM users WHERE id=?', (actor_id,)).fetchone()
        except sqlite3.Error:
            row = None
        if row:
            name = name or row[0]
            role = role or row[1]
    label = _roles().get(role, {}).get('label') if role else None
    return actor_id, str(name or actor_id)[:200], str(label or role or '')[:200]


def _insert_event(db, row):
    db.execute('INSERT INTO audit_events(' + ', '.join(COLUMNS) + ') VALUES(' + ','.join('?' * len(COLUMNS)) + ')',
               [row[column] for column in COLUMNS])
    key = (row['category'], row['action'], row['actor_id'], row['actor_name'], row['outcome'], row['source'])
    found = db.execute('SELECT id FROM audit_combo WHERE category=? AND action=? AND actor_id=? AND actor_name=? AND outcome=? AND source=?', key).fetchone()
    combo = found[0] if found else db.execute('INSERT INTO audit_combo(category, action, actor_id, actor_name, outcome, source) VALUES(?,?,?,?,?,?)', key).lastrowid
    db.execute('INSERT INTO audit_search(seq, combo, ts, text) VALUES(?,?,?,?)', (row['seq'], combo, row['recorded_at'], _search_text(row)))


def _public(row):
    event = {column: row[column] for column in COLUMNS}
    try:
        event['details'] = json.loads(row['details'])
    except (TypeError, ValueError):
        event['details'] = {'_unparseable': row['details']}
    return event


def append(db, *, actor, action, category=None, summary=None, outcome='success', target_type=None, target_id=None,
           ticket=None, call_id=None, run_id=None, case_id=None, batch_id=None, source='live', details=None,
           recorded_at=None, legacy_key=None):
    """Append one event inside the caller's open transaction and return it (details parsed).

    The first SQL statement is a no-op UPDATE of audit_head: it takes the write lock *before* the last hash is read,
    so concurrent writers serialise instead of forking the chain. The rest runs in a SAVEPOINT; any failure leaves
    neither an event nor an advanced head behind. The caller commits (or rolls back the business change and the
    event together). ``category`` defaults to the catalog category (``system`` for unknown actions).
    """
    action = _text(action)
    if not action:
        raise ValueError('An audit event needs an action.')
    known = CATALOG.get(action)
    category = _text(category) or (known['category'] if known else 'system')
    if category not in CATEGORIES:
        raise ValueError(f'Unknown audit category: {category}')
    if outcome not in OUTCOMES:
        raise ValueError(f'Unknown audit outcome: {outcome}')
    if source not in SOURCES:
        raise ValueError(f'Unknown audit source: {source}')
    stamp = _iso(recorded_at) if recorded_at is not None else _now()
    fields = {
        'recorded_at': stamp, 'category': category, 'action': action, 'outcome': outcome, 'source': source,
        'target_type': _free(target_type), 'target_id': _free(target_id), 'ticket': _text(ticket),
        'call_id': _text(call_id), 'run_id': _text(run_id), 'case_id': _text(case_id), 'batch_id': _text(batch_id),
        'details': _details_text(details), 'legacy_key': _text(legacy_key, 300),
    }
    fields['summary'] = _summary_text(summary, action, fields['target_id'])
    if fields['ticket'] is None and fields['call_id'] and _ticket_resolver:
        try:
            fields['ticket'] = _text(_ticket_resolver(fields['call_id']))
        except Exception:
            pass
    if db.isolation_level is None and not db.in_transaction:
        db.execute('BEGIN IMMEDIATE')
    if db.execute('UPDATE audit_head SET seq=seq WHERE id=1').rowcount != 1:
        raise AuditStoreError('The audit head row is missing; verify the audit store before writing.')
    db.execute('SAVEPOINT audit_append')
    try:
        head = db.execute('SELECT seq, hash FROM audit_head WHERE id=1').fetchone()
        fields['actor_id'], fields['actor_name'], fields['actor_role'] = _resolve_actor(db, actor)
        fields.update(seq=head[0] + 1, event_id=str(uuid.uuid4()), prev_hash=head[1])
        fields['hash'] = compute_hash(fields)
        _insert_event(db, fields)
        db.execute('UPDATE audit_head SET seq=?, hash=? WHERE id=1', (fields['seq'], fields['hash']))
    except BaseException:
        try:
            db.execute('ROLLBACK TO audit_append')
            db.execute('RELEASE audit_append')
        except sqlite3.Error:
            pass
        raise
    db.execute('RELEASE audit_append')
    return _public(fields)


def record(store, **fields):
    """Append in its own transaction. Never raises: failures go to stderr, the ``write_failures`` counter and a durable gap spool.

    Call it outside any open business transaction on the same database (use ``append`` inside one), otherwise it
    waits for that transaction's lock. An event that could not be written is noted (action, actor, time, error type: never its
    content) in a small spool file beside the database; the next successful write, or the next start, records one ``audit.gap``
    event that says how many events were lost and when, so a lost event is visible in the log itself, also after a restart.
    """
    try:
        with store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            event = append(db, **fields)
    except Exception as error:
        with _failure_lock:
            _failures['count'] += 1
        print(f'[audit_store] could not record {fields.get("action")!r}: {type(error).__name__}: {error}', file=sys.stderr)
        _note_gap(store, fields, error)
        return None
    if _spool_path(store).exists():
        drain_gaps(store)
    return event


_gap_lock = threading.Lock()


def _spool_path(store):
    return Path(str(store.path) + '.audit-gaps.jsonl')


def _note_gap(store, fields, error):
    try:
        actor = fields.get('actor')
        entry = {'at': _now(), 'action': _text(fields.get('action')), 'actor_id': _text(actor.get('id') if isinstance(actor, dict) else actor) or 'system',
                 'ticket': _text(fields.get('ticket')), 'call_id': _text(fields.get('call_id')), 'run_id': _text(fields.get('run_id')), 'error': type(error).__name__}
        with _gap_lock, _spool_path(store).open('a', encoding='utf-8') as handle:
            handle.write(canonical_json(entry) + '\n')
    except Exception:
        pass        # the spool is best effort: it must never turn a lost event into a failed request


def drain_gaps(store):
    """Record one ``audit.gap`` event for the events lost by this process or an earlier one. Returns how many lost events it reported."""
    path = _spool_path(store)
    with _gap_lock:
        if not path.exists():
            return 0
        taken = path.with_name(path.name + '.reading')
        try:
            os.replace(path, taken)
        except OSError:
            return 0
    rows = []
    for line in taken.read_text(encoding='utf-8', errors='replace').splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if isinstance(entry, dict):
            rows.append(entry)
    if not rows:
        taken.unlink(missing_ok=True)
        return 0
    by_action = Counter(str(row.get('action')) for row in rows)
    try:
        with store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            append(db, actor=None, action='audit.gap', category='system', outcome='failure', source='system',
                   summary=f"{len(rows)} audit event{'' if len(rows) == 1 else 's'} could not be written between {rows[0].get('at')} and {rows[-1].get('at')}; only their action, actor and time were kept.",
                   details={'lost': len(rows), 'first_at': rows[0].get('at'), 'last_at': rows[-1].get('at'), 'by_action': dict(by_action), 'examples': rows[:10],
                            'note': 'These events are not in the log. Their business effects may have happened; check the workspace records.'})
    except Exception as error:
        print(f'[audit_store] could not record the audit gap: {type(error).__name__}: {error}', file=sys.stderr)
        with _gap_lock, path.open('a', encoding='utf-8') as handle:      # keep them for the next attempt
            handle.write(taken.read_text(encoding='utf-8', errors='replace'))
        taken.unlink(missing_ok=True)
        return 0
    taken.unlink(missing_ok=True)
    return len(rows)


# ---------------------------------------------------------------------------------------------------------------
# Reading
# ---------------------------------------------------------------------------------------------------------------

def get(store, event_id):
    with _reader(store) as db:
        row = db.execute('SELECT ' + ', '.join(COLUMNS) + ' FROM audit_events WHERE event_id=?', (str(event_id),)).fetchone()
    return _public(row) if row else None


def events_for_run(store, run_id, limit=MAX_PAGE):
    """Events sharing a run id, oldest first (at most ``limit``, default 200)."""
    with _reader(store) as db:
        rows = db.execute('SELECT ' + ', '.join(COLUMNS) + ' FROM audit_events WHERE run_id=? ORDER BY seq LIMIT ?',
                          (str(run_id), max(1, min(int(limit), MAX_PAGE)))).fetchall()
    return [_public(row) for row in rows]


def verify(store):
    """Recompute the whole chain and check the derived read model and the protection triggers. ``first_break`` is None or {seq, event_id, reason, detail}.

    Reasons: ``seq gap``, ``prev_hash mismatch``, ``hash mismatch``, ``head mismatch``, ``anchor mismatch`` (an event that was anchored
    outside the database, see ``anchor``, is no longer what it was, or an anchor was forged). ``head_seq`` and ``head_hash`` describe the last event
    actually stored (what an external anchor should record); ``events`` is the number of stored rows; ``write_failures`` counts ``record``
    failures in this process. ``valid`` is about the chain. Beside it:

    * ``read_model`` {consistent, mismatches, first_mismatch, phantom_rows}: every event must have exactly one search row (same time, same
      category/action/actor/outcome/source tuple, same search text) and no search row may exist without an event, because the audit views,
      exports, facets and dashboards read the search rows, not the events.
    * ``triggers`` {present, missing}: the append-only protection triggers.
    * ``healthy``: the chain is valid and the read model and triggers are intact."""
    checked_at = _now()
    first_break = None
    mismatches, first_mismatch = 0, None
    anchors = _read_anchors(store)
    with _reader(store) as db:
        db.execute('BEGIN')
        head = db.execute('SELECT seq, hash FROM audit_head WHERE id=1').fetchone()
        combos = {row['id']: (row['category'], row['action'], row['actor_id'], row['actor_name'], row['outcome'], row['source']) for row in db.execute('SELECT * FROM audit_combo')}
        cursor = db.execute('SELECT ' + ', '.join('e.' + column for column in COLUMNS) + ', s.combo AS s_combo, s.ts AS s_ts, s.text AS s_text '
                            'FROM audit_events e LEFT JOIN audit_search s ON s.seq = e.seq ORDER BY e.seq')
        previous = GENESIS_HASH
        expected = 1
        while first_break is None:
            rows = cursor.fetchmany(2000)
            if not rows:
                break
            for row in rows:
                if row['seq'] != expected:
                    first_break = {'seq': expected, 'event_id': None, 'reason': 'seq gap',
                                   'detail': f'Expected event {expected} but the next stored event is {row["seq"]}.'}
                elif row['prev_hash'] != previous:
                    first_break = {'seq': row['seq'], 'event_id': row['event_id'], 'reason': 'prev_hash mismatch',
                                   'detail': f'Event {row["seq"]} does not link to the hash of event {row["seq"] - 1}.'}
                elif compute_hash(row) != row['hash']:
                    first_break = {'seq': row['seq'], 'event_id': row['event_id'], 'reason': 'hash mismatch',
                                   'detail': f'Event {row["seq"]} was changed after it was recorded.'}
                if first_break:
                    break
                previous = row['hash']
                expected += 1
                if row['s_combo'] is None:
                    problem = 'no search row'
                elif combos.get(row['s_combo']) != (row['category'], row['action'], row['actor_id'], row['actor_name'], row['outcome'], row['source']):
                    problem = 'category, action, actor, outcome or source differ from the event'
                elif row['s_ts'] != row['recorded_at']:
                    problem = 'time differs from the event'
                elif row['s_text'] != _search_text(row):
                    problem = 'search text differs from the event'
                else:
                    problem = None
                if problem:
                    mismatches += 1
                    first_mismatch = first_mismatch or {'seq': row['seq'], 'reason': problem}
        total = db.execute('SELECT COUNT(*) FROM audit_events').fetchone()[0]
        last = db.execute('SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1').fetchone()
        anchored = _anchored_hashes(db, anchors) if first_break is None else {}
        phantom = db.execute('SELECT COUNT(*) FROM audit_search s WHERE NOT EXISTS (SELECT 1 FROM audit_events e WHERE e.seq = s.seq)').fetchone()[0]
        if phantom:
            first_mismatch = first_mismatch or {'seq': db.execute('SELECT MIN(s.seq) FROM audit_search s WHERE NOT EXISTS (SELECT 1 FROM audit_events e WHERE e.seq = s.seq)').fetchone()[0], 'reason': 'a search row without an event'}
        present = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='trigger'")}
    last_seq, last_hash = (last['seq'], last['hash']) if last else (0, GENESIS_HASH)
    if first_break is None:
        if head is None:
            first_break = {'seq': last_seq, 'event_id': None, 'reason': 'head mismatch', 'detail': 'The audit head row is missing.'}
        elif head['seq'] != last_seq:
            lowest = min(head['seq'], last_seq) + 1
            first_break = {'seq': lowest, 'event_id': None, 'reason': 'head mismatch',
                           'detail': f'The head records event {head["seq"]} but the last stored event is {last_seq}.'}
        elif head['hash'] != last_hash:
            first_break = {'seq': last_seq, 'event_id': None, 'reason': 'head mismatch',
                           'detail': f'The head hash does not match the last stored event ({last_seq}).'}
    anchor_report = _check_anchors(anchors, anchored) if first_break is None else {'problem': None}
    if anchor_report['problem']:
        first_break = {'seq': anchor_report['problem']['seq'], 'event_id': None, 'reason': 'anchor mismatch', 'detail': anchor_report['problem']['detail']}
    missing = sorted(_TRIGGER_NAMES - present)
    mismatches += phantom
    return {'valid': first_break is None, 'events': total, 'head_seq': last_seq, 'head_hash': last_hash,
            'first_break': first_break, 'checked_at': checked_at, 'write_failures': failure_count(),
            'anchor': {'anchors': len(anchors), 'last_seq': anchors[-1]['seq'] if anchors else None, 'ok': anchor_report['problem'] is None, 'keyed': bool(os.environ.get(ANCHOR_KEY_ENV))},
            'read_model': {'consistent': not mismatches, 'mismatches': mismatches, 'first_mismatch': first_mismatch, 'phantom_rows': phantom},
            'triggers': {'present': not missing, 'missing': missing},
            'healthy': first_break is None and not mismatches and not missing}


# ---------------------------------------------------------------------------------------------------------------
# External anchors: the chain proves itself only against something the database cannot rewrite
# ---------------------------------------------------------------------------------------------------------------

ANCHOR_KEY_ENV = 'CALDERWICK_AUDIT_ANCHOR_KEY'
_anchor_lock = threading.Lock()


def _anchor_path(store):
    return Path(str(store.path) + '.audit-anchors.jsonl')


def _anchor_mac(seq, digest, at):
    key = os.environ.get(ANCHOR_KEY_ENV)
    return hmac.new(key.encode('utf-8'), f'{seq}:{digest}:{at}'.encode('utf-8'), 'sha256').hexdigest() if key else None


def _read_anchors(store):
    path = _anchor_path(store)
    if not path.exists():
        return []
    anchors = []
    for line in path.read_text(encoding='utf-8', errors='replace').splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if isinstance(entry, dict) and isinstance(entry.get('seq'), int) and isinstance(entry.get('hash'), str):
            anchors.append(entry)
    return anchors


def anchor(store, report=None):
    """Append the verified head (sequence, hash, time, and a keyed MAC when ``CALDERWICK_AUDIT_ANCHOR_KEY`` is set) to an append-only file beside
    the database. Only a chain that verified is anchored, and only when it moved. ``verify`` then also fails when an anchored event was rewritten
    or the history was cut back below an anchor. Honest limit: whoever can rewrite the database AND this file (and has no key) can forge both;
    copy the file, or keep the key, somewhere the database host cannot write. Returns the entry written, or None."""
    report = report or verify(store)
    if not report['valid'] or not report['events']:
        return None
    with _anchor_lock:
        anchors = _read_anchors(store)
        if anchors and anchors[-1]['seq'] >= report['head_seq']:
            return None
        entry = {'seq': report['head_seq'], 'hash': report['head_hash'], 'at': _now()}
        mac = _anchor_mac(entry['seq'], entry['hash'], entry['at'])
        if mac:
            entry['mac'] = mac
        with _anchor_path(store).open('a', encoding='utf-8') as handle:
            handle.write(canonical_json(entry) + '\n')
    return entry


def _anchored_hashes(db, anchors):
    wanted = sorted({entry['seq'] for entry in anchors[-50:] + anchors[:1]})
    if not wanted:
        return {}
    return {row['seq']: row['hash'] for row in db.execute(f'SELECT seq, hash FROM audit_events WHERE seq IN ({",".join("?" * len(wanted))})', wanted)}


def _check_anchors(anchors, stored):
    key = os.environ.get(ANCHOR_KEY_ENV)
    for entry in anchors[:1] + anchors[-50:]:
        if key and entry.get('mac') is not None and not hmac.compare_digest(str(entry['mac']), _anchor_mac(entry['seq'], entry['hash'], entry.get('at')) or ''):
            return {'problem': {'seq': entry['seq'], 'detail': f'The anchor for event {entry["seq"]} does not carry a valid MAC: the anchor file was altered.'}}
        if stored.get(entry['seq']) != entry['hash']:
            return {'problem': {'seq': entry['seq'], 'detail': (f'Event {entry["seq"]} was anchored with another hash: it was rewritten after it was anchored.' if entry['seq'] in stored
                                                                  else f'Event {entry["seq"]} was anchored but is no longer in the log: the history was cut back.')}}
    return {'problem': None}


# ---------------------------------------------------------------------------------------------------------------
# Reconciling the legacy views with the chain
# ---------------------------------------------------------------------------------------------------------------

def reconcile(store):
    """Compare the mutable legacy tables that user-facing views read (workspace_events: People and access, Access history; verification_runs:
    the decision log) with the audit events that were recorded for the same facts. Returns
    ``{consistent, workspace_events: {rows, unaudited, mismatched, first_problem}, receipts: {runs, unaudited, mismatched, first_problem}}``.
    A forged actor, change or rule in those tables disagrees with the chain, which cannot be edited without breaking its hashes."""
    result = {'consistent': True,
              'workspace_events': {'rows': 0, 'unaudited': 0, 'mismatched': 0, 'first_problem': None},
              'receipts': {'runs': 0, 'unaudited': 0, 'mismatched': 0, 'first_problem': None}}
    with _reader(store) as db:
        db.execute('BEGIN')
        section = result['workspace_events']
        keyed = {row['legacy_key']: row for row in db.execute("SELECT legacy_key, actor_id, action, target_id, details FROM audit_events WHERE legacy_key LIKE 'workspace_events:%'")}
        for row in db.execute('SELECT id, actor_id, action, target, before_value, after_value FROM workspace_events ORDER BY id'):
            section['rows'] += 1
            event = keyed.get(legacy_key('workspace_events', row['id']))
            if event is None:
                section['unaudited'] += 1
                section['first_problem'] = section['first_problem'] or {'id': row['id'], 'reason': 'no audit event for this workspace event'}
                continue
            taxonomy = WORKSPACE_ACTIONS.get(row['action'], (row['action'], 'workspace'))[0]
            problem = None
            if event['actor_id'] != str(row['actor_id'])[:200]:
                problem = 'the actor differs from the audit event'
            elif event['action'] != taxonomy:
                problem = 'the action differs from the audit event'
            else:
                try:
                    stored = json.loads(event['details'])
                    if '_truncated' not in stored:
                        for column, key in (('before_value', 'before'), ('after_value', 'after')):
                            expected = _sanitize(_bound(_scrub(_jsonable(json.loads(row[column])))))
                            if canonical_json(stored.get(key)) != canonical_json(expected):
                                problem = f'the {key} value differs from the audit event'
                                break
                except (TypeError, ValueError):
                    pass            # a value that was never JSON is stored as text on both sides; nothing to compare
            if problem:
                section['mismatched'] += 1
                section['first_problem'] = section['first_problem'] or {'id': row['id'], 'reason': problem}
        section = result['receipts']
        try:
            runs = db.execute('SELECT run_id, receipt FROM verification_runs').fetchall()
        except sqlite3.Error:
            runs = []
        recorded = {}
        for event in db.execute("SELECT run_id, action, source, details FROM audit_events WHERE run_id IS NOT NULL AND action IN ('verification.completed','verification.escalated','verification.confirmed')"):
            recorded.setdefault(event['run_id'], []).append(event)
        for run in runs:
            section['runs'] += 1
            try:
                receipt = json.loads(run['receipt'])
                rule, approved = receipt.get('rule'), receipt.get('human_decision') == 'approved'
            except (TypeError, ValueError, AttributeError):
                continue
            events = recorded.get(run['run_id'], [])
            if not events:
                section['unaudited'] += 1
                section['first_problem'] = section['first_problem'] or {'run_id': run['run_id'], 'reason': 'no verification event for this run'}
                continue
            problem = None
            rules = set()
            for event in events:
                if event['action'] in ('verification.completed', 'verification.escalated'):
                    try:
                        rules.add(json.loads(event['details']).get('rule'))
                    except (TypeError, ValueError):
                        pass
            if rules and rule not in rules:
                problem = 'the rule differs from the audit events'
            elif approved and any(event['source'] == 'live' for event in events) and not any(event['action'] in ('verification.confirmed', 'verification.escalated') for event in events):
                problem = 'the receipt says approved but no confirmation was recorded'
            if problem:
                section['mismatched'] += 1
                section['first_problem'] = section['first_problem'] or {'run_id': run['run_id'], 'reason': problem}
    result['consistent'] = not any(result[name][field] for name in ('workspace_events', 'receipts') for field in ('unaudited', 'mismatched'))
    return result


def _values(value):
    if value is None or value == '':
        return []
    items = [value] if isinstance(value, str) else list(value) if isinstance(value, (list, tuple, set, frozenset)) else [value]
    return [text for text in (_text(item) for item in items[:50]) if text]


def _compile(filters):
    """Turn filter arguments into WHERE conditions over audit_search (cheap conditions first, text last)."""
    unknown = set(filters) - set(FILTERS)
    if unknown:
        raise ValueError('Unknown audit filter: ' + ', '.join(sorted(unknown)))
    conds, params = [], []
    dims = [(column, _values(filters.get(column))) for column in _DIMENSIONS]
    dims = [(column, values) for column, values in dims if values]
    if dims:
        conds.append('combo IN (SELECT id FROM audit_combo WHERE ' + ' AND '.join(f'{column} IN ({",".join("?" * len(values))})' for column, values in dims) + ')')
        for _, values in dims:
            params.extend(values)
    if filters.get('since') not in (None, ''):
        conds.append('ts >= ?')
        params.append(_iso(filters['since']))
    if filters.get('until') not in (None, ''):
        conds.append('ts <= ?')
        params.append(_iso(filters['until'], upper_bound=True))
    ids = [(column, _text(filters.get(column))) for column in _ID_FILTERS]
    ids = [(column, value) for column, value in ids if value]
    if ids:
        conds.append('seq IN (SELECT seq FROM audit_events WHERE ' + ' AND '.join(f'{column}=?' for column, _ in ids) + ')')
        params.extend(value for _, value in ids)
    words = str(filters.get('q') or '').lower().split()
    if len(words) > MAX_SEARCH_WORDS or any(len(word) > MAX_SEARCH_WORD_CHARS for word in words):
        raise ValueError(f'Search for at most {MAX_SEARCH_WORDS} words of up to {MAX_SEARCH_WORD_CHARS} characters each.')   # rejected, never silently shortened
    tokens = words
    for token in tokens:
        conds.append('instr(text, ?) > 0')
        params.append(token)
    return {'conds': conds, 'params': params, 'text': bool(tokens)}


def _where(spec, extra=()):
    conds = list(spec['conds']) + [condition for condition, _ in extra]
    return (' WHERE ' + ' AND '.join(conds)) if conds else ''


def _page_seqs(db, spec, take, *, before=None, after=None, upto=None, descending=True):
    extra = []
    if before is not None:
        extra.append(('seq < ?', before))
    if after is not None:
        extra.append(('seq > ?', after))
    if upto is not None:
        extra.append(('seq <= ?', upto))
    sql = f'SELECT seq FROM audit_search NOT INDEXED{_where(spec, extra)} ORDER BY seq {"DESC" if descending else "ASC"} LIMIT ?'
    return [row[0] for row in db.execute(sql, spec['params'] + [value for _, value in extra] + [take])]


def _events_by_seq(db, seqs, descending=True):
    if not seqs:
        return []
    rows = db.execute('SELECT ' + ', '.join(COLUMNS) + f' FROM audit_events WHERE seq IN ({",".join("?" * len(seqs))}) ORDER BY seq {"DESC" if descending else "ASC"}', list(seqs)).fetchall()
    return [_public(row) for row in rows]


def _facets(db, counts):
    names = {row['id']: row for row in db.execute('SELECT id, category, action, actor_id, actor_name, outcome, source FROM audit_combo')}
    tallies = {'category': Counter(), 'action': Counter(), 'actor': Counter(), 'outcome': Counter(), 'source': Counter()}
    actor_labels = {}
    for combo, count in counts.items():
        row = names.get(combo)
        if not row:
            continue
        for facet, value in (('category', row['category']), ('action', row['action']), ('actor', row['actor_id']),
                             ('outcome', row['outcome']), ('source', row['source'])):
            tallies[facet][value] += count
        best = actor_labels.get(row['actor_id'])
        if best is None or count > best[0]:
            actor_labels[row['actor_id']] = (count, row['actor_name'])
    action_category = {row['action']: row['category'] for row in names.values()}

    def ordered(counter, limit=None):
        pairs = sorted(counter.items(), key=lambda pair: (-pair[1], pair[0]))
        return pairs[:limit] if limit else pairs

    return {
        'category': [{'value': value, 'count': count, 'label': CATEGORIES.get(value, value)} for value, count in ordered(tallies['category'])],
        'action': [{'value': value, 'count': count, 'label': CATALOG.get(value, {}).get('label', value), 'category': action_category.get(value)} for value, count in ordered(tallies['action'], 20)],
        'actor': [{'value': value, 'count': count, 'label': actor_labels.get(value, (0, value))[1]} for value, count in ordered(tallies['actor'], 20)],
        'outcome': [{'value': value, 'count': count} for value, count in ordered(tallies['outcome'])],
        'source': [{'value': value, 'count': count} for value, count in ordered(tallies['source'])],
    }


def query(store, *, q=None, category=None, action=None, actor_id=None, outcome=None, source=None, call_id=None,
          ticket=None, run_id=None, case_id=None, batch_id=None, since=None, until=None, limit=50, before_seq=None):
    """Filtered, newest-first page plus the total and facet counts for the whole filtered set.

    ``before_seq`` is a keyset cursor (events with a lower seq); ``next_before_seq`` is None on the last page.
    ``total`` and ``facets`` ignore the cursor and the limit. Filters are exact matches (a list means any of);
    ``q`` is a case-insensitive substring search over summary, action, actor, ticket, call, run, case, batch and
    target ids (every whitespace-separated word must match); ``since``/``until`` take ISO dates or times
    (a date-only ``until`` includes the whole day).
    """
    try:
        limit = max(1, min(int(limit), MAX_PAGE))
        before = None if before_seq in (None, '') else int(before_seq)
    except (TypeError, ValueError):
        raise ValueError('Use whole numbers for limit and before_seq.') from None
    spec = _compile({'q': q, 'category': category, 'action': action, 'actor_id': actor_id, 'outcome': outcome,
                     'source': source, 'call_id': call_id, 'ticket': ticket, 'run_id': run_id, 'case_id': case_id,
                     'batch_id': batch_id, 'since': since, 'until': until})
    with _reader(store) as db:
        db.execute('BEGIN')  # one read snapshot: total, facets, page and events always agree, even while events are appended
        if spec['text']:
            # One scan of the compact search rows yields the facet counts and the page together.
            counts, seqs = Counter(), []
            cursor = db.execute(f'SELECT seq, combo FROM audit_search NOT INDEXED{_where(spec)} ORDER BY seq DESC', spec['params'])
            while True:
                rows = cursor.fetchmany(4000)
                if not rows:
                    break
                for seq, combo in rows:
                    counts[combo] += 1
                    if (before is None or seq < before) and len(seqs) <= limit:
                        seqs.append(seq)
        else:
            counts = dict(db.execute(f'SELECT combo, COUNT(*) FROM audit_search{_where(spec)} GROUP BY combo', spec['params']).fetchall())
            seqs = _page_seqs(db, spec, limit + 1, before=before) if counts else []
        events = _events_by_seq(db, seqs[:limit])
        facets = _facets(db, counts)
    return {'events': events, 'total': sum(counts.values()), 'facets': facets,
            'next_before_seq': events[-1]['seq'] if len(seqs) > limit and events else None}


_FORMULA_START = ('=', '+', '-', '@', '\t', '\r')


def _flat(event):
    row = {column: event[column] for column in COLUMNS}
    row['details'] = canonical_json(event['details'])
    for column, value in row.items():
        if isinstance(value, str) and value.startswith(_FORMULA_START):
            row[column] = "'" + value
    return row


def export_rows(store, *, limit=None, order='desc', flatten=True, upto=None, **filters):
    """Stream matching events in bounded batches (each batch uses a short-lived connection, so the iterator is safe
    to consume across threads). ``flatten=True`` yields CSV-ready dicts: ``details`` becomes a JSON string and cells
    that start with a spreadsheet formula character get a leading apostrophe. ``flatten=False`` yields the events
    exactly as ``query`` returns them (use it for JSON lines and for re-verifying hashes). Filters as in ``query``.
    Validation happens immediately; rows are produced lazily. ``upto`` bounds the export to events up to that sequence number (default: the
    newest event when the first row is produced); a caller that records its own start event passes the sequence it read BEFORE writing it, so
    the file never contains its own export.
    """
    if order not in ('asc', 'desc'):
        raise ValueError('order must be asc or desc.')
    spec = _compile(filters)
    cap = None if limit in (None, '') else max(1, int(limit))
    descending = order == 'desc'

    def rows():
        bound = upto
        if bound is None:
            with _reader(store) as db:
                bound = db.execute('SELECT MAX(seq) FROM audit_events').fetchone()[0] or 0
        cursor, emitted = None, 0
        while True:
            take = 500 if cap is None else min(500, cap - emitted)
            if take <= 0:
                return
            with _reader(store) as db:
                seqs = _page_seqs(db, spec, take, before=cursor if descending else None, after=None if descending else cursor,
                                  upto=bound, descending=descending)
                events = _events_by_seq(db, seqs, descending)
            for event in events:
                yield _flat(event) if flatten else event
            emitted += len(events)
            if len(events) < take:
                return
            cursor = events[-1]['seq']

    return rows()


# ---------------------------------------------------------------------------------------------------------------
# Human summaries for Workspace._event actions
# ---------------------------------------------------------------------------------------------------------------

_CONNECTOR_LABELS = {'peoplesoft': 'PeopleSoft', 'crowdstrike': 'CrowdStrike Falcon', 'okta': 'Okta',
                     'teams': 'Microsoft Teams', 'slack': 'Slack', 'email': 'Email', 'web': 'Web Request'}
_ACTION_KIND_LABELS = {'request': 'web request', 'email': 'email', 'message': 'instant message'}


def _dict(value):
    return value if isinstance(value, dict) else {}


def _role_label(role):
    return _roles().get(role, {}).get('label') or (str(role) if role else 'no role')


def _group_label(group):
    return _groups().get(group, {}).get('name') or str(group)


def _list_text(items, mapper=str):
    items = [mapper(item) for item in (items if isinstance(items, (list, tuple)) else [items]) if item not in (None, '')]
    return ', '.join(items) if items else 'none'


def _assignment_value(key, value, names):
    if value in (None, ''):
        return 'nobody' if key == 'assigned_to' else 'unset'
    if key == 'group_id':
        return _group_label(value)
    return names.get(value) or str(value) if key == 'assigned_to' else str(value)


def _excerpt(value, limit=160):
    text = ' '.join(str(value or '').split())
    return text if len(text) <= limit else text[:limit - 3] + '...'


def describe(action, target, before, after, names=None):
    """One clear sentence for a workspace event. ``names`` optionally maps user ids to display names.

    Accepts the workspace names (``flow.draft_saved``) and the taxonomy names (``policy.saved``). Unknown actions
    get a generic sentence; this function never raises.
    """
    try:
        return _describe(str(action), target, before, after, _dict(names))
    except Exception:
        return f'Recorded workspace change {action}' + (f' on {target}.' if target else '.')


def _describe(action, target, before, after, names):
    b, a = _dict(before), _dict(after)
    who = lambda ident: names.get(ident) or (str(ident) if ident else 'nobody')
    if action == 'access.updated':
        parts = []
        if b.get('role') != a.get('role'):
            parts.append(f"role changed from {_role_label(b.get('role'))} to {_role_label(a.get('role'))}")
        if sorted(b.get('groups') or []) != sorted(a.get('groups') or []):
            parts.append(f"groups changed from {_list_text(b.get('groups'), _group_label)} to {_list_text(a.get('groups'), _group_label)}")
        if b.get('active') != a.get('active'):
            parts.append('account reactivated' if a.get('active') else 'account deactivated')
        return f"Changed access for {who(target)}: {'; '.join(parts) or 'saved with no effective change'}."
    if action == 'ticket.assignment_updated':
        parts = [f'{label} changed from {_assignment_value(key, b.get(key), names)} to {_assignment_value(key, a.get(key), names)}'
                 for key, label in (('group_id', 'group'), ('assigned_to', 'assignee'), ('priority', 'priority')) if key in a or key in b]
        return f"Updated ticket {target}: {'; '.join(parts) or 'no field changes'}."
    if action == 'action.executed':
        kind = _ACTION_KIND_LABELS.get(a.get('kind'), a.get('kind') or 'action')
        connection = _CONNECTOR_LABELS.get(a.get('connection_id'), a.get('connection_id') or 'a connection')
        return f"Executed a reviewed {kind} action through {connection} in {a.get('mode') or 'unknown'} mode; result {a.get('status') or 'unknown'} (run {target})."
    if action == 'action.requested':
        kind = _ACTION_KIND_LABELS.get(a.get('kind'), a.get('kind') or 'action')
        connection = _CONNECTOR_LABELS.get(a.get('connection_id'), a.get('connection_id') or 'a connection')
        return (f"Requested a reviewed {kind} action through {connection} in {a.get('mode') or 'unknown'} mode (run {target}). "
                'This is recorded before the delivery is attempted: a request with no later result means the outcome is unknown.')
    if action == 'connector.updated':
        name = a.get('name') or b.get('name') or _CONNECTOR_LABELS.get(target, target)
        parts = []
        if b.get('name') != a.get('name') and b.get('name'):
            parts.append(f"renamed from {b.get('name')} to {a.get('name')}")
        if b.get('enabled') != a.get('enabled'):
            parts.append('connection enabled' if a.get('enabled') else 'connection disabled')
        if b.get('owner_group') != a.get('owner_group'):
            parts.append(f"owner group changed from {_group_label(b.get('owner_group'))} to {_group_label(a.get('owner_group'))}")
        if sorted(b.get('operations') or []) != sorted(a.get('operations') or []):
            parts.append(f"operations changed from {_list_text(b.get('operations'))} to {_list_text(a.get('operations'))}")
        old, new = _dict(b.get('settings')), _dict(a.get('settings'))
        if old.get('delivery_mode') != new.get('delivery_mode'):
            parts.append(f"delivery mode changed from {old.get('delivery_mode') or 'unset'} to {new.get('delivery_mode') or 'unset'}")
        other = sorted(key for key in set(old) | set(new) if key != 'delivery_mode' and old.get(key) != new.get(key))
        if other:
            parts.append('settings changed (' + ', '.join(other) + ')')
        if b.get('description') != a.get('description'):
            parts.append('notes updated')
        return f"Updated the {name} connection: {'; '.join(parts) or 'saved with no other changes'} (version {b.get('version')} to {a.get('version')})."
    if action == 'connector.checked':
        name = _CONNECTOR_LABELS.get(target, target)
        return f"Checked the {name} connection adapter (version {a.get('version')}): {a.get('status') or 'no result'}."
    if action == 'confidence.profile_activated':
        old, new = _dict(b.get('weights')), _dict(a.get('weights'))
        changes = [f'{key} {old.get(key)} to {new[key]}' for key in sorted(new) if old.get(key) != new[key]]
        text = f"Activated confidence profile version {a.get('version', target)} (previously {b.get('version')}); " + (f"weights changed: {', '.join(changes)}" if changes else 'weights unchanged') + '.'
        return text + (f" Rationale: {_excerpt(a['rationale'])}" if a.get('rationale') else '')
    if action == 'policy.bootcamp_migrated':
        return f"Migrated ticket verification to \"{a.get('name')}\" and enabled it; the previous policy was kept as a saved draft."
    if action == 'policy.baseline_recovered':
        return f"Recovered the baseline policy \"{a.get('name')}\" by restoring its two required connections (version {b.get('version')} to {a.get('version')}); the original document was retained."
    if action == 'policy.enabled':
        return f"Enabled ticket policy \"{a.get('name')}\" (saved version {a.get('version')}); it now governs ticket verification."
    if action == 'policy.disabled':
        return f"Disabled ticket policy \"{a.get('name')}\"; no ticket policy is enabled until one is turned on."
    if action in ('flow.draft_saved', 'policy.saved'):
        if b.get('version') is None:
            return f"Created policy draft \"{a.get('name')}\" (version {a.get('version')})."
        return f"Saved policy draft \"{a.get('name')}\" as version {a.get('version')} (was {b.get('version')})."
    if action in ('flow.agent_generated', 'policy.agent_generated'):
        task = {'manager': 'manager approval request', 'escalation': 'IAM escalation report'}.get(a.get('task'), a.get('task') or 'message')
        return f"Generated a {task} draft for {a.get('call_id')} in Policy Lab ({a.get('mode')}); nothing was sent."
    return f'Recorded workspace change {action}' + (f' on {target}.' if target else '.')


def _collect_names(db, *values):
    found = set()

    def walk(value, depth=0):
        if depth > 4 or len(found) > 40:
            return
        if isinstance(value, str) and 0 < len(value) <= 80:
            found.add(value)
        elif isinstance(value, dict):
            for item in value.values():
                walk(item, depth + 1)
        elif isinstance(value, (list, tuple)):
            for item in value:
                walk(item, depth + 1)

    for value in values:
        walk(value)
    if not found:
        return {}
    try:
        rows = db.execute(f'SELECT id, name FROM users WHERE id IN ({",".join("?" * len(found))})', sorted(found)).fetchall()
    except sqlite3.Error:
        return {}
    return {row[0]: row[1] for row in rows}


def workspace_event_fields(db, actor, action, target, before, after, *, recorded_at=None, workspace_event_id=None, source='live', run_id=None, extra=None):
    """Map one Workspace._event call onto ``append`` arguments (also used by the legacy import). ``run_id`` links the event to a verification run
    and ``extra`` adds keys to its details (for example the cause of a ticket hand-off)."""
    action = str(action)
    mapped = WORKSPACE_ACTIONS.get(action)
    taxonomy, target_type = mapped if mapped else (action, 'workspace')
    status = _dict(after).get('status')
    outcome = 'success'
    if (taxonomy == 'connector.checked' and status not in (None, 'passed')) or (taxonomy == 'action.executed' and status not in (None, 'succeeded')):
        outcome = 'failure'
    call_id = None
    if taxonomy == 'ticket.assignment_updated':
        call_id = target
    elif taxonomy == 'policy.agent_generated':
        call_id = _dict(after).get('call_id')
    return {
        'actor': actor, 'action': taxonomy, 'category': CATALOG[taxonomy]['category'] if mapped else 'system',
        'summary': describe(action, target, before, after, names=_collect_names(db, target, before, after)),
        'outcome': outcome, 'target_type': target_type, 'target_id': target, 'call_id': call_id, 'source': source,
        'details': {'workspace_action': action, 'target': target, 'before': before, 'after': after, **(extra or {})},
        'run_id': run_id, 'recorded_at': recorded_at,
        'legacy_key': legacy_key('workspace_events', workspace_event_id) if workspace_event_id is not None else None,
    }


def workspace_event(db, actor, action, target, before, after, *, recorded_at=None, workspace_event_id=None, source='live', run_id=None, extra=None):
    """Audit one workspace mutation on the caller's connection (called by Workspace._event)."""
    return append(db, **workspace_event_fields(db, actor, action, target, before, after, recorded_at=recorded_at,
                                              workspace_event_id=workspace_event_id, source=source, run_id=run_id, extra=extra))


# ---------------------------------------------------------------------------------------------------------------
# One-time import of the pre-audit records
# ---------------------------------------------------------------------------------------------------------------

_DECISIONS = {'grant_1h': 'grant', 'escalate_dana': 'dana', 'route_crowdstrike': 'soc', 'not_in_scope': 'out_of_scope'}
_DECISION_TEXT = {'grant': '1-hour exception proposal', 'dana': 'escalation to IAM', 'soc': 'route to the security team',
                  'out_of_scope': 'standard IT queue'}
_HUMAN_TEXT = {'pending': 'awaiting analyst review', 'approved': 'approved by the analyst', 'not_required': 'no analyst review required'}
_PHONE_TEXT = {'mobile_phone': 'mobile', 'alternate_phone': 'alternate', 'work_phone': 'work'}
_SKIPPED_STREAMS = {
    'escalations': 'Hand-off mirror that duplicates the committed decision and confirmation.',
    'soc_routes': 'Hand-off mirror that duplicates the committed decision and confirmation.',
    'manager_requests': 'Folded into verification.completed details; the taxonomy has no separate manager action.',
}
_MAPPED_STREAMS = {'identity_events', 'ticket_notes', 'drafts', 'draft_reviews', 'confirmations', 'exceptions', 'callbacks', 'decisions'}


def _outbox_dir(root):
    if root is None:
        return None
    base = Path(root)
    return base / 'outbox' if (base / 'outbox').is_dir() else base


def _read_stream(directory, stream):
    """Parsed rows of one outbox JSONL stream plus the number of unusable lines."""
    path = directory / f'{stream}.jsonl' if directory else None
    if not path or not path.exists():
        return [], 0
    rows, bad = [], 0
    for line in path.read_text(encoding='utf-8', errors='replace').splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except ValueError:
            bad += 1
            continue
        if isinstance(row, dict):
            rows.append(row)
        else:
            bad += 1
    return rows, bad


def _row_key(stream, row):
    key = row.get('_record_key')
    if not key:
        key = hashlib.sha256(canonical_json(_jsonable(row)).encode('utf-8')).hexdigest()[:32]
    return legacy_key(stream, key)


def _ref(ticket, call_id):
    return ticket or call_id or 'an unknown ticket'


def _exception_size(row):
    if row.get('minutes') is None or row.get('authenticators') is None:
        return ''
    return f'{row["minutes"]}-minute, {row["authenticators"]}-authenticator '


def _stamp(*candidates):
    for value in candidates:
        if value:
            try:
                return _iso(value)
            except ValueError:
                continue
    return None


def backfill(store, outbox_root=None):
    """One-time import of the records that predate the audit store. Idempotent.

    ``outbox_root`` is the project root that holds ``outbox/`` (``audit.ROOT``); a folder that directly contains the
    ``*.jsonl`` streams also works. Everything happens in one transaction: the ``audit_migrations`` marker and the
    unique ``legacy_key`` make a second call a no-op, and a failure imports nothing. Events keep their original
    timestamps, carry ``source='imported'`` and are appended in chronological order; one ``audit.imported`` summary
    event closes the import. Returns ``{imported, skipped, already_run, sources: {name: {imported, skipped, note}}}``.
    """
    ensure_store(store)
    directory = _outbox_dir(outbox_root)
    with store.connect() as db:
        db.row_factory = sqlite3.Row
        db.execute('BEGIN IMMEDIATE')
        if db.execute('SELECT 1 FROM audit_migrations WHERE name=?', (MIGRATION_BACKFILL,)).fetchone():
            return {'imported': 0, 'skipped': 0, 'already_run': True, 'sources': {}}
        # A run that was audited live already has its events: its outbox rows are mirrors of them. Importing those would record the same
        # thing twice, which is what a late or repeated import (a failed first start, a deleted marker, an earlier script) would otherwise do.
        live_runs = {row[0] for row in db.execute("SELECT DISTINCT run_id FROM audit_events WHERE source='live' AND category='verification' AND run_id IS NOT NULL")}
        candidates, sources = _collect(db, directory, live_runs)
        existing = {row[0] for row in db.execute('SELECT legacy_key FROM audit_events WHERE legacy_key IS NOT NULL')}
        by_action = Counter()
        candidates.sort(key=lambda item: (item['at'], item['rank'], item['order']))
        for item in candidates:
            fields = item['fields']
            stats = sources[item['source']]
            if fields['legacy_key'] in existing:
                stats['skipped'] += 1
                stats.setdefault('note', 'Already present in the audit log (duplicate).')
                continue
            fields['recorded_at'] = item['at']
            try:
                append(db, **fields)       # a failed append rolls back its own savepoint: one bad record never takes the import down
            except _DATA_ERRORS as error:
                _quarantine(stats, error)
                continue
            existing.add(fields['legacy_key'])
            stats['imported'] += 1
            by_action[fields['action']] += 1
        imported = sum(stats['imported'] for stats in sources.values())
        skipped = sum(stats['skipped'] for stats in sources.values())
        quarantined = sum(stats.get('quarantined', 0) for stats in sources.values())
        parts = ', '.join(f'{name} {stats["imported"]}' for name, stats in sources.items() if stats['imported'])
        summary = (f'Imported {imported} existing records into the audit log ({parts}); {skipped} skipped as duplicates or unmapped.'
                   if imported else f'No existing records needed importing; {skipped} skipped as duplicates or unmapped.')
        if quarantined:
            summary += f' {quarantined} malformed record(s) were quarantined instead of imported.'
        event = append(db, actor=None, action='audit.imported', category='system', outcome='info', summary=summary,
                       source='system', details={'migration': MIGRATION_BACKFILL, 'imported': imported, 'skipped': skipped, 'quarantined': quarantined,
                                                 'by_source': sources, 'by_action': dict(by_action),
                                                 'note': 'Imported events keep their original timestamps and carry source=imported.'})
        db.execute('INSERT INTO audit_migrations(name, applied_at, detail) VALUES(?,?,?)', (MIGRATION_BACKFILL, _now(), canonical_json({'imported': imported, 'skipped': skipped, 'quarantined': quarantined})))
    return {'imported': imported, 'skipped': skipped, 'quarantined': quarantined, 'already_run': False, 'sources': sources, 'summary_event_id': event['event_id']}


# Malformed DATA is quarantined record by record; anything else (a locked or full database, a bug) aborts the whole import and rolls it back,
# so nothing is ever half-imported behind a marker.
_DATA_ERRORS = (ValueError, TypeError, KeyError, AttributeError, IndexError, UnicodeError, sqlite3.IntegrityError)


def _quarantine(stats, error):
    """Count one record that could not be imported and keep a short, content-free reason (never the record itself)."""
    stats['skipped'] += 1
    stats['quarantined'] = stats.get('quarantined', 0) + 1
    samples = stats.setdefault('quarantine', [])
    if len(samples) < 3:
        samples.append(f'{type(error).__name__}: {error}'[:160])
    stats.setdefault('note', 'Records that could not be imported were quarantined; see quarantine.')


def _collect(db, directory, live_runs=frozenset()):
    """The import candidates of every source. A record that cannot be turned into an event is quarantined on its own (counted, reason kept,
    content never copied); it never stops the rest. Records of runs in ``live_runs`` are skipped: the live events are their record."""
    candidates, sources, counter = [], {}, [0]

    def source(name):
        return sources.setdefault(name, {'imported': 0, 'skipped': 0})

    def add(name, rank, at, fields):
        counter[0] += 1
        source(name)
        candidates.append({'at': at, 'rank': rank, 'order': counter[0], 'source': name, 'fields': dict(fields, source='imported')})

    def quarantine(name, error):
        _quarantine(source(name), error)

    def mirrored(name, run_id):
        if isinstance(run_id, str) and run_id in live_runs:
            stats = source(name)
            stats['skipped'] += 1
            stats['note'] = 'Run already audited live: this outbox row mirrors live events, so importing it would record it twice.'
            return True
        return False

    users_by_id, users_by_name = {}, {}
    for row in db.execute('SELECT id, name FROM users'):
        users_by_id[row['id']] = row['name']
        users_by_name[row['name'].lower()] = row['id']
    started = _now()

    def actor_for(analyst_id=None, analyst=None):
        if analyst_id and analyst_id in users_by_id:
            return {'id': analyst_id}
        if analyst and analyst.lower() in users_by_name:
            return {'id': users_by_name[analyst.lower()]}
        if analyst_id or analyst:
            return {'id': analyst_id or 'unknown', 'name': analyst or analyst_id}
        return None

    # 1. workspace_events (already-audited live rows carry the same legacy key and are skipped later)
    for row in db.execute('SELECT * FROM workspace_events ORDER BY id'):
        try:
            def parse(text):
                try:
                    return json.loads(text)
                except (TypeError, ValueError):
                    return text
            fields = workspace_event_fields(db, {'id': row['actor_id']}, row['action'], row['target'], parse(row['before_value']),
                                            parse(row['after_value']), workspace_event_id=row['id'], source='imported')
            add('workspace_events', 0, _stamp(row['recorded_at']) or started, fields)
        except _DATA_ERRORS as error:
            quarantine('workspace_events', error)

    # 2. committed receipts, then decisions-only runs (never both for the same run)
    runs, call_tickets = {}, {}

    def note_run(run_id, receipt, at, origin):
        runs[run_id] = {'ticket': receipt.get('ticket'), 'call_id': receipt.get('call_id'), 'at': at,
                        'actor': actor_for(receipt.get('analyst_id'), receipt.get('analyst'))}
        if receipt.get('call_id') and receipt.get('ticket'):
            call_tickets.setdefault(receipt['call_id'], receipt['ticket'])
        add(origin, 4, at, _completed_fields(run_id, receipt, at, origin, runs[run_id]))
        if receipt.get('rule') == 'ANALYST':
            add(origin, 3, at, _escalated_fields(run_id, receipt, runs[run_id]))

    try:
        stored = db.execute('SELECT run_id, call_id, receipt, recorded_at FROM verification_runs ORDER BY recorded_at, rowid').fetchall()
    except sqlite3.Error:
        stored = None
        source('verification_runs')['note'] = 'No verification_runs table to import.'
    for row in stored or []:
        try:
            receipt = json.loads(row['receipt'])
        except ValueError:
            source('verification_runs')['skipped'] += 1
            continue
        try:
            if not isinstance(receipt, dict):
                raise TypeError('the receipt is not an object')
            if mirrored('verification_runs', row['run_id']):
                continue
            receipt.setdefault('call_id', row['call_id'])
            note_run(row['run_id'], receipt, _stamp(receipt.get('recorded_at'), row['recorded_at']) or started, 'verification_runs')
        except _DATA_ERRORS as error:
            quarantine('verification_runs', error)

    decisions, bad = _read_stream(directory, 'decisions')
    source('decisions')['skipped'] += bad
    for row in decisions:
        try:
            run_id = row.get('run_id')
            if not run_id:
                source('decisions')['skipped'] += 1
                source('decisions')['note'] = 'Rows without a run id cannot be imported.'
                continue
            if run_id in runs:
                source('decisions')['skipped'] += 1
                source('decisions')['note'] = 'Run already imported from verification_runs (duplicate); the committed receipt wins.'
                continue
            if mirrored('decisions', run_id):
                continue
            note_run(run_id, row, _stamp(row.get('recorded_at')) or started, 'decisions')
        except _DATA_ERRORS as error:
            quarantine('decisions', error)

    # 3. the remaining streams
    def stream(name):
        rows, unusable = _read_stream(directory, name)
        source(name)['skipped'] += unusable
        return rows

    def run_info(row):
        info = runs.get(row.get('run_id')) or {}
        call_id = row.get('call_id') or info.get('call_id')
        return info, call_id, row.get('ticket') or info.get('ticket') or call_tickets.get(call_id)

    for row in stream('identity_events'):
        try:
            action = {'sign_in': 'auth.sign_in', 'sign_out': 'auth.sign_out'}.get(row.get('action'))
            actor = actor_for(row.get('analyst_id'), row.get('analyst'))
            if not action:
                source('identity_events')['skipped'] += 1
                continue
            name = (actor or {}).get('name') or users_by_id.get((actor or {}).get('id')) or row.get('analyst') or 'An unknown user'
            add('identity_events', 1, _stamp(row.get('recorded_at')) or started,
                {'actor': actor, 'action': action, 'summary': f'{name} signed {"in" if action == "auth.sign_in" else "out"}.',
                 'target_type': 'session', 'details': {'analyst': row.get('analyst')}, 'legacy_key': _row_key('identity_events', row)})
        except _DATA_ERRORS as error:
            quarantine('identity_events', error)
    for row in stream('ticket_notes'):
        try:
            info, call_id, ticket = run_info(row)
            text = str(row.get('text') or '')
            who = row.get('analyst') or 'An analyst'
            add('ticket_notes', 1, _stamp(row.get('created_at'), row.get('recorded_at')) or started,
                {'actor': actor_for(row.get('analyst_id'), row.get('analyst')), 'action': 'ticket.note_added', 'ticket': ticket, 'call_id': call_id,
                 'target_type': 'ticket', 'target_id': call_id, 'summary': f'{who} added an internal note to {_ref(ticket, call_id)} ({len(text)} characters).',
                 'details': {'note_id': row.get('note_id'), 'chars': len(text), 'text_sha256': hashlib.sha256(text.encode('utf-8')).hexdigest()},
                 'legacy_key': _row_key('ticket_notes', row)})
        except _DATA_ERRORS as error:
            quarantine('ticket_notes', error)
    for row in stream('callbacks'):
        try:
            if mirrored('callbacks', row.get('run_id')):
                continue
            info, call_id, ticket = run_info(row)
            phone = _PHONE_TEXT.get(row.get('number_type'), str(row.get('number_type') or 'HR'))
            result = 'the employee confirmed' if row.get('confirmed') else 'the employee denied the request' if row.get('denied') else 'no confirmation'
            add('callbacks', 2, _stamp(row.get('recorded_at')) or info.get('at') or started,
                {'actor': info.get('actor'), 'action': 'verification.callback_dialed', 'ticket': ticket, 'call_id': call_id, 'run_id': row.get('run_id'),
                 'target_type': 'verification_run', 'target_id': row.get('run_id'),
                 'summary': f'Dialed the HR {phone} number for {_ref(ticket, call_id)}: answered by {row.get("answered_by") or "nobody"}; {result}.',
                 'details': {'number_type': row.get('number_type'), 'answered_by': row.get('answered_by'), 'confirmed': row.get('confirmed'), 'denied': row.get('denied')},
                 'legacy_key': _row_key('callbacks', row)})
        except _DATA_ERRORS as error:
            quarantine('callbacks', error)
    for row in stream('drafts'):
        try:
            if mirrored('drafts', row.get('run_id')):
                continue
            info, call_id, ticket = run_info(row)
            add('drafts', 3, _stamp(row.get('recorded_at')) or info.get('at') or started,
                {'actor': info.get('actor'), 'action': 'verification.draft_generated', 'ticket': ticket, 'call_id': call_id, 'run_id': row.get('run_id'),
                 'target_type': 'draft', 'target_id': row.get('draft_id'),
                 'summary': f'Generated the legacy four-message draft bundle for {_ref(ticket, call_id)} ({row.get("mode") or "mode not recorded"}); nothing was sent.',
                 'details': {'draft_id': row.get('draft_id'), 'kind': 'bundle', 'mode': row.get('mode'), 'model_calls': row.get('model_calls'), 'review_status': row.get('review_status')},
                 'legacy_key': _row_key('drafts', row)})
        except _DATA_ERRORS as error:
            quarantine('drafts', error)
    for row in stream('draft_reviews'):
        try:
            if mirrored('draft_reviews', row.get('run_id')):
                continue
            info, call_id, ticket = run_info(row)
            body = str(row.get('body') or '')
            reviewer = row.get('reviewed_by') or 'An analyst'
            add('draft_reviews', 5, _stamp(row.get('recorded_at')) or info.get('at') or started,
                {'actor': actor_for(None, row.get('reviewed_by')) or info.get('actor'), 'action': 'verification.draft_reviewed', 'ticket': ticket, 'call_id': call_id, 'run_id': row.get('run_id'),
                 'target_type': 'draft', 'target_id': row.get('draft_id'),
                 'summary': f'{reviewer} reviewed the {row.get("kind") or "message"} draft for {_ref(ticket, call_id)}; nothing was sent.',
                 'details': {'draft_id': row.get('draft_id'), 'kind': row.get('kind'), 'reviewed_by': row.get('reviewed_by'), 'chars': len(body),
                             'body_sha256': hashlib.sha256(body.encode('utf-8')).hexdigest(), 'external_action': row.get('external_action')},
                 'legacy_key': _row_key('draft_reviews', row)})
        except _DATA_ERRORS as error:
            quarantine('draft_reviews', error)
    for row in stream('exceptions'):
        try:
            if mirrored('exceptions', row.get('run_id')):
                continue
            info, call_id, ticket = run_info(row)
            add('exceptions', 6, _stamp(row.get('starts'), row.get('recorded_at')) or info.get('at') or started,
                {'actor': actor_for(None, row.get('analyst')) or info.get('actor'), 'action': 'verification.exception_proposed', 'ticket': ticket, 'call_id': call_id, 'run_id': row.get('run_id'),
                 'target_type': 'verification_run', 'target_id': row.get('run_id'),
                 'summary': f'Recorded a simulated {_exception_size(row)}exception for {_ref(ticket, call_id)}; no real exception was applied.',
                 'details': {'minutes': row.get('minutes'), 'authenticators': row.get('authenticators'), 'starts': row.get('starts'), 'expires': row.get('expires'),
                             'employee_id': row.get('employee_id'), 'simulated': True},
                 'legacy_key': _row_key('exceptions', row)})
        except _DATA_ERRORS as error:
            quarantine('exceptions', error)
    for row in stream('confirmations'):
        try:
            if mirrored('confirmations', row.get('run_id')):
                continue
            info, call_id, ticket = run_info(row)
            confirmed = bool(row.get('callback_classification_confirmed'))
            who = row.get('analyst') or 'An analyst'
            add('confirmations', 7, _stamp(row.get('confirmed_at'), row.get('recorded_at')) or info.get('at') or started,
                {'actor': actor_for(None, row.get('analyst')) or info.get('actor'), 'action': 'verification.confirmed', 'ticket': ticket, 'call_id': call_id, 'run_id': row.get('run_id'),
                 'target_type': 'verification_run', 'target_id': row.get('run_id'),
                 'summary': f'{who} confirmed the decision for {_ref(ticket, call_id)}' + (' and the callback classification.' if confirmed else '.'),
                 'details': {'human_decision': row.get('human_decision'), 'callback_classification_confirmed': confirmed},
                 'legacy_key': _row_key('confirmations', row)})
        except _DATA_ERRORS as error:
            quarantine('confirmations', error)
    for name, reason in _SKIPPED_STREAMS.items():
        rows, unusable = _read_stream(directory, name)
        source(name).update(skipped=len(rows) + unusable, note=reason)
    if directory and directory.is_dir():
        for path in sorted(directory.glob('*.jsonl')):
            if path.stem not in _MAPPED_STREAMS and path.stem not in _SKIPPED_STREAMS:
                rows, unusable = _read_stream(directory, path.stem)
                source(path.stem).update(skipped=len(rows) + unusable, note='Unknown stream; no taxonomy action to map it to.')
    return candidates, sources


def _completed_fields(run_id, receipt, at, origin, info):
    outcome = str(receipt.get('outcome') or '')
    decision = _DECISIONS.get(outcome.split(':', 1)[0].strip())
    policy = _dict(receipt.get('policy'))
    confidence = _dict(receipt.get('confidence'))
    manager = _dict(receipt.get('manager'))
    rule = receipt.get('rule')
    ref = receipt.get('ticket') or receipt.get('call_id') or 'a ticket'
    final = receipt.get('human_decision')
    # The receipt is rewritten when the analyst approves; this event is stamped at completion, so it reports the state
    # then (pending) and the approval is carried by the separate verification.confirmed event.
    human = 'pending' if final == 'approved' and receipt.get('confirmed_at') else final
    conformance = _dict(receipt.get('conformance'))
    details = {
        'rule': rule, 'decision': decision, 'outcome': outcome, 'human_decision': human, 'review_required': receipt.get('review_required'),
        'policy': {key: policy[key] for key in ('id', 'flow_id', 'name', 'version', 'execution_mode', 'revision') if policy.get(key) is not None},
        'confidence': {key: confidence.get(key) for key in ('score', 'band', 'profile_version') if confidence.get(key) is not None},
        # Receipts written before conformance checking have none; newer ones keep the result they were stored with.
        'conformance': ({'status': conformance['status'], 'deviations': [item.get('id') for item in conformance.get('deviations') or [] if isinstance(item, dict)]}
                        if conformance.get('status') else {'status': 'not_evaluated', 'note': 'Imported record; conformance was not checked when it was recorded.'}),
        'callbacks_dialed': len(receipt.get('callback_evidence') or []), 'simulated_minutes': receipt.get('simulated_minutes'),
        'request_type': receipt.get('request_type'), 'imported_from': origin,
    }
    if isinstance(receipt.get('steps'), list):
        details['steps'] = len(receipt['steps'])
    if human != final:
        details['final_human_decision'] = final
    if manager:
        details['manager'] = {key: manager.get(key) for key in ('response', 'after_minutes', 'absent') if key in manager}
    return {
        'actor': info.get('actor'), 'action': 'verification.completed', 'outcome': 'failure' if rule == 'ERROR' else 'success',
        'ticket': receipt.get('ticket'), 'call_id': receipt.get('call_id'), 'run_id': run_id,
        'target_type': 'verification_run', 'target_id': run_id,
        'summary': f'Verification completed for {ref} (rule {rule}): {_DECISION_TEXT.get(decision, outcome.split(":")[0] or "outcome recorded")}, {_HUMAN_TEXT.get(human, "review status not recorded")}.',
        'details': details, 'legacy_key': legacy_key('verification_runs', run_id),
    }


def _escalated_fields(run_id, receipt, info):
    ref = receipt.get('ticket') or receipt.get('call_id') or 'a ticket'
    return {'actor': info.get('actor'), 'action': 'verification.escalated', 'ticket': receipt.get('ticket'), 'call_id': receipt.get('call_id'),
            'run_id': run_id, 'target_type': 'verification_run', 'target_id': run_id,
            'summary': f'{receipt.get("analyst") or "An analyst"} escalated {ref} to IAM before the policy finished.',
            'details': {'rule': receipt.get('rule'), 'outcome': receipt.get('outcome')}, 'legacy_key': legacy_key('verification_escalated', run_id)}
