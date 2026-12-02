"""Audit event store: chain, append-only enforcement, tamper detection, concurrency, workspace hook, query, export,
backfill, describe, ensure_store and performance. Every test uses a temporary workspace database; nothing touches
the live runtime/, outbox/ or traces/ folders."""
import ast
import contextlib
import copy
import csv
import hashlib
import io
import json
import os
import random
import re
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
for entry in (str(ROOT / '.vendor'), str(ROOT)):
    if entry not in sys.path:
        sys.path.insert(0, entry)
import audit
import audit_store
from organization import Workspace, ROLES, PERMISSIONS

GENESIS = '0' * 64
UUID4 = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$')
MICROS = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$')


def spec_hash(row):
    """The hash formula from the design contract, written independently of audit_store."""
    payload = {key: value for key, value in row.items() if key != 'hash'}
    return hashlib.sha256((row['prev_hash'] + json.dumps(payload, sort_keys=True, separators=(',', ':'))).encode('utf-8')).hexdigest()


@contextlib.contextmanager
def raw(path):
    db = sqlite3.connect(path, timeout=10)
    db.row_factory = sqlite3.Row
    try:
        with db:
            yield db
    finally:
        db.close()


class StoreCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Workspace(self.root / 'workspace.sqlite3')
        self.dana = self.store.user('dana.whitfield')
        self.luis = self.store.user('luis.ortega')

    def tearDown(self):
        self.temp.cleanup()

    def db(self):
        return raw(self.store.path)

    def rows(self):
        with self.db() as db:
            return [dict(row) for row in db.execute('SELECT * FROM audit_events ORDER BY seq')]

    def head(self):
        with self.db() as db:
            return dict(db.execute('SELECT * FROM audit_head').fetchone())

    def add(self, count=1, **overrides):
        events = []
        for index in range(count):
            fields = dict(actor={'id': 'luis.ortega'}, action='ticket.note_added', summary=f'Note {index}', ticket='INC5002338', call_id='CALL-1385626')
            fields.update(overrides)
            events.append(audit_store.record(self.store, **fields))
        return events

    def drop_triggers(self):
        with self.db() as db:
            names = [row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='trigger' AND name LIKE 'audit_%'").fetchall()]
            for name in names:
                db.execute(f'DROP TRIGGER {name}')
        return names

    def sql(self, *statements):
        with self.db() as db:
            for statement in statements:
                db.execute(statement)


# ===================================================================================================================
# Chain
# ===================================================================================================================

class ChainTests(StoreCase):
    def test_genesis_links_and_spec_formula(self):
        events = self.add(5)
        rows = self.rows()
        self.assertEqual([row['seq'] for row in rows], [1, 2, 3, 4, 5])
        previous = GENESIS
        for row in rows:
            self.assertEqual(row['prev_hash'], previous)
            self.assertEqual(spec_hash(row), row['hash'])
            previous = row['hash']
        head = self.head()
        self.assertEqual((head['id'], head['seq'], head['hash']), (1, 5, rows[-1]['hash']))
        result = audit_store.verify(self.store)
        self.assertTrue(result['valid'])
        self.assertEqual((result['events'], result['head_seq'], result['head_hash'], result['first_break']), (5, 5, rows[-1]['hash'], None))
        self.assertEqual(result['write_failures'], audit_store.failure_count())
        self.assertRegex(result['checked_at'], MICROS)
        self.assertRegex(rows[0]['event_id'], UUID4)
        self.assertEqual(len({row['event_id'] for row in rows}), 5)
        self.assertRegex(rows[0]['recorded_at'], MICROS)
        self.assertEqual(events[2]['hash'], rows[2]['hash'])
        self.assertEqual(events[2]['details'], json.loads(rows[2]['details']))

    def test_empty_store_verifies(self):
        result = audit_store.verify(self.store)
        self.assertEqual((result['valid'], result['events'], result['head_seq'], result['head_hash'], result['first_break']), (True, 0, 0, GENESIS, None))

    def test_details_are_stored_as_canonical_json_and_covered_by_the_hash(self):
        self.add(details={'b': 1, 'a': [2, 1], 'z': {'y': None, 'x': 'é'}})
        row = self.rows()[0]
        self.assertEqual(row['details'], '{"a":[2,1],"b":1,"z":{"x":"\\u00e9","y":null}}')
        self.assertEqual(spec_hash(row), row['hash'])

    def test_every_column_is_stored_and_required_ones_are_normalised(self):
        event = audit_store.record(self.store, actor={'id': 'dana.whitfield'}, action='policy.enabled', category='policy', summary='  Enabled   the\npolicy. ',
                                   outcome='info', target_type='policy', target_id=42, ticket='INC1', call_id='CALL-1', run_id='run-1', case_id='UC4-TC-01',
                                   batch_id='batch-1', source='golden', details={'k': 'v'}, recorded_at='2026-11-30T12:00:00Z', legacy_key='k:1')
        self.assertEqual(event['summary'], 'Enabled the policy.')
        self.assertEqual((event['target_id'], event['outcome'], event['source'], event['case_id'], event['batch_id']), ('42', 'info', 'golden', 'UC4-TC-01', 'batch-1'))
        self.assertEqual(event['recorded_at'], '2026-11-30T12:00:00.000000Z')
        self.assertEqual(set(event), set(audit_store.COLUMNS))
        self.assertEqual(spec_hash(self.rows()[0]), event['hash'])

    def test_append_validates_before_touching_the_chain(self):
        self.add()
        head = self.head()
        bad = [dict(action=''), dict(action='x.y', category='nonsense'), dict(action='x.y', outcome='great'), dict(action='x.y', source='elsewhere'),
               dict(action='x.y', recorded_at='yesterday-ish')]
        for fields in bad:
            with self.subTest(fields=fields), self.store.connect() as db:
                with self.assertRaises(ValueError):
                    audit_store.append(db, actor=None, summary='x', **fields)
        self.assertEqual(self.head(), head)
        self.assertEqual(len(self.rows()), 1)

    def test_a_failed_append_leaves_neither_event_nor_advanced_head(self):
        with self.store.connect() as db:
            audit_store.append(db, actor=None, action='system.started', summary='first', legacy_key='k1')
            with self.assertRaises(sqlite3.IntegrityError):
                audit_store.append(db, actor=None, action='system.started', summary='duplicate', legacy_key='k1')
            audit_store.append(db, actor=None, action='system.started', summary='second', legacy_key='k2')
        self.assertEqual([row['seq'] for row in self.rows()], [1, 2])
        self.assertEqual([row['summary'] for row in self.rows()], ['first', 'second'])
        self.assertTrue(audit_store.verify(self.store)['valid'])
        with self.db() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM audit_search').fetchone()[0], 2)

    def test_record_never_raises_counts_and_logs_failures(self):
        before = audit_store.failure_count()
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            result = audit_store.record(self.store, actor=None, action='system.started', summary='x', outcome='bogus')
        self.assertIsNone(result)
        self.assertEqual(audit_store.failure_count(), before + 1)
        self.assertIn('could not record', errors.getvalue())
        self.assertEqual(audit_store.verify(self.store)['write_failures'], before + 1)
        self.assertEqual(self.rows(), [])
        self.assertIsNotNone(self.add()[0])

    def test_catalog_matches_the_design_taxonomy(self):
        expected = {
            'authentication': ['auth.sign_in', 'auth.sign_out'],
            'verification': ['verification.started', 'verification.step_completed', 'verification.callback_dialed', 'verification.draft_generated',
                             'verification.draft_reviewed', 'verification.completed', 'verification.confirmed', 'verification.confirmation_refused',
                             'verification.escalated', 'verification.exception_proposed'],
            'ticket': ['ticket.assignment_updated', 'ticket.note_added'],
            'policy': ['policy.saved', 'policy.enabled', 'policy.disabled', 'policy.bootcamp_migrated', 'policy.baseline_recovered', 'policy.agent_generated'],
            'connector': ['connector.updated', 'connector.checked', 'action.executed', 'action.requested'],
            'access': ['access.updated'], 'governance': ['confidence.profile_activated'],
            'report': ['report.exported', 'audit.exported', 'audit.export_started'],
            'evaluation': ['golden.run_started', 'golden.case_completed', 'golden.run_completed', 'golden.run_failed', 'conformance.sweep_completed'],
            'security': ['access.denied'], 'system': ['system.started', 'audit.imported', 'audit.triggers_restored', 'audit.read_model_rebuilt', 'audit.gap', 'audit.throttled'],
        }
        self.assertEqual({action: entry['category'] for action, entry in audit_store.CATALOG.items()},
                         {action: category for category, actions in expected.items() for action in actions})
        self.assertTrue(all(set(entry) == {'label', 'category'} and entry['label'] for entry in audit_store.CATALOG.values()))
        self.assertEqual(set(audit_store.CATEGORIES), set(expected))

    def test_category_defaults_from_catalog_and_unknown_actions_are_system(self):
        known = audit_store.record(self.store, actor=None, action='access.denied', outcome='denied', summary='Denied.')
        unknown = audit_store.record(self.store, actor=None, action='something.new', summary='Hello.')
        self.assertEqual((known['category'], unknown['category']), ('security', 'system'))

    def test_summary_falls_back_to_the_catalog_label(self):
        event = audit_store.record(self.store, actor=None, action='golden.run_started', target_id='batch-9')
        self.assertEqual(event['summary'], 'Golden run started (batch-9).')

    def test_ticket_resolver_fills_the_ticket_column_from_the_call_id(self):
        self.addCleanup(audit_store.set_ticket_resolver, audit_store.get_ticket_resolver())    # restore the resolver the server installed, never wipe it
        audit_store.set_ticket_resolver(lambda call_id: {'CALL-1': 'INC0001'}.get(call_id))
        by_call = audit_store.record(self.store, actor=None, action='ticket.note_added', summary='x', call_id='CALL-1')
        explicit = audit_store.record(self.store, actor=None, action='ticket.note_added', summary='x', call_id='CALL-1', ticket='INC9')
        unknown = audit_store.record(self.store, actor=None, action='ticket.note_added', summary='x', call_id='CALL-2')
        self.assertEqual((by_call['ticket'], explicit['ticket'], unknown['ticket']), ('INC0001', 'INC9', None))
        audit_store.set_ticket_resolver(lambda call_id: 1 / 0)
        self.assertIsNotNone(audit_store.record(self.store, actor=None, action='ticket.note_added', summary='x', call_id='CALL-1'))

    def test_get_and_events_for_run(self):
        events = [self.add(run_id='run-a', summary=f'a{i}')[0] for i in range(3)] + self.add(run_id='run-b')
        self.assertEqual(audit_store.get(self.store, events[1]['event_id'])['summary'], 'a1')
        self.assertIsNone(audit_store.get(self.store, 'missing'))
        self.assertEqual([e['summary'] for e in audit_store.events_for_run(self.store, 'run-a')], ['a0', 'a1', 'a2'])
        self.assertEqual(audit_store.events_for_run(self.store, 'nope'), [])
        with self.store.connect() as db:
            for index in range(210):
                audit_store.append(db, actor=None, action='verification.step_completed', summary=f's{index}', run_id='run-long')
        longest = audit_store.events_for_run(self.store, 'run-long')
        self.assertEqual((len(longest), longest[0]['summary'], longest[-1]['summary']), (200, 's0', 's199'))


# ===================================================================================================================
# Append-only enforcement and tamper detection
# ===================================================================================================================

class AppendOnlyTests(StoreCase):
    def test_update_delete_replace_and_out_of_order_inserts_are_blocked(self):
        self.add(3)
        before = self.rows()
        head = self.head()
        columns = ', '.join(audit_store.COLUMNS)
        placeholders = ','.join('?' * len(audit_store.COLUMNS))
        existing = tuple(before[1][column] for column in audit_store.COLUMNS)
        future = tuple(dict(before[2], seq=9, event_id='forged')[column] for column in audit_store.COLUMNS)
        attempts = [
            ("UPDATE audit_events SET summary='changed'", (), 'append-only'),
            ("UPDATE audit_events SET hash='0' WHERE seq=2", (), 'append-only'),
            ('DELETE FROM audit_events WHERE seq=3', (), 'append-only'),
            ('DELETE FROM audit_events', (), 'append-only'),
            (f'INSERT OR REPLACE INTO audit_events({columns}) VALUES({placeholders})', existing, 'next sequential'),
            (f'INSERT INTO audit_events({columns}) VALUES({placeholders})', future, 'next sequential'),
            ('UPDATE audit_head SET seq=1', (), 'move forward'),
            ('UPDATE audit_head SET seq=seq+2', (), 'move forward'),
            ('DELETE FROM audit_head', (), 'cannot be deleted'),
            ("REPLACE INTO audit_head(id, seq, hash) VALUES(1, 0, '" + GENESIS + "')", (), 'already exists'),
        ]
        for statement, params, message in attempts:
            with self.subTest(statement=statement[:60]), self.db() as db:
                with self.assertRaisesRegex(sqlite3.IntegrityError, message):
                    db.execute(statement, params)
        self.assertEqual(self.rows(), before)
        self.assertEqual(self.head(), head)
        self.assertTrue(audit_store.verify(self.store)['valid'])

    def test_check_constraints_reject_unknown_outcome_and_source(self):
        self.add()
        row = self.rows()[0]
        for column, value in (('outcome', 'great'), ('source', 'elsewhere')):
            fields = dict(row, seq=2, event_id='x' + column, **{column: value})
            with self.subTest(column=column), self.db() as db:
                db.execute('BEGIN')  # DDL is transactional: roll the trigger drop back afterwards
                db.execute('DROP TRIGGER audit_events_sequential_insert')
                with self.assertRaisesRegex(sqlite3.IntegrityError, 'CHECK'):
                    db.execute('INSERT INTO audit_events(' + ', '.join(fields) + ') VALUES(' + ','.join('?' * len(fields)) + ')', list(fields.values()))
                db.rollback()
        with self.db() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM sqlite_master WHERE name='audit_events_sequential_insert'").fetchone()[0], 1)

    def test_the_business_path_is_not_blocked_by_the_triggers(self):
        self.add(3)
        self.assertEqual(len(self.rows()), 3)

    def test_ensure_store_restores_dropped_triggers_without_touching_rows(self):
        self.add(2)
        before = self.rows()
        names = self.drop_triggers()
        self.assertGreaterEqual(len(names), 6)
        audit_store.ensure_store(self.store)
        with self.db() as db:
            restored = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='trigger' AND name LIKE 'audit_%'")}
            self.assertEqual(restored, set(names))
            with self.assertRaisesRegex(sqlite3.IntegrityError, 'append-only'):
                db.execute('DELETE FROM audit_events')
        self.assertEqual(self.rows(), before)


class TamperTests(StoreCase):
    def setUp(self):
        super().setUp()
        self.add(6, details={'k': 'v'})
        self.drop_triggers()

    def verdict(self):
        result = audit_store.verify(self.store)
        self.assertEqual(result['valid'], result['first_break'] is None)
        return result

    def test_untouched_chain_is_valid(self):
        self.assertTrue(self.verdict()['valid'])

    def test_edited_summary_is_a_hash_mismatch_at_that_event(self):
        self.sql("UPDATE audit_events SET summary='nothing to see here' WHERE seq=3")
        result = self.verdict()
        self.assertFalse(result['valid'])
        self.assertEqual((result['first_break']['seq'], result['first_break']['reason']), (3, 'hash mismatch'))
        self.assertEqual(result['first_break']['event_id'], self.rows()[2]['event_id'])
        self.assertEqual(result['events'], 6)

    def test_edited_details_actor_and_timestamp_are_each_detected(self):
        for statement in ("UPDATE audit_events SET details='{\"k\":\"changed\"}' WHERE seq=4", "UPDATE audit_events SET actor_id='someone.else' WHERE seq=4",
                          "UPDATE audit_events SET recorded_at='2020-01-01T00:00:00.000000Z' WHERE seq=4", "UPDATE audit_events SET outcome='denied' WHERE seq=4",
                          "UPDATE audit_events SET details='{\"k\": \"v\"}' WHERE seq=4"):
            with self.subTest(statement=statement):
                backup = self.rows()
                self.sql(statement)
                result = self.verdict()
                self.assertEqual((result['first_break']['seq'], result['first_break']['reason']), (4, 'hash mismatch'))
                self.sql('DELETE FROM audit_events')
                with self.db() as db:
                    for row in backup:
                        db.execute('INSERT INTO audit_events(' + ', '.join(row) + ') VALUES(' + ','.join('?' * len(row)) + ')', list(row.values()))
                self.assertTrue(self.verdict()['valid'])

    def test_deleted_middle_event_is_a_seq_gap(self):
        self.sql('DELETE FROM audit_events WHERE seq=3')
        result = self.verdict()
        self.assertEqual((result['first_break']['seq'], result['first_break']['reason']), (3, 'seq gap'))
        self.assertEqual(result['events'], 5)

    def test_deleted_first_event_is_a_seq_gap(self):
        self.sql('DELETE FROM audit_events WHERE seq=1')
        result = self.verdict()
        self.assertEqual((result['first_break']['seq'], result['first_break']['reason']), (1, 'seq gap'))

    def test_deleted_tail_is_a_head_mismatch(self):
        self.sql('DELETE FROM audit_events WHERE seq=6')
        result = self.verdict()
        self.assertEqual((result['first_break']['seq'], result['first_break']['reason']), (6, 'head mismatch'))
        self.assertEqual((result['events'], result['head_seq']), (5, 5))

    def test_deleted_run_of_tail_events_is_a_head_mismatch(self):
        self.sql('DELETE FROM audit_events WHERE seq>3')
        result = self.verdict()
        self.assertEqual((result['first_break']['seq'], result['first_break']['reason']), (4, 'head mismatch'))

    def test_deleting_and_renumbering_is_a_prev_hash_mismatch(self):
        self.sql('DELETE FROM audit_events WHERE seq=3', 'UPDATE audit_events SET seq=seq-1 WHERE seq>3')
        result = self.verdict()
        self.assertEqual((result['first_break']['seq'], result['first_break']['reason']), (3, 'prev_hash mismatch'))

    def test_reordered_events_are_detected(self):
        self.sql('UPDATE audit_events SET seq=-1 WHERE seq=2', 'UPDATE audit_events SET seq=2 WHERE seq=3', 'UPDATE audit_events SET seq=3 WHERE seq=-1')
        result = self.verdict()
        self.assertFalse(result['valid'])
        self.assertEqual((result['first_break']['seq'], result['first_break']['reason']), (2, 'prev_hash mismatch'))

    def test_edited_prev_hash_is_a_prev_hash_mismatch(self):
        self.sql("UPDATE audit_events SET prev_hash='" + 'a' * 64 + "' WHERE seq=5")
        result = self.verdict()
        self.assertEqual((result['first_break']['seq'], result['first_break']['reason']), (5, 'prev_hash mismatch'))

    def test_row_with_recomputed_hash_breaks_the_next_link(self):
        row = self.rows()[2]
        row['summary'] = 'quietly rewritten'
        new_hash = spec_hash({key: value for key, value in row.items() if key != 'hash'})
        self.sql(f"UPDATE audit_events SET summary='quietly rewritten', hash='{new_hash}' WHERE seq=3")
        result = self.verdict()
        self.assertEqual((result['first_break']['seq'], result['first_break']['reason']), (4, 'prev_hash mismatch'))

    def test_rewritten_last_event_with_recomputed_hash_is_a_head_mismatch(self):
        row = self.rows()[5]
        row['summary'] = 'quietly rewritten'
        new_hash = spec_hash({key: value for key, value in row.items() if key != 'hash'})
        self.sql(f"UPDATE audit_events SET summary='quietly rewritten', hash='{new_hash}' WHERE seq=6")
        result = self.verdict()
        self.assertEqual((result['first_break']['seq'], result['first_break']['reason']), (6, 'head mismatch'))

    def test_edited_head_row_is_a_head_mismatch(self):
        for statement, seq in (("UPDATE audit_head SET hash='" + 'b' * 64 + "'", 6), ('UPDATE audit_head SET seq=99', 7), ('UPDATE audit_head SET seq=3', 4), ('UPDATE audit_head SET seq=0', 1)):
            with self.subTest(statement=statement):
                original = self.head()
                self.sql(statement)
                result = self.verdict()
                self.assertEqual((result['first_break']['seq'], result['first_break']['reason']), (seq, 'head mismatch'))
                self.sql(f"UPDATE audit_head SET seq={original['seq']}, hash='{original['hash']}'")
                self.assertTrue(self.verdict()['valid'])

    def test_missing_head_row_is_a_head_mismatch(self):
        self.sql('DELETE FROM audit_head')
        result = self.verdict()
        self.assertEqual(result['first_break']['reason'], 'head mismatch')
        self.assertIn('missing', result['first_break']['detail'])

    def test_forged_extension_without_head_update_is_a_head_mismatch(self):
        last = self.rows()[-1]
        forged = dict(last, seq=7, event_id='forged-event', summary='forged', prev_hash=last['hash'])
        forged['hash'] = spec_hash({key: value for key, value in forged.items() if key != 'hash'})
        with self.db() as db:
            db.execute('INSERT INTO audit_events(' + ', '.join(forged) + ') VALUES(' + ','.join('?' * len(forged)) + ')', list(forged.values()))
        result = self.verdict()
        self.assertEqual((result['first_break']['seq'], result['first_break']['reason']), (7, 'head mismatch'))
        self.assertEqual((result['events'], result['head_seq']), (7, 7))

    def test_first_break_wins_when_several_things_are_wrong(self):
        self.sql("UPDATE audit_events SET summary='x' WHERE seq=5", "UPDATE audit_events SET summary='y' WHERE seq=2", 'DELETE FROM audit_events WHERE seq=6')
        self.assertEqual(self.verdict()['first_break']['seq'], 2)

    def test_a_full_rewrite_is_only_caught_by_an_external_anchor(self):
        """Documented limit: whoever rewrites every row, hash and the head leaves a self-consistent chain."""
        anchored = audit_store.verify(self.store)['head_hash']
        previous = GENESIS
        with self.db() as db:
            for row in [dict(r) for r in db.execute('SELECT * FROM audit_events ORDER BY seq')]:
                row.update(summary='rewritten ' + str(row['seq']), prev_hash=previous)
                row['hash'] = spec_hash({key: value for key, value in row.items() if key != 'hash'})
                db.execute('UPDATE audit_events SET summary=?, prev_hash=?, hash=? WHERE seq=?', (row['summary'], row['prev_hash'], row['hash'], row['seq']))
                previous = row['hash']
            db.execute('UPDATE audit_head SET hash=?', (previous,))
        result = audit_store.verify(self.store)
        self.assertTrue(result['valid'])
        self.assertNotEqual(result['head_hash'], anchored)


# ===================================================================================================================
# Concurrency
# ===================================================================================================================

WORKER = r'''
import os, sys
root, vendor, database, label, count = sys.argv[1:6]
sys.path[:0] = [root, vendor]
os.environ['CALDERWICK_DB'] = database
from organization import Workspace
import audit_store
store = Workspace(database)
ok = sum(audit_store.record(store, actor={'id': 'system'}, action='system.started', summary=f'{label} {i}', details={'worker': label, 'i': i}) is not None for i in range(int(count)))
print(ok)
'''


class ConcurrencyTests(StoreCase):
    def assert_gapless_unforked(self, expected):
        rows = self.rows()
        self.assertEqual([row['seq'] for row in rows], list(range(1, expected + 1)))
        previous = GENESIS
        for row in rows:
            self.assertEqual(row['prev_hash'], previous)
            self.assertEqual(spec_hash(row), row['hash'])
            previous = row['hash']
        self.assertEqual(len({row['prev_hash'] for row in rows}), expected, 'two events share a predecessor: the chain forked')
        result = audit_store.verify(self.store)
        self.assertTrue(result['valid'], result['first_break'])
        self.assertEqual(self.head()['seq'], expected)
        return rows

    def test_first_statement_takes_the_write_lock_before_the_head_is_read(self):
        a = sqlite3.connect(self.store.path, timeout=0.3)
        b = sqlite3.connect(self.store.path, timeout=0.3)
        for connection in (a, b):
            connection.row_factory = sqlite3.Row
        try:
            first = audit_store.append(a, actor=None, action='system.started', summary='A')
            with self.assertRaisesRegex(sqlite3.OperationalError, 'locked'):
                audit_store.append(b, actor=None, action='system.started', summary='B')
            b.rollback()
            a.commit()
            second = audit_store.append(b, actor=None, action='system.started', summary='B')
            b.commit()
        finally:
            a.close()
            b.close()
        self.assertEqual((second['seq'], second['prev_hash']), (first['seq'] + 1, first['hash']))
        self.assert_gapless_unforked(2)

    def test_a_waiting_writer_sees_the_other_writers_commit(self):
        a = sqlite3.connect(self.store.path, timeout=10)
        a.row_factory = sqlite3.Row
        first = audit_store.append(a, actor=None, action='system.started', summary='A')
        outcome = {}

        def second_writer():
            outcome['event'] = audit_store.record(self.store, actor=None, action='system.started', summary='B')
            outcome['done'] = time.monotonic()

        thread = threading.Thread(target=second_writer)
        thread.start()
        time.sleep(0.5)
        self.assertNotIn('done', outcome, 'the second writer must wait for the first transaction')
        released = time.monotonic()
        a.commit()
        a.close()
        thread.join(10)
        self.assertGreaterEqual(outcome['done'], released)
        self.assertEqual((outcome['event']['seq'], outcome['event']['prev_hash']), (2, first['hash']))
        self.assert_gapless_unforked(2)

    def test_threads_using_separate_connections_never_fork_or_gap(self):
        failures = []

        def worker(number):
            for index in range(25):
                if audit_store.record(self.store, actor={'id': 'system'}, action='system.started', summary=f'w{number}-{index}', details={'worker': number, 'i': index}) is None:
                    failures.append((number, index))

        threads = [threading.Thread(target=worker, args=(number,)) for number in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(120)
        self.assertEqual(failures, [])
        rows = self.assert_gapless_unforked(200)
        for number in range(8):
            order = [json.loads(row['details'])['i'] for row in rows if json.loads(row['details']).get('worker') == number]
            self.assertEqual(order, list(range(25)), 'one thread\'s events must keep their order')

    def test_threads_appending_inside_plain_transactions_serialise_on_the_first_statement(self):
        failures = []

        def worker(number):
            for index in range(15):
                try:
                    with self.store.connect() as db:  # no BEGIN IMMEDIATE: append's first statement must take the lock
                        audit_store.append(db, actor=None, action='system.started', summary=f'p{number}-{index}')
                except Exception as error:
                    failures.append(repr(error))

        threads = [threading.Thread(target=worker, args=(number,)) for number in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(120)
        self.assertEqual(failures, [])
        self.assert_gapless_unforked(90)

    def test_separate_processes_never_fork_or_gap(self):
        env = dict(os.environ, CALDERWICK_DB=str(self.store.path))
        processes = [subprocess.Popen([sys.executable, '-I', '-c', WORKER, str(ROOT), str(ROOT / '.vendor'), str(self.store.path), f'proc{number}', '30'],
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env) for number in range(3)]
        results = [process.communicate(timeout=180) for process in processes]
        for process, (out, err) in zip(processes, results):
            self.assertEqual((process.returncode, out.strip()), (0, '30'), err)
        rows = self.assert_gapless_unforked(90)
        self.assertEqual({json.loads(row['details'])['worker'] for row in rows}, {'proc0', 'proc1', 'proc2'})

    def test_verify_and_query_read_one_consistent_snapshot_while_events_keep_arriving(self):
        self.add(30)
        stop = threading.Event()
        write_failures = []

        def writer():
            while not stop.is_set():
                if audit_store.record(self.store, actor=None, action='system.started', summary='tick') is None:
                    write_failures.append('write failed')

        thread = threading.Thread(target=writer)
        thread.start()
        try:
            for _ in range(15):
                result = audit_store.verify(self.store)
                self.assertTrue(result['valid'], result['first_break'])
                self.assertEqual(result['events'], result['head_seq'])
                for filters in ({}, {'q': 'tick'}, {'category': 'system'}):
                    page = audit_store.query(self.store, limit=200, **filters)
                    if page['total'] <= 200:
                        self.assertEqual(len(page['events']), page['total'], 'the page and the total come from one snapshot')
                    self.assertEqual([e['seq'] for e in page['events']], sorted((e['seq'] for e in page['events']), reverse=True))
        finally:
            stop.set()
            thread.join(30)
        self.assertEqual(write_failures, [])
        self.assertTrue(audit_store.verify(self.store)['valid'])

    def test_concurrent_ensure_store_is_safe(self):
        errors = []

        def run():
            try:
                for _ in range(5):
                    audit_store.ensure_store(self.store)
            except Exception as error:
                errors.append(repr(error))

        threads = [threading.Thread(target=run) for _ in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(60)
        self.assertEqual(errors, [])


# ===================================================================================================================
# Workspace._event hook
# ===================================================================================================================

class WorkspaceHookTests(StoreCase):
    def event(self, action, target, before, after, actor=None):
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            self.store._event(db, actor or self.dana, action, target, before, after)
        return self.rows()[-1]

    def test_committed_event_is_in_both_tables_with_matching_time_and_link(self):
        row = self.event('access.updated', 'luis.ortega', {'role': 'analyst', 'groups': ['service_desk'], 'active': True}, {'role': 'auditor', 'groups': ['service_desk'], 'active': True})
        with self.db() as db:
            legacy = dict(db.execute('SELECT * FROM workspace_events').fetchone())
        self.assertEqual(row['recorded_at'], audit_store._iso(legacy['recorded_at']))
        self.assertEqual(row['legacy_key'], f'workspace_events:{legacy["id"]}')
        self.assertEqual((row['actor_id'], row['actor_name'], row['actor_role'], row['source'], row['outcome']), ('dana.whitfield', 'Dana Whitfield', 'IAM lead', 'live', 'success'))
        details = json.loads(row['details'])
        self.assertEqual((details['workspace_action'], details['target'], details['before']['role'], details['after']['role']), ('access.updated', 'luis.ortega', 'analyst', 'auditor'))
        self.assertEqual(self.store.events()[0]['action'], 'access.updated')  # People & access history still reads workspace_events

    def test_rolling_back_the_business_transaction_rolls_back_the_audit_event(self):
        self.add()
        head, events = self.head(), self.rows()
        with self.assertRaises(RuntimeError):
            with self.store.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                self.store._event(db, self.dana, 'access.updated', 'luis.ortega', {'role': 'analyst'}, {'role': 'auditor'})
                with self.db() as other_db, self.assertRaises(sqlite3.OperationalError):
                    other_db.execute('PRAGMA busy_timeout=100')
                    other_db.execute('BEGIN IMMEDIATE')  # the open transaction still holds the write lock
                raise RuntimeError('business failure after the change')
        with self.db() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM workspace_events').fetchone()[0], 0)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM audit_search').fetchone()[0], 1)
        self.assertEqual((self.head(), self.rows()), (head, events))
        follow_up = self.add()[0]
        self.assertEqual(follow_up['seq'], head['seq'] + 1)
        self.assertTrue(audit_store.verify(self.store)['valid'])

    def test_rejected_business_changes_write_no_audit_event(self):
        before = len(self.rows())
        with self.assertRaises(Exception):
            self.store.update_user(self.dana, 'luis.ortega', 'analyst', ['service_desk'], 'service_desk', True, 999)
        with self.assertRaises(Exception):
            self.store.update_user(self.luis, 'dana.whitfield', 'analyst', ['service_desk'], 'service_desk', True, 1)
        self.assertEqual(len(self.rows()), before)

    def test_every_known_workspace_action_is_mapped_summarised_and_categorised(self):
        samples = [
            ('access.updated', 'luis.ortega', {'role': 'analyst', 'groups': ['service_desk'], 'active': True}, {'role': 'auditor', 'groups': ['service_desk'], 'active': False}, 'access.updated', 'access', 'user', 'success', ['Luis Ortega', 'Help desk analyst', 'Auditor', 'deactivated']),
            ('ticket.assignment_updated', 'CALL-1', {'assigned_to': None, 'priority': 'Normal'}, {'assigned_to': 'dana.whitfield', 'priority': 'High'}, 'ticket.assignment_updated', 'ticket', 'ticket', 'success', ['CALL-1', 'nobody', 'Dana Whitfield', 'Normal', 'High']),
            ('action.executed', '17', {}, {'kind': 'message', 'connection_id': 'slack', 'mode': 'local', 'status': 'succeeded', 'version': 1}, 'action.executed', 'connector', 'action_run', 'success', ['instant message', 'Slack', 'local', 'succeeded']),
            ('action.executed', '18', {}, {'kind': 'email', 'connection_id': 'email', 'mode': 'live', 'status': 'failed', 'version': 2}, 'action.executed', 'connector', 'action_run', 'failure', ['email', 'failed']),
            ('connector.updated', 'okta', {'name': 'Okta', 'owner_group': 'iam', 'description': '', 'enabled': True, 'operations': ['okta_activity'], 'settings': {}, 'version': 2}, {'name': 'Okta', 'owner_group': 'soc', 'description': 'new notes', 'enabled': False, 'operations': ['okta_activity'], 'settings': {}, 'version': 3}, 'connector.updated', 'connector', 'connector', 'success', ['Okta', 'disabled', 'owner group', 'Security Operations', 'version 2 to 3']),
            ('connector.checked', 'peoplesoft', {}, {'status': 'passed', 'version': 4}, 'connector.checked', 'connector', 'connector', 'success', ['PeopleSoft', 'passed', 'version 4']),
            ('connector.checked', 'peoplesoft', {}, {'status': 'unavailable', 'version': 4}, 'connector.checked', 'connector', 'connector', 'failure', ['unavailable']),
            ('confidence.profile_activated', '3', {'version': 2, 'weights': {'identity': 20, 'alerts': 20}}, {'version': 3, 'weights': {'identity': 25, 'alerts': 15}, 'rationale': 'Weight identity more heavily after review.'}, 'confidence.profile_activated', 'governance', 'confidence_profile', 'success', ['version 3', 'identity 20 to 25', 'alerts 20 to 15', 'Weight identity']),
            ('policy.bootcamp_migrated', 'flow-1', {'previous_flow_id': 'flow-0'}, {'name': '12-01-2026 Verification Exception Policy', 'enabled': True}, 'policy.bootcamp_migrated', 'policy', 'policy', 'success', ['12-01-2026 Verification Exception Policy', 'enabled']),
            ('policy.baseline_recovered', 'flow-0', {'version': 1}, {'version': 2, 'name': '11-30-2026 Verification Exception Policy'}, 'policy.baseline_recovered', 'policy', 'policy', 'success', ['11-30-2026', 'version 1 to 2']),
            ('policy.enabled', 'flow-1', {'publication_id': None}, {'version': 4, 'name': 'Strict policy', 'enabled': True}, 'policy.enabled', 'policy', 'policy', 'success', ['Enabled', 'Strict policy', 'version 4']),
            ('policy.disabled', 'flow-1', {'publication_id': 'p'}, {'version': 4, 'name': 'Strict policy', 'enabled': False}, 'policy.disabled', 'policy', 'policy', 'success', ['Disabled', 'Strict policy']),
            ('flow.draft_saved', 'flow-2', {'version': None}, {'version': 1, 'name': 'My policy'}, 'policy.saved', 'policy', 'policy', 'success', ['Created', 'My policy']),
            ('flow.draft_saved', 'flow-2', {'version': 1}, {'version': 2, 'name': 'My policy'}, 'policy.saved', 'policy', 'policy', 'success', ['Saved', 'My policy', 'version 2']),
            ('flow.agent_generated', 'resp-1', None, {'task': 'manager', 'call_id': 'CALL-1385626', 'mode': 'Demo template'}, 'policy.agent_generated', 'policy', 'agent_response', 'success', ['manager approval request', 'CALL-1385626', 'nothing was sent']),
        ]
        for action, target, before, after, taxonomy, category, target_type, outcome, fragments in samples:
            with self.subTest(action=action, target=target):
                row = self.event(action, target, before, after)
                self.assertEqual((row['action'], row['category'], row['target_type'], row['target_id'], row['outcome']), (taxonomy, category, target_type, target, outcome))
                self.assertIn(taxonomy, audit_store.CATALOG)
                for fragment in fragments:
                    self.assertIn(fragment, row['summary'])
                self.assertNotIn('Recorded workspace change', row['summary'])
                self.assertEqual(json.loads(row['details'])['workspace_action'], action)
        self.assertTrue(audit_store.verify(self.store)['valid'])

    def test_ticket_events_carry_the_call_id_and_agent_events_the_source_call(self):
        assigned = self.event('ticket.assignment_updated', 'CALL-1385626', {'priority': 'Normal'}, {'priority': 'High'})
        agent = self.event('flow.agent_generated', 'resp-1', None, {'task': 'escalation', 'call_id': 'CALL-4452235', 'mode': 'x'})
        self.assertEqual((assigned['call_id'], agent['call_id']), ('CALL-1385626', 'CALL-4452235'))
        found = audit_store.query(self.store, call_id='CALL-4452235')
        self.assertEqual([e['action'] for e in found['events']], ['policy.agent_generated'])

    def test_unknown_actions_are_recorded_as_system_never_dropped(self):
        row = self.event('experiment.toggled', 'feature-7', {'on': False}, {'on': True}, actor={'id': 'system'})
        self.assertEqual((row['action'], row['category'], row['target_type'], row['outcome']), ('experiment.toggled', 'system', 'workspace', 'success'))
        self.assertEqual(row['summary'], 'Recorded workspace change experiment.toggled on feature-7.')
        self.assertEqual((row['actor_id'], row['actor_name']), ('system', 'System'))
        self.assertEqual(json.loads(row['details'])['after'], {'on': True})
        self.assertTrue(audit_store.verify(self.store)['valid'])

    def test_odd_but_serialisable_payloads_never_break_a_workspace_change(self):
        for action in ('access.updated', 'ticket.assignment_updated', 'connector.updated', 'confidence.profile_activated', 'policy.enabled', 'unmapped.thing'):
            for before, after in ((None, None), ('text', 3), ([1, 2], {'a': [1, 2]}), ({'role': 'analyst'}, {'groups': 'not-a-list', 'active': 'yes', 'weights': 5, 'settings': 'x'})):
                with self.subTest(action=action, before=before):
                    row = self.event(action, 'target-x', before, after)
                    self.assertTrue(row['summary'].endswith('.'))
                    self.assertEqual(json.loads(row['details'])['before'], before)
        self.assertTrue(audit_store.verify(self.store)['valid'])

    def test_system_actor_without_name_or_role_is_normalised(self):
        row = self.event('policy.baseline_recovered', 'flow-0', {'version': 1}, {'version': 2, 'name': 'X'}, actor={'id': 'system'})
        self.assertEqual((row['actor_id'], row['actor_name'], row['actor_role']), ('system', 'System', 'System'))

    def test_update_user_assign_and_confirm_the_real_call_sites(self):
        luis = self.luis
        self.store.update_user(self.dana, 'luis.ortega', 'analyst', ['service_desk', 'soc'], 'service_desk', True, luis['version'])
        with self.db() as db:
            db.execute("INSERT INTO tickets(call_id, group_id, assigned_to, updated_at) VALUES('CALL-1', 'service_desk', NULL, ?)", (self.store.now(),))
        self.store.assign(self.dana, 'CALL-1', {'assigned_to': 'luis.ortega', 'priority': 'Urgent'}, 1)
        rows = self.rows()
        self.assertEqual([row['action'] for row in rows], ['access.updated', 'ticket.assignment_updated'])
        self.assertIn('Luis Ortega', rows[1]['summary'])
        self.assertIn('Urgent', rows[1]['summary'])
        self.assertEqual(rows[1]['call_id'], 'CALL-1')
        self.assertEqual(rows[0]['actor_name'], 'Dana Whitfield')


class RealCallSiteTests(StoreCase):
    """Drive every module that calls Workspace._event through its real code path."""

    @classmethod
    def setUpClass(cls):
        import engine
        cls.data = engine.DataStore()

    def actions(self):
        return [row['action'] for row in self.rows()]

    def test_every_event_call_site_in_the_repository_is_audited(self):
        import actions
        import confidence
        import connectors
        import flow_agent
        import flow_lab
        import verification_policies as policies
        store, luis, dana = self.store, self.luis, self.dana
        morgan = store.user('morgan.chen')
        store.seed_tickets(self.data)

        saved = flow_lab.save(store, luis, flow_lab.starter())                                            # flow.draft_saved
        flow_lab.save(store, luis, saved['document'], saved['id'], saved['version'])
        policies.seed(store)                                                                                # policy.bootcamp_migrated
        old = next(d for d in flow_lab.drafts(store) if d['name'] == policies.OLD_NAME)
        broken = copy.deepcopy(old['document'])
        next(e for e in broken['edges'] if e['source'] == 'alerts' and e['port'] == 'clear')['target'] = 'manager'
        next(e for e in broken['edges'] if e['source'] == 'proxy' and e['port'] == 'false')['target'] = 'limits'
        with store.connect() as db:
            db.execute("DELETE FROM ticket_policy_migrations WHERE name='baseline-connection-repair'")
            db.execute('UPDATE flow_drafts SET document=? WHERE id=?', (json.dumps(broken), old['id']))
        policies.seed(store)                                                                                # policy.baseline_recovered
        state = policies.state(store)
        active = state['active']
        policies.activate(store, dana, active['flow_id'], active['version'], state['revision'], False)      # policy.disabled
        state = policies.state(store)
        policies.activate(store, dana, active['flow_id'], active['version'], state['revision'], True)       # policy.enabled

        connectors.check(store, self.data, luis, 'peoplesoft', 1)                                           # connector.checked
        weights = dict(confidence.DEFAULT_WEIGHTS)
        first, second = list(weights)[:2]
        weights[first] += 5
        weights[second] -= 5
        confidence.publish(store, morgan, weights, 'Audit test profile', 'Raise one weight and lower another for the audit test.', 1)  # confidence.profile_activated
        store.update_user(dana, 'luis.ortega', 'analyst', ['service_desk', 'soc'], 'service_desk', True, luis['version'])  # access.updated
        item = store.ticket('CALL-1385626')
        store.assign(dana, 'CALL-1385626', {'priority': 'High'}, item['version'])                          # ticket.assignment_updated
        message = {'connection_id': 'slack', 'body': 'Review {{ticket.number}}'}
        preview = actions.prepare(store, self.data, 'message', message, 'CALL-1385626')
        actions.execute(store, self.data, luis, kind='message', config=message, call_id='CALL-1385626', fingerprint=preview['fingerprint'], request_id='audit-store-test-0001', confirmed=True)  # action.executed
        with patch.dict(os.environ, {'ANTHROPIC_API_KEY': ''}):
            flow_agent.generate(store, self.data, luis, flow_lab.agent_demo('manager'), 'ask-agent', 'CALL-1385626')  # flow.agent_generated
        config = connectors.snapshot(store)['okta']  # last: a disabled source would send the agent demo down its error branch
        body = {key: config[key] for key in ['name', 'owner_group', 'description', 'enabled', 'operations', 'version', 'settings']}
        body['enabled'] = False
        saved_connector = connectors.save(store, dana, 'okta', **body)                                      # connector.updated

        rows = self.rows()
        seen = {row['action'] for row in rows}
        self.assertEqual(seen, {'policy.saved', 'policy.bootcamp_migrated', 'policy.baseline_recovered', 'policy.disabled', 'policy.enabled', 'connector.updated',
                                'connector.checked', 'confidence.profile_activated', 'access.updated', 'ticket.assignment_updated', 'action.requested', 'action.executed', 'policy.agent_generated'})
        with self.db() as db:
            legacy = db.execute('SELECT COUNT(*) FROM workspace_events').fetchone()[0]
        self.assertEqual(len(rows), legacy, 'every workspace_events row has exactly one audit event')
        for row in rows:
            self.assertEqual(row['source'], 'live')
            self.assertNotIn('Recorded workspace change', row['summary'], row['action'])
            self.assertTrue(row['legacy_key'].startswith('workspace_events:'))
            self.assertEqual(row['category'], audit_store.CATALOG[row['action']]['category'])
        by_action = {row['action']: row for row in rows}
        self.assertEqual(by_action['policy.bootcamp_migrated']['actor_id'], 'system')
        self.assertEqual(by_action['policy.baseline_recovered']['actor_name'], 'System')
        self.assertEqual(by_action['confidence.profile_activated']['actor_name'], 'Morgan Chen')
        self.assertEqual(by_action['connector.checked']['actor_role'], 'Help desk analyst')
        self.assertIn('weights changed', by_action['confidence.profile_activated']['summary'])
        self.assertIn('Raise one weight and lower another', by_action['confidence.profile_activated']['summary'])
        self.assertEqual(by_action['connector.updated']['summary'].count('disabled'), 1)
        self.assertEqual(by_action['policy.agent_generated']['call_id'], 'CALL-1385626')
        self.assertEqual(json.loads(by_action['action.executed']['details'])['after']['status'], 'succeeded')
        self.assertTrue(audit_store.verify(store)['valid'])
        self.assertEqual(saved_connector['version'], 2)


class EventCallSiteGrepTests(unittest.TestCase):
    """Grep the repository for every ``_event(`` call and make sure each action is mapped and described."""

    @staticmethod
    def literal_actions():
        found = {}
        for path in sorted(ROOT.glob('*.py')):
            try:
                tree = ast.parse(path.read_text(encoding='utf-8'))
            except SyntaxError:  # another workstream may be mid-edit; that file is covered on the next run
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == '_event' and len(node.args) >= 3:
                    argument = node.args[2]
                    options = [argument] if not isinstance(argument, ast.IfExp) else [argument.body, argument.orelse]
                    for option in options:
                        if isinstance(option, ast.Constant) and isinstance(option.value, str):
                            found.setdefault(option.value, []).append(f'{path.name}:{node.lineno}')
                        else:
                            found.setdefault('<non-literal>', []).append(f'{path.name}:{node.lineno}')
        return found

    def test_every_literal_event_action_is_mapped(self):
        found = self.literal_actions()
        self.assertNotIn('<non-literal>', found, 'an _event call passes a computed action; map it explicitly: ' + str(found.get('<non-literal>')))
        known = {'access.updated', 'ticket.assignment_updated', 'action.executed', 'connector.updated', 'connector.checked', 'confidence.profile_activated',
                 'policy.bootcamp_migrated', 'policy.baseline_recovered', 'policy.enabled', 'policy.disabled', 'flow.draft_saved', 'flow.agent_generated'}
        self.assertTrue(known <= set(found), f'the grep no longer finds: {known - set(found)}')
        missing = sorted(set(found) - set(audit_store.WORKSPACE_ACTIONS))
        self.assertEqual(missing, [], f'unmapped _event actions would be filed under category system: {missing}')
        for action in found:
            mapped, _ = audit_store.WORKSPACE_ACTIONS[action]
            self.assertIn(mapped, audit_store.CATALOG)

    def test_describe_is_specific_for_every_grepped_action(self):
        names = {'luis.ortega': 'Luis Ortega', 'dana.whitfield': 'Dana Whitfield'}
        for action in self.literal_actions():
            with self.subTest(action=action):
                text = audit_store.describe(action, 'target-1', {'version': 1, 'role': 'analyst'}, {'version': 2, 'name': 'Thing', 'status': 'passed', 'enabled': True}, names)
                self.assertTrue(text.endswith('.'))
                self.assertNotIn('Recorded workspace change', text)

    def test_the_workspace_hook_is_the_single_choke_point(self):
        text = (ROOT / 'organization.py').read_text(encoding='utf-8')
        self.assertIn('audit_store.workspace_event(', text)
        self.assertIn('audit_store.ensure_store(self)', text)


# ===================================================================================================================
# Actors, redaction, size cap
# ===================================================================================================================

class ActorTests(StoreCase):
    def actor(self, actor):
        event = audit_store.record(self.store, actor=actor, action='system.started', summary='x')
        return event['actor_id'], event['actor_name'], event['actor_role']

    def test_system_none_and_golden_harness(self):
        self.assertEqual(self.actor(None), ('system', 'System', 'System'))
        self.assertEqual(self.actor({'id': 'system'}), ('system', 'System', 'System'))
        self.assertEqual(self.actor({}), ('system', 'System', 'System'))
        self.assertEqual(self.actor({'id': 'golden.harness'}), ('golden.harness', 'Golden-case harness', 'Automated harness'))
        self.assertEqual(self.actor({'id': 'golden.harness', 'name': 'Harness 7'})[:2], ('golden.harness', 'Harness 7'))

    def test_user_dicts_use_the_role_label(self):
        self.assertEqual(self.actor(self.dana), ('dana.whitfield', 'Dana Whitfield', 'IAM lead'))
        self.assertEqual(self.actor({'id': 'x.y', 'name': 'X Y', 'role': 'auditor'}), ('x.y', 'X Y', 'Auditor'))
        self.assertEqual(self.actor({'id': 'x.y', 'name': 'X Y', 'role_label': 'Custom label', 'role': 'auditor'}), ('x.y', 'X Y', 'Custom label'))

    def test_missing_names_and_roles_come_from_the_users_table(self):
        self.assertEqual(self.actor({'id': 'dana.whitfield'}), ('dana.whitfield', 'Dana Whitfield', 'IAM lead'))
        self.assertEqual(self.actor('jordan.lee'), ('jordan.lee', 'Jordan Lee', 'Security analyst'))
        self.assertEqual(self.actor({'id': 'priya.shah', 'name': 'P. Shah'}), ('priya.shah', 'P. Shah', 'Auditor'))
        self.assertEqual(self.actor({'id': 'morgan.chen', 'role': 'analyst'}), ('morgan.chen', 'Morgan Chen', 'Help desk analyst'))

    def test_unknown_actor_falls_back_to_its_id(self):
        self.assertEqual(self.actor({'id': 'ghost'}), ('ghost', 'ghost', ''))
        self.assertEqual(self.actor({'id': 'ghost', 'name': 'Ghost Rider'}), ('ghost', 'Ghost Rider', ''))

    def test_actor_resolution_works_on_the_callers_connection_inside_a_transaction(self):
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute("UPDATE users SET name='Dana W. (renamed)' WHERE id='dana.whitfield'")
            event = audit_store.append(db, actor={'id': 'dana.whitfield'}, action='system.started', summary='x')
        self.assertEqual(event['actor_name'], 'Dana W. (renamed)')

    def test_append_works_on_a_bare_connection_without_a_users_table(self):
        path = self.root / 'bare.sqlite3'
        db = sqlite3.connect(path)
        try:
            db.executescript(audit_store._SCHEMA + audit_store._INDEXES + audit_store._TRIGGERS)
            db.execute('INSERT INTO audit_head(id, seq, hash) VALUES(1, 0, ?)', (GENESIS,))
            event = audit_store.append(db, actor={'id': 'someone'}, action='system.started', summary='x')
            db.commit()
        finally:
            db.close()
        self.assertEqual((event['actor_name'], event['seq']), ('someone', 1))


class RedactionTests(StoreCase):
    def test_summary_and_details_are_redacted_recursively(self):
        event = audit_store.record(self.store, actor=None, action='system.started', summary='Called 415-555-0123 and mail a.b@example.com about 123-45-6789 [FIXTURE-UC4-01]',
                                   details={'note': 'ssn 123-45-6789', 'nested': {'list': ['x@y.org', {'deep': '(415) 555 0123 x12'}], 'tuple': ('a@b.co',)}, 'ok': 'INC5002338'})
        self.assertEqual(event['summary'], 'Called [redacted] and mail [redacted] about [redacted]')
        self.assertEqual(event['details']['note'], 'ssn [redacted]')
        self.assertEqual(event['details']['nested']['list'][0], '[redacted]')
        self.assertEqual(event['details']['nested']['tuple'], ['[redacted]'])
        self.assertNotIn('@', json.dumps(self.rows()))
        self.assertEqual(event['details']['ok'], 'INC5002338')

    def test_details_are_always_json_serialisable(self):
        class Odd:
            def __str__(self):
                return 'odd-object'

        event = audit_store.record(self.store, actor=None, action='system.started', summary='x', details={
            'tuple': (1, 2), 'set': {3, 1, 2}, 'when': datetime(2026, 1, 2, 3, 4, 5), 'path': Path('a/b'), 'bytes': b'abc', 'nan': float('nan'),
            'inf': float('inf'), 'exc': ValueError('bad'), 'odd': Odd(), 5: 'int key', 'cycle-safe': [[[[[[[[[[[[[[[['deep']]]]]]]]]]]]]]]]})
        self.assertIsNotNone(event)
        details = json.loads(self.rows()[0]['details'])
        self.assertEqual((details['tuple'], details['set'], details['bytes'], details['nan'], details['inf'], details['odd'], details['5']),
                         ([1, 2], [1, 2, 3], '[3 bytes]', None, None, 'odd-object', 'int key'))
        self.assertEqual(details['exc'], 'ValueError: bad')
        self.assertTrue(details['when'].startswith('2026-01-02'))
        self.assertIn('nested too deeply', json.dumps(details['cycle-safe']))

    def test_non_dict_details_are_wrapped(self):
        event = audit_store.record(self.store, actor=None, action='system.started', summary='x', details=['a', 'b'])
        self.assertEqual(event['details'], {'value': ['a', 'b']})
        self.assertEqual(audit_store.record(self.store, actor=None, action='system.started', summary='x')['details'], {})

    def test_credential_looking_keys_are_scrubbed_but_reference_names_are_kept(self):
        event = audit_store.record(self.store, actor=None, action='connector.updated', summary='x', details={
            'api_key': 'sk-live-123', 'Authorization': 'Bearer abc', 'settings': {'secret_ref': 'CALDERWICK_SLACK_WEBHOOK', 'password': 'hunter2', 'cookie': 'c=1'}, 'tokens_used': 5})
        self.assertEqual(event['details']['api_key'], '[credential redacted]')
        self.assertEqual(event['details']['Authorization'], '[credential redacted]')
        self.assertEqual(event['details']['settings'], {'secret_ref': 'CALDERWICK_SLACK_WEBHOOK', 'password': '[credential redacted]', 'cookie': '[credential redacted]'})
        self.assertNotIn('sk-live-123', json.dumps(self.rows()))

    def test_long_summaries_are_capped_on_one_line(self):
        event = audit_store.record(self.store, actor=None, action='system.started', summary='word ' * 400)
        self.assertLessEqual(len(event['summary']), audit_store.MAX_SUMMARY_CHARS)
        self.assertTrue(event['summary'].endswith('...'))
        self.assertNotIn('\n', event['summary'])

    def test_oversized_details_are_truncated_with_a_visible_marker(self):
        huge = {'blob': 'x' * 200_000, 'items': [f'item-{i}' * 20 for i in range(2000)], 'keep': 'small', 'many': {f'k{i}': 'v' * 50 for i in range(500)}}
        event = audit_store.record(self.store, actor=None, action='system.started', summary='x', details=huge)
        text = self.rows()[0]['details']
        self.assertLessEqual(len(text.encode('utf-8')), audit_store.MAX_DETAILS_BYTES)
        stored = json.loads(text)
        self.assertGreater(stored['_truncated']['original_bytes'], 200_000)
        self.assertEqual(stored['_truncated']['limit_bytes'], 16384)
        self.assertEqual(stored['keep'], 'small')
        self.assertTrue('shortened' in stored['blob'] or 'truncated' in stored['blob'])
        self.assertLess(len(stored['blob']), 1000)
        self.assertEqual(event['details'], stored)
        self.assertTrue(audit_store.verify(self.store)['valid'])

    def test_details_at_the_limit_are_untouched_and_pathological_ones_still_fit(self):
        fits = audit_store.record(self.store, actor=None, action='system.started', summary='x', details={'a': 'y' * 9000})
        self.assertNotIn('_truncated', fits['details'])
        stubborn = audit_store.record(self.store, actor=None, action='system.started', summary='x', details={f'key-{i}-{"z" * 40}': i for i in range(5000)})
        self.assertLessEqual(len(self.rows()[-1]['details'].encode('utf-8')), audit_store.MAX_DETAILS_BYTES)
        self.assertIn('_truncated', stubborn['details'])
        wide = audit_store.record(self.store, actor=None, action='system.started', summary='x', details={'é' * 3000: 'ü' * 30000})
        self.assertLessEqual(len(self.rows()[-1]['details'].encode('utf-8')), audit_store.MAX_DETAILS_BYTES)
        (key, value), = wide['details'].items()
        self.assertEqual(len(key), 200)
        self.assertIn('value shortened', value)

    def test_huge_unbroken_values_are_bounded_before_redaction_and_stay_fast(self):
        """claims.redact is quadratic on long runs of word characters; one long URL must not stall a request."""
        started = time.perf_counter()
        event = audit_store.record(self.store, actor=None, action='access.denied', outcome='denied', summary='y' * 300_000,
                                   details={'path': '/api/' + 'a' * 300_000, 'ids': ['z' * 50_000] * 3, 'legit_uuid': '0fc863ac-fbce-4b29-9bb3-0c8ebb298666', 'hash': 'ab' * 32})
        elapsed = time.perf_counter() - started
        self.assertLess(elapsed, 3, f'{elapsed:.1f}s')
        self.assertLessEqual(len(event['summary']), audit_store.MAX_SUMMARY_CHARS)
        self.assertIn('value shortened', json.dumps(event['details']))
        self.assertEqual((event['details']['legit_uuid'], event['details']['hash']), ('0fc863ac-fbce-4b29-9bb3-0c8ebb298666', 'ab' * 32))
        self.assertTrue(audit_store.verify(self.store)['valid'])


# ===================================================================================================================
# Query
# ===================================================================================================================

class TimeTests(unittest.TestCase):
    def test_timestamps_normalise_to_fixed_width_utc_so_text_order_is_time_order(self):
        cases = {'2026-11-05T00:00:00+02:00': '2026-11-04T22:00:00.000000Z', '2026-11-05T10:00:00Z': '2026-11-05T10:00:00.000000Z', '2026-11-05T10:00:00': '2026-11-05T10:00:00.000000Z',
                 '2026-11-05': '2026-11-05T00:00:00.000000Z', '2026-11-05T10:00:00.123Z': '2026-11-05T10:00:00.123000Z', '2026-11-05T10:00:00.5-05:00': '2026-11-05T15:00:00.500000Z'}
        for text, expected in cases.items():
            self.assertEqual(audit_store._iso(text), expected, text)
        self.assertEqual(audit_store._iso(datetime(2026, 11, 5, 10, tzinfo=timezone(timedelta(hours=-5)))), '2026-11-05T15:00:00.000000Z')
        self.assertEqual(audit_store._iso('2026-11-05', upper_bound=True), '2026-11-05T23:59:59.999999Z')
        self.assertEqual(audit_store._iso('2026-11-05T10:00:00Z', upper_bound=True), '2026-11-05T10:00:00.000000Z')
        for bad in ('', '   ', 'x', '2026-13-01', '05/11/2026'):
            with self.assertRaises(ValueError, msg=bad):
                audit_store._iso(bad)

    def test_a_legacy_timestamp_without_microseconds_sorts_correctly_against_new_ones(self):
        self.assertLess(audit_store._iso('2026-12-01T10:00:00Z'), audit_store._iso('2026-12-01T10:00:00.000001Z'))
        self.assertLess(audit_store._iso('2026-12-01T10:00:00.999999Z'), audit_store._iso('2026-12-01T10:00:01Z'))


ACTORS = [('luis.ortega', 'Luis Ortega'), ('dana.whitfield', 'Dana Whitfield'), ('jordan.lee', 'Jordan Lee'), ('system', 'System'), ('golden.harness', 'Golden-case harness')]


def reference(events, **f):
    """Brute-force filter with the documented semantics (independent of the SQL implementation)."""
    def matches(event):
        for key in ('category', 'action', 'actor_id', 'outcome', 'source'):
            wanted = f.get(key)
            if wanted:
                wanted = [wanted] if isinstance(wanted, str) else wanted
                if event[key] not in wanted:
                    return False
        for key in ('call_id', 'ticket', 'run_id', 'case_id', 'batch_id'):
            if f.get(key) and event[key] != f[key]:
                return False
        if f.get('since') and event['recorded_at'] < audit_store._iso(f['since']):
            return False
        if f.get('until') and event['recorded_at'] > audit_store._iso(f['until'], upper_bound=True):
            return False
        if f.get('q'):
            haystack = ' '.join(str(part).lower() for part in (event['summary'], event['action'], audit_store.CATALOG.get(event['action'], {}).get('label', ''), event['actor_id'], event['actor_name'],
                                                                 event['ticket'], event['call_id'], event['run_id'], event['case_id'], event['batch_id'], event['target_id']) if part)
            if not all(token in haystack for token in f['q'].lower().split()):
                return False
        return True

    return sorted((event for event in events if matches(event)), key=lambda event: -event['seq'])


def reference_facets(selected):
    def tally(key, limit=None):
        counts = {}
        for event in selected:
            counts[event[key]] = counts.get(event[key], 0) + 1
        ordered = sorted(counts.items(), key=lambda pair: (-pair[1], pair[0]))
        return ordered[:limit] if limit else ordered

    return {'category': tally('category'), 'action': tally('action', 20), 'actor': tally('actor_id', 20), 'outcome': tally('outcome'), 'source': tally('source')}


class QueryTests(StoreCase):
    @classmethod
    def build(cls, store, count=420, seed=11):
        rng = random.Random(seed)
        choices = [('verification.step_completed', 'verification'), ('verification.completed', 'verification'), ('ticket.note_added', 'ticket'), ('auth.sign_in', 'authentication'),
                   ('access.denied', 'security'), ('policy.saved', 'policy'), ('golden.case_completed', 'evaluation'), ('connector.checked', 'connector')]
        start = datetime(2026, 11, 1, tzinfo=timezone.utc)
        events = []
        with store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            for index in range(count):
                action, category = rng.choice(choices)
                actor_id, actor_name = rng.choice(ACTORS)
                call = f'CALL-{rng.randint(1385620, 1385629)}'
                source = 'golden' if category == 'evaluation' else rng.choice(['live', 'live', 'imported', 'system'])
                events.append(audit_store.append(
                    db, actor={'id': actor_id, 'name': actor_name}, action=action, category=category, outcome=rng.choice(['success', 'success', 'success', 'denied', 'failure', 'info']),
                    summary=f'{rng.choice(["Checked", "Updated", "Reviewed", "Flagged"])} {call} for {rng.choice(["Kim", "Eddie", "John", "Warren"])} step {index}',
                    ticket=f'INC{5002330 + int(call[-1])}', call_id=call, run_id=f'run-{rng.randint(1, 12)}' if category in ('verification', 'evaluation') else None,
                    case_id=f'UC4-TC-{rng.randint(1, 5):02d}' if source == 'golden' else None, batch_id=f'batch-{rng.randint(1, 3)}' if source == 'golden' else None,
                    source=source, target_id=f'target-{rng.randint(1, 4)}', recorded_at=start + timedelta(minutes=index * 37)))
        return events

    def setUp(self):
        super().setUp()
        self.events = self.build(self.store)
        by_seq = {event['seq']: event for event in self.events}
        self.assertEqual(len(by_seq), 420)

    def test_unfiltered_page_total_and_facets(self):
        result = audit_store.query(self.store)
        self.assertEqual(result['total'], 420)
        self.assertEqual([e['seq'] for e in result['events']], list(range(420, 370, -1)))
        self.assertEqual(result['next_before_seq'], 371)
        self.assertEqual(set(result), {'events', 'total', 'facets', 'next_before_seq'})
        self.assertEqual({key: [(item['value'], item['count']) for item in items] for key, items in result['facets'].items()}, reference_facets(self.events))
        self.assertEqual(set(result['events'][0]), set(audit_store.COLUMNS))
        self.assertIsInstance(result['events'][0]['details'], dict)

    def test_random_filter_combinations_match_the_reference(self):
        rng = random.Random(5)
        checked = 0
        for _ in range(160):
            filters = {}
            pool = rng.choice(self.events)
            for key in rng.sample(['category', 'action', 'actor_id', 'outcome', 'source', 'call_id', 'ticket', 'run_id', 'case_id', 'batch_id', 'q', 'since', 'until'], rng.randint(1, 4)):
                if key == 'q':
                    filters['q'] = rng.choice([pool['call_id'], pool['actor_name'].split()[0], 'step', pool['summary'].split()[0].upper(), pool['action'], f'{pool["ticket"]} kim', 'zzz-none', pool['target_id']])
                elif key == 'since':
                    filters['since'] = pool['recorded_at'][:10] if rng.random() < .5 else pool['recorded_at']
                elif key == 'until':
                    filters['until'] = pool['recorded_at'][:10] if rng.random() < .5 else pool['recorded_at']
                elif pool.get(key) is not None:
                    filters[key] = pool[key]
            expected = reference(self.events, **filters)
            limit = rng.randint(1, 40)
            before = rng.choice([None, None, rng.randint(1, 421)])
            page = [e for e in expected if before is None or e['seq'] < before]
            result = audit_store.query(self.store, limit=limit, before_seq=before, **filters)
            with self.subTest(filters=filters, limit=limit, before=before):
                self.assertEqual(result['total'], len(expected))
                self.assertEqual([e['seq'] for e in result['events']], [e['seq'] for e in page[:limit]])
                self.assertEqual(result['next_before_seq'], page[limit - 1]['seq'] if len(page) > limit else None)
                self.assertEqual({key: [(item['value'], item['count']) for item in items] for key, items in result['facets'].items()}, reference_facets(expected))
            checked += 1
        self.assertEqual(checked, 160)

    def test_walking_the_cursor_visits_every_match_once_newest_first(self):
        for filters in ({}, {'category': 'verification'}, {'q': 'step'}, {'actor_id': ['dana.whitfield', 'system'], 'outcome': 'success'}):
            with self.subTest(filters=filters):
                seen, before = [], None
                while True:
                    page = audit_store.query(self.store, limit=37, before_seq=before, **filters)
                    seen.extend(e['seq'] for e in page['events'])
                    before = page['next_before_seq']
                    if before is None:
                        break
                self.assertEqual(seen, [e['seq'] for e in reference(self.events, **filters)])

    def test_each_filter_individually(self):
        sample = self.events[100]
        for key in ('category', 'action', 'actor_id', 'outcome', 'source', 'call_id', 'ticket'):
            with self.subTest(filter=key):
                result = audit_store.query(self.store, limit=200, **{key: sample[key]})
                expected = reference(self.events, **{key: sample[key]})
                self.assertEqual(result['total'], len(expected))
                self.assertTrue(all(e[key] == sample[key] for e in result['events']))
        golden = next(e for e in self.events if e['source'] == 'golden')
        for key in ('run_id', 'case_id', 'batch_id'):
            with self.subTest(filter=key):
                self.assertEqual(audit_store.query(self.store, limit=200, **{key: golden[key]})['total'], len(reference(self.events, **{key: golden[key]})))

    def test_list_values_mean_any_of(self):
        result = audit_store.query(self.store, category=['security', 'policy'], limit=200)
        self.assertEqual(result['total'], len(reference(self.events, category=['security', 'policy'])))
        self.assertEqual({e['category'] for e in result['events']}, {'security', 'policy'})
        self.assertEqual(audit_store.query(self.store, category=[])['total'], 420)

    def test_free_text_is_a_case_insensitive_all_words_substring_search(self):
        target = self.events[7]
        call = target['call_id']
        self.assertIn(target['seq'], {e['seq'] for e in audit_store.query(self.store, q=call.lower(), limit=200)['events']})
        self.assertIn(target['seq'], {e['seq'] for e in audit_store.query(self.store, q=call[-6:], limit=200)['events']})
        both = audit_store.query(self.store, q=f'{call} kim', limit=200)
        self.assertEqual(both['total'], len(reference(self.events, q=f'{call} kim')))
        self.assertGreater(both['total'], 0)
        self.assertLess(both['total'], audit_store.query(self.store, q=call)['total'], 'every word must match, so more words narrow the result')
        self.assertEqual(audit_store.query(self.store, q='   ')['total'], 420)
        for literal in ('%', '_', "'", '"', '\\', '*', 'a%b', '; DROP TABLE audit_events;--'):
            self.assertEqual(audit_store.query(self.store, q=literal)['total'], len(reference(self.events, q=literal)), literal)
        by_actor = audit_store.query(self.store, q='golden-case', limit=200)
        self.assertEqual(by_actor['total'], len(reference(self.events, q='golden-case')))
        self.assertGreater(by_actor['total'], 0)
        label_hit = audit_store.query(self.store, q='policy saved')
        self.assertEqual(label_hit['total'], len(reference(self.events, q='policy saved')))

    def test_since_and_until_accept_dates_and_times_and_date_only_until_is_inclusive(self):
        day = [e for e in self.events if e['recorded_at'].startswith('2026-11-05')]
        self.assertGreater(len(day), 3)
        self.assertEqual(audit_store.query(self.store, since='2026-11-05', until='2026-11-05')['total'], len(day))
        exact = day[2]['recorded_at']
        self.assertEqual(audit_store.query(self.store, since=exact, until=exact)['total'], len([e for e in self.events if e['recorded_at'] == exact]))
        self.assertEqual(audit_store.query(self.store, since='2026-11-05T00:00:00+02:00', until='2026-11-05T23:59:59-02:00')['total'],
                         len(reference(self.events, since='2026-11-05T00:00:00+02:00', until='2026-11-05T23:59:59-02:00')))
        self.assertEqual(audit_store.query(self.store, since='2030-01-01')['total'], 0)
        self.assertEqual(audit_store.query(self.store, until='2000-01-01T00:00:00Z')['total'], 0)

    def test_invalid_arguments_raise_value_error(self):
        for kwargs in ({'since': 'tomorrow'}, {'until': '2026-13-45'}, {'limit': 'ten'}, {'before_seq': 'x'}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                audit_store.query(self.store, **kwargs)
        with self.assertRaises(TypeError):
            audit_store.query(self.store, nonsense='x')

    def test_limit_is_clamped_and_empty_results_are_well_formed(self):
        self.assertEqual(len(audit_store.query(self.store, limit=0)['events']), 1)
        self.assertEqual(len(audit_store.query(self.store, limit=100000)['events']), 200)
        none = audit_store.query(self.store, ticket='INC-NONE')
        self.assertEqual((none['events'], none['total'], none['next_before_seq']), ([], 0, None))
        self.assertEqual(none['facets'], {'category': [], 'action': [], 'actor': [], 'outcome': [], 'source': []})
        both = audit_store.query(self.store, category='security', source='golden')
        self.assertEqual(both['total'], len(reference(self.events, category='security', source='golden')))

    def test_facets_are_capped_sorted_and_labelled(self):
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            for index in range(30):
                audit_store.append(db, actor={'id': f'user.{index:02d}', 'name': f'User {index:02d}'}, action=f'custom.action_{index:02d}', summary='x')
        result = audit_store.query(self.store)
        self.assertEqual(len(result['facets']['actor']), 20)
        self.assertEqual(len(result['facets']['action']), 20)
        counts = [item['count'] for item in result['facets']['action']]
        self.assertEqual(counts, sorted(counts, reverse=True))
        self.assertGreaterEqual(len(result['facets']['category']), 6)
        actor = next(item for item in result['facets']['actor'] if item['value'] == 'dana.whitfield')
        self.assertEqual(actor['label'], 'Dana Whitfield')
        action = next(item for item in result['facets']['action'] if item['value'] == 'verification.step_completed')
        self.assertEqual((action['label'], action['category']), ('Policy step completed', 'verification'))
        category = next(item for item in result['facets']['category'] if item['value'] == 'security')
        self.assertEqual(category['label'], 'Security')
        self.assertEqual(sum(item['count'] for item in result['facets']['outcome']), result['total'])

    def test_text_search_page_and_totals_ignore_events_newer_than_the_cursor_correctly(self):
        full = audit_store.query(self.store, q='step', limit=5)
        older = audit_store.query(self.store, q='step', limit=5, before_seq=full['events'][-1]['seq'])
        self.assertEqual(older['total'], full['total'])
        self.assertTrue(all(e['seq'] < full['events'][-1]['seq'] for e in older['events']))


# ===================================================================================================================
# Export
# ===================================================================================================================

class ExportTests(StoreCase):
    def setUp(self):
        super().setUp()
        self.events = QueryTests.build(self.store, count=1250, seed=3)

    def test_export_is_a_lazy_generator_validated_eagerly(self):
        rows = audit_store.export_rows(self.store)
        self.assertIsInstance(rows, types.GeneratorType)
        with self.assertRaises(ValueError):
            audit_store.export_rows(self.store, since='not a date')
        with self.assertRaises(ValueError):
            audit_store.export_rows(self.store, order='sideways')
        with self.assertRaises(ValueError):
            audit_store.export_rows(self.store, nonsense='x')
        first = next(rows)
        self.assertEqual(first['seq'], 1250)

    def test_streams_every_event_newest_first_across_batches(self):
        rows = list(audit_store.export_rows(self.store))
        self.assertEqual([r['seq'] for r in rows], list(range(1250, 0, -1)))
        ascending = list(audit_store.export_rows(self.store, order='asc'))
        self.assertEqual([r['seq'] for r in ascending], list(range(1, 1251)))
        self.assertEqual([r['seq'] for r in audit_store.export_rows(self.store, limit=777)], list(range(1250, 473, -1)))
        self.assertEqual(len(list(audit_store.export_rows(self.store, limit=1))), 1)

    def test_filters_are_applied_while_streaming(self):
        wanted = reference(self.events, category='verification', outcome='success')
        got = list(audit_store.export_rows(self.store, category='verification', outcome='success'))
        self.assertEqual([r['seq'] for r in got], [e['seq'] for e in wanted])
        text = list(audit_store.export_rows(self.store, q='kim step 1'))
        self.assertEqual([r['seq'] for r in text], [e['seq'] for e in reference(self.events, q='kim step 1')])
        self.assertEqual(list(audit_store.export_rows(self.store, ticket='INC-NONE')), [])

    def test_csv_flattening_puts_details_in_one_json_string_column(self):
        self.add(summary='=HYPERLINK("http://evil")', details={'a': {'b': [1, 2]}, 'text': 'ünï'})
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=audit_store.EXPORT_COLUMNS)
        writer.writeheader()
        writer.writerows(audit_store.export_rows(self.store, limit=3))
        out.seek(0)
        parsed = list(csv.DictReader(out))
        self.assertEqual(list(parsed[0]), audit_store.EXPORT_COLUMNS)
        newest = parsed[0]
        self.assertEqual(json.loads(newest['details']), {'a': {'b': [1, 2]}, 'text': 'ünï'})
        self.assertEqual(newest['details'], '{"a":{"b":[1,2]},"text":"\\u00fcn\\u00ef"}')
        self.assertEqual(newest['summary'], "'=HYPERLINK(\"http://evil\")")
        self.assertEqual(newest['seq'], str(1251))

    def test_unflattened_rows_equal_query_events_and_still_verify(self):
        rows = list(audit_store.export_rows(self.store, flatten=False, order='asc', limit=300))
        self.assertEqual([row['seq'] for row in rows], list(range(1, 301)))
        self.assertEqual(rows[:200], list(reversed(audit_store.query(self.store, limit=200, before_seq=201)['events'])))
        previous = GENESIS
        for row in rows:
            payload = dict(row, details=audit_store.canonical_json(row['details']))
            self.assertEqual(payload['prev_hash'], previous)
            self.assertEqual(spec_hash(payload), row['hash'])
            previous = row['hash']

    def test_export_sees_one_consistent_snapshot_while_events_keep_arriving(self):
        rows = audit_store.export_rows(self.store)
        collected = [next(rows) for _ in range(100)]
        self.add(5, summary='arrived mid export')
        collected.extend(rows)
        self.assertEqual([r['seq'] for r in collected], list(range(1250, 0, -1)))
        self.assertEqual(len(list(audit_store.export_rows(self.store))), 1255)

    def test_the_iterator_can_be_consumed_from_other_threads(self):
        rows = audit_store.export_rows(self.store, limit=1100)
        out, errors = [], []

        def take(count):
            try:
                for _ in range(count):
                    out.append(next(rows)['seq'])
            except Exception as error:
                errors.append(repr(error))

        for count in (400, 400, 300):
            thread = threading.Thread(target=take, args=(count,))
            thread.start()
            thread.join(30)
        self.assertEqual(errors, [])
        self.assertEqual(out, list(range(1250, 150, -1)))


# ===================================================================================================================
# Backfill
# ===================================================================================================================

VERIFICATION_RUNS = ('CREATE TABLE IF NOT EXISTS verification_runs(run_id TEXT PRIMARY KEY,call_id TEXT NOT NULL,receipt TEXT NOT NULL,trace TEXT NOT NULL,recorded_at TEXT NOT NULL)')


def receipt(run_id, call='CALL-1385626', ticket='INC5002338', rule='PASS', human='pending', analyst='Luis Ortega', analyst_id='luis.ortega', at='2026-12-01T10:05:00.500000Z', **extra):
    outcome = {'PASS': 'grant_1h: PASS — Active identity, HR callback confirmation, and manager approval verified; awaiting analyst confirmation.',
               'R3': 'escalate_dana: R3 — Off-network phone change in the last 30 days.', 'R2': 'route_crowdstrike: R2 — Open security alert.',
               'ANALYST': 'escalate_dana: ANALYST — Analyst requested IAM review.', 'ERROR': 'escalate_dana: ERROR — Evidence unavailable.'}[rule]
    base = {'mode': 'SIMULATION — proposals only', 'run_id': run_id, 'call_id': call, 'ticket': ticket, 'analyst': analyst, 'analyst_id': analyst_id, 'request_type': 'enrollment_exception',
            'rule': rule, 'outcome': outcome, 'human_decision': human, 'review_required': rule not in ('R2',),
            'policy': {'id': 'pub-1', 'flow_id': 'flow-1', 'name': '12-01-2026 Verification Exception Policy', 'version': 1, 'execution_mode': 'automated_post_check', 'revision': 1, 'fingerprint': 'f' * 64, 'actor_id': 'system'},
            'confidence': {'score': 100, 'band': 'Strong evidence', 'profile_version': 1, 'factors': [{'id': 'identity', 'reason': 'Matched active HR record.'}]},
            'callback_evidence': [{'number_type': 'mobile_phone', 'confirmed': False}, {'number_type': 'alternate_phone', 'confirmed': True}],
            'manager': {'manager_employee_id': 'E940254', 'response': 'approve', 'after_minutes': 4, 'absent': False}, 'simulated_minutes': 6,
            'evidence_references': {'employee_id': 'E965401'}, 'recorded_at': at}
    if human == 'approved' and rule != 'ANALYST':
        base['confirmed_at'] = '2026-12-01T10:09:00Z'  # the receipt is rewritten at approval
    base.update(extra)
    return base


class BackfillTests(StoreCase):
    def stream(self, name, record, key=None):
        audit.append_once(name, record, key, root=self.root)

    def legacy_world(self):
        """A pre-audit installation: workspace events, committed receipts, and every outbox stream, written out of time order."""
        with self.db() as db:
            db.execute(VERIFICATION_RUNS)
            db.executemany('INSERT INTO workspace_events(recorded_at, actor_id, action, target, before_value, after_value) VALUES(?,?,?,?,?,?)', [
                ('2026-11-30T09:05:00.250000Z', 'dana.whitfield', 'connector.checked', 'okta', '{}', json.dumps({'status': 'passed', 'version': 2})),
                ('2026-11-30T09:00:00Z', 'system', 'policy.bootcamp_migrated', 'flow-1', json.dumps({'previous_flow_id': 'flow-0'}), json.dumps({'name': '12-01-2026 Verification Exception Policy', 'enabled': True})),
                ('2026-12-01T10:30:00Z', 'dana.whitfield', 'flow.draft_saved', 'flow-9', json.dumps({'version': None}), json.dumps({'version': 1, 'name': 'Experiment'})),
                ('2026-12-01T10:31:00Z', 'dana.whitfield', 'mystery.action', 'thing-1', '{"a":1}', 'not json at all'),
            ])
            runs = [('run-a', receipt('run-a', at='2026-12-01T10:05:00.500000Z', human='approved')), ('run-c', receipt('run-c', rule='ANALYST', human='approved', at='2026-12-01T10:40:00Z', call='CALL-4452235', ticket='INC5003000'))]
            for run_id, body in runs:
                db.execute('INSERT INTO verification_runs VALUES(?,?,?,?,?)', (run_id, body['call_id'], json.dumps(body), '[]', body['recorded_at']))
        self.stream('decisions', receipt('run-a', at='2026-12-01T10:05:00.500000Z'))                        # also in verification_runs: must not duplicate
        self.stream('decisions', receipt('run-b', rule='R3', call='CALL-4452235', ticket='INC5003000', at='2026-12-01T10:20:00Z', human='pending'))
        self.stream('decisions', receipt('run-c', rule='ANALYST', human='approved', at='2026-12-01T10:40:00Z', call='CALL-4452235', ticket='INC5003000'))
        self.stream('confirmations', {'run_id': 'run-a', 'call_id': 'CALL-1385626', 'analyst': 'Luis Ortega', 'human_decision': 'approved', 'callback_classification_confirmed': True,
                                      'confirmed_at': '2026-12-01T10:09:00Z', 'recorded_at': '2026-12-01T10:09:00.100000Z'})
        self.stream('exceptions', {'run_id': 'run-a', 'call_id': 'CALL-1385626', 'employee_id': 'E965401', 'analyst': 'Luis Ortega', 'request_type': 'enrollment_exception', 'minutes': 60,
                                   'authenticators': 1, 'starts': '2026-12-01T10:09:00Z', 'expires': '2026-12-01T11:09:00Z', 'evidence_references': {'employee_id': 'E965401'}, 'recorded_at': '2026-12-01T10:09:00.200000Z'})
        self.stream('callbacks', {'run_id': 'run-a', 'call_id': 'CALL-1385626', 'number_type': 'alternate_phone', 'answered_by': 'employee', 'confirmed': True, 'denied': False, 'recorded_at': '2026-12-01T10:04:30Z'}, 'run-a:alternate_phone')
        self.stream('callbacks', {'run_id': 'run-a', 'call_id': 'CALL-1385626', 'number_type': 'mobile_phone', 'answered_by': 'voicemail', 'confirmed': False, 'denied': False, 'recorded_at': '2026-12-01T10:04:00Z'}, 'run-a:mobile_phone')
        self.stream('drafts', {'run_id': 'run-a', 'draft_id': 'draft-1', 'call_id': 'CALL-1385626', 'mode': 'Template drafts — LLM not connected', 'review_status': 'pending', 'model_calls': 0, 'recorded_at': '2026-12-01T10:05:01Z'}, 'draft-1')
        self.stream('draft_reviews', {'run_id': 'run-a', 'draft_id': 'draft-1', 'call_id': 'CALL-1385626', 'kind': 'teams', 'subject': 'Approval request', 'body': 'Please call 415-555-0123 about the request.',
                                      'reviewed_by': 'Luis Ortega', 'review_status': 'reviewed', 'external_action': 'none', 'recorded_at': '2026-12-01T10:06:00Z'}, 'draft-1:teams')
        self.stream('ticket_notes', {'run_id': 'note-1', 'note_id': 'note-1', 'call_id': 'CALL-1385626', 'analyst': 'Luis Ortega', 'analyst_id': 'luis.ortega',
                                     'text': 'Spoke with the caller on 415-555-0123.', 'created_at': '2026-12-01T10:07:00Z', 'recorded_at': '2026-12-01T10:07:00.300000Z'})
        self.stream('identity_events', {'run_id': 'sign-1', 'analyst': 'Luis Ortega', 'analyst_id': 'luis.ortega', 'action': 'sign_in', 'recorded_at': '2026-12-01T10:00:00Z'})
        self.stream('identity_events', {'run_id': 'sign-2', 'analyst': 'Dana Whitfield', 'analyst_id': 'dana.whitfield', 'action': 'sign_out', 'recorded_at': '2026-12-01T11:00:00Z'})
        self.stream('identity_events', {'run_id': 'sign-3', 'analyst': 'Ghost', 'analyst_id': 'ghost', 'action': 'sign_in', 'recorded_at': '2026-12-01T10:01:00Z'})
        self.stream('identity_events', {'run_id': 'sign-4', 'analyst': 'Luis Ortega', 'analyst_id': 'luis.ortega', 'action': 'teleport', 'recorded_at': '2026-12-01T10:02:00Z'})
        self.stream('manager_requests', {'run_id': 'run-a', 'call_id': 'CALL-1385626', 'ticket': 'INC5002338', 'manager_employee_id': 'E1', 'response': 'approve', 'after_minutes': 4, 'absent': False})
        self.stream('escalations', {'run_id': 'run-b', 'call_id': 'CALL-4452235', 'ticket': 'INC5003000', 'rule': 'R3'})
        self.stream('soc_routes', {'run_id': 'run-x', 'call_id': 'CALL-1273833', 'ticket': 'INC5004000', 'rule': 'R2'})
        self.stream('soc_routes', {'run_id': 'run-y', 'call_id': 'CALL-1273833', 'ticket': 'INC5004000', 'rule': 'R2'})
        self.stream('telemetry', {'run_id': 'run-z', 'value': 1})
        with (self.root / 'outbox' / 'ticket_notes.jsonl').open('a', encoding='utf-8') as handle:
            handle.write('this line is not json\n[1, 2, 3]\n\n')

    def imported(self):
        return [row for row in self.rows() if row['action'] != 'audit.imported']

    def test_imports_every_mapped_source_in_chronological_order_with_original_timestamps(self):
        self.legacy_world()
        result = audit_store.backfill(self.store, self.root)
        rows = self.rows()
        imported = self.imported()
        self.assertEqual(result['imported'], len(imported))
        self.assertFalse(result['already_run'])
        self.assertTrue(all(row['source'] == 'imported' for row in imported))
        stamps = [row['recorded_at'] for row in imported]
        self.assertEqual(stamps, sorted(stamps), 'imported events are appended in chronological order')
        self.assertEqual([row['seq'] for row in rows], list(range(1, len(rows) + 1)))
        self.assertEqual(rows[-1]['action'], 'audit.imported')
        self.assertEqual((rows[-1]['source'], rows[-1]['outcome'], rows[-1]['actor_id']), ('system', 'info', 'system'))
        self.assertEqual(len([row for row in rows if row['action'] == 'audit.imported']), 1)
        by_key = {row['legacy_key']: row for row in imported}
        self.assertEqual(len(by_key), len(imported), 'legacy keys are unique')
        self.assertEqual(by_key['workspace_events:2']['recorded_at'], '2026-11-30T09:00:00.000000Z')
        self.assertEqual(by_key['workspace_events:1']['recorded_at'], '2026-11-30T09:05:00.250000Z')
        self.assertEqual(by_key['identity_events:sign-1']['recorded_at'], '2026-12-01T10:00:00.000000Z')
        self.assertTrue(audit_store.verify(self.store)['valid'])

    def test_each_source_maps_to_the_right_taxonomy_action(self):
        self.legacy_world()
        audit_store.backfill(self.store, self.root)
        by_key = {row['legacy_key']: row for row in self.imported()}
        expected = {
            'workspace_events:1': 'connector.checked', 'workspace_events:2': 'policy.bootcamp_migrated', 'workspace_events:3': 'policy.saved', 'workspace_events:4': 'mystery.action',
            'identity_events:sign-1': 'auth.sign_in', 'identity_events:sign-2': 'auth.sign_out', 'identity_events:sign-3': 'auth.sign_in',
            'ticket_notes:note-1': 'ticket.note_added', 'callbacks:run-a:mobile_phone': 'verification.callback_dialed', 'callbacks:run-a:alternate_phone': 'verification.callback_dialed',
            'drafts:draft-1': 'verification.draft_generated', 'draft_reviews:draft-1:teams': 'verification.draft_reviewed', 'confirmations:run-a': 'verification.confirmed',
            'exceptions:run-a': 'verification.exception_proposed', 'verification_runs:run-a': 'verification.completed', 'verification_runs:run-b': 'verification.completed',
            'verification_runs:run-c': 'verification.completed', 'verification_escalated:run-c': 'verification.escalated',
        }
        self.assertEqual({key: by_key[key]['action'] for key in expected}, expected)
        self.assertEqual(set(by_key), set(expected), 'nothing else is imported')
        self.assertEqual(by_key['workspace_events:4']['category'], 'system')
        for row in by_key.values():
            self.assertEqual(row['category'], audit_store.CATALOG.get(row['action'], {'category': 'system'})['category'])
            self.assertTrue(row['summary'])
        self.assertEqual(by_key['identity_events:sign-1']['actor_name'], 'Luis Ortega')
        self.assertEqual((by_key['identity_events:sign-3']['actor_id'], by_key['identity_events:sign-3']['actor_name']), ('ghost', 'Ghost'))

    def test_a_run_in_both_verification_runs_and_decisions_is_imported_once(self):
        self.legacy_world()
        result = audit_store.backfill(self.store, self.root)
        completed = [row for row in self.rows() if row['action'] == 'verification.completed']
        self.assertEqual(sorted(row['run_id'] for row in completed), ['run-a', 'run-b', 'run-c'])
        origin = {row['run_id']: json.loads(row['details'])['imported_from'] for row in completed}
        self.assertEqual(origin, {'run-a': 'verification_runs', 'run-b': 'decisions', 'run-c': 'verification_runs'})
        self.assertEqual(result['sources']['decisions']['imported'], 1)
        self.assertEqual(result['sources']['decisions']['skipped'], 2)
        self.assertEqual(result['sources']['verification_runs']['imported'], 3, 'run-a completed, run-c completed and run-c escalated')

    def test_completed_events_carry_the_receipt_facts_without_raw_evidence(self):
        self.legacy_world()
        audit_store.backfill(self.store, self.root)
        row = next(r for r in self.rows() if r['legacy_key'] == 'verification_runs:run-a')
        self.assertEqual((row['ticket'], row['call_id'], row['run_id'], row['actor_id'], row['outcome'], row['target_type'], row['target_id']),
                         ('INC5002338', 'CALL-1385626', 'run-a', 'luis.ortega', 'success', 'verification_run', 'run-a'))
        self.assertEqual(row['recorded_at'], '2026-12-01T10:05:00.500000Z')
        details = json.loads(row['details'])
        self.assertEqual((details['rule'], details['decision'], details['human_decision'], details['review_required']), ('PASS', 'grant', 'pending', True))
        self.assertEqual(details['final_human_decision'], 'approved', 'the approval itself is the later verification.confirmed event')
        self.assertIn('awaiting analyst review', row['summary'])
        self.assertEqual(details['policy'], {'id': 'pub-1', 'flow_id': 'flow-1', 'name': '12-01-2026 Verification Exception Policy', 'version': 1, 'execution_mode': 'automated_post_check', 'revision': 1})
        self.assertEqual(details['confidence'], {'score': 100, 'band': 'Strong evidence', 'profile_version': 1})
        self.assertEqual(details['conformance']['status'], 'not_evaluated')
        self.assertEqual((details['callbacks_dialed'], details['manager']), (2, {'response': 'approve', 'after_minutes': 4, 'absent': False}))
        self.assertTrue(details['outcome'].startswith('grant_1h: PASS'))
        self.assertIn('rule PASS', row['summary'])
        self.assertIn('1-hour exception proposal', row['summary'])
        for forbidden in ('E965401', 'E940254', 'factors', 'evidence_references', 'fingerprint'):
            self.assertNotIn(forbidden, row['details'])
        analyst_run = next(r for r in self.rows() if r['legacy_key'] == 'verification_runs:run-c')
        self.assertEqual(json.loads(analyst_run['details'])['human_decision'], 'approved')
        self.assertNotIn('final_human_decision', json.loads(analyst_run['details']))
        r3 = next(r for r in self.rows() if r['legacy_key'] == 'verification_runs:run-b')
        self.assertEqual((json.loads(r3['details'])['decision'], r3['actor_id']), ('dana', 'luis.ortega'))
        self.assertIn('awaiting analyst review', r3['summary'])

    def test_receipt_errors_are_recorded_as_failures(self):
        with self.db() as db:
            db.execute(VERIFICATION_RUNS)
            body = receipt('run-e', rule='ERROR', at='2026-12-01T09:00:00Z')
            db.execute('INSERT INTO verification_runs VALUES(?,?,?,?,?)', ('run-e', body['call_id'], json.dumps(body), '[]', body['recorded_at']))
        audit_store.backfill(self.store, self.root)
        self.assertEqual(next(r for r in self.rows() if r['run_id'] == 'run-e')['outcome'], 'failure')

    def test_receipts_that_already_carry_a_conformance_result_keep_it(self):
        deviation = [{'id': 'path', 'label': 'x', 'detail': 'y'}, {'id': 'drafts', 'label': 'x', 'detail': 'y'}]
        with self.db() as db:
            db.execute(VERIFICATION_RUNS)
            for run_id, conformance in (('run-ok', {'status': 'conforms', 'complete': True, 'deviations': []}), ('run-bad', {'status': 'deviates', 'complete': True, 'deviations': deviation}),
                                        ('run-old', None)):
                body = receipt(run_id, steps=[{'index': 1}, {'index': 2}, {'index': 3}] if conformance else None)
                if conformance:
                    body['conformance'] = conformance
                else:
                    body.pop('steps')
                db.execute('INSERT INTO verification_runs VALUES(?,?,?,?,?)', (run_id, body['call_id'], json.dumps(body), '[]', body['recorded_at']))
        audit_store.backfill(self.store, self.root)
        by_run = {row['run_id']: json.loads(row['details']) for row in self.rows() if row['action'] == 'verification.completed'}
        self.assertEqual(by_run['run-ok']['conformance'], {'status': 'conforms', 'deviations': []})
        self.assertEqual(by_run['run-bad']['conformance'], {'status': 'deviates', 'deviations': ['path', 'drafts']})
        self.assertEqual((by_run['run-ok']['steps'], 'steps' in by_run['run-old']), (3, False))
        self.assertEqual(by_run['run-old']['conformance']['status'], 'not_evaluated')

    def test_notes_and_reviews_store_hashes_not_text(self):
        self.legacy_world()
        audit_store.backfill(self.store, self.root)
        note = next(r for r in self.rows() if r['action'] == 'ticket.note_added')
        text = 'Spoke with the caller on [redacted].'
        details = json.loads(note['details'])
        self.assertEqual(details['note_id'], 'note-1')
        self.assertEqual(details['chars'], len(text))
        self.assertEqual(details['text_sha256'], hashlib.sha256(text.encode('utf-8')).hexdigest())
        self.assertEqual((note['ticket'], note['call_id'], note['actor_id']), ('INC5002338', 'CALL-1385626', 'luis.ortega'))
        self.assertNotIn('Spoke', note['details'] + note['summary'])
        review = next(r for r in self.rows() if r['action'] == 'verification.draft_reviewed')
        self.assertEqual(json.loads(review['details'])['kind'], 'teams')
        self.assertNotIn('Please call', review['details'] + review['summary'])
        dumped = json.dumps(self.rows())
        for phone_fragment in ('415-555', '555-0123', '(415)'):  # specific strings: short digit runs can appear by chance in uuids and hashes
            self.assertNotIn(phone_fragment, dumped)
        self.assertEqual((review['run_id'], review['ticket']), ('run-a', 'INC5002338'))

    def test_confirmation_exception_and_callback_events(self):
        self.legacy_world()
        audit_store.backfill(self.store, self.root)
        confirmed = next(r for r in self.rows() if r['action'] == 'verification.confirmed')
        self.assertEqual((confirmed['recorded_at'], confirmed['actor_id'], confirmed['run_id']), ('2026-12-01T10:09:00.000000Z', 'luis.ortega', 'run-a'))
        self.assertTrue(json.loads(confirmed['details'])['callback_classification_confirmed'])
        self.assertIn('callback classification', confirmed['summary'])
        exception = next(r for r in self.rows() if r['action'] == 'verification.exception_proposed')
        self.assertEqual(json.loads(exception['details']), {'authenticators': 1, 'employee_id': 'E965401', 'expires': '2026-12-01T11:09:00Z', 'minutes': 60, 'simulated': True, 'starts': '2026-12-01T10:09:00Z'})
        self.assertIn('no real exception was applied', exception['summary'])
        dials = [r for r in self.rows() if r['action'] == 'verification.callback_dialed']
        self.assertEqual([json.loads(r['details'])['number_type'] for r in dials], ['mobile_phone', 'alternate_phone'])
        self.assertEqual({r['run_id'] for r in dials}, {'run-a'})
        self.assertNotIn('555', json.dumps([r['details'] + r['summary'] for r in dials]))

    def test_deliberately_skipped_streams_and_bad_lines_are_reported(self):
        self.legacy_world()
        result = audit_store.backfill(self.store, self.root)
        sources = result['sources']
        for name, count in (('escalations', 1), ('soc_routes', 2), ('manager_requests', 1)):
            self.assertEqual((sources[name]['imported'], sources[name]['skipped']), (0, count), name)
            self.assertTrue(sources[name]['note'])
        self.assertEqual(sources['telemetry']['skipped'], 1)
        self.assertIn('Unknown stream', sources['telemetry']['note'])
        self.assertEqual(sources['ticket_notes']['skipped'], 2)
        self.assertEqual(sources['identity_events']['skipped'], 1)
        self.assertEqual(result['skipped'], sum(s['skipped'] for s in sources.values()))
        summary = self.rows()[-1]
        self.assertEqual(json.loads(summary['details'])['by_source']['soc_routes']['skipped'], 2)
        self.assertIn('skipped', summary['summary'])
        self.assertEqual(json.loads(summary['details'])['migration'], audit_store.MIGRATION_BACKFILL)

    def test_second_call_is_a_no_op_even_when_new_legacy_rows_appear(self):
        self.legacy_world()
        first = audit_store.backfill(self.store, self.root)
        snapshot = self.rows()
        again = audit_store.backfill(self.store, self.root)
        self.assertEqual((again['imported'], again['skipped'], again['already_run']), (0, 0, True))
        self.stream('identity_events', {'run_id': 'late', 'analyst': 'Luis Ortega', 'analyst_id': 'luis.ortega', 'action': 'sign_in', 'recorded_at': '2026-12-02T09:00:00Z'})
        self.assertEqual(audit_store.backfill(self.store, self.root)['imported'], 0)
        self.assertEqual(self.rows(), snapshot)
        with self.db() as db:
            marker = db.execute('SELECT name, applied_at FROM audit_migrations').fetchall()
        self.assertEqual([row['name'] for row in marker], [audit_store.MIGRATION_BACKFILL])
        self.assertGreater(first['imported'], 10)

    def test_idempotency_also_holds_through_legacy_keys_without_the_marker(self):
        self.legacy_world()
        audit_store.backfill(self.store, self.root)
        count = len(self.rows())
        with self.db() as db:
            db.execute('DELETE FROM audit_migrations')
        again = audit_store.backfill(self.store, self.root)
        self.assertEqual(again['imported'], 0)
        self.assertGreater(again['skipped'], 10)
        self.assertEqual(len(self.rows()), count + 1, 'only the new summary event is added')
        self.assertEqual(len({r['legacy_key'] for r in self.rows() if r['legacy_key']}), len([r for r in self.rows() if r['legacy_key']]))

    def test_workspace_events_already_audited_live_are_not_imported_twice(self):
        self.store.update_user(self.dana, 'luis.ortega', 'analyst', ['service_desk', 'soc'], 'service_desk', True, self.luis['version'])
        live = self.rows()
        self.assertEqual(len(live), 1)
        self.legacy_world()
        result = audit_store.backfill(self.store, self.root)
        with self.db() as db:
            workspace_rows = db.execute('SELECT COUNT(*) FROM workspace_events').fetchone()[0]
        keyed = [r for r in self.rows() if (r['legacy_key'] or '').startswith('workspace_events:')]
        self.assertEqual(len(keyed), workspace_rows)
        self.assertEqual([r for r in keyed if r['source'] == 'live'][0]['seq'], 1)
        self.assertEqual(result['sources']['workspace_events']['skipped'], 1)
        self.assertEqual(result['sources']['workspace_events']['imported'], 4)
        self.assertTrue(audit_store.verify(self.store)['valid'])

    def test_the_import_is_all_or_nothing(self):
        self.legacy_world()
        original = audit_store._completed_fields

        def explode(*args, **kwargs):
            raise RuntimeError('boom')

        with patch.object(audit_store, '_completed_fields', explode), self.assertRaises(RuntimeError):
            audit_store.backfill(self.store, self.root)
        self.assertEqual(self.rows(), [])
        with self.db() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM audit_migrations').fetchone()[0], 0)
        self.assertEqual(audit_store._completed_fields, original)
        self.assertGreater(audit_store.backfill(self.store, self.root)['imported'], 10)

    def test_outbox_root_may_be_the_project_root_or_the_outbox_folder(self):
        self.legacy_world()
        second = Workspace(self.root / 'second.sqlite3')
        for store, argument in ((self.store, self.root), (second, self.root / 'outbox')):
            result = audit_store.backfill(store, argument)
            self.assertEqual(result['sources']['identity_events']['imported'], 3)
        third = Workspace(self.root / 'third.sqlite3')
        self.assertEqual(audit_store.backfill(third, self.root / 'does-not-exist')['sources']['identity_events']['imported'], 0)

    def test_missing_outbox_and_missing_runs_table_are_fine(self):
        self.store.update_user(self.dana, 'luis.ortega', 'analyst', ['service_desk', 'soc'], 'service_desk', True, self.luis['version'])
        with self.db() as db:
            db.execute('INSERT INTO workspace_events(recorded_at, actor_id, action, target, before_value, after_value) VALUES(?,?,?,?,?,?)', ('2026-11-01T00:00:00Z', 'system', 'policy.enabled', 'f', '{}', '{"name":"P","version":1,"enabled":true}'))
        result = audit_store.backfill(self.store, self.root / 'nothing-here')
        self.assertEqual(result['sources']['workspace_events']['imported'], 1)
        self.assertEqual(result['sources']['verification_runs']['note'], 'No verification_runs table to import.')
        self.assertEqual(result['sources']['verification_runs']['imported'], 0)
        self.assertTrue(audit_store.verify(self.store)['valid'])

    def test_fresh_install_records_that_nothing_needed_importing(self):
        result = audit_store.backfill(self.store, self.root)
        self.assertEqual((result['imported'], result['already_run']), (0, False))
        rows = self.rows()
        self.assertEqual([row['action'] for row in rows], ['audit.imported'])
        self.assertIn('No existing records', rows[0]['summary'])

    def test_hand_edited_streams_with_unusual_rows_do_not_crash_the_import(self):
        folder = self.root / 'outbox'
        folder.mkdir()
        lines = {'decisions': [{'run_id': 'run-q', 'rule': 'PASS', 'outcome': 'something unexpected', 'recorded_at': 'not a time', '_record_key': 'run-q'}, {'rule': 'PASS'}],
                 'callbacks': [{'run_id': 'nope', 'number_type': 'pager'}], 'confirmations': [{'run_id': 'nope'}], 'drafts': [{'draft_id': 'd'}],
                 'ticket_notes': [{'note_id': 'n', 'text': None}], 'exceptions': [{}], 'draft_reviews': [{'body': None}]}
        for name, rows in lines.items():
            (folder / f'{name}.jsonl').write_text('\n'.join(json.dumps(row) for row in rows) + '\n', encoding='utf-8')
        result = audit_store.backfill(self.store, self.root)
        self.assertEqual(result['sources']['decisions'], {'imported': 1, 'skipped': 1, 'note': 'Rows without a run id cannot be imported.'})
        self.assertEqual(result['imported'], 7)
        completed = next(r for r in self.rows() if r['run_id'] == 'run-q')
        self.assertEqual(json.loads(completed['details'])['decision'], None)
        self.assertRegex(completed['recorded_at'], MICROS)
        for row in self.rows():
            self.assertNotIn('None', row['summary'], row['action'])
        self.assertTrue(audit_store.verify(self.store)['valid'])

    def test_imported_events_are_queryable_and_filterable_by_source(self):
        self.legacy_world()
        audit_store.backfill(self.store, self.root)
        imported = audit_store.query(self.store, source='imported', limit=200)
        self.assertEqual(imported['total'], len(self.imported()))
        self.assertEqual(audit_store.query(self.store, ticket='INC5002338', source='imported')['total'], len([r for r in self.imported() if r['ticket'] == 'INC5002338']))
        self.assertEqual(audit_store.query(self.store, action='audit.imported')['total'], 1)
        self.assertEqual(audit_store.query(self.store, run_id='run-a')['total'], len([r for r in self.rows() if r['run_id'] == 'run-a']))


# ===================================================================================================================
# describe()
# ===================================================================================================================

class DescribeTests(unittest.TestCase):
    def test_sentences_use_names_labels_and_only_the_changed_fields(self):
        names = {'luis.ortega': 'Luis Ortega', 'dana.whitfield': 'Dana Whitfield'}
        text = audit_store.describe('access.updated', 'luis.ortega', {'role': 'analyst', 'groups': ['service_desk'], 'active': True}, {'role': 'analyst', 'groups': ['iam', 'service_desk'], 'active': True}, names)
        self.assertEqual(text, 'Changed access for Luis Ortega: groups changed from Service Desk to Identity & Access Management, Service Desk.')
        text = audit_store.describe('access.updated', 'luis.ortega', {'role': 'analyst', 'groups': ['iam'], 'active': True}, {'role': 'analyst', 'groups': ['iam'], 'active': True}, names)
        self.assertEqual(text, 'Changed access for Luis Ortega: saved with no effective change.')
        text = audit_store.describe('ticket.assignment_updated', 'CALL-9', {'group_id': 'service_desk', 'assigned_to': 'luis.ortega'}, {'group_id': 'iam', 'assigned_to': None}, names)
        self.assertEqual(text, 'Updated ticket CALL-9: group changed from Service Desk to Identity & Access Management; assignee changed from Luis Ortega to nobody.')
        text = audit_store.describe('connector.updated', 'web', {'name': 'Web Request', 'enabled': True, 'settings': {'delivery_mode': 'local', 'base_url': 'a'}, 'version': 1, 'operations': ['web_request'], 'owner_group': 'iam', 'description': ''},
                                    {'name': 'Web Request', 'enabled': True, 'settings': {'delivery_mode': 'live', 'base_url': 'b'}, 'version': 2, 'operations': ['web_request'], 'owner_group': 'iam', 'description': ''})
        self.assertEqual(text, 'Updated the Web Request connection: delivery mode changed from local to live; settings changed (base_url) (version 1 to 2).')
        text = audit_store.describe('policy.disabled', 'f', {}, {'name': 'P', 'version': 3, 'enabled': False})
        self.assertEqual(text, 'Disabled ticket policy "P"; no ticket policy is enabled until one is turned on.')

    def test_unknown_actions_and_hostile_input_never_raise(self):
        self.assertEqual(audit_store.describe('foo.bar', 'x-1', {}, {}), 'Recorded workspace change foo.bar on x-1.')
        self.assertEqual(audit_store.describe('foo.bar', None, None, None), 'Recorded workspace change foo.bar.')
        for action in list(audit_store.WORKSPACE_ACTIONS) + ['unknown']:
            for before, after in ((None, None), ('x', 'y'), (1, 2), ([], []), ({'version': object()}, {'weights': 5, 'groups': 7, 'settings': 'x', 'operations': 3})):
                with self.subTest(action=action, before=type(before).__name__):
                    self.assertIsInstance(audit_store.describe(action, None, before, after, names='not a dict'), str)


# ===================================================================================================================
# ensure_store on an existing database, permission
# ===================================================================================================================

class EnsureStoreTests(StoreCase):
    TABLES = ('users', 'memberships', 'tickets', 'workspace_events', 'ticket_reads')

    def snapshot(self, path):
        with raw(path) as db:
            return {table: [dict(row) for row in db.execute(f'SELECT * FROM {table} ORDER BY 1, 2')] for table in self.TABLES}

    def make_legacy(self):
        """A database exactly as the pre-audit code left it: workspace tables with data, no audit objects."""
        path = self.root / 'legacy.sqlite3'
        Workspace(path)
        with raw(path) as db:
            for name in ('audit_events', 'audit_head', 'audit_migrations', 'audit_combo', 'audit_search'):
                db.execute(f'DROP TABLE {name}')
            db.executemany('INSERT INTO workspace_events(recorded_at, actor_id, action, target, before_value, after_value) VALUES(?,?,?,?,?,?)', [
                ('2026-11-30T09:00:00Z', 'system', 'policy.bootcamp_migrated', 'flow-1', '{"previous_flow_id":"f0"}', '{"name":"N","enabled":true}'),
                ('2026-12-01T10:00:00Z', 'dana.whitfield', 'access.updated', 'luis.ortega', '{"role":"analyst"}', '{"role":"auditor"}')])
            db.execute("INSERT INTO tickets(call_id, group_id, assigned_to, updated_at) VALUES('CALL-1', 'iam', 'dana.whitfield', '2026-12-01T00:00:00Z')")
            db.execute("UPDATE users SET name='Dana Whitfield-Reed' WHERE id='dana.whitfield'")
            self.assertEqual(db.execute("SELECT COUNT(*) FROM sqlite_master WHERE name LIKE 'audit_%'").fetchone()[0], 0)
        return path

    def test_opening_a_database_with_existing_workspace_events_keeps_all_data(self):
        path = self.make_legacy()
        before = self.snapshot(path)
        store = Workspace(path)
        self.assertEqual(self.snapshot(path), before)
        with raw(path) as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM audit_events').fetchone()[0], 0, 'ensure_store never imports; backfill does')
            head = dict(db.execute('SELECT * FROM audit_head').fetchone())
            triggers = db.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND name LIKE 'audit_%'").fetchone()[0]
        self.assertEqual((head['id'], head['seq'], head['hash']), (1, 0, GENESIS))
        self.assertGreaterEqual(triggers, 6)
        self.assertEqual(store.events()[0]['action'], 'access.updated')
        self.assertTrue(audit_store.verify(store)['valid'])

    def test_ensure_store_is_idempotent_and_keeps_chain_events_and_head(self):
        path = self.make_legacy()
        store = Workspace(path)
        store.update_user(store.user('dana.whitfield'), 'luis.ortega', 'auditor', ['service_desk'], 'service_desk', True, store.user('luis.ortega')['version'])
        audit_store.record(store, actor=None, action='system.started', summary='x')
        with raw(path) as db:
            schema = [tuple(row) for row in db.execute("SELECT type, name, sql FROM sqlite_master WHERE name LIKE 'audit_%' ORDER BY name")]
        with raw(path) as db:
            rows = [dict(r) for r in db.execute('SELECT * FROM audit_events ORDER BY seq')]
        before = self.snapshot(path)
        for _ in range(3):
            audit_store.ensure_store(store)
            Workspace(path)
        with raw(path) as db:
            self.assertEqual([tuple(row) for row in db.execute("SELECT type, name, sql FROM sqlite_master WHERE name LIKE 'audit_%' ORDER BY name")], schema)
            self.assertEqual([dict(r) for r in db.execute('SELECT * FROM audit_events ORDER BY seq')], rows)
            self.assertEqual(dict(db.execute('SELECT seq, hash FROM audit_head').fetchone()), {'seq': 2, 'hash': rows[-1]['hash']})
        self.assertEqual(self.snapshot(path), before)
        self.assertTrue(audit_store.verify(store)['valid'])

    def test_ensure_store_on_an_initialised_database_never_takes_the_write_lock(self):
        holder = sqlite3.connect(self.store.path, timeout=1)
        try:
            holder.execute('BEGIN IMMEDIATE')  # another process is in the middle of a write
            started = time.perf_counter()
            audit_store.ensure_store(self.store)
            self.assertLess(time.perf_counter() - started, 1.0, 'an initialised store must be checked read-only')
        finally:
            holder.rollback()
            holder.close()

    def test_first_time_creation_is_all_or_nothing(self):
        path = self.make_legacy()
        store = Workspace.__new__(Workspace)
        store.path = path  # a store handle on a database that has no audit objects yet
        broken = audit_store._TRIGGERS + 'CREATE TRIGGER audit_broken BEFORE INSERT ON table_that_does_not_exist BEGIN SELECT 1; END;'
        with patch.object(audit_store, '_TRIGGERS', broken), self.assertRaises(sqlite3.OperationalError):
            audit_store.ensure_store(store)
        with raw(path) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM sqlite_master WHERE name LIKE 'audit_%'").fetchone()[0], 0, 'a failed creation leaves nothing half-built')
        audit_store.ensure_store(store)
        with raw(path) as db:
            names = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE name LIKE 'audit_%'")}
            self.assertTrue(audit_store._OBJECTS <= names)
            self.assertEqual(dict(db.execute('SELECT seq, hash FROM audit_head').fetchone()), {'seq': 0, 'hash': GENESIS})

    def test_a_derived_index_that_is_out_of_sync_is_rebuilt(self):
        self.add(25)
        before = audit_store.query(self.store, limit=200)
        with self.db() as db:
            db.execute('DELETE FROM audit_search WHERE seq % 3 = 0')
            db.execute('DELETE FROM audit_combo')
        audit_store.ensure_store(self.store)
        after = audit_store.query(self.store, limit=200)
        self.assertEqual((after['total'], [e['seq'] for e in after['events']], after['facets']), (before['total'], [e['seq'] for e in before['events']], before['facets']))
        self.assertEqual(len(self.rows()), 25)
        audit_store.reindex(self.store)
        self.assertEqual(audit_store.query(self.store)['total'], 25)

    def test_golden_run_permission_is_granted_only_to_iam_lead_governance_and_auditor(self):
        self.assertEqual(PERMISSIONS['golden:run'], 'Run golden-case control tests')
        granted = {role for role, definition in ROLES.items() if 'golden:run' in definition['permissions']}
        self.assertEqual(granted, {'iam_lead', 'governance', 'auditor'})
        self.assertIn('golden:run', self.store.user('dana.whitfield')['permissions'])
        self.assertIn('golden:run', self.store.user('priya.shah')['permissions'])
        self.assertIn('golden:run', self.store.user('morgan.chen')['permissions'])
        self.assertNotIn('golden:run', self.store.user('luis.ortega')['permissions'])
        self.assertNotIn('golden:run', self.store.user('jordan.lee')['permissions'])
        self.assertIn('golden:run', self.store.directory()['permission_labels'])
        for role, definition in ROLES.items():  # the grant is additive: existing permissions are unchanged
            self.assertEqual(len(definition['permissions']), len(set(definition['permissions'])), role)
        self.assertIn('audit:read', ROLES['auditor']['permissions'])


# ===================================================================================================================
# Performance: 100,000 events
# ===================================================================================================================

class PerformanceTests(unittest.TestCase):
    COUNT = 100_000

    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.store = Workspace(Path(cls.temp.name) / 'big.sqlite3')
        started = time.perf_counter()
        cls.load(cls.store, cls.COUNT)
        cls.load_seconds = time.perf_counter() - started

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    @staticmethod
    def load(store, count):
        """Bulk-load a valid hash chain: drop the per-insert guards and secondary indexes, insert, restore via ensure_store."""
        rng = random.Random(7)
        choices = [('verification.step_completed', 'verification', 30), ('verification.completed', 'verification', 8), ('verification.started', 'verification', 6),
                   ('verification.callback_dialed', 'verification', 5), ('auth.sign_in', 'authentication', 3), ('ticket.note_added', 'ticket', 3), ('policy.saved', 'policy', 1),
                   ('access.denied', 'security', 1), ('golden.case_completed', 'evaluation', 14), ('connector.checked', 'connector', 1)]
        weights = [weight for _, _, weight in choices]
        actors = [('luis.ortega', 'Luis Ortega', 'Help desk analyst'), ('dana.whitfield', 'Dana Whitfield', 'IAM lead'), ('jordan.lee', 'Jordan Lee', 'Security analyst'),
                  ('priya.shah', 'Priya Shah', 'Auditor'), ('morgan.chen', 'Morgan Chen', 'Governance Board'), ('system', 'System', 'System'), ('golden.harness', 'Golden-case harness', 'Automated harness')]
        base = datetime(2026, 9, 1, tzinfo=timezone.utc)
        combos, events, search = {}, [], []
        previous = GENESIS
        for seq in range(1, count + 1):
            action, category, _ = rng.choices(choices, weights)[0]
            actor = rng.choice(actors)
            call = f'CALL-{rng.randint(1000000, 1000153)}'
            ticket = f'INC{rng.randint(5000000, 5000153)}'
            source = 'golden' if category == 'evaluation' or (category == 'verification' and rng.random() < .3) else rng.choice(['live', 'live', 'live', 'imported', 'system'])
            row = {'seq': seq, 'event_id': f'00000000-0000-4000-8000-{seq:012d}', 'recorded_at': (base + timedelta(seconds=seq * 60)).strftime('%Y-%m-%dT%H:%M:%S.%fZ'),
                   'actor_id': actor[0], 'actor_name': actor[1], 'actor_role': actor[2], 'category': category, 'action': action,
                   'outcome': rng.choices(['success', 'denied', 'failure', 'info'], [90, 3, 3, 4])[0], 'summary': f'Checked {call} for {ticket} at step {rng.randint(1, 12)}.',
                   'target_type': 'ticket', 'target_id': call, 'ticket': ticket, 'call_id': call, 'run_id': f'run-{rng.randint(1, 9000)}' if category in ('verification', 'evaluation') else None,
                   'case_id': f'UC4-TC-{rng.randint(1, 20):02d}' if source == 'golden' else None, 'batch_id': f'batch-{rng.randint(1, 30)}' if source == 'golden' else None, 'source': source,
                   'details': audit_store.canonical_json({'step': rng.randint(1, 12), 'node_id': f'n{rng.randint(1, 20)}', 'summary': 'x' * rng.randint(40, 200)}), 'legacy_key': None, 'prev_hash': previous}
            row['hash'] = audit_store.compute_hash(row)
            previous = row['hash']
            key = (row['category'], row['action'], row['actor_id'], row['actor_name'], row['outcome'], row['source'])
            combos.setdefault(key, len(combos) + 1)
            events.append(tuple(row[column] for column in audit_store.COLUMNS))
            search.append((seq, combos[key], row['recorded_at'], audit_store._search_text(row)))
        with store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            for trigger in ('audit_events_sequential_insert', 'audit_head_forward_only'):
                db.execute(f'DROP TRIGGER {trigger}')
            for index in ('audit_events_ticket', 'audit_events_call', 'audit_events_run', 'audit_events_case', 'audit_events_batch', 'audit_search_combo', 'audit_search_ts'):
                db.execute(f'DROP INDEX {index}')
            db.executemany('INSERT INTO audit_events(' + ', '.join(audit_store.COLUMNS) + ') VALUES(' + ','.join('?' * len(audit_store.COLUMNS)) + ')', events)
            db.executemany('INSERT INTO audit_combo(id, category, action, actor_id, actor_name, outcome, source) VALUES(?,?,?,?,?,?,?)', [(number,) + key for key, number in combos.items()])
            db.executemany('INSERT INTO audit_search(seq, combo, ts, text) VALUES(?,?,?,?)', search)
            db.execute('UPDATE audit_head SET seq=?, hash=?', (count, previous))
        audit_store.ensure_store(store)

    @staticmethod
    def best(call, limit_ms, runs=5, attempts=3):
        """Best-of-N wall time, re-measured up to ``attempts`` times: a busy shared machine does not fail the test, but a
        query that is genuinely slow on every run still does."""
        best, result = float('inf'), None
        for _ in range(attempts):
            for _ in range(runs):
                started = time.perf_counter()
                result = call()
                best = min(best, (time.perf_counter() - started) * 1000)
            if best < limit_ms:
                break
            time.sleep(0.3)
        return best, result

    def test_100k_events_query_in_well_under_100_ms(self):
        store = self.store
        with raw(store.path) as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM audit_events').fetchone()[0], self.COUNT)
            direct = {
                'category': db.execute("SELECT COUNT(*) FROM audit_events WHERE category='verification'").fetchone()[0],
                'source': db.execute("SELECT COUNT(*) FROM audit_events WHERE source='live'").fetchone()[0],
                'actor': db.execute("SELECT COUNT(*) FROM audit_events WHERE actor_id='dana.whitfield'").fetchone()[0],
                'ticket': db.execute("SELECT COUNT(*) FROM audit_events WHERE ticket='INC5000042'").fetchone()[0],
                'since': db.execute("SELECT COUNT(*) FROM audit_events WHERE recorded_at >= '2026-11-01T00:00:00.000000Z'").fetchone()[0],
                'q': db.execute("SELECT COUNT(*) FROM audit_events WHERE lower(summary) LIKE '%inc5000042%' OR lower(actor_name) LIKE '%inc5000042%' OR lower(ticket) LIKE '%inc5000042%' OR lower(call_id) LIKE '%inc5000042%'").fetchone()[0],
            }
        scenarios = [
            ('no filter', {}, None, self.COUNT),
            ('category', {'category': 'verification'}, None, direct['category']),
            ('source', {'source': 'live'}, None, direct['source']),
            ('outcome (90% of rows)', {'outcome': 'success'}, None, None),
            ('actor', {'actor_id': 'dana.whitfield'}, None, direct['actor']),
            ('action', {'action': 'verification.step_completed'}, None, None),
            ('rare action', {'action': 'access.denied'}, None, None),
            ('ticket', {'ticket': 'INC5000042'}, None, direct['ticket']),
            ('call + category', {'call_id': 'CALL-1000042', 'category': 'verification'}, None, None),
            ('since (last 30 days)', {'since': '2026-11-01'}, None, direct['since']),
            ('since + until window', {'since': '2026-10-01', 'until': '2026-10-08'}, None, None),
            ('three facets', {'category': 'verification', 'source': 'live', 'actor_id': 'luis.ortega'}, None, None),
            ('rare combination', {'category': 'authentication', 'source': 'golden'}, None, 0),
            ('page 2000', {'before_seq': 2000}, None, self.COUNT),
            ('free text: ticket', {'q': 'inc5000042'}, 'text', direct['q']),
            ('free text: name', {'q': 'dana'}, 'text', None),
            ('free text + category', {'q': 'dana', 'category': 'verification'}, 'text', None),
        ]
        report = [f'bulk load {self.load_seconds:.1f}s for {self.COUNT} events']
        for name, filters, kind, expected_total in scenarios:
            milliseconds, result = self.best(lambda: audit_store.query(store, **filters), 250 if kind == 'text' else 100)
            report.append(f'  {name:26s} {milliseconds:7.1f} ms   total={result["total"]}')
            with self.subTest(scenario=name):
                if expected_total is not None:
                    self.assertEqual(result['total'], expected_total)
                self.assertEqual(sum(item['count'] for item in result['facets']['outcome']), result['total'])
                self.assertEqual(sum(item['count'] for item in result['facets']['category']), result['total'])
                self.assertLessEqual(len(result['events']), 50)
                if result['total'] > 50 and 'before_seq' not in filters:
                    self.assertEqual(len(result['events']), 50)
                    self.assertEqual(result['next_before_seq'], result['events'][-1]['seq'])
                self.assertLess(milliseconds, 250 if kind == 'text' else 100, f'{name}: {milliseconds:.1f} ms')
        sys.stderr.write('\n[audit_store performance]\n' + '\n'.join(report) + '\n')

    def test_the_100k_chain_is_valid_and_exports_stream(self):
        started = time.perf_counter()
        result = audit_store.verify(self.store)
        elapsed = time.perf_counter() - started
        self.assertTrue(result['valid'], result['first_break'])
        self.assertEqual((result['events'], result['head_seq']), (self.COUNT, self.COUNT))
        sys.stderr.write(f'\n[audit_store performance] verify of {self.COUNT} events: {elapsed:.1f}s\n')
        self.assertLess(elapsed, 60)
        rows = audit_store.export_rows(self.store, category='security', limit=300)
        first = next(rows)
        self.assertEqual(first['category'], 'security')
        self.assertEqual(len(list(rows)), 299)


# ===================================================================================================================
# Fixes for the tester findings: read-model integrity, redaction, WAL, backfill, triggers, anchors, gaps, reconciliation
# ===================================================================================================================

class ReadModelIntegrityTests(StoreCase):
    """verify() covers what the audit views, exports, facets and dashboards really read: the derived search rows and the protection triggers."""

    def fresh(self, name):
        store = Workspace(self.root / f'{name}.sqlite3')
        for index in range(12):
            audit_store.record(store, actor={'id': 'luis.ortega'}, action='ticket.note_added', summary=f'Note {index}', ticket='INC5002338', call_id='CALL-1385626')
        return store

    def sql_on(self, store, *statements):
        with raw(store.path) as db:
            for statement in statements:
                db.execute(statement)

    def test_an_intact_store_reports_a_consistent_read_model_and_all_triggers(self):
        store = self.fresh('intact')
        report = audit_store.verify(store)
        self.assertTrue(report['valid'])
        self.assertEqual(report['read_model'], {'consistent': True, 'mismatches': 0, 'first_mismatch': None, 'phantom_rows': 0})
        self.assertEqual(report['triggers'], {'present': True, 'missing': []})
        self.assertTrue(report['healthy'])

    def test_each_kind_of_read_model_tampering_is_reported_while_the_chain_itself_stays_valid(self):
        def other_combo(store):
            with raw(store.path) as db:
                combo = db.execute("INSERT INTO audit_combo(category, action, actor_id, actor_name, outcome, source) VALUES('security','access.denied','luis.ortega','Luis Ortega','denied','live')").lastrowid
                db.execute('UPDATE audit_search SET combo=? WHERE seq=9', (combo,))
        cases = [
            ('a hidden event (search row deleted)', lambda s: self.sql_on(s, 'DELETE FROM audit_search WHERE seq=5'), 5, 'no search row'),
            ('a changed time', lambda s: self.sql_on(s, "UPDATE audit_search SET ts='1999-01-01T00:00:00.000000Z' WHERE seq=7"), 7, 'time differs from the event'),
            ('a relabelled action', other_combo, 9, 'category, action, actor, outcome or source differ from the event'),
            ('altered search text', lambda s: self.sql_on(s, "UPDATE audit_search SET text='nothing to see' WHERE seq=3"), 3, 'search text differs from the event'),
        ]
        for index, (label, tamper, seq, reason) in enumerate(cases):
            with self.subTest(label):
                store = self.fresh(f'case{index}')
                tamper(store)
                report = audit_store.verify(store)
                self.assertTrue(report['valid'], 'the chain of events is untouched')
                self.assertFalse(report['read_model']['consistent'])
                self.assertEqual((report['read_model']['first_mismatch']['seq'], report['read_model']['first_mismatch']['reason']), (seq, reason))
                self.assertFalse(report['healthy'])

    def test_a_phantom_row_that_keeps_the_row_count_equal_is_caught_where_the_count_comparison_is_blind(self):
        store = self.fresh('phantom')
        self.sql_on(store, 'DELETE FROM audit_search WHERE seq=2', "INSERT INTO audit_search(seq, combo, ts, text) VALUES(99999, 1, '2026-01-01T00:00:00.000000Z', 'phantom')")
        with raw(store.path) as db:
            self.assertEqual(db.execute('SELECT (SELECT COUNT(*) FROM audit_events) = (SELECT COUNT(*) FROM audit_search)').fetchone()[0], 1, 'the row counts agree')
        Workspace(store.path)         # a restart: ensure_store compares counts only, so it rebuilds nothing
        report = audit_store.verify(store)
        self.assertEqual((report['read_model']['phantom_rows'], report['read_model']['consistent'], report['valid']), (1, False, True))
        self.assertEqual(len(audit_store.query(store, limit=200)['events']), 11, 'the symptom: an event that exists cannot be listed')

    def test_a_tampered_read_model_is_rebuilt_and_the_repair_is_recorded(self):
        store = self.fresh('heal')
        self.sql_on(store, 'DELETE FROM audit_search WHERE seq=5')
        report = audit_store.verify(store)
        self.assertTrue(audit_store.heal_read_model(store, report))
        healed = audit_store.verify(store)
        self.assertTrue(healed['read_model']['consistent'])
        self.assertEqual(len(audit_store.query(store, limit=200, action='ticket.note_added')['events']), 12, 'every event is listable again')
        event = audit_store.query(store, action='audit.read_model_rebuilt')['events'][0]
        self.assertEqual((event['source'], event['outcome'], event['details']['mismatches'], event['details']['first_mismatch']['seq']), ('system', 'info', 1, 5))
        self.assertFalse(audit_store.heal_read_model(store, healed), 'nothing to rebuild when it is consistent')

    def test_dropped_triggers_are_reported_and_their_restoration_is_recorded_not_silent(self):
        store = self.fresh('triggers')
        names = []
        with raw(store.path) as db:
            names = [row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='trigger' AND name LIKE 'audit_%'")]
            for name in names:
                db.execute(f'DROP TRIGGER {name}')
        report = audit_store.verify(store)
        self.assertEqual((report['valid'], report['triggers']['present'], sorted(report['triggers']['missing']), report['healthy']), (True, False, sorted(names), False))
        before = audit_store.verify(store)['events']
        reopened = Workspace(store.path)              # a restart re-creates them ...
        self.assertEqual(audit_store.verify(reopened)['events'], before, 'opening a Workspace never writes an event (import writes nothing)')
        self.assertEqual(audit_store.drain_repairs(reopened), 1)       # ... and the server records that at startup
        event = audit_store.query(reopened, action='audit.triggers_restored')['events'][0]
        self.assertEqual(sorted(event['details']['restored']), sorted(names));self.assertEqual((event['source'], event['actor_id']), ('system', 'system'))
        healthy = audit_store.verify(reopened)
        self.assertTrue(healthy['healthy']);self.assertEqual(audit_store.drain_repairs(reopened), 0, 'recorded once')

    def test_a_rebuild_at_open_is_recorded_when_the_server_starts(self):
        store = self.fresh('rebuild')
        self.sql_on(store, 'DELETE FROM audit_search WHERE seq=4')
        reopened = Workspace(store.path)
        self.assertEqual(audit_store.drain_repairs(reopened), 1)
        event = audit_store.query(reopened, action='audit.read_model_rebuilt')['events'][0]
        self.assertEqual((event['details']['events'], event['details']['indexed_before']), (12, 11))


class RedactionFixTests(StoreCase):
    VECTORS = {      # name: (the text a client can supply, fragments that must not survive in any column, the search index, or a dictionary key)
        'email': ('jane.doe@corp.example.com', ('jane.doe',)), 'host without a dot': ('bob@localhost', ('bob@localhost',)),
        'phone, dashes': ('415-555-0123', ('415-555-0123',)), 'phone, bare': ('4155550123', ('4155550123',)), 'phone, parentheses': ('(415)555-0123', ('(415)555-0123', '555-0123')),
        'phone, international': ('+44 20 7946 0958', ('7946 0958',)), 'ssn': ('123-45-6789', ('123-45-6789',)), 'ssn, bare': ('123456789', ('123456789',)), 'ssn, spaces': ('123 45 6789', ('123 45 6789',)),
        'anthropic key': ('sk-ant-api03-ABCDEFGHIJKLMNOPQRSTUV', ('ABCDEFGHIJKLMNOPQRSTUV',)), 'github token': ('ghp_abcdefghijklmnopqrstuvwxyz0123456789', ('abcdefghijklmnopqrstuvwxyz0123456789',)),
        'aws key id': ('AKIAIOSFODNN7EXAMPLE', ('AKIAIOSFODNN7EXAMPLE',)),
        'jwt': ('eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk', ('eyJhbGciOiJIUzI1NiJ9', 'dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk')),
        'api key in a url': ('https://example.test/hook?api_key=abc123secretvalue', ('abc123secretvalue',)), 'bearer header': ('Bearer abcdefghijklmnop123456', ('abcdefghijklmnop123456',)),
        'url credentials': ('https://admin:hunter2pass@example.test/path', ('hunter2pass', 'admin:hunter')), 'card': ('4111 1111 1111 1111', ('4111 1111',)), 'iban': ('GB82WEST12345698765432', ('GB82WEST12345698765432',))}

    def search_text(self, seq):
        with self.db() as db:
            return db.execute('SELECT text FROM audit_search WHERE seq=?', (seq,)).fetchone()[0]

    def test_no_vector_survives_in_any_column_the_search_index_or_a_dictionary_key(self):
        for name, (marker, forbidden) in self.VECTORS.items():
            with self.subTest(name):
                event = audit_store.record(self.store, actor={'id': 'luis.ortega'}, action='access.denied', outcome='denied', target_type='endpoint', target_id='POST /api/tickets/' + marker + '/notes',
                                           summary='Refused ' + marker, details={'path': '/x/' + marker, 'attempted_user_id': marker, 'nested': [{'k': marker}], marker: 1})
                self.assertIsNotNone(event)
                dump = json.dumps(self.rows()[-1]) + ' ' + self.search_text(event['seq'])
                self.assertNotIn(marker, dump)
                for fragment in forbidden:
                    self.assertNotIn(fragment, dump, f'{name}: {fragment}')

    def test_credential_keys_are_scrubbed_whatever_the_value_type(self):
        event = audit_store.record(self.store, actor=None, action='connector.updated', summary='x', details={
            'password': {'value': 'hunter2'}, 'tokens': ['a', 'b'], 'secret': 123456, 'pwd': 'x', 'pass': 'y', 'bearer': 'z', 'api_key': 'k', 'settings': {'secret_ref': 'CALDERWICK_SLACK_WEBHOOK', 'cookie': {'a': 1}},
            'tokens_used': 5, 'golden_pass': 20, 'password_set': True, 'note': 'fine'})
        self.assertEqual({k: v for k, v in event['details'].items() if v == '[credential redacted]'}.keys(), {'password', 'tokens', 'secret', 'pwd', 'pass', 'bearer', 'api_key'})
        self.assertEqual(event['details']['settings'], {'secret_ref': 'CALDERWICK_SLACK_WEBHOOK', 'cookie': '[credential redacted]'})
        self.assertEqual((event['details']['tokens_used'], event['details']['golden_pass'], event['details']['password_set'], event['details']['note']), (5, 20, True, 'fine'), 'metrics, flags and ordinary text are kept')
        self.assertNotIn('hunter2', json.dumps(self.rows()))

    def test_colliding_redacted_keys_are_all_kept(self):
        event = audit_store.record(self.store, actor=None, action='system.started', summary='x', details={'a@b.co': 1, 'c@d.co': 2, 'plain': 3})
        self.assertEqual(sorted(event['details'].values()), [1, 2, 3])
        self.assertEqual(len(event['details']), 3)

    def test_identifiers_and_hashes_the_system_generates_are_never_mangled(self):
        details = {'body_sha256': 'ab' * 32, 'digits_hash': '1234567890' * 6 + '1234', 'legit_uuid': '0fc863ac-fbce-4b29-9bb3-0c8ebb298666', 'numeric_uuid': '12345678-1234-4567-8901-345678901234', 'filename': 'calderwick-audit-20261201-223044.csv',
                   'recorded_at': '2026-12-01T22:30:44.387943Z', 'ticket': 'INC5002338', 'call': 'CALL-1385626', 'unit': 'INC5002338 / CALL-1385626 (60 minutes, 1 authenticator)'}
        event = audit_store.record(self.store, actor=None, action='system.started', summary='Run 0fc863ac-fbce-4b29-9bb3-0c8ebb298666 for INC5002338', details=details,
                                   ticket='INC5002338', call_id='CALL-1385626', run_id='0fc863ac-fbce-4b29-9bb3-0c8ebb298666', target_id='0fc863ac-fbce-4b29-9bb3-0c8ebb298666')
        self.assertEqual(event['details'], details)
        self.assertEqual((event['summary'], event['target_id'], event['run_id']), ('Run 0fc863ac-fbce-4b29-9bb3-0c8ebb298666 for INC5002338', '0fc863ac-fbce-4b29-9bb3-0c8ebb298666', '0fc863ac-fbce-4b29-9bb3-0c8ebb298666'))

    def test_lone_surrogates_never_make_an_event_unwritable(self):
        before = audit_store.failure_count()
        event = audit_store.record(self.store, actor={'id': 'x', 'name': '\ud800'}, action='access.denied', outcome='denied', target_type='endpoint', target_id='\ud800', summary='probe \ud800',
                                   details={'k': '\ud800', '\ud800': 1, 'list': ['\udfff']}, call_id='\ud800')
        self.assertIsNotNone(event)
        self.assertEqual(audit_store.failure_count(), before)
        row = self.rows()[-1]
        self.assertEqual((row['target_id'], row['call_id'], row['actor_name']), ('?', '?', '?'))
        for value in row.values():
            if isinstance(value, str):
                value.encode('utf-8')                  # nothing unencodable was stored
        self.assertTrue(audit_store.verify(self.store)['valid'])


class JournalAndLockingTests(StoreCase):
    def test_a_new_workspace_uses_write_ahead_logging_and_an_existing_one_is_switched_explicitly(self):
        with self.db() as db:
            self.assertEqual(db.execute('PRAGMA journal_mode').fetchone()[0], 'wal')
        legacy = self.root / 'legacy.sqlite3'
        Workspace(legacy)
        with raw(legacy) as db:
            db.execute('PRAGMA journal_mode=DELETE')
        reopened = Workspace(legacy)
        with raw(legacy) as db:
            self.assertEqual(db.execute('PRAGMA journal_mode').fetchone()[0], 'delete', 'opening a Workspace never rewrites the journal mode of an existing file')
        self.assertEqual(reopened.enable_wal(), 'wal')
        self.assertEqual(reopened.enable_wal(), 'wal')

    def test_a_long_read_snapshot_such_as_a_verification_never_blocks_a_writer(self):
        self.add(30)
        hold = sqlite3.connect(self.store.path)
        hold.execute('BEGIN')
        hold.execute('SELECT COUNT(*) FROM audit_events').fetchone()          # an open read snapshot, as verify() and the exports hold
        done = []
        worker = threading.Thread(target=lambda: done.append(audit_store.record(self.store, actor=None, action='system.started', summary='written while a reader is open')))
        started = time.perf_counter()
        worker.start()
        worker.join(timeout=3)
        waited = time.perf_counter() - started
        hold.rollback()
        hold.close()
        worker.join()
        self.assertTrue(done and done[0] is not None, f'the writer waited {waited:.1f}s for the reader')
        self.assertLess(waited, 3)
        self.assertTrue(audit_store.verify(self.store)['valid'])


class BackfillFixTests(StoreCase):
    legacy_world = BackfillTests.legacy_world
    stream = BackfillTests.stream

    def live(self, run_id, actions, source='live'):
        for action in actions:
            audit_store.record(self.store, actor={'id': 'luis.ortega'}, action=action, summary='live ' + action, run_id=run_id, ticket='INC5002338', call_id='CALL-1385626', source=source)

    def test_an_import_that_runs_after_live_writes_does_not_duplicate_the_runs_audited_live(self):
        self.legacy_world()
        self.live('run-a', ['verification.started', 'verification.completed', 'verification.confirmed', 'verification.exception_proposed', 'verification.callback_dialed', 'verification.draft_generated'])
        result = audit_store.backfill(self.store, self.root)
        pairs = Counter((row['action'], row['run_id'], row['source']) for row in self.rows() if row['run_id'] == 'run-a')
        self.assertEqual([key for key in pairs if key[2] == 'imported'], [], 'run-a was audited live: its outbox rows are mirrors of those events')
        self.assertTrue(all(count == 1 for count in pairs.values()))
        imported_runs = {row['run_id'] for row in self.rows() if row['source'] == 'imported' and row['run_id']}
        self.assertTrue({'run-b', 'run-c'} <= imported_runs, 'runs that were never audited live are still imported')
        self.assertGreater(result['sources']['decisions']['skipped'], 0)
        self.assertIn('audited live', result['sources']['confirmations']['note'])
        pairs = Counter((row['action'], row['run_id']) for row in self.rows() if row['run_id'] and row['action'] != 'verification.step_completed')
        self.assertEqual([key for key, count in pairs.items() if count > 1], [])

    def test_a_deleted_marker_and_a_second_import_cannot_duplicate_live_events_either(self):
        self.legacy_world()
        audit_store.backfill(self.store, self.root)
        self.live('run-new', ['verification.completed', 'verification.confirmed'])
        with self.db() as db:
            db.execute('DELETE FROM audit_migrations')
        before = len(self.rows())
        again = audit_store.backfill(self.store, self.root)
        self.assertEqual(again['imported'], 0)
        self.assertEqual(len(self.rows()), before + 1, 'only the summary event')
        self.assertEqual(Counter((row['action'], row['run_id']) for row in self.rows() if row['run_id'] == 'run-new').most_common(1)[0][1], 1)

    def test_malformed_records_are_quarantined_one_by_one_and_the_rest_imports(self):
        self.legacy_world()
        with self.db() as db:
            db.execute("INSERT INTO workspace_events(recorded_at, actor_id, action, target, before_value, after_value) VALUES('2026-11-30T09:10:00Z','dana.whitfield','','t','{}','{}')")
            for run_id, text in (('bad-1', '[]'), ('bad-2', '"x"'), ('bad-3', 'null')):
                db.execute('INSERT INTO verification_runs VALUES(?,?,?,?,?)', (run_id, 'CALL-1385626', text, '[]', '2026-12-01T10:00:00Z'))
        for name, row in (('decisions', {'run_id': ['x'], 'rule': 'PASS', '_record_key': 'poison-1'}),            # a list where a run id belongs
                          ('ticket_notes', {'run_id': {'a': 1}, 'note_id': {'b': 2}, 'call_id': 'CALL-1385626', 'text': 'secret text 415-555-0123', '_record_key': 'poison-2'})):
            with (self.root / 'outbox' / f'{name}.jsonl').open('a', encoding='utf-8') as handle:
                handle.write(json.dumps(row) + '\n')
        result = audit_store.backfill(self.store, self.root)
        self.assertGreater(result['imported'], 10)
        self.assertEqual(result['quarantined'], 6, result['sources'])
        self.assertEqual(result['sources']['workspace_events']['quarantined'], 1)
        self.assertEqual(result['sources']['verification_runs']['quarantined'], 3)
        samples = json.dumps([stats.get('quarantine') for stats in result['sources'].values()])
        self.assertNotIn('415-555-0123', samples)
        self.assertNotIn('secret text', samples)
        with self.db() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM audit_migrations').fetchone()[0], 1, 'the import completed: the marker is written')
        summary = audit_store.query(self.store, action='audit.imported')['events'][0]
        self.assertEqual(summary['details']['quarantined'], 6)
        self.assertIn('quarantined', summary['summary'])
        self.assertTrue(audit_store.verify(self.store)['valid'])

    def test_a_systemic_failure_still_aborts_the_import_and_rolls_everything_back(self):
        self.legacy_world()
        real, calls = audit_store.append, []

        def flaky(db, **fields):
            calls.append(1)
            if len(calls) == 7:
                raise sqlite3.OperationalError('database or disk is full')
            return real(db, **fields)
        with patch.object(audit_store, 'append', flaky), self.assertRaises(sqlite3.OperationalError):
            audit_store.backfill(self.store, self.root)
        self.assertEqual(self.rows(), [])
        with self.db() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM audit_migrations').fetchone()[0], 0)
        self.assertGreater(audit_store.backfill(self.store, self.root)['imported'], 10)


class TriggerFixTests(StoreCase):
    def insert(self, db, row):
        db.execute('INSERT INTO audit_events(' + ', '.join(row) + ') VALUES(' + ','.join('?' * len(row)) + ')', list(row.values()))

    def test_replacing_an_event_through_a_unique_column_is_blocked(self):
        self.add(2)
        audit_store.record(self.store, actor=None, action='ticket.note_added', summary='keyed', legacy_key='notes:one')
        before, last = self.rows(), self.rows()[-1]
        for column, value in (('event_id', before[1]['event_id']), ('legacy_key', 'notes:one')):
            forged = dict(last, seq=last['seq'] + 1, prev_hash=last['hash'], **{column: value})
            if column == 'event_id':
                forged['legacy_key'] = None
            else:
                forged['event_id'] = 'fresh-event-id'
            forged['hash'] = spec_hash({key: item for key, item in forged.items() if key != 'hash'})
            for verb in ('INSERT OR REPLACE', 'REPLACE'):
                with self.subTest(column=column, verb=verb), self.db() as db:
                    with self.assertRaisesRegex(sqlite3.IntegrityError, 'only new events'):
                        db.execute(f'{verb} INTO audit_events(' + ', '.join(forged) + ') VALUES(' + ','.join('?' * len(forged)) + ')', list(forged.values()))
        self.assertEqual(self.rows(), before)
        self.assertTrue(audit_store.verify(self.store)['valid'])

    def test_upsert_is_blocked_too(self):
        self.add(2)
        before, last = self.rows(), self.rows()[-1]
        forged = dict(last, seq=last['seq'] + 1, prev_hash=last['hash'])
        forged['hash'] = spec_hash({key: item for key, item in forged.items() if key != 'hash'})
        with self.db() as db, self.assertRaisesRegex(sqlite3.IntegrityError, 'only new events'):
            db.execute('INSERT INTO audit_events(' + ', '.join(forged) + ') VALUES(' + ','.join('?' * len(forged)) + ') ON CONFLICT(event_id) DO UPDATE SET summary=excluded.summary', list(forged.values()))
        self.assertEqual(self.rows(), before)

    def test_a_raw_insert_at_the_next_sequence_cannot_brick_the_log(self):
        self.add(2)
        last = self.rows()[-1]
        forged = dict(last, seq=3, event_id='forged-3', summary='forged but linked', prev_hash=last['hash'], legacy_key=None)
        forged['hash'] = spec_hash({key: item for key, item in forged.items() if key != 'hash'})
        with self.db() as db:
            self.insert(db, forged)
        self.assertEqual(self.head()['seq'], 3, 'the head follows every insert, so the next writer is never refused')
        event = audit_store.record(self.store, actor=None, action='system.started', summary='after the raw insert')
        self.assertIsNotNone(event)
        self.assertEqual(event['seq'], 4)
        self.store.update_user(self.dana, 'luis.ortega', 'analyst', ['service_desk', 'soc'], 'service_desk', True, self.luis['version'])     # fail-closed business changes keep working
        self.assertTrue(audit_store.verify(self.store)['valid'])

    def test_a_forged_row_is_still_reported_and_the_log_keeps_recording(self):
        self.add(2)
        last = self.rows()[-1]
        forged = dict(last, seq=3, event_id='forged-3', summary='forged', prev_hash=last['hash'], legacy_key=None, hash='0' * 64)
        with self.db() as db:
            self.insert(db, forged)
        self.assertIsNotNone(audit_store.record(self.store, actor=None, action='system.started', summary='still recording'))
        result = audit_store.verify(self.store)
        self.assertEqual((result['valid'], result['first_break']['seq'], result['first_break']['reason']), (False, 3, 'hash mismatch'))


class AnchorFixTests(StoreCase):
    def test_an_external_anchor_catches_a_truncation_with_a_rewound_head(self):
        self.add(8)
        entry = audit_store.anchor(self.store)
        self.assertEqual(entry['seq'], 8)
        self.assertIsNone(audit_store.anchor(self.store), 'nothing new to anchor')
        self.add(2)
        self.assertEqual(audit_store.anchor(self.store)['seq'], 10)
        self.assertTrue(audit_store.verify(self.store)['valid'])
        keep = self.rows()[5]
        self.drop_triggers()
        self.sql('DELETE FROM audit_events WHERE seq>6', f"UPDATE audit_head SET seq=6, hash='{keep['hash']}'")
        result = audit_store.verify(self.store)
        self.assertEqual((result['valid'], result['first_break']['reason'], result['first_break']['seq']), (False, 'anchor mismatch', 8))
        self.assertIn('cut back', result['first_break']['detail'])

    def test_an_external_anchor_catches_a_full_rewrite_that_recomputes_every_hash(self):
        self.add(6)
        audit_store.anchor(self.store)
        self.drop_triggers()
        previous = GENESIS
        with self.db() as db:
            for row in [dict(r) for r in db.execute('SELECT * FROM audit_events ORDER BY seq')]:
                row.update(summary='rewritten ' + str(row['seq']), prev_hash=previous)
                row['hash'] = spec_hash({key: value for key, value in row.items() if key != 'hash'})
                db.execute('UPDATE audit_events SET summary=?, prev_hash=?, hash=? WHERE seq=?', (row['summary'], row['prev_hash'], row['hash'], row['seq']))
                previous = row['hash']
            db.execute('UPDATE audit_head SET hash=?', (previous,))
        result = audit_store.verify(self.store)
        self.assertEqual((result['valid'], result['first_break']['reason']), (False, 'anchor mismatch'))
        self.assertIn('rewritten after it was anchored', result['first_break']['detail'])

    def test_only_a_verified_chain_is_anchored_and_a_keyed_anchor_cannot_be_forged_without_the_key(self):
        self.add(4)
        with patch.dict(os.environ, {audit_store.ANCHOR_KEY_ENV: 'a-test-only-key'}):
            entry = audit_store.anchor(self.store)
            self.assertEqual(len(entry['mac']), 64)
            self.assertTrue(audit_store.verify(self.store)['anchor']['keyed'])
            path = Path(str(self.store.path) + '.audit-anchors.jsonl')
            forged = json.loads(path.read_text().splitlines()[0]);forged['hash'] = self.rows()[0]['hash'];forged['seq'] = 1
            path.write_text(json.dumps(forged) + '\n')
            result = audit_store.verify(self.store)
            self.assertEqual((result['valid'], result['first_break']['reason']), (False, 'anchor mismatch'))
            self.assertIn('MAC', result['first_break']['detail'])
        broken = Workspace(self.root / 'broken.sqlite3')
        audit_store.record(broken, actor=None, action='system.started', summary='x')
        with raw(broken.path) as db:
            db.execute('DROP TRIGGER audit_events_no_update');db.execute("UPDATE audit_events SET summary='edited'")
        self.assertIsNone(audit_store.anchor(broken), 'a chain that does not verify is never anchored')
        self.assertFalse(Path(str(broken.path) + '.audit-anchors.jsonl').exists())


class GapFixTests(StoreCase):
    def test_a_lost_event_is_reported_in_the_log_by_the_next_write_and_by_the_next_start(self):
        self.add(2)
        with patch.object(audit_store, 'append', side_effect=sqlite3.OperationalError('database is locked')):
            self.assertIsNone(audit_store.record(self.store, actor={'id': 'luis.ortega'}, action='ticket.note_added', summary='secret 415-555-0123', ticket='INC1', call_id='CALL-1', details={'k': 'v'}))
            self.assertIsNone(audit_store.record(self.store, actor=None, action='access.denied', outcome='denied', summary='lost too'))
        spool = Path(str(self.store.path) + '.audit-gaps.jsonl')
        self.assertTrue(spool.exists())
        self.assertNotIn('415-555-0123', spool.read_text(), 'the spool keeps action, actor and time, never the content')
        self.assertIsNotNone(audit_store.record(self.store, actor=None, action='system.started', summary='back'))
        gap = next(row for row in self.rows() if row['action'] == 'audit.gap')
        details = json.loads(gap['details'])
        self.assertEqual((details['lost'], gap['outcome'], gap['source'], details['by_action']), (2, 'failure', 'system', {'ticket.note_added': 1, 'access.denied': 1}))
        self.assertFalse(spool.exists())
        self.assertEqual([row['action'] for row in self.rows()][-2:], ['system.started', 'audit.gap'], 'the gap is reported right after the write that made it possible')
        with patch.object(audit_store, 'append', side_effect=sqlite3.OperationalError('disk full')):
            audit_store.record(self.store, actor=None, action='system.started', summary='lost before a crash')
        restarted = Workspace(self.store.path)                      # the process died; the spool survives it
        self.assertEqual(audit_store.drain_repairs(restarted), 1)
        gaps = audit_store.query(restarted, action='audit.gap')
        self.assertEqual(gaps['total'], 2)
        self.assertTrue(audit_store.verify(restarted)['valid'])

    def test_a_gap_that_cannot_be_written_yet_is_kept_for_the_next_attempt(self):
        with patch.object(audit_store, 'append', side_effect=sqlite3.OperationalError('locked')):
            audit_store.record(self.store, actor=None, action='system.started', summary='lost')
            self.assertEqual(audit_store.drain_gaps(self.store), 0)
        self.assertEqual(audit_store.drain_gaps(self.store), 1)


class ReconcileFixTests(StoreCase):
    def test_forged_workspace_events_disagree_with_the_chain_while_verify_stays_valid(self):
        self.store.update_user(self.dana, 'luis.ortega', 'analyst', ['service_desk', 'soc'], 'service_desk', True, self.luis['version'])
        clean = audit_store.reconcile(self.store)
        self.assertEqual((clean['consistent'], clean['workspace_events']['rows'], clean['workspace_events']['unaudited']), (True, 1, 0))
        self.sql("UPDATE workspace_events SET actor_id='priya.shah', after_value='{\"role\":\"auditor\",\"groups\":[\"assurance\"],\"active\":true}'")
        forged = audit_store.reconcile(self.store)
        self.assertEqual((forged['consistent'], forged['workspace_events']['mismatched']), (False, 1))
        self.assertIn('actor', forged['workspace_events']['first_problem']['reason'])
        self.assertTrue(audit_store.verify(self.store)['valid'], 'the chain cannot see the legacy table; the reconciliation can')
        self.sql("UPDATE workspace_events SET actor_id='dana.whitfield'")
        again = audit_store.reconcile(self.store)
        self.assertIn('after value', again['workspace_events']['first_problem']['reason'])
        self.sql("INSERT INTO workspace_events(recorded_at, actor_id, action, target, before_value, after_value) VALUES('2026-12-01T00:00:00Z','dana.whitfield','access.updated','x','{}','{}')")
        self.assertEqual(audit_store.reconcile(self.store)['workspace_events']['unaudited'], 1, 'a change with no audit event at all')

    def test_a_forged_receipt_disagrees_with_the_events_recorded_for_its_run(self):
        self.sql(VERIFICATION_RUNS)
        body = receipt('run-r', human='pending')
        with self.db() as db:
            db.execute('INSERT INTO verification_runs VALUES(?,?,?,?,?)', ('run-r', body['call_id'], json.dumps(body), '[]', body['recorded_at']))
        self.assertEqual(audit_store.reconcile(self.store)['receipts']['unaudited'], 1)
        audit_store.record(self.store, actor={'id': 'luis.ortega'}, action='verification.completed', summary='completed', run_id='run-r', details={'rule': 'PASS', 'decision': 'grant'})
        self.assertTrue(audit_store.reconcile(self.store)['consistent'])
        def set_receipt(value):
            with self.db() as db:
                db.execute('UPDATE verification_runs SET receipt=?', (json.dumps(value),))
        set_receipt(dict(body, rule='R0', human_decision='approved'))
        result = audit_store.reconcile(self.store)
        self.assertEqual((result['consistent'], result['receipts']['mismatched']), (False, 1))
        self.assertIn('rule', result['receipts']['first_problem']['reason'])
        self.assertTrue(audit_store.verify(self.store)['valid'])
        set_receipt(dict(body, human_decision='approved'))
        self.assertIn('no confirmation', audit_store.reconcile(self.store)['receipts']['first_problem']['reason'])
        audit_store.record(self.store, actor={'id': 'luis.ortega'}, action='verification.confirmed', summary='confirmed', run_id='run-r')
        self.assertTrue(audit_store.reconcile(self.store)['consistent'])


class SearchLimitFixTests(StoreCase):
    def test_a_search_that_would_be_silently_shortened_is_rejected(self):
        self.add(2, summary='alpha beta gamma delta epsilon zeta eta theta')
        self.assertEqual(audit_store.query(self.store, q='alpha beta gamma delta epsilon zeta eta theta')['total'], 2, 'eight words are searched in full')
        for query in ('alpha beta gamma delta epsilon zeta eta theta nomatch', 'x' * 81):
            with self.subTest(query=query[:20]), self.assertRaisesRegex(ValueError, 'at most 8 words'):
                audit_store.query(self.store, q=query)
        self.assertEqual(audit_store.query(self.store, q='x' * 80)['total'], 0)


class ResolverIsolationTests(StoreCase):
    def test_the_resolver_test_restores_what_the_server_installed(self):
        sentinel = lambda call_id: 'INC-SENTINEL'
        previous = audit_store.get_ticket_resolver()
        audit_store.set_ticket_resolver(sentinel)
        try:
            unittest.TextTestRunner(stream=io.StringIO()).run(ChainTests('test_ticket_resolver_fills_the_ticket_column_from_the_call_id'))
            self.assertIs(audit_store.get_ticket_resolver(), sentinel, 'a test that replaces the resolver puts the previous one back, it does not wipe it')
        finally:
            audit_store.set_ticket_resolver(previous)


if __name__ == '__main__':
    unittest.main()
