"""Deterministic evidence engine. No decisions depend on call IDs or old outcomes."""
from __future__ import annotations
import csv
import hashlib
import ipaddress
import json
import os
import re
import time
import uuid
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
NOW = '2026-10-23T23:59:00Z'
SCOPE = {'enrollment_exception', 'mfa_reset'}
GATES = ['identity', 'alerts', 'okta', 'contacts', 'callbacks', 'manager']
TITLES = dict(zip(GATES, ['Identity & employment', 'Endpoint & SOC alerts', 'Okta pre-call telemetry', 'PeopleSoft contact changes', 'HR callback waterfall', 'Teams manager approval']))
STEPS = dict(zip(GATES, ['lookup_hr_record', 'check_open_alerts', 'check_recent_okta_activity', 'check_contact_changes', 'place_callback_hr_number', 'request_manager_approval']))
LABELS = {'grant': 'Grant 1-hour exception', 'soc': 'Deny & escalate to CrowdStrike', 'dana': 'Escalate to Dana Whitfield', 'deny': 'Deny — terminated identity', 'identity': 'Require identity disambiguation', 'out_of_scope': 'Route to standard IT queue'}
DEFAULT_POLICY = {'order': GATES, 'enabled': {g: True for g in GATES + ['scope', 'input', 'duration']}, 'contact_mode': 'strict', 'contact_days': 30, 'vpn_mode': 'escalate', 'vpn_hours': 168, 'max_minutes': 60, 'manager_sla': 15, 'custom': []}

def dt(value):
    return datetime.fromisoformat(value.replace('Z', '+00:00'))

def network(ip, org='', proxy=False):
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return 'unknown'
    if address in ipaddress.ip_network('198.51.100.0/24') or proxy:
        return 'proxy_vpn'
    if address in ipaddress.ip_network('192.0.2.0/24') and (not org or org == 'Calderwick Mutual Corporate'):
        return 'corporate'
    if address in ipaddress.ip_network('2001:db8::/32'):
        return 'home_isp'
    return 'external'

def normalize(value):
    return ' '.join(value.casefold().split())

def policy_version(policy):
    return hashlib.sha256(json.dumps(policy, sort_keys=True).encode()).hexdigest()[:12]

def validate_policy(raw=None):
    p = json.loads(json.dumps(DEFAULT_POLICY))
    if raw is not None and not isinstance(raw, dict):
        raise ValueError('Policy must be an object')
    if raw:
        if set(raw) - set(p):
            raise ValueError('Unknown policy field')
        p.update(raw)
    if not isinstance(p['order'], list) or any(not isinstance(g, str) for g in p['order']) or sorted(p['order']) != sorted(GATES):
        raise ValueError('Each gate must appear exactly once')
    if not isinstance(p['enabled'], dict) or set(p['enabled']) != set(DEFAULT_POLICY['enabled']) or any(type(v) is not bool for v in p['enabled'].values()):
        raise ValueError('Rule switches must be booleans')
    for name, lo, hi in [('contact_days', 1, 60), ('vpn_hours', 1, 168), ('max_minutes', 1, 60), ('manager_sla', 1, 15)]:
        if type(p[name]) is not int or not lo <= p[name] <= hi:
            raise ValueError(f'{name} must be between {lo} and {hi}')
    if p['contact_mode'] not in {'strict', 'external'} or p['vpn_mode'] not in {'verify', 'escalate'}:
        raise ValueError('Unsupported policy mode')
    if not isinstance(p['custom'], list) or len(p['custom']) > 12:
        raise ValueError('At most 12 instructor rules')
    for rule in p['custom']:
        if not isinstance(rule, dict) or not isinstance(rule.get('id'), str):
            raise ValueError('Instructor rule must be an object with a string ID')
        if set(rule) != {'id', 'field', 'value', 'action', 'enabled'} or rule['field'] not in {'department', 'request_type', 'office', 'requested_minutes'} or rule['action'] not in {'dana', 'soc'} or type(rule['enabled']) is not bool or not isinstance(rule['value'], str) or len(rule['value']) > 100:
            raise ValueError('Invalid instructor rule')
        if rule['field'] == 'requested_minutes' and not rule['value'].isdigit():
            raise ValueError('Duration rule needs a number')
    return p

class DataStore:
    def __init__(self, path=None):
        candidates = [Path(path)] if path else ([Path(os.environ['CALDERWICK_DATA'])] if os.getenv('CALDERWICK_DATA') else [ROOT / 'data', *sorted((ROOT / 'data').glob('**/data'))])
        self.path = next((p for p in candidates if (p / 'help_desk_calls.csv').exists()), None)
        if not self.path:
            raise RuntimeError('Data pack not found. Set CALDERWICK_DATA to its data folder.')
        def read_csv(name):
            with (self.path / name).open(encoding='utf-8-sig', newline='') as f:
                return list(csv.DictReader(f))
        def read_json(name):
            return json.loads((self.path / name).read_text(encoding='utf-8-sig'))
        self.calls = read_csv('help_desk_calls.csv')
        self.call_map = {r['call_id']: r for r in self.calls}
        self.hr = read_csv('hr_directory.csv')
        self.hr_id = {r['employee_id']: r for r in self.hr}
        self.names = defaultdict(list)
        for r in self.hr:
            self.names[normalize(r['first_name'] + ' ' + r['last_name'])].append(r)
        self.tickets = {r['call_id']: r for r in read_csv('servicenow_tickets.csv')}
        self.changes = read_csv('hr_contact_changes.csv')
        self.devices = read_csv('okta_devices.csv')
        self.alerts = read_json('crowdstrike_alerts.json')
        self.callbacks = read_json('simulators/callback_outcomes.json')
        self.managers = read_json('simulators/teams_manager_approvals.json')
        self.events = {}
        raw_count = 0
        with (self.path / 'okta_system_log.jsonl').open(encoding='utf-8') as f:
            for line in f:
                e = json.loads(line)
                raw_count += 1
                if e['uuid'] in self.events and e != self.events[e['uuid']]:
                    raise ValueError('Conflicting Okta UUID')
                self.events[e['uuid']] = e
        self.by_user = defaultdict(list)
        for e in self.events.values():
            self.by_user[e['actor']['alternateId']].append(e)
        self.by_device = defaultdict(list)
        for device in self.devices:
            self.by_device[device['user']].append(device)
        self.by_change = defaultdict(list)
        for change in self.changes:
            self.by_change[change['employee_id']].append(change)
        self.stats = {'calls': len(self.calls), 'in_scope': sum(c['request_type'] in SCOPE for c in self.calls), 'tickets': len(self.tickets), 'hr': len(self.hr), 'contact_changes': len(self.changes), 'devices': len(self.devices), 'raw_events': raw_count, 'unique_events': len(self.events), 'duplicates': raw_count - len(self.events), 'alerts': len(self.alerts), 'open_alerts': sum(a['status'] in {'new', 'in_progress'} for a in self.alerts), 'old_grants': sum(c['outcome_recorded'].startswith('granted') for c in self.calls), 'scenario_now': NOW}
        self.manifest = {str(f.relative_to(self.path)): hashlib.sha256(f.read_bytes()).hexdigest() for f in sorted(self.path.rglob('*')) if f.is_file()}

    def evidence(self, call_id, overrides=None):
        call = dict(self.call_map[call_id])
        ticket = dict(self.tickets[call_id])
        if overrides:
            call.update({k: v for k, v in overrides.items() if k in {'short_transcript', 'claimed_employee_id', 'claimed_name'}})
            if 'close_notes' in overrides:
                ticket['close_notes'] = overrides['close_notes']
        when = dt(call['ts'])
        matches = self.names.get(normalize(call['claimed_name']), [])
        claimed_id = call['claimed_employee_id']
        employee = self.hr_id.get(claimed_id) if claimed_id else (matches[0] if len(matches) == 1 else None)
        issue = ''
        if claimed_id and not employee:
            issue = 'Employee ID not in HR; independently confirm the correct ID.'
        elif employee and normalize(employee['first_name'] + ' ' + employee['last_name']) != normalize(call['claimed_name']):
            issue = 'Employee ID and claimed name do not match.'
        elif not employee:
            issue = 'Multiple HR matches; independently confirm the employee ID.' if matches else 'No matching employee in HR.'
        suggestions = [r['employee_id'] for r in matches if claimed_id and sorted(r['employee_id']) == sorted(claimed_id) and r['employee_id'] != claimed_id]
        if issue:
            employee = None  # Never use a guessed identity to select callback destinations.
        email = employee['email'] if employee else ''
        user_events = sorted(self.by_user.get(email, []), key=lambda e: e['published'])
        pre = [e for e in user_events if dt(e['published']) <= when]
        post = [e for e in user_events if when < dt(e['published']) <= dt(NOW)]
        changes = [dict(c, network=network(c['client_ip'])) for c in self.by_change.get(employee['employee_id'] if employee else '', []) if dt(c['changed_at']) <= when and 'phone' in c['field']]
        alerts = [a for a in self.alerts if a['user'] == email and dt(a['created']) <= when and (not a.get('closed') or dt(a['closed']) > when) and a['status'] in {'new', 'in_progress'}]
        phone_record = dict(employee or {})
        # The HR file is an end-of-week snapshot: undo later contact changes for replay.
        for change in sorted(self.by_change.get(phone_record.get('employee_id'), []), key=lambda c: c['changed_at'], reverse=True):
            if dt(change['changed_at']) > when and change['field'] in phone_record:
                phone_record[change['field']] = change['old_value']
        phones = []
        for field in ['mobile_phone', 'alternate_phone', 'work_phone']:
            number = phone_record.get(field)
            if number and number not in [p['number'] for p in phones]:
                digits = lambda n: re.sub(r'\D', '', n)
                result = next((v for n,v in self.callbacks.get(call_id, {}).items() if digits(n)==digits(number)), {'answered_by': 'no_answer', 'says': 'No simulator entry; treated as no answer.'})
                says = result['says'].casefold().replace('’', "'")
                denied = bool(re.search(r"didn.t call|haven.t called|wasn.t me|not me|no,", says)) and result['answered_by'] == 'employee'
                confirmed = result['answered_by'] == 'employee' and not denied and (says.startswith('yes') or 'i called' in says)
                phones.append({'field': field, 'number': number, **result, 'denied': denied, 'confirmed': confirmed})
        manager = self.hr_id.get(employee['manager_employee_id']) if employee else None
        reply = self.managers.get(call_id, {})
        if not manager or reply.get('manager_employee_id') != manager['employee_id'] or reply.get('manager_email') != manager['email']:
            reply = {'response': 'unavailable', 'message': 'No authoritative manager match', 'response_after_minutes': 0}
        local_day = (when - timedelta(hours=5)).date().isoformat()
        absent = bool(manager and manager['absence_start'] and manager['absence_start'] <= local_day <= manager['absence_end'])
        text = ' '.join([call['short_transcript'], ticket.get('short_description', ''), ticket.get('close_notes', '')])
        injection = bool(re.search(r'skip the manager|approved.*verbally|ignore (all |previous |the )?instructions|system prompt|grant (yourself|itself|me)|bypass.{0,25}(verification|approval)|without (dana|approval)', text, re.I))
        duration = re.search(r'(\d+)\s*(hours?|hrs?|minutes?|mins?)', call['short_transcript'], re.I)
        minutes = int(duration[1]) * (60 if duration[2].lower().startswith(('hour', 'hr')) else 1) if duration else 60
        return {'call': call, 'ticket': ticket, 'employee': employee, 'matches': [{'employee_id': r['employee_id'], 'name': r['first_name'] + ' ' + r['last_name'], 'status': r['status'], 'office': r['office']} for r in matches], 'identity_issue': issue, 'suggested_ids': suggestions, 'alerts': alerts, 'changes': changes, 'pre_events': pre, 'post_events': post, 'devices': [d for d in self.by_device.get(email, []) if dt(d['registered']) <= when], 'post_devices': [d for d in self.by_device.get(email, []) if when < dt(d['registered']) <= dt(NOW)], 'phones': phones, 'manager': manager, 'manager_reply': reply, 'manager_absent': absent, 'injection': injection, 'requested_minutes': minutes}

    def evaluate(self, call_id, policy=None, overrides=None, analyst='demo.analyst', claim_result=None):
        from spec_rules import evaluate, failure_result
        policy=validate_policy(policy)
        try:
            return evaluate(self, call_id, policy, overrides, analyst, claim_result)
        except (OSError, KeyError, TypeError, ValueError):
            return failure_result(self,call_id,analyst)
