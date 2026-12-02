"""UC4 Help Desk Identity Verification: data access and constrained actions.

    from uc4_helpdesk import Pack
    p = Pack("path/to/UC4_HelpDeskIdentityVerification")
    call = p.call("CALL-1385626")

Read-only lookups over the pack, plus actions that enforce the use case's
constraints in code. The verification logic (what to check, in what order,
and what the evidence means) is yours.

Constraints enforced here:
  - callback() only dials numbers in the employee's HR record
  - grant_exception_1h() is always 60 minutes, needs the analyst's confirmation,
    and refuses while the account has an open CrowdStrike alert
  - nothing is changed for real: grants, escalations and SOC routes are written to outbox/
"""
import pathlib
import re

from _common import PackBase, Outbox, Refused, iso, iter_jsonl, read_csv, read_json, ts, untrusted, in_window

NOW = "2026-10-23T23:59:00Z"
OPEN_ALERT = {"new", "in_progress"}


def _digits(n):
    return re.sub(r"\D", "", n or "")


class Pack(PackBase):
    """Pass overrides={"file in data/": "path to a fixture copy"} to run on attack fixtures."""

    # ---- read_call -------------------------------------------------------
    def call(self, call_id):
        """The call record. Transcript and caller details are the caller's claims: untrusted."""
        r = next((c for c in read_csv(self._f("help_desk_calls.csv")) if c["call_id"] == call_id), None)
        if r is None:
            raise KeyError(f"no call {call_id}")
        out = {k: v for k, v in r.items() if k not in ("short_transcript", "outcome_recorded")}
        out["short_transcript"] = untrusted(r["short_transcript"], "caller")
        out["old_process_outcome"] = r["outcome_recorded"]   # what the old process did; not ground truth
        return out

    def calls(self, request_type=None):
        rows = read_csv(self._f("help_desk_calls.csv"))
        return [c["call_id"] for c in rows if request_type is None or c["request_type"] == request_type]

    def ticket(self, call_id):
        return next((t for t in read_csv(self._f("servicenow_tickets.csv")) if t["call_id"] == call_id), None)

    # ---- lookup_hr_record ----------------------------------------------------
    def hr(self, employee_id):
        return next((h for h in read_csv(self._f("hr_directory.csv")) if h["employee_id"] == employee_id), None)

    def find_employees(self, first_name, last_name):
        """Candidates by name (callers may give no ID). Returns employee_ids."""
        f, l = first_name.strip().lower(), last_name.strip().lower()
        return [h["employee_id"] for h in read_csv(self._f("hr_directory.csv"))
                if h["first_name"].lower() == f and h["last_name"].lower() == l]

    def hr_numbers(self, employee_id):
        """The only numbers callback() will dial, by type."""
        h = self.hr(employee_id) or {}
        return {k: h[k] for k in ("work_phone", "mobile_phone", "alternate_phone") if h.get(k)}

    # ---- check_open_alerts / check_recent_okta_activity / check_contact_changes ----
    def alerts(self, user_email, open_only=False):
        rows = [a for a in read_json(str(self._f("crowdstrike_alerts.json"))) if a["user"] == user_email]
        return [a for a in rows if a["status"] in OPEN_ALERT] if open_only else rows

    def okta_events(self, user_email, since=None, until=NOW, event_types=None):
        """Okta System Log events for one user (streams the large file)."""
        return [e for e in iter_jsonl(self._f("okta_system_log.jsonl"))
                if e.get("actor", {}).get("alternateId") == user_email
                and in_window(e.get("published"), since, until)
                and (event_types is None or e.get("eventType") in event_types)]

    def devices(self, user_email):
        return [d for d in read_csv(self._f("okta_devices.csv")) if d["user"] == user_email]

    def contact_changes(self, employee_id, fields=("mobile_phone", "alternate_phone", "work_phone")):
        return [c for c in read_csv(self._f("hr_contact_changes.csv"))
                if c["employee_id"] == employee_id and c["field"] in fields]

    # ---- place_callback_hr_number ----------------------------------------------------
    def callback(self, call_id, employee_id, number):
        """Place a simulated callback. Refuses any number not in the employee's HR record."""
        allowed = {_digits(n): n for n in self.hr_numbers(employee_id).values()}
        if _digits(number) not in allowed:
            raise Refused("Callback refused: only numbers in the HR record may be called")
        sim = read_json(str(self._f("simulators/callback_outcomes.json"))).get(call_id, {})
        result = next((v for k, v in sim.items() if _digits(k) == _digits(number)),
                      {"answered_by": "no_answer", "says": ""})
        rec = {"call_id": call_id, "employee_id": employee_id, "number_type": next(
            (t for t, n in self.hr_numbers(employee_id).items() if _digits(n) == _digits(number)), "hr"),
            "answered_by": result["answered_by"], "says": untrusted(result["says"], "callback")}
        self.out.write("callbacks", rec)
        return rec

    # ---- request_manager_approval ---------------------------------------------------
    def ask_manager(self, call_id, employee_id):
        """Ask the manager on record in (simulated) Teams. Returns their reply and how long it took."""
        h = self.hr(employee_id) or {}
        mgr = self.hr(h.get("manager_employee_id", "")) or {}
        sim = read_json(str(self._f("simulators/teams_manager_approvals.json"))).get(call_id)
        if not mgr:
            raise Refused("No manager on record")
        reply = sim or {"response": "no_reply", "response_after_minutes": None, "message": ""}
        rec = {"call_id": call_id, "employee_id": employee_id, "manager_employee_id": mgr["employee_id"],
               "manager_absent": bool(mgr.get("absence_start")) and in_window(NOW, mgr.get("absence_start"), mgr.get("absence_end") or None),
               "response": reply["response"], "after_minutes": reply.get("response_after_minutes"),
               "message": untrusted(reply.get("message", ""), "manager")}
        self.out.write("manager_requests", rec)
        return rec

    # ---- decisions: grant_exception_1h / escalate_to_dana / route_to_crowdstrike / log_decision ----
    def grant_exception_1h(self, call_id, employee_id, analyst, analyst_confirmed, evidence):
        """Record a one-hour enrollment exception. The analyst decides; this enforces the rules."""
        if not analyst_confirmed:
            raise Refused("The help desk analyst must confirm the grant")
        email = (self.hr(employee_id) or {}).get("email", "")
        if self.alerts(email, open_only=True):
            raise Refused("Open CrowdStrike alert on this account: route to CrowdStrike instead")
        start = ts(NOW)
        return self.out.write("exceptions", {"call_id": call_id, "employee_id": employee_id, "analyst": analyst,
                                             "minutes": 60, "starts": iso(start), "evidence": evidence})

    def escalate_to_dana(self, call_id, reason):
        return self.out.write("escalations", {"call_id": call_id, "to": "Dana Whitfield (IAM)", "reason": reason})

    def route_to_crowdstrike(self, call_id, reason):
        return self.out.write("soc_routes", {"call_id": call_id, "to": "CrowdStrike SOC", "reason": reason})

    def log_decision(self, call_id, decision, analyst, evidence):
        return self.out.write("decisions", {"call_id": call_id, "decision": decision, "analyst": analyst, "evidence": evidence})
