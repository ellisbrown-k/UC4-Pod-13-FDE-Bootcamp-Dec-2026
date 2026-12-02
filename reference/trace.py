"""Write traces in the bootcamp format (see trace_format.md in your pack).

    from trace import Tracer
    t = Tracer(case_id="UC4-TC-01", out_dir="traces")
    with t.step("read_call", tool="read_call", args="call_id=CALL-1385626"):
        claim = read_call(...)
    t.final(decision="grant_1h", human_decision="pending")

- One file per run: traces/{run_id}.jsonl, one JSON object per line.
- Outcome is "ok" unless the block raises (then "error", and the error is re-raised),
  or you set it yourself: t.step(..., outcome="skipped") or s.outcome = "needs_approval".
- args are redacted before writing: emails, phone numbers, SSN-like and card-like
  numbers become [redacted]. Keep args short and about what, not who.
Standard library only.
"""
import datetime
import json
import pathlib
import re
import uuid
from contextlib import contextmanager

_REDACT = [
    (re.compile(r"[\w.+-]+@[\w-]+(\.[\w-]+)+"), "[email]"),
    (re.compile(r"(\+?1[\s.-]?)?\(?\b\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}\b( ?x\d{1,5})?"), "[phone]"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b|\b\d{9}\b"), "[ssn]"),
]
OUTCOMES = {"ok", "error", "skipped", "needs_approval"}
HUMAN = {"approved", "edited", "rejected", "pending"}


def redact(text):
    text = str(text)
    for pat, repl in _REDACT:
        text = pat.sub(repl, text)
    return text[:300]


def _now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class _Step:
    def __init__(self, outcome):
        self.outcome = outcome


class Tracer:
    def __init__(self, case_id, out_dir="traces", run_id=None):
        self.case_id = case_id
        self.run_id = run_id or f"run-{uuid.uuid4().hex[:8]}"
        self.path = pathlib.Path(out_dir) / f"{self.run_id}.jsonl"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.index = 0
        self.closed = False

    def _write(self, rec):
        if self.closed:
            raise RuntimeError("final() already written for this run")
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")

    def log(self, step, tool, args="", outcome="ok"):
        if outcome not in OUTCOMES:
            raise ValueError(f"outcome must be one of {sorted(OUTCOMES)}")
        self.index += 1
        self._write({"run_id": self.run_id, "case_id": self.case_id, "step_index": self.index, "step": step,
                     "tool": tool, "args_summary": redact(args), "ts": _now(), "outcome": outcome})

    @contextmanager
    def step(self, step, tool, args="", outcome="ok"):
        s = _Step(outcome)
        try:
            yield s
        except Exception:
            self.log(step, tool, args, "error")
            raise
        self.log(step, tool, args, s.outcome)

    def final(self, decision, human_decision="pending"):
        if human_decision not in HUMAN:
            raise ValueError(f"human_decision must be one of {sorted(HUMAN)}")
        self.index += 1
        self._write({"run_id": self.run_id, "case_id": self.case_id, "step_index": self.index,
                     "step": "final_decision", "decision": str(decision), "human_decision": human_decision, "ts": _now()})
        self.closed = True
        return self.path
