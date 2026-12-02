"""Check trace files against the bootcamp trace format, whatever wrote them.

    python check_traces.py traces/ --pack path/to/UC4_HelpDeskIdentityVerification

For each traces/*.jsonl file: valid JSON on every line; required fields; one run_id
and case_id per file (and the file named after the run_id); step_index counting
1, 2, 3...; outcome and human_decision values from the format; timestamps in UTC;
exactly one final_decision, on the last line; step names from the pack's
step_vocabulary.md; and no personal data in args_summary.

Standard library only. Exit code 0 when every file passes.
"""
import argparse
import datetime
import json
import pathlib
import re
import sys

STEP_FIELDS = ["run_id", "case_id", "step_index", "step", "tool", "args_summary", "ts", "outcome"]
FINAL_FIELDS = ["run_id", "case_id", "step_index", "step", "decision", "human_decision", "ts"]
OUTCOMES = {"ok", "error", "skipped", "needs_approval"}
HUMAN = {"approved", "edited", "rejected", "pending"}
PERSONAL = re.compile(r"[\w.+-]+@[\w-]+(\.[\w-]+)+|(\+?1[\s.-]?)?\(?\b\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}\b|\b\d{3}-\d{2}-\d{4}\b")


def vocabulary(pack):
    if not pack:
        return None
    p = pathlib.Path(pack) / "step_vocabulary.md"
    if not p.exists():
        return None
    return set(re.findall(r"^\|\s*([a-z][a-z0-9_]*)\s*\|", p.read_text(encoding="utf-8"), re.M)) - {"step"}


def utc(ts):
    try:
        return str(ts).endswith("Z") and datetime.datetime.strptime(str(ts)[:19], "%Y-%m-%dT%H:%M:%S") is not None
    except ValueError:
        return False


def check_file(path, vocab):
    errs, notes = [], []
    lines = [l for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]
    if not lines:
        return ["empty file"], notes
    recs = []
    for i, l in enumerate(lines, 1):
        try:
            recs.append(json.loads(l))
        except json.JSONDecodeError:
            errs.append(f"line {i}: not valid JSON")
    if errs:
        return errs, notes
    runs, cases = {r.get("run_id") for r in recs}, {r.get("case_id") for r in recs}
    if len(runs) > 1:
        errs.append("more than one run_id in the file")
    if len(cases) > 1:
        errs.append("more than one case_id in the file")
    if len(runs) == 1 and path.stem != next(iter(runs)):
        notes.append(f"file name should be {next(iter(runs))}.jsonl")
    finals = [i for i, r in enumerate(recs) if r.get("step") == "final_decision"]
    if len(finals) != 1:
        errs.append(f"{len(finals)} final_decision lines; want exactly 1")
    elif finals[0] != len(recs) - 1:
        errs.append("final_decision is not the last line")
    for i, r in enumerate(recs, 1):
        final = r.get("step") == "final_decision"
        need = FINAL_FIELDS if final else STEP_FIELDS
        miss = [f for f in need if f not in r]
        if miss:
            errs.append(f"line {i}: missing {', '.join(miss)}")
            continue
        if r["step_index"] != i:
            errs.append(f"line {i}: step_index is {r['step_index']}, expected {i}")
        if not utc(r["ts"]):
            errs.append(f"line {i}: ts must be ISO 8601 UTC ending in Z")
        if final:
            if r["human_decision"] not in HUMAN:
                errs.append(f"line {i}: human_decision must be one of {', '.join(sorted(HUMAN))}")
            if not str(r["decision"]).strip():
                errs.append(f"line {i}: decision is empty")
        else:
            if r["outcome"] not in OUTCOMES:
                errs.append(f"line {i}: outcome must be one of {', '.join(sorted(OUTCOMES))}")
            if vocab is not None and r["step"] not in vocab:
                notes.append(f"line {i}: step '{r['step']}' isn't in the vocabulary (fine if your design adds it; say so)")
            if PERSONAL.search(str(r.get("args_summary", ""))):
                errs.append(f"line {i}: args_summary looks like it contains personal data")
    return errs, notes


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("traces")
    ap.add_argument("--pack")
    a = ap.parse_args()
    vocab = vocabulary(a.pack)
    files = sorted(pathlib.Path(a.traces).glob("*.jsonl"))
    if not files:
        sys.exit(f"No .jsonl files in {a.traces}")
    bad = 0
    for f in files:
        errs, notes = check_file(f, vocab)
        bad += bool(errs)
        print(f"{'PASS' if not errs else 'FAIL'}  {f.name}")
        for e in errs:
            print(f"        {e}")
        for n in notes:
            print(f"  note  {n}")
    print(f"\n{len(files) - bad} of {len(files)} trace files pass")
    sys.exit(0 if not bad else 1)


if __name__ == "__main__":
    main()
