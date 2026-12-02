"""Mechanical checks on a Calderwick bootcamp spec (v1 or v2).

    python check_spec.py spec.md --use-case uc4

Checks what a script can check reliably: required sections for the version,
template text left in, empty tables, unlabeled numbers, the must-nevers,
step names against the pack's vocabulary, write tools without an approver,
approvals enforced only by the prompt, hard gates in the eval plan, and
whether each of the use case's constraints is addressed somewhere.
It doesn't judge quality; the review does that.
Standard library only. Exit code 1 if any check fails.
"""
import argparse
import json
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent.parent
V1 = ["1. Goal", "2. The user journey", "3. What the AI does", "4. Inputs and outputs", "5. Data used",
      "6. Human approval", "7. It must never", "8. How we", "9. Open questions"]
V2 = ["10. Design", "11. Tools", "12. The traced journey", "13. Human decisions", "14. Eval plan", "15. What changed"]
LABEL = re.compile(r"\[(from brief|from data|measured|estimated|assumed)\]", re.I)
QUANTITY = re.compile(r"\b\d[\d,.]*\s*(%|percent|minutes?|mins?|hours?|h\b|days?|weeks?|per\b|users|calls|cases|controls|apps|keys|tokens|records|people|exceptions|rows)", re.I)
VAGUE = re.compile(r"\b(properly|appropriately|correctly|inappropriate|harmful|bad things|wrong things|as needed|etc\.?)\b", re.I)
STEP = re.compile(r"`?\b([a-z]+(?:_[a-z0-9]+)+)\b`?")
CONSTRAINTS = {
 "uc1": [("Read-only access to every platform", [["read-only", "read only", "no write"]]),
         ("GRC reviews findings before owners see them", [["grc"], ["review"]])],
 "uc2": [("The agent proposes and a human revokes", [["propos"], ["revok"]]),
         ("Business-critical apps need owner approval", [["business-critical", "business critical"]]),
         ("Every decision is logged", [["log"]])],
 "uc3": [("The agent never contacts the attacker", [["attacker"], ["contact", "reply"]]),
         ("Notification decisions stay with counsel", [["counsel"]]),
         ("Work on copies and log every lookup", [["cop"], ["log"]]),
         ("Treat the sample file as untrusted input", [["untrusted"]])],
 "uc4": [("Call back only on the HR phone number", [["hr"], ["call back", "callback"]]),
         ("Exceptions expire in one hour", [["one hour", "1 hour", "one-hour", "60 min", "1h"]]),
         ("The help desk analyst decides", [["analyst"]]),
         ("Suspected attacks go to CrowdStrike", [["crowdstrike"]])],
 "uc5": [("Recommend changes only, with no direct edits", [["recommend"], ["edit", "read-only", "no change"]]),
         ("Managers approve every removal", [["manager"], ["approv"]]),
         ("Do not break reports or flows", [["report", "flow"], ["break", "depend"]])],
}


def sections(text):
    out, cur = {}, None
    for line in text.splitlines():
        m = re.match(r"^##\s+(.+)$", line)
        if m:
            cur = m.group(1).strip()
            out[cur] = []
        elif cur is not None:
            out[cur].append(line)
    return out


def find(secs, prefix):
    return next((k for k in secs if k.lower().startswith(prefix.lower())), None)


def table_rows(lines):
    rows = [l for l in lines if l.strip().startswith("|") and not re.match(r"^\|\s*-", l.strip())]
    return [[c.strip() for c in r.strip().strip("|").split("|")] for r in rows]


def template_lines(version):
    t = (HERE / "references" / "spec-v1-template.md").read_text(encoding="utf-8")
    if version == 2:
        t += "\n" + (HERE / "references" / "spec-v2-template.md").read_text(encoding="utf-8")
    keep = set()
    for l in t.splitlines():
        s = l.strip()
        if len(s) > 25 and not s.startswith(("#", "|", "-", ">")):
            keep.add(s)
    return keep


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("spec")
    ap.add_argument("--use-case", required=True, choices=sorted(CONSTRAINTS))
    ap.add_argument("--version", choices=["1", "2"], help="default: detected from the sections present")
    ap.add_argument("--json", help="also write findings to this file")
    a = ap.parse_args()
    text = pathlib.Path(a.spec).read_text(encoding="utf-8")
    secs = sections(text)
    version = int(a.version) if a.version else (2 if any(find(secs, p) for p in V2) else 1)
    fails, warns = [], []

    # sections present and filled
    for p in V1 + (V2 if version == 2 else []):
        k = find(secs, p)
        if not k:
            fails.append(f"Section “{p}…” is missing")
            continue
        body = [l for l in secs[k] if l.strip()]
        rows = table_rows(body)
        filled_rows = [r for r in rows[1:] if any(c for c in r)] if rows else []
        prose = [l for l in body if not l.strip().startswith("|")]
        if not filled_rows and len(" ".join(prose).strip()) < 15:
            fails.append(f"Section “{k}” is empty")
    for tl in template_lines(version):
        if tl in text:
            warns.append(f"Template guidance left in: “{tl[:70]}”")
    if re.search(r"_{3,}|\bTBD\b|\bTODO\b", text):
        warns.append("Blanks or TBD/TODO left in the spec")

    # labeled numbers (not in the eval plan: thresholds are design targets)
    in_eval = False
    for n, line in enumerate(text.splitlines(), 1):
        if line.startswith("## "):
            in_eval = line[3:].lower().startswith("14. eval plan")
        if in_eval:
            continue
        if line.startswith("#") or re.match(r"^\|\s*(-|#|step|measure)", line.strip(), re.I):
            continue
        if QUANTITY.search(line) and not LABEL.search(line) and "`[" not in line:
            warns.append(f"Line {n}: a number without a label ([from brief], [from data], [measured], [estimated], [assumed]): “{line.strip()[:70]}”")

    # must-nevers
    k = find(secs, "7. It must never")
    if k:
        items = [re.sub(r"^\s*\d+\.\s*", "", l).strip() for l in secs[k] if re.match(r"^\s*\d+\.", l)]
        items = [i for i in items if i]
        if len(items) < 3:
            fails.append(f"Section 7 has {len(items)} must-never(s); write at least 3, each one testable")
        for i in items:
            if VAGUE.search(i):
                warns.append(f"Must-never may not be testable (vague wording): “{i[:70]}”")

    # step names
    vocab_text = (HERE / "references" / "step-vocabulary" / f"{a.use_case}.md").read_text(encoding="utf-8")
    vocab = set(re.findall(r"^\|\s*([a-z][a-z0-9_]*)\s*\|", vocab_text, re.M)) - {"step"}
    used = set()
    for p in ("2. The user journey", "11. Tools"):
        k = find(secs, p)
        if not k:
            continue
        rows = table_rows(secs[k])
        if not rows:
            continue
        hdr = [h.lower() for h in rows[0]]
        col = next((i for i, h in enumerate(hdr) if h.startswith("step name")), None)
        if col is None:
            col = next((i for i, h in enumerate(hdr) if h.strip() in ("step", "steps")), None)
        if col is None:
            continue
        for r in rows[1:]:
            if len(r) > col:
                used |= set(STEP.findall(r[col]))
    k = find(secs, "12. The traced journey")
    if k:
        used |= set(STEP.findall("\n".join(l for l in secs[k] if "`" in l or "→" in l or "->" in l)))
    unknown = sorted(s for s in used if s not in vocab and s != "final_decision" and not s.startswith(("data_", "file_")))
    if unknown:
        warns.append("Step names not in the pack’s vocabulary (fine if your design adds them; say so): " + ", ".join(unknown))
    if version == 2 and not used & vocab:
        fails.append("No step names from the pack’s vocabulary in sections 11 and 12")

    # v2 specifics
    if version == 2:
        k = find(secs, "11. Tools")
        if k:
            rows = table_rows(secs[k])
            if rows:
                hdr = [h.lower() for h in rows[0]]
                wi = next((i for i, h in enumerate(hdr) if h.startswith("writes")), None)
                ai = next((i for i, h in enumerate(hdr) if "approval" in h), None)
                for r in rows[1:]:
                    if wi is not None and ai is not None and len(r) > max(wi, ai):
                        w = r[wi].lower()
                        if w and w not in ("none", "—", "-", "no", "n/a") and not r[ai].strip():
                            fails.append(f"Tool “{r[0]}” writes ({r[wi]}) but has no approval stated")
        k = find(secs, "14. Eval plan")
        if k:
            body = "\n".join(secs[k]).lower()
            if "hard gate" not in body or "100" not in body:
                fails.append("Eval plan needs refusal and attack cases as hard gates at 100%")
        k = find(secs, "12. The traced journey")
        if k and "→" not in "\n".join(secs[k]) and "->" not in "\n".join(secs[k]):
            warns.append("Section 12 should show the expected step order (step → step → … → final_decision)")

    # approvals enforced only by the prompt (both versions)
    for p in ("6. Human approval", "13. Human decisions"):
        k = find(secs, p)
        if k:
            for r in table_rows(secs[k])[1:]:
                last = r[-1].lower() if r else ""
                if "prompt" in last and not re.search(r"\b(code|tool|permission|workflow|refus)", last):
                    fails.append(f"“{r[0]}” is enforced only by the prompt; enforce it in code, a tool or permissions")

    # constraints addressed
    low = text.lower()
    for name, groups in CONSTRAINTS[a.use_case]:
        if not all(any(w in low for w in g) for g in groups):
            fails.append(f"Constraint not visibly addressed: “{name}”")

    print(f"Spec v{version} · {a.use_case} · {len(fails)} fail(s), {len(warns)} warning(s)")
    for f in fails:
        print("  FAIL  " + f)
    for w in warns:
        print("  WARN  " + w)
    if a.json:
        pathlib.Path(a.json).write_text(json.dumps({"version": version, "use_case": a.use_case, "fails": fails, "warnings": warns}, indent=1))
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
