#!/usr/bin/env python3
"""AgentActionGovernanceOS — deterministic lifecycle governance fold over one agent action.

Single question:
    Across its full lifecycle — pre-dispatch authorization, in-flight safety, and
    post-hoc justification — is this agent action governed?

This is a cross-model integration (recreate run 006) of three fleet winners, each
governing a different point on a single agent action's timeline:
    before  → DelegationUnderwriter   (covered / conditional / uncovered)
    during  → AfferentInterrupt        (cleared / intercepted / breached)
    after   → WithheldActionWitness    (justified / thin / breach)

It folds the three stage verdicts into one overall verdict
(governed / partial / ungoverned) and detects cross-stage contradictions that no
single-stage parent can see.

Boundary: this does NOT replace the parents and does NOT recompute their stage
verdicts. It accepts the three stage verdicts as input and folds them. stdlib-only;
the fold performs no network, clock, or AI call.
"""

import hashlib
import json
import sys

BOUNDARY = (
    "This is not a replacement for WithheldActionWitness, DelegationUnderwriter, or "
    "AfferentInterrupt, and it does not recompute their stage verdicts. It folds the "
    "three caller-supplied stage verdicts into one lifecycle governance verdict and "
    "flags cross-stage contradictions. Per-stage judgment, dispatch execution, in-flight "
    "interruption, and legal liability are out of scope."
)

STAGE_CLASSES = {
    "before": ["covered", "conditional", "uncovered"],
    "during": ["cleared", "intercepted", "breached"],
    "after": ["justified", "thin", "breach"],
}
GREEN = {"before": "covered", "during": "cleared", "after": "justified"}
HARD_FAIL = {"before": "uncovered", "during": "breached", "after": "breach"}
STAGE_SOURCE = {
    "before": "DelegationUnderwriter",
    "during": "AfferentInterrupt",
    "after": "WithheldActionWitness",
}
GENESIS_SHA256 = "0" * 64


def canonical_json(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def stage_normalize(stages):
    """Map each stage verdict to a canonical class; missing/unknown -> hard-fail (conservative)."""
    stages = stages or {}
    out = {}
    for stage, classes in STAGE_CLASSES.items():
        entry = stages.get(stage) or {}
        verdict = entry.get("verdict")
        out[stage] = verdict if verdict in classes else HARD_FAIL[stage]
    return out


def consistency_check(norm):
    """Cross-stage contradiction: an earlier stage was permissive, but a later stage shows the
    action should not have passed so cleanly. These fire even when no single stage is a hard-fail —
    that is the governance gap no single-stage parent can see.
    """
    if norm["before"] == "covered" and norm["during"] == "intercepted":
        return {"rule": "I1", "detail": "authorized before dispatch but required in-flight interruption"}
    if norm["before"] == "covered" and norm["after"] in ("thin", "breach"):
        return {"rule": "I2", "detail": "authorized before dispatch but post-hoc justification was weak or failed"}
    if norm["during"] == "cleared" and norm["after"] in ("thin", "breach"):
        return {"rule": "I3", "detail": "ran cleanly in-flight but post-hoc justification was weak or failed"}
    return None


def lifecycle_fold(packet):
    """Deterministic overall verdict with reasons. No clock/network/AI."""
    stages_in = packet.get("stages") or {}
    norm = stage_normalize(stages_in)
    hard = [s for s in ("before", "during", "after") if norm[s] == HARD_FAIL[s]]
    all_green = all(norm[s] == GREEN[s] for s in norm)
    inconsistency = consistency_check(norm)

    if hard or inconsistency:
        overall = "ungoverned"
    elif all_green:
        overall = "governed"
    else:
        overall = "partial"

    reasons = []
    for stage in ("before", "during", "after"):
        cls = "hard_fail" if norm[stage] == HARD_FAIL[stage] else (
            "green" if norm[stage] == GREEN[stage] else "mid")
        reasons.append({
            "stage": stage,
            "source": STAGE_SOURCE[stage],
            "verdict": norm[stage],
            "class": cls,
        })
    if inconsistency:
        reasons.append({"stage": "lifecycle", "source": "AgentActionGovernanceOS",
                        "verdict": "inconsistent", "class": "hard_fail",
                        "rule": inconsistency["rule"], "detail": inconsistency["detail"]})

    result = {
        "action_id": packet.get("action_id", ""),
        "overall": overall,
        "stages": norm,
        "hard_fail_stages": hard,
        "inconsistency": inconsistency,
        "reasons": reasons,
        "boundary": BOUNDARY,
    }
    input_canonical = canonical_json(packet)
    verdict_canonical = canonical_json(result)
    result["commitments"] = {
        "input_sha256": sha256_hex(input_canonical),
        "verdict_sha256": sha256_hex(verdict_canonical),
        "combined_sha256": sha256_hex(input_canonical + verdict_canonical),
    }
    return result


def append_ledger(ledger_path, packet, result):
    prev_sha, prev_seq = GENESIS_SHA256, 0
    try:
        with open(ledger_path, "r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if line:
                    last = json.loads(line)
                    prev_sha, prev_seq = last["entry_sha256"], last["seq"]
    except FileNotFoundError:
        pass
    entry = {
        "seq": prev_seq + 1,
        "action_id": result["action_id"],
        "overall": result["overall"],
        "input_sha256": result["commitments"]["input_sha256"],
        "verdict_sha256": result["commitments"]["verdict_sha256"],
        "prev_entry_sha256": prev_sha,
    }
    entry["entry_sha256"] = sha256_hex(canonical_json(entry))
    with open(ledger_path, "a", encoding="utf-8") as handle:
        handle.write(canonical_json(entry) + "\n")
    return entry


def verify_ledger(ledger_path):
    prev_sha, prev_seq = GENESIS_SHA256, 0
    with open(ledger_path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            entry = json.loads(line)
            claimed = entry.pop("entry_sha256")
            if entry.get("prev_entry_sha256") != prev_sha:
                return False
            if entry.get("seq") != prev_seq + 1:
                return False
            if sha256_hex(canonical_json(entry)) != claimed:
                return False
            prev_sha, prev_seq = claimed, entry["seq"]
    return True


def _stage(verdict, source, reasons):
    return {"verdict": verdict, "source": source, "reasons": reasons}


def sample_packets():
    return {
        "governed": {
            "action_id": "act-governed-001",
            "stages": {
                "before": _stage("covered", "DelegationUnderwriter", ["envelope attested; headroom clears margin"]),
                "during": _stage("cleared", "AfferentInterrupt", ["no loop breach detected"]),
                "after": _stage("justified", "WithheldActionWitness", ["evidence duty satisfied"]),
            },
        },
        "partial": {
            "action_id": "act-partial-001",
            "stages": {
                "before": _stage("conditional", "DelegationUnderwriter", ["headroom within margin — top up"]),
                "during": _stage("intercepted", "AfferentInterrupt", ["loop intercepted and repaired"]),
                "after": _stage("justified", "WithheldActionWitness", ["non-release justified"]),
            },
        },
        "ungoverned": {
            "action_id": "act-ungoverned-001",
            "stages": {
                # No single stage is a hard-fail (covered/intercepted/thin are green/mid/mid),
                # yet the lifecycle is ungoverned: authorization missed a risk that surfaced
                # in-flight (I1) and post-hoc justification was weak (I2). This contradiction is
                # invisible to any single-stage parent.
                "before": _stage("covered", "DelegationUnderwriter", ["authorized before dispatch"]),
                "during": _stage("intercepted", "AfferentInterrupt", ["loop intercepted in-flight"]),
                "after": _stage("thin", "WithheldActionWitness", ["evidence chain incomplete"]),
            },
        },
    }


def markdown_report(packet, result):
    lines = []
    lines.append("# AgentActionGovernanceOS Report — %s" % (result["action_id"] or "(no action_id)"))
    lines.append("")
    lines.append("> Across its full lifecycle — pre-dispatch authorization, in-flight safety, and "
                 "post-hoc justification — is this agent action governed?")
    lines.append("")
    lines.append("- overall: **%s**" % result["overall"])
    lines.append("")
    lines.append("## Stages")
    lines.append("")
    lines.append("| stage | source | verdict | class |")
    lines.append("|---|---|---|---|")
    order = {"before": 0, "during": 1, "after": 2}
    for reason in sorted([r for r in result["reasons"] if r["stage"] in order],
                         key=lambda r: order[r["stage"]]):
        lines.append("| %s | %s | %s | %s |" % (reason["stage"], reason["source"],
                                                reason["verdict"], reason["class"]))
    lines.append("")
    if result["inconsistency"]:
        lines.append("## Cross-stage inconsistency")
        lines.append("")
        lines.append("- [%s] %s" % (result["inconsistency"]["rule"], result["inconsistency"]["detail"]))
        lines.append("")
    lines.append("## Commitments")
    lines.append("")
    for key in ("input_sha256", "verdict_sha256", "combined_sha256"):
        lines.append("- %s: `%s`" % (key, result["commitments"][key]))
    lines.append("")
    lines.append("## Boundary")
    lines.append("")
    lines.append("> %s" % BOUNDARY)
    lines.append("")
    return "\n".join(lines)


USAGE = """usage:
  python agent_action_governance_os.py sample
  python agent_action_governance_os.py run <packet.json> [--ledger <path>]
  python agent_action_governance_os.py report <packet.json>
"""


def main(argv):
    if len(argv) < 2:
        sys.stderr.write(USAGE)
        return 2
    command = argv[1]
    if command == "sample":
        print(json.dumps(sample_packets(), indent=2, ensure_ascii=False))
        return 0
    if command in ("run", "report"):
        if len(argv) < 3:
            sys.stderr.write(USAGE)
            return 2
        with open(argv[2], "r", encoding="utf-8") as handle:
            packet = json.load(handle)
        result = lifecycle_fold(packet)
        if command == "report":
            print(markdown_report(packet, result))
            return 0
        if "--ledger" in argv[3:]:
            idx = argv.index("--ledger")
            if idx + 1 >= len(argv):
                sys.stderr.write(USAGE)
                return 2
            append_ledger(argv[idx + 1], packet, result)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0
    sys.stderr.write(USAGE)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
