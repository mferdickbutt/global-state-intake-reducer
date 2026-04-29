#!/usr/bin/env python3
"""
Global State Intake Readiness Reducer

Deterministic validation of sanitized global-state intake packets
before they condition network-task generation. Flags missing source
anchors, unsupported claims, signal contradictions, privacy leakage,
stale blocker references, and insufficient task-evidence. Routes
each packet to a generation-safe action (ACCEPT / QUARANTINE / DEFER
/ REJECT) and emits a stable JSON summary.

No external dependencies. No network calls. Repeated runs produce
identical output.
"""

import json
import re
from datetime import datetime, timezone, timedelta
from enum import IntEnum
from typing import Any


REFERENCE_TIME = datetime(2026, 4, 29, 12, 0, 0, tzinfo=timezone.utc)
FRESHNESS_THRESHOLD = timedelta(hours=48)

PII_PATTERNS = [
    re.compile(r"\b\d{3}[-.]?\d{2}[-.]?\d{4}\b"),
    re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    re.compile(r"\b\d{3}[-.]?\d{3}[-.]?\d{4}\b"),
    re.compile(r"\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b"),
]

SUPPORTED_BLOCKER_STATUSES = frozenset({"OPEN", "ACTIVE", "PENDING"})
STALE_BLOCKER_STATUSES = frozenset({"RESOLVED", "OBSOLETE", "WITHDRAWN"})


class Severity(IntEnum):
    CLEAN = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class GenerationAction:
    ACCEPT = "ACCEPT"
    QUARANTINE = "QUARANTINE"
    DEFER = "DEFER"
    REJECT = "REJECT"


SEVERITY_TO_ACTION = {
    Severity.CLEAN: GenerationAction.ACCEPT,
    Severity.LOW: GenerationAction.QUARANTINE,
    Severity.MEDIUM: GenerationAction.QUARANTINE,
    Severity.HIGH: GenerationAction.DEFER,
    Severity.CRITICAL: GenerationAction.REJECT,
}


def _ts(year: int, month: int, day: int, hour: int = 12, minute: int = 0) -> str:
    return datetime(year, month, day, hour, minute, tzinfo=timezone.utc).isoformat()


STATE_PACKETS = [
    {
        "packet_id": "PKT-001",
        "source_category": "mission_snapshot",
        "source_anchor": "MSNAP-2026-04-29-alpha",
        "timestamp": _ts(2026, 4, 29, 10, 0),
        "mission_signal": "ACTIVE",
        "task_signal": "READY",
        "operator_signal": "ONLINE",
        "claims": [
            {"claim_id": "CLM-001", "description": "mission-phase-3-complete", "supported": True, "evidence_ref": "EV-101"}
        ],
        "payload": "Mission phase 3 milestone confirmed. All deliverables on track for Q2.",
        "blockers": [],
        "task_generation_candidate": False,
        "task_evidence": [],
    },
    {
        "packet_id": "PKT-002",
        "source_category": "product_map_claim",
        "source_anchor": "PMAP-2026-04-28-beta",
        "timestamp": _ts(2026, 4, 29, 8, 0),
        "mission_signal": "ACTIVE",
        "task_signal": "READY",
        "operator_signal": "ONLINE",
        "claims": [
            {"claim_id": "CLM-010", "description": "feature-x-shipped", "supported": True, "evidence_ref": "EV-201"},
            {"claim_id": "CLM-011", "description": "feature-y-deferred-to-q3", "supported": False, "evidence_ref": None},
        ],
        "payload": "Product map update: feature-x shipped to production. Feature-y timeline under review.",
        "blockers": [],
        "task_generation_candidate": False,
        "task_evidence": [],
    },
    {
        "packet_id": "PKT-003",
        "source_category": "outstanding_queue_signal",
        "source_anchor": "OQS-2026-04-29-gamma",
        "timestamp": _ts(2026, 4, 29, 6, 0),
        "mission_signal": "ACTIVE",
        "task_signal": "QUEUED",
        "operator_signal": "ONLINE",
        "claims": [
            {"claim_id": "CLM-020", "description": "queue-backlog-stable", "supported": True, "evidence_ref": "EV-301"}
        ],
        "payload": "Outstanding queue backlog stable at 14 items. No escalation required.",
        "blockers": [
            {"ref": "BLK-001", "description": "dependency on vendor api", "status": "RESOLVED"}
        ],
        "task_generation_candidate": False,
        "task_evidence": [],
    },
    {
        "packet_id": "PKT-004",
        "source_category": "operator_dossier",
        "source_anchor": "OPDO-2026-04-29-delta",
        "timestamp": _ts(2026, 4, 29, 9, 0),
        "mission_signal": "ACTIVE",
        "task_signal": "READY",
        "operator_signal": "OFFLINE",
        "claims": [
            {"claim_id": "CLM-030", "description": "operator-certified", "supported": True, "evidence_ref": "EV-401"}
        ],
        "payload": "Operator dossier update. Certification current. Availability flag set to offline.",
        "blockers": [],
        "task_generation_candidate": False,
        "task_evidence": [],
    },
    {
        "packet_id": "PKT-005",
        "source_category": "refusal_summary",
        "source_anchor": "RFS-2026-04-29-epsilon",
        "timestamp": _ts(2026, 4, 29, 11, 0),
        "mission_signal": "ACTIVE",
        "task_signal": "QUEUED",
        "operator_signal": "ONLINE",
        "claims": [
            {"claim_id": "CLM-040", "description": "refusal-documented", "supported": True, "evidence_ref": "EV-501"}
        ],
        "payload": "Operator oper.redacted@node.internal refused assignment T-9021 citing schedule conflict.",
        "blockers": [],
        "task_generation_candidate": False,
        "task_evidence": [],
    },
    {
        "packet_id": "PKT-006",
        "source_category": "task_history_evidence",
        "source_anchor": "",
        "timestamp": _ts(2026, 4, 29, 7, 0),
        "mission_signal": "ACTIVE",
        "task_signal": "READY",
        "operator_signal": "ONLINE",
        "claims": [
            {"claim_id": "CLM-050", "description": "prior-task-completed", "supported": True, "evidence_ref": "EV-601"}
        ],
        "payload": "Task history batch upload from legacy system. 34 prior completions recorded.",
        "blockers": [],
        "task_generation_candidate": False,
        "task_evidence": [],
    },
    {
        "packet_id": "PKT-007",
        "source_category": "mission_snapshot",
        "source_anchor": "MSNAP-2026-04-29-zeta",
        "timestamp": _ts(2026, 4, 29, 10, 30),
        "mission_signal": "ACTIVE",
        "task_signal": "READY",
        "operator_signal": "ONLINE",
        "claims": [
            {"claim_id": "CLM-060", "description": "branch-cleanup-done", "supported": True, "evidence_ref": "EV-701"}
        ],
        "payload": "Mission snapshot requesting task generation for branch cleanup follow-up.",
        "blockers": [],
        "task_generation_candidate": True,
        "task_evidence": [],
    },
    {
        "packet_id": "PKT-008",
        "source_category": "operator_dossier",
        "source_anchor": "OPDO-2026-04-29-eta",
        "timestamp": _ts(2026, 4, 29, 11, 30),
        "mission_signal": "ACTIVE",
        "task_signal": "READY",
        "operator_signal": "ONLINE",
        "claims": [
            {"claim_id": "CLM-070", "description": "operator-available", "supported": True, "evidence_ref": "EV-801"}
        ],
        "payload": "Operator dossier confirmed available. All certifications current.",
        "blockers": [],
        "task_generation_candidate": False,
        "task_evidence": [],
    },
    {
        "packet_id": "PKT-009",
        "source_category": "product_map_claim",
        "source_anchor": "PMAP-2026-04-26-theta",
        "timestamp": _ts(2026, 4, 26, 12, 0),
        "mission_signal": "ACTIVE",
        "task_signal": "READY",
        "operator_signal": "ONLINE",
        "claims": [
            {"claim_id": "CLM-080", "description": "integration-tested", "supported": True, "evidence_ref": "EV-901"},
            {"claim_id": "CLM-081", "description": "perf-benchmark-met", "supported": False, "evidence_ref": None},
        ],
        "payload": "Product map integration tests passed. Performance benchmarks pending validation.",
        "blockers": [],
        "task_generation_candidate": False,
        "task_evidence": [],
    },
    {
        "packet_id": "PKT-010",
        "source_category": "outstanding_queue_signal",
        "source_anchor": "OQS-2026-04-25-iota",
        "timestamp": _ts(2026, 4, 25, 8, 0),
        "mission_signal": "ACTIVE",
        "task_signal": "QUEUED",
        "operator_signal": "ONLINE",
        "claims": [
            {"claim_id": "CLM-090", "description": "queue-priority-set", "supported": True, "evidence_ref": "EV-1001"}
        ],
        "payload": "Queue priority assessment from prior cycle. 9 items at P1, 5 items at P2.",
        "blockers": [],
        "task_generation_candidate": False,
        "task_evidence": [],
    },
    {
        "packet_id": "PKT-011",
        "source_category": "refusal_summary",
        "source_anchor": "RFS-2026-04-29-kappa",
        "timestamp": _ts(2026, 4, 29, 9, 30),
        "mission_signal": "ACTIVE",
        "task_signal": "QUEUED",
        "operator_signal": "ONLINE",
        "claims": [
            {"claim_id": "CLM-100", "description": "refusal-logged", "supported": True, "evidence_ref": "EV-1101"}
        ],
        "payload": "Refusal summary logged for operator O-442. Reassignment in progress.",
        "blockers": [],
        "task_generation_candidate": False,
        "task_evidence": [],
    },
    {
        "packet_id": "PKT-012",
        "source_category": "task_history_evidence",
        "source_anchor": "THE-2026-04-29-lambda",
        "timestamp": _ts(2026, 4, 29, 8, 30),
        "mission_signal": "ACTIVE",
        "task_signal": "READY",
        "operator_signal": "ONLINE",
        "claims": [
            {"claim_id": "CLM-110", "description": "history-sync-ready", "supported": True, "evidence_ref": "EV-1201"}
        ],
        "payload": "Task history evidence batch ready for task generation review.",
        "blockers": [],
        "task_generation_candidate": True,
        "task_evidence": [],
    },
    {
        "packet_id": "PKT-013",
        "source_category": "operator_dossier",
        "source_anchor": "OPDO-2026-04-28-mu",
        "timestamp": _ts(2026, 4, 28, 14, 0),
        "mission_signal": "PAUSED",
        "task_signal": "READY",
        "operator_signal": "ONLINE",
        "claims": [
            {"claim_id": "CLM-120", "description": "dossier-updated", "supported": True, "evidence_ref": "EV-1301"}
        ],
        "payload": "Operator dossier update during pause window. Availability unchanged.",
        "blockers": [
            {"ref": "BLK-007", "description": "infrastructure-migration", "status": "OBSOLETE"}
        ],
        "task_generation_candidate": False,
        "task_evidence": [],
    },
    {
        "packet_id": "PKT-014",
        "source_category": "product_map_claim",
        "source_anchor": "PMAP-2026-04-29-nu",
        "timestamp": _ts(2026, 4, 29, 11, 45),
        "mission_signal": "ACTIVE",
        "task_signal": "READY",
        "operator_signal": "ONLINE",
        "claims": [
            {"claim_id": "CLM-130", "description": "roadmap-aligned", "supported": True, "evidence_ref": "EV-1401"}
        ],
        "payload": "Product map claim verified against current roadmap. No deviations.",
        "blockers": [],
        "task_generation_candidate": False,
        "task_evidence": [],
    },
]


def _parse_timestamp(ts: str) -> datetime:
    return datetime.fromisoformat(ts)


def check_source_anchor(packet: dict) -> list[dict]:
    findings = []
    anchor = packet.get("source_anchor", "")
    if not anchor or not anchor.strip():
        findings.append({
            "rule": "source_anchor_missing",
            "severity": Severity.CRITICAL,
            "detail": f"packet {packet['packet_id']} has no source anchor",
        })
    return findings


def check_timestamp_freshness(packet: dict) -> list[dict]:
    findings = []
    ts = _parse_timestamp(packet["timestamp"])
    age = REFERENCE_TIME - ts
    if age > FRESHNESS_THRESHOLD:
        findings.append({
            "rule": "stale_timestamp",
            "severity": Severity.MEDIUM,
            "detail": f"packet {packet['packet_id']} timestamp {ts.isoformat()} is {age.total_seconds()/3600:.0f}h old (threshold {FRESHNESS_THRESHOLD.total_seconds()/3600:.0f}h)",
        })
    return findings


def check_signal_consistency(packet: dict) -> list[dict]:
    findings = []
    mission = packet.get("mission_signal", "")
    task = packet.get("task_signal", "")
    operator = packet.get("operator_signal", "")
    contradictions = []

    if mission == "ACTIVE" and operator == "OFFLINE":
        contradictions.append("ACTIVE mission with OFFLINE operator")
    if mission == "PAUSED" and task == "READY":
        contradictions.append("PAUSED mission with READY task")
    if mission == "SUSPENDED" and operator == "ONLINE":
        contradictions.append("SUSPENDED mission with ONLINE operator")
    if operator == "OFFLINE" and task == "READY":
        contradictions.append("OFFLINE operator with READY task")

    if contradictions:
        findings.append({
            "rule": "signal_contradiction",
            "severity": Severity.HIGH,
            "detail": f"packet {packet['packet_id']}: {'; '.join(contradictions)}",
        })
    return findings


def check_unsupported_claims(packet: dict) -> list[dict]:
    findings = []
    for claim in packet.get("claims", []):
        if not claim.get("supported", True):
            findings.append({
                "rule": "unsupported_claim",
                "severity": Severity.HIGH,
                "detail": f"packet {packet['packet_id']} claim {claim.get('claim_id', '?')} unsupported: {claim.get('description', '')}",
            })
    return findings


def check_privacy_leak(packet: dict) -> list[dict]:
    findings = []
    payload = packet.get("payload", "")
    for pattern in PII_PATTERNS:
        match = pattern.search(payload)
        if match:
            findings.append({
                "rule": "privacy_leak",
                "severity": Severity.CRITICAL,
                "detail": f"packet {packet['packet_id']} payload contains PII pattern: {match.group()}",
            })
            break
    return findings


def check_stale_blockers(packet: dict) -> list[dict]:
    findings = []
    for blocker in packet.get("blockers", []):
        status = blocker.get("status", "")
        if status in STALE_BLOCKER_STATUSES:
            findings.append({
                "rule": "stale_blocker_reference",
                "severity": Severity.MEDIUM,
                "detail": f"packet {packet['packet_id']} references stale blocker {blocker.get('ref', '?')} with status {status}",
            })
    return findings


def check_task_evidence(packet: dict) -> list[dict]:
    findings = []
    if packet.get("task_generation_candidate", False):
        evidence = packet.get("task_evidence", [])
        if not evidence:
            findings.append({
                "rule": "insufficient_task_evidence",
                "severity": Severity.LOW,
                "detail": f"packet {packet['packet_id']} is a task-generation candidate but has no task evidence",
            })
    return findings


ALL_CHECKS = [
    check_source_anchor,
    check_timestamp_freshness,
    check_signal_consistency,
    check_unsupported_claims,
    check_privacy_leak,
    check_stale_blockers,
    check_task_evidence,
]


def reduce_packet(packet: dict) -> dict:
    all_findings = []
    for check_fn in ALL_CHECKS:
        all_findings.extend(check_fn(packet))

    if not all_findings:
        max_severity = Severity.CLEAN
    else:
        max_severity = max(f["severity"] for f in all_findings)

    action = SEVERITY_TO_ACTION[max_severity]

    return {
        "packet_id": packet["packet_id"],
        "source_category": packet["source_category"],
        "findings": [
            {"rule": f["rule"], "severity": f["severity"].name, "detail": f["detail"]}
            for f in all_findings
        ],
        "max_severity": max_severity.name,
        "generation_action": action,
    }


def build_summary(reduced: list[dict]) -> dict:
    total = len(reduced)
    accepted = sum(1 for r in reduced if r["generation_action"] == GenerationAction.ACCEPT)
    rejected = sum(1 for r in reduced if r["generation_action"] == GenerationAction.REJECT)

    missing_anchor = 0
    unsupported_claim = 0
    contradiction = 0
    stale_signal = 0
    privacy_risk = 0

    for r in reduced:
        for f in r["findings"]:
            rule = f["rule"]
            if rule == "source_anchor_missing":
                missing_anchor += 1
            elif rule == "unsupported_claim":
                unsupported_claim += 1
            elif rule == "signal_contradiction":
                contradiction += 1
            elif rule in ("stale_timestamp", "stale_blocker_reference"):
                stale_signal += 1
            elif rule == "privacy_leak":
                privacy_risk += 1

    action_counts = {}
    for r in reduced:
        a = r["generation_action"]
        action_counts[a] = action_counts.get(a, 0) + 1
    action_counts = dict(sorted(action_counts.items()))

    severity_order = {
        "CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "CLEAN": 4
    }
    queue = sorted(reduced, key=lambda r: (severity_order[r["max_severity"]], r["packet_id"]))

    return {
        "total_state_packets": total,
        "accepted_packet_count": accepted,
        "rejected_packet_count": rejected,
        "missing_anchor_count": missing_anchor,
        "unsupported_claim_count": unsupported_claim,
        "contradiction_count": contradiction,
        "stale_signal_count": stale_signal,
        "privacy_risk_count": privacy_risk,
        "generation_action_counts": action_counts,
        "prioritized_intake_queue": [
            {
                "packet_id": r["packet_id"],
                "source_category": r["source_category"],
                "severity": r["max_severity"],
                "action": r["generation_action"],
                "findings": r["findings"],
            }
            for r in queue
        ],
    }


def main():
    reduced = [reduce_packet(p) for p in STATE_PACKETS]
    summary = build_summary(reduced)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
