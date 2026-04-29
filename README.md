# Global State Intake Readiness Reducer

Deterministic validation of sanitized global-state intake packets before they condition network-task generation.

## What It Does

The reducer vets each incoming state packet against seven validation rules and routes it to one of four generation actions:

| Action | Meaning |
|--------|---------|
| **ACCEPT** | Packet is clean and safe for task generation |
| **QUARANTINE** | Minor or moderate issues; needs review before use |
| **DEFER** | Significant problems requiring upstream resolution |
| **REJECT** | Fatal issues (missing provenance, privacy contamination) |

### Validation Rules

| Rule | Severity | Catches |
|------|----------|---------|
| Source anchor | CRITICAL | Missing or empty provenance reference |
| Privacy leak | CRITICAL | PII patterns (email, SSN, phone, card) in payload |
| Signal contradiction | HIGH | Mission/task/operator state conflicts |
| Unsupported claim | HIGH | Claims lacking evidence or support |
| Stale timestamp | MEDIUM | Packet older than 48-hour freshness window |
| Stale blocker | MEDIUM | References to resolved/obsolete blockers |
| Task evidence | LOW | Task-generation candidate with no evidence |

## Usage

```bash
python3 global_state_intake_reducer.py
```

Outputs deterministic JSON with:

- `total_state_packets`
- `accepted_packet_count`
- `rejected_packet_count`
- `missing_anchor_count`
- `unsupported_claim_count`
- `contradiction_count`
- `stale_signal_count`
- `privacy_risk_count`
- `generation_action_counts`
- `prioritized_intake_queue`

## Source Categories

Packets span six categories: `mission_snapshot`, `product_map_claim`, `outstanding_queue_signal`, `operator_dossier`, `refusal_summary`, `task_history_evidence`.

## Requirements

Python 3.10+. No external dependencies.

## Integrating into Live Systems

The timestamp check accepts an optional `reference_time` parameter for dynamic wall-clock comparison while preserving deterministic testability:

```python
check_timestamp_freshness(packet, reference_time=datetime.now(timezone.utc))
```

Omit the parameter to fall back to the fixed `REFERENCE_TIME` constant for reproducible tests.

## License

MIT
