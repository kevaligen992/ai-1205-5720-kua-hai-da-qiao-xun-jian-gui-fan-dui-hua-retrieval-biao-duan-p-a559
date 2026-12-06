"""Data contracts for tamper-evident inspection RAG receipts and ledger audit records."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# Reconciliation finding codes (string-stable for shift-handover consumers).
FINDING_DIGEST_TAMPERED = "RECEIPT_DIGEST_TAMPERED"
FINDING_DISPOSITION_TAMPERED = "DISPOSITION_TAMPERED"
FINDING_CITATION_TAMPERED = "CITATION_TAMPERED"
FINDING_ABOLISHED_LEAK = "ABOLISHED_CITATION_LEAK"
FINDING_SPAN_DRIFT = "CITATION_SPAN_DRIFT"
FINDING_TARGET_DRIFT = "CITATION_TARGET_DRIFT"
FINDING_CLAUSE_MISSING = "CITATION_CLAUSE_MISSING"
FINDING_BATCH_SUSPICION = "BATCH_CITATION_SUSPICION"
FINDING_EXCERPT_REDACTED = "CITATION_EXCERPT_REDACTED"
FINDING_RECEIPT_NOT_FOUND = "RECEIPT_NOT_FOUND"

# Findings that block a receipt (and the whole batch/report) from shift handover.
BLOCKING_FINDINGS = frozenset(
    {
        FINDING_DIGEST_TAMPERED,
        FINDING_DISPOSITION_TAMPERED,
        FINDING_CITATION_TAMPERED,
        FINDING_ABOLISHED_LEAK,
        FINDING_SPAN_DRIFT,
        FINDING_TARGET_DRIFT,
        FINDING_CLAUSE_MISSING,
        FINDING_BATCH_SUSPICION,
    }
)

HANDOVER_READY = "HANDOVER_READY"
HANDOVER_BLOCKED = "HANDOVER_BLOCKED"


@dataclass(frozen=True)
class LedgerAuditRecord:
    """Audit event emitted whenever manual epochs or section ACL policies change."""

    event_id: str
    event_type: str
    domain_key: str
    old_version: int
    new_version: int
    epoch_hash: str
    invalidated_modules: list[str] = field(default_factory=list)
    created_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "event_type": self.event_type,
            "domain_key": self.domain_key,
            "old_version": self.old_version,
            "new_version": self.new_version,
            "epoch_hash": self.epoch_hash,
            "invalidated_modules": list(self.invalidated_modules),
            "created_at": self.created_at,
        }


@dataclass(frozen=True)
class PipelineAuditReceipt:
    """Complete end-to-end audit receipt bound to ACL, manual epoch, and span citations."""

    receipt_id: str
    trace_id: str
    created_at: str
    engineer_id: str
    as_of_iso: str
    manual_epoch_hash: str
    acl_epoch_hash: str
    index_epoch_key: str
    verdict: str
    reason_code: str
    receipt_digest: str
    attempt_no: int = 1
    query_tokens: int = 0
    section_digests: dict[str, str] = field(default_factory=dict)
    acl_summary: dict[str, Any] = field(default_factory=dict)
    epoch_summary: dict[str, Any] = field(default_factory=dict)
    retrieval_summary: dict[str, Any] = field(default_factory=dict)
    work_order: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "receipt_id": self.receipt_id,
            "trace_id": self.trace_id,
            "created_at": self.created_at,
            "engineer_id": self.engineer_id,
            "as_of_iso": self.as_of_iso,
            "manual_epoch_hash": self.manual_epoch_hash,
            "acl_epoch_hash": self.acl_epoch_hash,
            "index_epoch_key": self.index_epoch_key,
            "attempt_no": self.attempt_no,
            "query_tokens": self.query_tokens,
            "verdict": self.verdict,
            "reason_code": self.reason_code,
            "receipt_digest": self.receipt_digest,
            "section_digests": dict(self.section_digests),
            "acl_summary": dict(self.acl_summary),
            "epoch_summary": dict(self.epoch_summary),
            "retrieval_summary": dict(self.retrieval_summary),
            "work_order": dict(self.work_order),
        }


@dataclass(frozen=True)
class CitationVerification:
    """Verification conclusion for one grounded citation inside a reconciled receipt.

    Never carries the clause excerpt text; shift-handover consumers only receive
    offsets/identifiers so reconciliation cannot leak citation source text.
    """

    clause_id: str
    section_code: str
    contract_lot: str
    manual_version: int
    clause_span_start: int
    clause_span_end: int
    status: str  # GROUNDED | UNGROUNDED
    findings: list[str] = field(default_factory=list)
    shared_by_receipts: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "clause_id": self.clause_id,
            "section_code": self.section_code,
            "contract_lot": self.contract_lot,
            "manual_version": self.manual_version,
            "clause_span_start": self.clause_span_start,
            "clause_span_end": self.clause_span_end,
            "status": self.status,
            "findings": list(self.findings),
            "shared_by_receipts": list(self.shared_by_receipts),
        }


@dataclass(frozen=True)
class ReceiptReconcileItem:
    """Per-receipt-attempt reconciliation verdict usable directly in shift handover."""

    receipt_id: str
    attempt_no: int
    trace_id: str
    verdict: str
    severity: str
    reason_code: str
    digest_valid: bool
    handover_status: str
    findings: list[str] = field(default_factory=list)
    citation_checks: list[CitationVerification] = field(default_factory=list)
    redacted_citation_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "receipt_id": self.receipt_id,
            "attempt_no": self.attempt_no,
            "trace_id": self.trace_id,
            "verdict": self.verdict,
            "severity": self.severity,
            "reason_code": self.reason_code,
            "digest_valid": self.digest_valid,
            "handover_status": self.handover_status,
            "findings": list(self.findings),
            "citation_checks": [c.to_dict() for c in self.citation_checks],
            "redacted_citation_count": self.redacted_citation_count,
        }


@dataclass(frozen=True)
class ReceiptReconcileReport:
    """Integrity and safety verification across persisted inspection receipts."""

    total_receipts: int
    issued_count: int
    rejected_count: int
    digest_valid_count: int
    handover_ready_count: int
    handover_blocked_count: int
    handover_status: str
    digest_tampered_ids: list[str] = field(default_factory=list)
    abolished_citation_leaks: list[str] = field(default_factory=list)
    batch_suspicions: list[dict[str, Any]] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    items: list[ReceiptReconcileItem] = field(default_factory=list)
    recent_ledger_events: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_receipts": self.total_receipts,
            "issued_count": self.issued_count,
            "rejected_count": self.rejected_count,
            "digest_valid_count": self.digest_valid_count,
            "handover_ready_count": self.handover_ready_count,
            "handover_blocked_count": self.handover_blocked_count,
            "handover_status": self.handover_status,
            "digest_tampered_ids": list(self.digest_tampered_ids),
            "abolished_citation_leaks": list(self.abolished_citation_leaks),
            "batch_suspicions": list(self.batch_suspicions),
            "findings": list(self.findings),
            "items": [item.to_dict() for item in self.items],
            "recent_ledger_events": self.recent_ledger_events,
        }
