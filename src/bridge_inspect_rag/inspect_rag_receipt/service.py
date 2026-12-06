"""Service facade for inspection RAG receipt persistence and reconciliation."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from bridge_inspect_rag.bridge_section_acl.contracts import AclEvaluationDecision
from bridge_inspect_rag.cable_stay_resolver.contracts import ResolvedStayQuery
from bridge_inspect_rag.core import BridgeRagError, BridgeSQLiteStore, ReasonCode, compute_config_hash
from bridge_inspect_rag.defect_cite_verifier.contracts import DispositionWorkOrder
from bridge_inspect_rag.manual_epoch_pruner.contracts import EpochPruneReport
from bridge_inspect_rag.span_hybrid_retriever.contracts import RetrievalCalibrationReport

from .contracts import LedgerAuditRecord, PipelineAuditReceipt, ReceiptReconcileReport
from .rag_receipt import (
    build_pipeline_receipt,
    compute_receipt_digest,
    export_receipt_snapshot,
    reconcile_stored_receipts,
    redact_receipt_for_review,
)


class InspectRagReceiptService:
    """Persists query disposition receipts, ledger audit trails, and integrity checks."""

    def __init__(self, store: BridgeSQLiteStore) -> None:
        self.store = store
        self._ledger_audit_log: list[LedgerAuditRecord] = []

    def record_pipeline_receipt(
        self,
        trace_id: str,
        resolved_query: ResolvedStayQuery,
        acl_decision: AclEvaluationDecision,
        epoch_report: EpochPruneReport,
        retrieval_report: RetrievalCalibrationReport,
        work_order: DispositionWorkOrder,
        export_path: str | Path | None = None,
    ) -> PipelineAuditReceipt:
        """Append a new immutable receipt attempt; retries of one inspection never overwrite prior ones."""
        attempt_no = self.store.next_receipt_attempt(trace_id)
        receipt = build_pipeline_receipt(
            trace_id=trace_id,
            resolved_query=resolved_query,
            acl_decision=acl_decision,
            epoch_report=epoch_report,
            retrieval_report=retrieval_report,
            work_order=work_order,
            attempt_no=attempt_no,
        )
        payload = receipt.to_dict()
        combined_epoch = compute_config_hash(
            {
                "manual_epoch_hash": receipt.manual_epoch_hash,
                "acl_epoch_hash": receipt.acl_epoch_hash,
                "index_epoch_key": receipt.index_epoch_key,
            }
        )
        self.store.save_receipt_attempt(
            receipt_id=receipt.receipt_id,
            attempt_no=receipt.attempt_no,
            trace_id=receipt.trace_id,
            verdict=receipt.verdict,
            epoch_hash=combined_epoch,
            payload=payload,
        )
        if export_path is not None:
            export_receipt_snapshot(receipt, export_path)
        return receipt

    def record_ledger_audit(
        self,
        event_type: str,
        domain_key: str,
        old_version: int,
        new_version: int,
        epoch_hash: str,
        invalidated_modules: list[str],
    ) -> LedgerAuditRecord:
        """Record an in-memory and structured audit trail entry for cache invalidation."""
        created_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        event_id = "EVT-" + compute_config_hash(
            {
                "event_type": event_type,
                "domain_key": domain_key,
                "new_version": new_version,
                "epoch_hash": epoch_hash,
            }
        )[:10].upper()
        record = LedgerAuditRecord(
            event_id=event_id,
            event_type=event_type,
            domain_key=domain_key,
            old_version=old_version,
            new_version=new_version,
            epoch_hash=epoch_hash,
            invalidated_modules=list(invalidated_modules),
            created_at=created_at,
        )
        self._ledger_audit_log.append(record)
        return record

    def list_ledger_audits(self) -> list[LedgerAuditRecord]:
        return list(self._ledger_audit_log)

    def reconcile_receipts(
        self,
        clauses: Sequence[dict[str, Any]] | None = None,
        limit: int = 100,
    ) -> ReceiptReconcileReport:
        """Verify stored receipt integrity, re-ground citations, and rule on shift-handover usability."""
        return reconcile_stored_receipts(self.store, clauses=clauses, limit=limit)

    def list_recent_receipts(self, limit: int = 20) -> list[dict[str, Any]]:
        """Recent receipt summaries with manual-source excerpts stripped (no cross-scope leak via list)."""
        return [self._strip_citation_text(payload) for payload in self.store.list_receipts(limit=limit)]

    def list_inspection_attempts(self, trace_id: str) -> list[dict[str, Any]]:
        """Return every retained receipt attempt for one inspection batch, oldest first."""
        rows = self.store.list_receipts_by_trace(trace_id)
        return [
            {
                "receipt_id": row["receipt_id"],
                "attempt_no": row["attempt_no"],
                "trace_id": row["trace_id"],
                "created_at": row["created_at"],
                "verdict": row["verdict"],
                "reason_code": row["payload"].get("reason_code", ""),
                "severity": (row["payload"].get("work_order") or {}).get("severity", ""),
            }
            for row in rows
        ]

    def review_receipt(self, receipt_id: str, acl_decision: AclEvaluationDecision, attempt_no: int | None = None) -> dict[str, Any]:
        """Fetch a stored receipt and re-apply the reviewer's *current* ACL to citation source text."""
        row = self.store.get_receipt_attempt(receipt_id, attempt_no=attempt_no)
        if row is None:
            raise BridgeRagError(
                ReasonCode.RECEIPT_NOT_FOUND.value,
                f"Receipt {receipt_id} does not exist or has no attempt {attempt_no}.",
                {"receipt_id": receipt_id, "attempt_no": attempt_no},
            )
        payload = row["payload"]
        payload["attempt_no"] = row["attempt_no"]
        safe = redact_receipt_for_review(payload, acl_decision)
        safe["_persisted_digest"] = payload.get("receipt_digest", "")
        safe["_digest_recomputed"] = compute_receipt_digest(payload)
        return safe

    @staticmethod
    def _strip_citation_text(payload: dict[str, Any]) -> dict[str, Any]:
        work_order = payload.get("work_order") or {}
        if not work_order.get("grounded_citations"):
            return payload
        stripped = dict(payload)
        wo = dict(work_order)
        wo["grounded_citations"] = [
            {k: v for k, v in dict(cite).items() if k != "clause_excerpt"}
            for cite in wo["grounded_citations"]
        ]
        stripped["work_order"] = wo
        return stripped
