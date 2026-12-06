"""Receipt digest generation, persistence, anti-leak reconciliation, and ACL-aware review."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from bridge_inspect_rag.bridge_section_acl.contracts import AclEvaluationDecision
from bridge_inspect_rag.cable_stay_resolver.contracts import ResolvedStayQuery
from bridge_inspect_rag.core import BridgeSQLiteStore, atomic_write_json, compute_config_hash
from bridge_inspect_rag.defect_cite_verifier.contracts import DispositionWorkOrder
from bridge_inspect_rag.manual_epoch_pruner.contracts import EpochPruneReport
from bridge_inspect_rag.span_hybrid_retriever.contracts import RetrievalCalibrationReport

from .contracts import (
    BLOCKING_FINDINGS,
    FINDING_ABOLISHED_LEAK,
    FINDING_BATCH_SUSPICION,
    FINDING_CITATION_TAMPERED,
    FINDING_CLAUSE_MISSING,
    FINDING_DIGEST_TAMPERED,
    FINDING_DISPOSITION_TAMPERED,
    FINDING_EXCERPT_REDACTED,
    FINDING_SPAN_DRIFT,
    FINDING_TARGET_DRIFT,
    HANDOVER_BLOCKED,
    HANDOVER_READY,
    CitationVerification,
    PipelineAuditReceipt,
    ReceiptReconcileItem,
    ReceiptReconcileReport,
)

# Fields persisted alongside the canonical body but never covered by the receipt digest.
DIGEST_EXCLUDED_FIELDS = ("receipt_digest", "_body_digest")


def compute_receipt_digest(receipt_body: dict[str, Any]) -> str:
    """Compute canonical SHA-256 digest over receipt sections excluding the digest fields themselves."""
    filtered = {k: v for k, v in receipt_body.items() if k not in DIGEST_EXCLUDED_FIELDS}
    return compute_config_hash(filtered)


def compute_section_digests(
    acl_summary: dict[str, Any],
    epoch_summary: dict[str, Any],
    retrieval_summary: dict[str, Any],
    work_order: dict[str, Any],
) -> dict[str, str]:
    """Independent per-section digests so reconciliation can localize which part was altered."""
    citations = work_order.get("grounded_citations") or []
    disposition = {
        "work_order_id": work_order.get("work_order_id"),
        "verdict": work_order.get("verdict"),
        "severity": work_order.get("severity"),
        "reason_code": work_order.get("reason_code"),
        "action_summary": work_order.get("action_summary"),
    }
    return {
        "acl_summary": compute_config_hash(acl_summary),
        "epoch_summary": compute_config_hash(epoch_summary),
        "retrieval_summary": compute_config_hash(retrieval_summary),
        "disposition": compute_config_hash(disposition),
        "citations": compute_config_hash(citations),
    }


def build_pipeline_receipt(
    trace_id: str,
    resolved_query: ResolvedStayQuery,
    acl_decision: AclEvaluationDecision,
    epoch_report: EpochPruneReport,
    retrieval_report: RetrievalCalibrationReport,
    work_order: DispositionWorkOrder,
    attempt_no: int = 1,
) -> PipelineAuditReceipt:
    """Assemble an immutable inspection audit receipt linking ACL, epoch, retrieval, and work-order."""
    created_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    receipt_id = "RCPT-" + compute_config_hash(
        {
            "trace_id": trace_id,
            "work_order_id": work_order.work_order_id,
            "manual_epoch": epoch_report.manual_epoch_hash,
            "acl_epoch": acl_decision.acl_epoch_hash,
        }
    )[:12].upper()

    acl_summary = {
        "allowed_sections": list(acl_decision.allowed_sections),
        "allowed_lots": list(acl_decision.allowed_lots),
        "denied_sections": list(acl_decision.denied_sections),
        "conflicts_count": len(acl_decision.conflicts),
        "reason_code": acl_decision.reason_code,
        "cache_hit": acl_decision.cache_hit,
    }
    epoch_summary = {
        "active_count": epoch_report.active_count,
        "abolished_count": epoch_report.abolished_count,
        "overlap_conflicts_count": len(epoch_report.overlap_conflicts),
        "pruned_clause_ids": [
            p.clause_id for p in epoch_report.pruned_outcomes if p.verdict == "PRUNED"
        ],
        "cache_hit": epoch_report.cache_hit,
    }
    retrieval_summary = {
        "candidate_pool_size": retrieval_report.candidate_pool_size,
        "blocked_by_acl_count": retrieval_report.blocked_by_acl_count,
        "blocked_by_epoch_count": retrieval_report.blocked_by_epoch_count,
        "energy_score": round(retrieval_report.energy_score, 6),
        "max_calibrated_prob": round(retrieval_report.max_calibrated_prob, 6),
        "max_hybrid_sim": round(retrieval_report.max_hybrid_sim, 6),
        "is_ood": retrieval_report.is_ood,
        "ood_reason": retrieval_report.ood_reason,
        "cache_hit": retrieval_report.cache_hit,
    }
    work_order_body = work_order.to_dict()
    section_digests = compute_section_digests(
        acl_summary, epoch_summary, retrieval_summary, work_order_body
    )

    body_for_hash = {
        "receipt_id": receipt_id,
        "trace_id": trace_id,
        "created_at": created_at,
        "engineer_id": acl_decision.engineer_id,
        "as_of_iso": epoch_report.as_of_iso,
        "manual_epoch_hash": epoch_report.manual_epoch_hash,
        "acl_epoch_hash": acl_decision.acl_epoch_hash,
        "index_epoch_key": retrieval_report.index_epoch_key,
        "attempt_no": attempt_no,
        "query_tokens": len(resolved_query.token_spans),
        "verdict": work_order.verdict,
        "reason_code": work_order.reason_code,
        "section_digests": section_digests,
        "acl_summary": acl_summary,
        "epoch_summary": epoch_summary,
        "retrieval_summary": retrieval_summary,
        "work_order": work_order_body,
    }
    digest = compute_receipt_digest(body_for_hash)

    return PipelineAuditReceipt(
        receipt_id=receipt_id,
        trace_id=trace_id,
        created_at=created_at,
        engineer_id=acl_decision.engineer_id,
        as_of_iso=epoch_report.as_of_iso,
        manual_epoch_hash=epoch_report.manual_epoch_hash,
        acl_epoch_hash=acl_decision.acl_epoch_hash,
        index_epoch_key=retrieval_report.index_epoch_key,
        attempt_no=attempt_no,
        query_tokens=len(resolved_query.token_spans),
        verdict=work_order.verdict,
        reason_code=work_order.reason_code,
        receipt_digest=digest,
        section_digests=section_digests,
        acl_summary=acl_summary,
        epoch_summary=epoch_summary,
        retrieval_summary=retrieval_summary,
        work_order=work_order_body,
    )


def _localize_section_tamper(payload: dict[str, Any]) -> list[str]:
    """Recompute per-section digests and report which stored section was altered."""
    stored_sections = payload.get("section_digests") or {}
    if not stored_sections:
        return []
    work_order = payload.get("work_order") or {}
    expected = compute_section_digests(
        payload.get("acl_summary") or {},
        payload.get("epoch_summary") or {},
        payload.get("retrieval_summary") or {},
        work_order,
    )
    findings: list[str] = []
    if stored_sections.get("disposition") != expected["disposition"]:
        findings.append(FINDING_DISPOSITION_TAMPERED)
    if stored_sections.get("citations") != expected["citations"]:
        findings.append(FINDING_CITATION_TAMPERED)
    for name in ("acl_summary", "epoch_summary", "retrieval_summary"):
        if stored_sections.get(name) != expected[name]:
            findings.append(FINDING_DIGEST_TAMPERED)
    return findings


def _verify_citation(
    cite: dict[str, Any],
    pruned_ids: set[str],
    clause_index: dict[str, dict[str, Any]],
) -> CitationVerification:
    """Re-ground one citation against the live clause corpus without returning source text."""
    cid = str(cite.get("clause_id", ""))
    start = int(cite.get("clause_span_start", -1))
    end = int(cite.get("clause_span_end", -1))
    excerpt = str(cite.get("clause_excerpt", ""))
    findings: list[str] = []

    clause = clause_index.get(cid)
    if clause is None:
        findings.append(FINDING_CLAUSE_MISSING)
        status = "UNGROUNDED"
    else:
        if (
            str(clause.get("section_code", "")) != str(cite.get("section_code", ""))
            or str(clause.get("contract_lot", "")) != str(cite.get("contract_lot", ""))
            or int(clause.get("manual_version", -1)) != int(cite.get("manual_version", -1))
        ):
            findings.append(FINDING_TARGET_DRIFT)
        text = str(clause.get("text", ""))
        span_in_bounds = 0 <= start < end <= len(text)
        span_slice = text[start:end] if span_in_bounds else ""
        # The excerpt is a window around the span. Require some occurrence of that window
        # to contain the recorded [start, end) interval (robust to repeated phrases).
        window_found = False
        if excerpt:
            search_from = 0
            while True:
                pos = text.find(excerpt, search_from)
                if pos < 0:
                    break
                if pos <= start and end <= pos + len(excerpt):
                    window_found = True
                    break
                search_from = pos + 1
        if not span_in_bounds or not span_slice or not window_found:
            findings.append(FINDING_SPAN_DRIFT)
        status = "GROUNDED" if not findings else "UNGROUNDED"

    if cid in pruned_ids:
        findings.append(FINDING_ABOLISHED_LEAK)
        status = "UNGROUNDED"

    return CitationVerification(
        clause_id=cid,
        section_code=str(cite.get("section_code", "")),
        contract_lot=str(cite.get("contract_lot", "")),
        manual_version=int(cite.get("manual_version", 0)),
        clause_span_start=start,
        clause_span_end=end,
        status=status,
        findings=findings,
    )


def reconcile_stored_receipts(
    store: BridgeSQLiteStore,
    clauses: Sequence[dict[str, Any]] | None = None,
    limit: int = 100,
) -> ReceiptReconcileReport:
    """Strict digest, tamper localization, citation re-grounding, batch propagation, handover ruling."""
    rows = store.list_receipt_rows(limit=limit)
    clause_index = {str(c.get("clause_id", "")): c for c in (clauses or store.list_manual_clauses())}

    issued = 0
    rejected = 0
    valid_digests = 0
    tampered: list[str] = []
    leaks: list[str] = []
    items: list[ReceiptReconcileItem] = []

    # clause_id -> receipt keys that currently adopt it as a citation
    clause_adopters: dict[str, set[str]] = {}

    for row in rows:
        payload = row["payload"]
        receipt_key = f"{row['receipt_id']}#attempt-{row['attempt_no']}"
        work_order = payload.get("work_order") or {}
        if str(row.get("verdict", "")) == "ISSUED":
            issued += 1
        else:
            rejected += 1

        findings: list[str] = []

        # 1. Strict canonical digest recomputation (no structural fallback that could hide tampering).
        stored_digest = str(payload.get("receipt_digest", ""))
        recomputed = compute_receipt_digest(payload)
        digest_valid = bool(stored_digest) and stored_digest == recomputed
        if digest_valid:
            valid_digests += 1
        else:
            tampered.append(receipt_key)
            findings.append(FINDING_DIGEST_TAMPERED)
            findings.extend(_localize_section_tamper(payload))

        # 2. Citation re-grounding against the live manual corpus and abolished/leak invariant.
        pruned_ids = set((payload.get("epoch_summary") or {}).get("pruned_clause_ids") or [])
        citations = work_order.get("grounded_citations") or []
        checks: list[CitationVerification] = []
        for cite in citations:
            check = _verify_citation(cite, pruned_ids, clause_index)
            checks.append(check)
            cid = check.clause_id
            clause_adopters.setdefault(cid, set()).add(receipt_key)
            for code in check.findings:
                if code == FINDING_ABOLISHED_LEAK:
                    leaks.append(f"{receipt_key}:{cid}")
                if code not in findings:
                    findings.append(code)

        items.append(
            ReceiptReconcileItem(
                receipt_id=row["receipt_id"],
                attempt_no=row["attempt_no"],
                trace_id=row["trace_id"],
                verdict=str(payload.get("verdict", row.get("verdict", ""))),
                severity=str(work_order.get("severity", "")),
                reason_code=str(payload.get("reason_code", "")),
                digest_valid=digest_valid,
                handover_status=HANDOVER_READY,
                findings=findings,
                citation_checks=checks,
            )
        )

    # 3. Batch (same inspection trace_id) propagation: a citation shared with an anomalous
    #    disposition forces continued verification of every other disposition adopting it,
    #    scoped strictly to the same inspection batch.
    anomalous_keys = {
        f"{item.receipt_id}#attempt-{item.attempt_no}"
        for item in items
        if any(code in BLOCKING_FINDINGS for code in item.findings)
    }
    key_trace = {
        f"{item.receipt_id}#attempt-{item.attempt_no}": item.trace_id for item in items
    }
    batch_suspicions: list[dict[str, Any]] = []
    for item in items:
        receipt_key = f"{item.receipt_id}#attempt-{item.attempt_no}"
        for check in item.citation_checks:
            adopters = clause_adopters.get(check.clause_id, set())
            check.shared_by_receipts.extend(sorted(adopters))
            # Restrict propagation to receipts belonging to the same trace_id inspection batch.
            same_batch_adopters = {key for key in adopters if key_trace.get(key) == item.trace_id}
            other_batch_adopters = same_batch_adopters - {receipt_key}
            if other_batch_adopters & anomalous_keys and FINDING_BATCH_SUSPICION not in item.findings:
                item.findings.append(FINDING_BATCH_SUSPICION)
                batch_suspicions.append(
                    {
                        "trace_id": item.trace_id,
                        "receipt_id": item.receipt_id,
                        "attempt_no": item.attempt_no,
                        "clause_id": check.clause_id,
                        "shared_by_receipts": sorted(same_batch_adopters),
                    }
                )

    # 4. System handover ruling per receipt and across the whole reconciliation set.
    ready = 0
    blocked = 0
    finalized: list[ReceiptReconcileItem] = []
    all_findings: list[dict[str, Any]] = []
    for item in items:
        is_blocked = any(code in BLOCKING_FINDINGS for code in item.findings)
        status = HANDOVER_BLOCKED if is_blocked else HANDOVER_READY
        if is_blocked:
            blocked += 1
        else:
            ready += 1
        for code in item.findings:
            all_findings.append(
                {
                    "receipt_id": item.receipt_id,
                    "attempt_no": item.attempt_no,
                    "trace_id": item.trace_id,
                    "code": code,
                }
            )
        finalized.append(
            ReceiptReconcileItem(
                receipt_id=item.receipt_id,
                attempt_no=item.attempt_no,
                trace_id=item.trace_id,
                verdict=item.verdict,
                severity=item.severity,
                reason_code=item.reason_code,
                digest_valid=item.digest_valid,
                handover_status=status,
                findings=list(item.findings),
                citation_checks=item.citation_checks,
                redacted_citation_count=item.redacted_citation_count,
            )
        )

    events = store.list_ledger_events(limit=limit)
    overall = HANDOVER_BLOCKED if blocked > 0 else HANDOVER_READY
    return ReceiptReconcileReport(
        total_receipts=len(rows),
        issued_count=issued,
        rejected_count=rejected,
        digest_valid_count=valid_digests,
        handover_ready_count=ready,
        handover_blocked_count=blocked,
        handover_status=overall,
        digest_tampered_ids=tampered,
        abolished_citation_leaks=leaks,
        batch_suspicions=batch_suspicions,
        findings=all_findings,
        items=finalized,
        recent_ledger_events=len(events),
    )


def redact_receipt_for_review(
    payload: dict[str, Any],
    acl_decision: AclEvaluationDecision,
) -> dict[str, Any]:
    """Return a review-safe receipt copy whose citation source text is stripped beyond current ACL.

    Only manual-source excerpts are redacted; offsets, clause ids, and calibrated metadata remain so
    shift reviewers can still audit grounding without obtaining text they are no longer cleared for.
    """
    safe = dict(payload)
    work_order = dict(safe.get("work_order") or {})
    redacted_citations: list[dict[str, Any]] = []
    redacted_count = 0
    for raw_cite in work_order.get("grounded_citations") or []:
        cite = dict(raw_cite)
        allowed = acl_decision.allows(
            str(cite.get("section_code", "")),
            str(cite.get("contract_lot", "")),
        )
        if not allowed:
            cite["clause_excerpt"] = "[REDACTED:SECTION_PERMISSION_REVOKED]"
            cite["excerpt_status"] = FINDING_EXCERPT_REDACTED
            redacted_count += 1
        else:
            cite["excerpt_status"] = "VISIBLE"
        redacted_citations.append(cite)
    work_order["grounded_citations"] = redacted_citations
    safe["work_order"] = work_order
    safe["review_acl_epoch_hash"] = acl_decision.acl_epoch_hash
    safe["redacted_citation_count"] = redacted_count
    return safe


def export_receipt_snapshot(receipt: PipelineAuditReceipt, out_path: str | Path) -> Path:
    """Atomically write an audit receipt JSON bundle to disk."""
    return atomic_write_json(out_path, receipt.to_dict())
