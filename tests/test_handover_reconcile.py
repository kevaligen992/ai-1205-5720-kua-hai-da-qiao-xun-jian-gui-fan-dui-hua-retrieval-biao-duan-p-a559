"""Shift-handover reconciliation tests: tamper detection, ACL redaction, retries, batch propagation."""

from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path

from bridge_inspect_rag.bridge_section_acl.contracts import AclEvaluationDecision
from bridge_inspect_rag.cable_stay_resolver.contracts import ResolvedStayQuery
from bridge_inspect_rag.core import BridgeSQLiteStore, ReasonCode, BridgeRagError
from bridge_inspect_rag.defect_cite_verifier.contracts import DispositionWorkOrder, GroundedCitation
from bridge_inspect_rag.inspect_rag_receipt import InspectRagReceiptService
from bridge_inspect_rag.inspect_rag_receipt.contracts import (
    FINDING_ABOLISHED_LEAK,
    FINDING_BATCH_SUSPICION,
    FINDING_CITATION_TAMPERED,
    FINDING_CLAUSE_MISSING,
    FINDING_DISPOSITION_TAMPERED,
    FINDING_EXCERPT_REDACTED,
    FINDING_SPAN_DRIFT,
    HANDOVER_BLOCKED,
    HANDOVER_READY,
)
from bridge_inspect_rag.manual_epoch_pruner.contracts import EpochPruneReport
from bridge_inspect_rag.span_hybrid_retriever.contracts import RetrievalCalibrationReport

CLAUSE_TEXT = "现行规程要求北塔斜拉段斜拉索实测索力偏差达到10.0%时列入计划维修。"
CLAUSES = [
    {
        "clause_id": "MC-V2",
        "family_id": "FAM-1",
        "manual_version": 2,
        "section_code": "SEC-NORTH-TOWER",
        "contract_lot": "LOT-A1",
        "text": CLAUSE_TEXT,
        "status": "ACTIVE",
    }
]


def _query() -> ResolvedStayQuery:
    return ResolvedStayQuery(raw_latest_text="北塔斜拉索", normalized_text="北塔斜拉索")


def _acl(allowed: bool = True) -> AclEvaluationDecision:
    if allowed:
        return AclEvaluationDecision("ENG-1", "senior_inspector", "acl-ep", ["SEC-NORTH-TOWER"], ["LOT-A1"])
    return AclEvaluationDecision("ENG-2", "junior_inspector", "acl-ep-2", [], [], ["SEC-NORTH-TOWER"], ["LOT-A1"])


def _epoch(pruned_ids: list[str] | None = None) -> EpochPruneReport:
    from bridge_inspect_rag.manual_epoch_pruner.contracts import PrunedClauseOutcome

    pruned = [
        PrunedClauseOutcome(cid, "FAM-1", "PRUNED", ReasonCode.CLAUSE_ABOLISHED.value)
        for cid in (pruned_ids or [])
    ]
    return EpochPruneReport("2026-07-01T00:00:00Z", 1782864000.0, "man-ep", [], pruned, [], 1, len(pruned))


def _retrieval() -> RetrievalCalibrationReport:
    return RetrievalCalibrationReport("idx-ep", 1, 0, 0, -2.0, 0.85, 0.65, 0.5, False, "OK", [])


def _work_order(cid: str = "MC-V2", severity: str = "SCHEDULED_REPAIR", excerpt: str = CLAUSE_TEXT) -> DispositionWorkOrder:
    return DispositionWorkOrder(
        work_order_id=f"WO-{cid}",
        verdict="ISSUED",
        severity=severity,
        reason_code=ReasonCode.OK.value,
        grounded_citations=[
            GroundedCitation(
                clause_id=cid,
                manual_version=2,
                section_code="SEC-NORTH-TOWER",
                contract_lot="LOT-A1",
                clause_span_start=0,
                clause_span_end=12,
                clause_excerpt=excerpt,
                query_raw_slice="北塔",
                calibrated_prob=0.85,
            )
        ],
        span_coverage_ratio=1.0,
    )


class TestHandoverReconciliation(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.store = BridgeSQLiteStore(Path(self.tmp_dir.name) / "handover.sqlite3")
        self.service = InspectRagReceiptService(self.store)

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def _issue(self, trace_id: str, cid: str = "MC-V2", severity: str = "SCHEDULED_REPAIR", excerpt: str = CLAUSE_TEXT):
        return self.service.record_pipeline_receipt(
            trace_id, _query(), _acl(), _epoch(), _retrieval(), _work_order(cid, severity, excerpt)
        )

    # Requirement 1 & 6: clean receipts produce grounded citation checks and HANDOVER_READY ruling.
    def test_clean_receipt_is_grounded_and_handover_ready(self) -> None:
        self._issue("TRC-CLEAN")
        report = self.service.reconcile_receipts(clauses=CLAUSES)
        self.assertEqual(report.handover_status, HANDOVER_READY)
        self.assertEqual(report.handover_ready_count, 1)
        self.assertEqual(report.handover_blocked_count, 0)
        item = report.items[0]
        self.assertEqual(item.handover_status, HANDOVER_READY)
        self.assertTrue(item.digest_valid)
        self.assertEqual(len(item.citation_checks), 1)
        check = item.citation_checks[0]
        self.assertEqual(check.status, "GROUNDED")
        self.assertEqual(check.findings, [])
        # Citation verification never carries source text.
        self.assertFalse(hasattr(check, "clause_excerpt"))
        self.assertNotIn("clause_excerpt", check.to_dict())

    # Requirement 2: altering the disposition severity is localized as DISPOSITION_TAMPERED.
    def test_disposition_level_tamper_is_detected_and_blocked(self) -> None:
        receipt = self._issue("TRC-SEV")
        row = self.store.get_receipt_attempt(receipt.receipt_id)
        payload = copy.deepcopy(row["payload"])
        payload["work_order"]["severity"] = "EMERGENCY_CLOSURE"
        self.store.overwrite_receipt_payload_for_tamper_test(
            receipt.receipt_id, row["attempt_no"], payload
        )
        report = self.service.reconcile_receipts(clauses=CLAUSES)
        self.assertEqual(report.handover_status, HANDOVER_BLOCKED)
        item = report.items[0]
        self.assertFalse(item.digest_valid)
        self.assertIn(FINDING_DISPOSITION_TAMPERED, item.findings)
        self.assertEqual(item.handover_status, HANDOVER_BLOCKED)

    # Requirement 2: altering citation span offsets is localized as citation tamper + span drift.
    def test_citation_span_tamper_is_localized(self) -> None:
        receipt = self._issue("TRC-CITE")
        row = self.store.get_receipt_attempt(receipt.receipt_id)
        payload = copy.deepcopy(row["payload"])
        payload["work_order"]["grounded_citations"][0]["clause_span_end"] = 99
        self.store.overwrite_receipt_payload_for_tamper_test(
            receipt.receipt_id, row["attempt_no"], payload
        )
        report = self.service.reconcile_receipts(clauses=CLAUSES)
        item = report.items[0]
        self.assertIn(FINDING_CITATION_TAMPERED, item.findings)
        self.assertIn(FINDING_SPAN_DRIFT, item.citation_checks[0].findings)
        self.assertEqual(item.citation_checks[0].status, "UNGROUNDED")
        self.assertEqual(report.handover_status, HANDOVER_BLOCKED)

    # Requirement 2: a citation pointing at a clause removed from the corpus is ungrounded, not assumed verified.
    def test_missing_clause_citation_is_ungrounded(self) -> None:
        self._issue("TRC-MISSING", cid="MC-GONE")
        report = self.service.reconcile_receipts(clauses=CLAUSES)
        check = report.items[0].citation_checks[0]
        self.assertEqual(check.status, "UNGROUNDED")
        self.assertIn(FINDING_CLAUSE_MISSING, check.findings)
        self.assertEqual(report.handover_status, HANDOVER_BLOCKED)

    # Requirement 2: abolished clause citation leak remains detected and blocks handover.
    def test_abolished_leak_blocks_handover(self) -> None:
        self.service.record_pipeline_receipt(
            "TRC-LEAK", _query(), _acl(), _epoch(pruned_ids=["MC-V2"]), _retrieval(), _work_order()
        )
        report = self.service.reconcile_receipts(clauses=CLAUSES)
        self.assertTrue(any(FINDING_ABOLISHED_LEAK in c.findings for c in report.items[0].citation_checks))
        self.assertIn("#attempt-1:MC-V2", report.abolished_citation_leaks[0])
        self.assertEqual(report.handover_status, HANDOVER_BLOCKED)

    # Requirement 3: after section permission is revoked, review redacts citation source text.
    def test_review_redacts_excerpt_after_permission_revoked(self) -> None:
        receipt = self._issue("TRC-ACL")
        denied = _acl(allowed=False)
        safe = self.service.review_receipt(receipt.receipt_id, denied)
        cite = safe["work_order"]["grounded_citations"][0]
        self.assertEqual(cite["clause_excerpt"], "[REDACTED:SECTION_PERMISSION_REVOKED]")
        self.assertEqual(cite["excerpt_status"], FINDING_EXCERPT_REDACTED)
        self.assertEqual(safe["redacted_citation_count"], 1)
        # Offsets/identifiers remain for auditing.
        self.assertEqual(cite["clause_span_start"], 0)
        self.assertEqual(cite["clause_id"], "MC-V2")

    # Requirement 3: an in-scope reviewer still sees the excerpt.
    def test_review_keeps_excerpt_for_authorized_reviewer(self) -> None:
        receipt = self._issue("TRC-ACL-OK")
        safe = self.service.review_receipt(receipt.receipt_id, _acl(allowed=True))
        cite = safe["work_order"]["grounded_citations"][0]
        self.assertEqual(cite["clause_excerpt"], CLAUSE_TEXT)
        self.assertEqual(cite["excerpt_status"], "VISIBLE")
        self.assertEqual(safe["redacted_citation_count"], 0)

    # Requirement 3: recent-receipt listing never returns manual source text.
    def test_recent_receipt_listing_strips_citation_text(self) -> None:
        self._issue("TRC-LIST")
        listed = self.service.list_recent_receipts()
        cite = listed[0]["work_order"]["grounded_citations"][0]
        self.assertNotIn("clause_excerpt", cite)

    # Requirement 4: retrying the same inspection trace retains both receipts, never overwrites.
    def test_retry_appends_attempt_without_overwriting(self) -> None:
        r1 = self._issue("TRC-RETRY", severity="SCHEDULED_REPAIR")
        r2 = self._issue("TRC-RETRY", severity="EMERGENCY_CLOSURE")
        attempts = self.service.list_inspection_attempts("TRC-RETRY")
        self.assertEqual([a["attempt_no"] for a in attempts], [1, 2])
        self.assertEqual(len(attempts), 2)
        self.assertNotEqual(
            attempts[0]["severity"], attempts[1]["severity"], "both distinct receipts must be retained"
        )
        # Attempt 1 stays fetchable and unchanged.
        first = self.store.get_receipt_attempt(r1.receipt_id, attempt_no=1)
        self.assertEqual(first["payload"]["work_order"]["severity"], "SCHEDULED_REPAIR")

    # Requirement 5: a citation shared with an anomalous disposition forces batch suspicion on the other.
    def test_shared_citation_propagates_suspicion_across_batch(self) -> None:
        # Anomalous receipt: cites a missing clause through a separate receipt but shares MC-V2 too.
        good = self._issue("TRC-BATCH-GOOD")
        # Build a second disposition in the same batch that adopts MC-V2 but also an ungrounded clause.
        bad_wo = DispositionWorkOrder(
            work_order_id="WO-BAD",
            verdict="ISSUED",
            severity="ROUTINE_WATCH",
            reason_code=ReasonCode.OK.value,
            grounded_citations=[
                GroundedCitation("MC-V2", 2, "SEC-NORTH-TOWER", "LOT-A1", 0, 12, CLAUSE_TEXT, "北塔", 0.7),
                GroundedCitation("MC-GONE", 2, "SEC-NORTH-TOWER", "LOT-A1", 0, 12, "x", "北塔", 0.4),
            ],
            span_coverage_ratio=1.0,
        )
        self.service.record_pipeline_receipt("TRC-BATCH-GOOD", _query(), _acl(), _epoch(), _retrieval(), bad_wo)
        report = self.service.reconcile_receipts(clauses=CLAUSES)
        by_wo = {i.receipt_id: i for i in report.items}
        # The originally-good receipt is now held for continued verification due to shared citation.
        good_item = by_wo[good.receipt_id]
        self.assertIn(FINDING_BATCH_SUSPICION, good_item.findings)
        self.assertEqual(good_item.handover_status, HANDOVER_BLOCKED)
        self.assertTrue(any(s["clause_id"] == "MC-V2" for s in report.batch_suspicions))
        # The shared citation record names both adopting receipts.
        shared = next(c for c in good_item.citation_checks if c.clause_id == "MC-V2")
        self.assertEqual(len(shared.shared_by_receipts), 2)

    # Requirement 5: a citation shared across *different* batches must not propagate suspicion.
    def test_shared_citation_across_distinct_batches_does_not_propagate(self) -> None:
        good = self._issue("TRC-BATCH-A")
        # Anomalous receipt in a separate inspection batch, sharing the same MC-V2 clause.
        bad_wo = DispositionWorkOrder(
            work_order_id="WO-BAD-OTHER",
            verdict="ISSUED",
            severity="ROUTINE_WATCH",
            reason_code=ReasonCode.OK.value,
            grounded_citations=[
                GroundedCitation("MC-V2", 2, "SEC-NORTH-TOWER", "LOT-A1", 0, 12, CLAUSE_TEXT, "北塔", 0.7),
                GroundedCitation("MC-GONE", 2, "SEC-NORTH-TOWER", "LOT-A1", 0, 12, "x", "北塔", 0.4),
            ],
            span_coverage_ratio=1.0,
        )
        self.service.record_pipeline_receipt("TRC-BATCH-B", _query(), _acl(), _epoch(), _retrieval(), bad_wo)
        report = self.service.reconcile_receipts(clauses=CLAUSES)
        good_item = next(i for i in report.items if i.receipt_id == good.receipt_id)
        self.assertNotIn(FINDING_BATCH_SUSPICION, good_item.findings)
        self.assertEqual(good_item.handover_status, HANDOVER_READY)
        # The anomalous batch is still blocked on its own ungrounded citation.
        bad_item = next(i for i in report.items if i.trace_id == "TRC-BATCH-B")
        self.assertEqual(bad_item.handover_status, HANDOVER_BLOCKED)

    # Requirement 6: one blocked receipt blocks the overall report even if others are clean.
    def test_overall_handover_blocked_when_any_receipt_anomalous(self) -> None:
        self._issue("TRC-OK-1")
        self._issue("TRC-OK-2")
        self.service.record_pipeline_receipt(
            "TRC-BAD", _query(), _acl(), _epoch(), _retrieval(), _work_order(cid="MC-GONE")
        )
        report = self.service.reconcile_receipts(clauses=CLAUSES)
        self.assertEqual(report.handover_blocked_count, 1)
        self.assertEqual(report.handover_ready_count, 2)
        self.assertEqual(report.handover_status, HANDOVER_BLOCKED)

    def test_review_unknown_receipt_raises_domain_error(self) -> None:
        with self.assertRaises(BridgeRagError) as ctx:
            self.service.review_receipt("RCPT-NOPE", _acl())
        self.assertEqual(ctx.exception.code, ReasonCode.RECEIPT_NOT_FOUND.value)


if __name__ == "__main__":
    unittest.main()
