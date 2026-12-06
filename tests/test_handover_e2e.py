"""End-to-end shift-handover flow through the live pipeline and HTTP dispatch layer."""

from __future__ import annotations

import copy
import tempfile
import unittest
from pathlib import Path

from bridge_inspect_rag.pipeline import BridgeInspectionPipeline
from bridge_inspect_rag.server import create_app

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SAMPLE_DATA = PROJECT_ROOT / "sample_data"
POLICY_CFG = PROJECT_ROOT / "configs" / "bridge_rag_policy.json"

ENG = {
    "engineer_id": "ENG-HANDOVER-01",
    "role": "senior_inspector",
    "assigned_sections": ["SEC-NORTH-TOWER"],
    "assigned_lots": ["LOT-A1"],
}
AS_OF = "2026-07-01T08:00:00+08:00"


class TestHandoverEndToEnd(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp_dir.name) / "handover_e2e.sqlite3"
        self.app = create_app(db_path=self.db_path, config_path=POLICY_CFG, data_dir=SAMPLE_DATA)
        self.pipeline = self.app.pipeline

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def test_retry_retains_both_receipts_and_reconcile_rules_ready(self) -> None:
        # First inspection.
        s1, b1 = self.app.dispatch(
            "POST",
            "/api/v1/bridge/ask",
            {"turns": ["北塔斜拉索索力偏差11.0%"], "engineer": ENG, "as_of_iso": AS_OF, "trace_id": "TRC-E2E-1"},
        )
        self.assertEqual(s1, 200)
        self.assertEqual(b1["verdict"], "ISSUED")
        first_id = b1["receipt_id"]

        # Retry of the same inspection must append, not overwrite.
        s2, b2 = self.app.dispatch(
            "POST",
            "/api/v1/bridge/ask",
            {"turns": ["北塔斜拉索索力偏差11.0%"], "engineer": ENG, "as_of_iso": AS_OF, "trace_id": "TRC-E2E-1"},
        )
        self.assertEqual(s2, 200)

        status, attempts_body = self.app.dispatch(
            "GET", "/api/v1/bridge/receipts/attempts?trace_id=TRC-E2E-1"
        )
        self.assertEqual(status, 200)
        attempts = attempts_body["attempts"]
        self.assertEqual([a["attempt_no"] for a in attempts], [1, 2])
        self.assertEqual(len({a["receipt_id"] for a in attempts}), 1)

        # Clean set reconciles to HANDOVER_READY with grounded citation conclusions.
        status, rec = self.app.dispatch("GET", "/api/v1/bridge/reconcile")
        self.assertEqual(status, 200)
        self.assertEqual(rec["handover_status"], "HANDOVER_READY")
        target = next(i for i in rec["items"] if i["receipt_id"] == first_id and i["attempt_no"] == 1)
        self.assertEqual(target["handover_status"], "HANDOVER_READY")
        self.assertTrue(target["digest_valid"])
        self.assertTrue(all(c["status"] == "GROUNDED" for c in target["citation_checks"]))
        # Citation conclusions expose offsets/ids but never source text.
        self.assertTrue(all("clause_excerpt" not in c for c in target["citation_checks"]))

    def test_acl_revocation_redacts_old_receipt_citation_text_on_review(self) -> None:
        _, ask = self.app.dispatch(
            "POST",
            "/api/v1/bridge/ask",
            {"turns": ["北塔斜拉索索力偏差11.0%"], "engineer": ENG, "as_of_iso": AS_OF, "trace_id": "TRC-E2E-ACL"},
        )
        receipt_id = ask["receipt_id"]

        # Before revocation the reviewer can read the excerpt.
        review_path = (
            f"/api/v1/bridge/receipts/review?receipt_id={receipt_id}&engineer_id=ENG-HANDOVER-01"
            "&role=senior_inspector&section=SEC-NORTH-TOWER&lot=LOT-A1"
        )
        status, before = self.app.dispatch("GET", review_path)
        self.assertEqual(status, 200)
        self.assertEqual(before["redacted_citation_count"], 0)
        self.assertNotEqual(
            before["work_order"]["grounded_citations"][0]["clause_excerpt"],
            "[REDACTED:SECTION_PERMISSION_REVOKED]",
        )

        # Revoke the lot permission with a high-priority DENY rule.
        _, state = self.app.dispatch("GET", "/api/v1/bridge/state")
        acl_ver = state["state"]["acl_version"]
        s_mut, _ = self.app.dispatch(
            "POST",
            "/api/v1/bridge/acl/update",
            {
                "expected_version": acl_ver,
                "rules": [
                    {
                        "rule_id": "ACL-HANDOVER-REVOKE-A1",
                        "role": "senior_inspector",
                        "section_code": "SEC-NORTH-TOWER",
                        "contract_lot": "LOT-A1",
                        "effect": "DENY",
                        "priority_tier": 95,
                        "reason": "Lot A1 scope withdrawn before shift handover",
                    }
                ],
            },
        )
        self.assertEqual(s_mut, 200)

        # Re-opening the OLD receipt must not leak the citation source text.
        status, after = self.app.dispatch("GET", review_path)
        self.assertEqual(status, 200)
        self.assertGreaterEqual(after["redacted_citation_count"], 1)
        for cite in after["work_order"]["grounded_citations"]:
            if cite["contract_lot"] == "LOT-A1":
                self.assertEqual(cite["clause_excerpt"], "[REDACTED:SECTION_PERMISSION_REVOKED]")
                # Grounding metadata remains auditable.
                self.assertIn("clause_span_start", cite)

    def test_tampered_disposition_is_caught_and_blocks_handover(self) -> None:
        _, ask = self.app.dispatch(
            "POST",
            "/api/v1/bridge/ask",
            {"turns": ["北塔斜拉索索力偏差11.0%"], "engineer": ENG, "as_of_iso": AS_OF, "trace_id": "TRC-E2E-TAMPER"},
        )
        receipt_id = ask["receipt_id"]
        row = self.pipeline.store.get_receipt_attempt(receipt_id)
        payload = copy.deepcopy(row["payload"])
        payload["work_order"]["severity"] = "EMERGENCY_CLOSURE"  # alter disposition level out-of-band
        self.pipeline.store.overwrite_receipt_payload_for_tamper_test(receipt_id, row["attempt_no"], payload)

        status, rec = self.app.dispatch("GET", "/api/v1/bridge/reconcile")
        self.assertEqual(status, 200)
        self.assertEqual(rec["handover_status"], "HANDOVER_BLOCKED")
        item = next(i for i in rec["items"] if i["receipt_id"] == receipt_id)
        self.assertFalse(item["digest_valid"])
        self.assertIn("DISPOSITION_TAMPERED", item["findings"])
        self.assertEqual(item["handover_status"], "HANDOVER_BLOCKED")


if __name__ == "__main__":
    unittest.main()
