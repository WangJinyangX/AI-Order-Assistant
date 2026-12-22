"""Exercise request audit aggregation without a provider, database, or writer thread."""

import unittest
from types import SimpleNamespace

from app.request_audit import complete_audit, record_chat_metrics, request_metrics


class RequestAuditTest(unittest.TestCase):
    def test_nested_scopes_record_once_and_restore_outer_context(self):
        records = []
        model = "fixture-model"
        outer = SimpleNamespace(requestId="outer", history=[])
        inner = SimpleNamespace(requestId="inner", history=[{}])
        with request_metrics(outer, "agent", model=model, record=records.append) as audit:
            record_chat_metrics({"toolCalls": 1}, records.append)
            with request_metrics(inner, "campus", model=model, record=records.append) as nested:
                complete_audit(nested, {"outcome": "completed", "toolCalls": [{"status": "ok"}]})
            record_chat_metrics({"toolOk": 1}, records.append)
            complete_audit(audit, {"outcome": "completed"})
        record_chat_metrics({"traceId": "outside"}, records.append)
        self.assertEqual(["inner", "outer", "outside"], [row["traceId"] for row in records])
        self.assertEqual(2, records[0]["rounds"])
        self.assertEqual(1, records[0]["toolOk"])
        self.assertEqual(1, records[1]["toolCalls"])
        self.assertEqual(1, records[1]["toolOk"])
        self.assertTrue(records[1]["success"])

    def test_failed_scope_restores_context_and_records_failure(self):
        records = []
        request = SimpleNamespace(requestId="failed", history=[])
        with self.assertRaisesRegex(RuntimeError, "fixture"):
            with request_metrics(request, "agent", model="fixture-model", record=records.append):
                raise RuntimeError("fixture")
        record_chat_metrics({"traceId": "outside"}, records.append)
        self.assertEqual(2, len(records))
        self.assertEqual("failed", records[0]["outcome"])
        self.assertFalse(records[0]["success"])
        self.assertEqual("request_execution_error", records[0]["errorCategory"])
        self.assertEqual("outside", records[1]["traceId"])
