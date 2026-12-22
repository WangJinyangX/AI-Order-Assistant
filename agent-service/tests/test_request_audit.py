"""Exercise request audit aggregation without a provider, database, or writer thread."""

import unittest
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from types import SimpleNamespace

from fastapi import HTTPException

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


    def test_http_failure_preserves_existing_classification_and_maps_other_status(self):
        for status, prior, expected in (
            (429, None, "agent_capacity"),
            (504, None, "agent_deadline"),
            (503, "provider_unavailable", "provider_unavailable"),
            (418, None, "request_failed"),
        ):
            with self.subTest(status=status):
                records = []
                request = SimpleNamespace(requestId="failure", history=[])
                with self.assertRaises(HTTPException) as caught:
                    with request_metrics(request, "campus", model="fixture-model", record=records.append):
                        record_chat_metrics({"errorCategory": prior}, records.append)
                        raise HTTPException(status_code=status)
                self.assertEqual(status, caught.exception.status_code)
                self.assertEqual(1, len(records))
                self.assertEqual(expected, records[0]["errorCategory"])
                self.assertFalse(records[0]["success"])

    def test_overlapping_worker_requests_keep_metrics_separate(self):
        barrier = Barrier(2, timeout=5)
        records = []

        def invoke(trace, count):
            request = SimpleNamespace(requestId=trace, history=[])
            with request_metrics(request, "agent", model="fixture-model", record=records.append) as audit:
                record_chat_metrics({"toolCalls": count}, records.append)
                barrier.wait()
                record_chat_metrics({"toolOk": count}, records.append)
                complete_audit(audit, {"outcome": "completed"})

        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(invoke, "first", 1)
            second = pool.submit(invoke, "second", 3)
            first.result()
            second.result()

        self.assertEqual(2, len(records))
        counts = {row["traceId"]: (row["toolCalls"], row["toolOk"]) for row in records}
        self.assertEqual({"first": (1, 1), "second": (3, 3)}, counts)
