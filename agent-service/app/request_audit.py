"""Request-scoped audit aggregation for the two chat entry points."""

from __future__ import annotations

import time
from collections.abc import Callable
from contextlib import contextmanager
from contextvars import ContextVar

from fastapi import HTTPException

from .schemas import ChatResponse


_request_audit: ContextVar[dict | None] = ContextVar("request_audit", default=None)


def record_chat_metrics(entry: dict, record: Callable[[dict], None]) -> None:
    audit = _request_audit.get()
    if audit is None:
        record(entry)
    else:
        audit.update(entry)


def complete_audit(audit: dict, response) -> None:
    data = response.model_dump() if isinstance(response, ChatResponse) else response
    calls = data.get("toolCalls") or []
    outcome = data.get("outcome") or "completed"
    audit.update(
        {
            "outcome": outcome,
            "success": outcome == "completed",
            "errorCategory": data.get("errorCategory") or audit.get("errorCategory"),
            **(data.get("modelUsage") or {}),
        }
    )
    # The single-shop graph has richer internal tool metadata already recorded.
    if audit["routing"] == "campus":
        audit.update(
            {
                "toolEvents": calls,
                "toolCalls": len(calls),
                "toolOk": sum(c.get("status") == "ok" for c in calls),
                "toolFailureCount": sum(c.get("status") != "ok" for c in calls),
            }
        )


@contextmanager
def request_metrics(req, routing: str, *, model: str, record: Callable[[dict], None]):
    started = time.perf_counter()
    audit = {
        "traceId": req.requestId,
        "model": model,
        "rounds": len(getattr(req, "history", [])) + 1,
        "graphIterations": 0,
        "toolCalls": 0,
        "toolOk": 0,
        "toolEvents": [],
        "routing": routing,
        "success": False,
        "outcome": "failed",
        "toolFailureCount": 0,
        "errorCategory": None,
    }
    token = _request_audit.set(audit)
    try:
        yield audit
    except HTTPException as exc:
        categories = {
            400: "invalid_request",
            401: "internal_auth_failed",
            403: "internal_auth_failed",
            429: "agent_capacity",
            503: "agent_unavailable",
            504: "agent_deadline",
        }
        audit.update(
            {
                "success": False,
                "outcome": "failed",
                "errorCategory": audit.get("errorCategory")
                or categories.get(exc.status_code, "request_failed"),
            }
        )
        raise
    except Exception:
        audit.update(
            {
                "success": False,
                "outcome": "failed",
                "errorCategory": audit.get("errorCategory") or "request_execution_error",
            }
        )
        raise
    finally:
        _request_audit.reset(token)
        audit["latencyMs"] = round((time.perf_counter() - started) * 1000, 1)
        record(audit)
