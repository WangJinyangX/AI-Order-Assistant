"""Single-store tool registry and budget-aware dispatch."""

from __future__ import annotations

import json
import time
from typing import Any, Callable, Dict

from pydantic import ValidationError

from ..budget import remaining, BudgetExceeded
from ..gateway.java_client import JavaApiError
from .tool_contracts import _ARG_MODELS, TOOL_SCHEMAS
from .tool_handlers import (
    ToolContext,
    _cancel_order,
    _cancel_order_draft,
    _create_order_draft,
    _get_current_order_draft,
    _get_food_preferences,
    _get_order_detail,
    _list_menu,
    _query_orders,
    _remind_order,
    _search_faq,
    _update_food_preferences,
    _update_order_draft,
)


_TOOL_HANDLERS: Dict[str, Callable[[ToolContext, Dict[str, Any]], str]] = {
    "get_food_preferences": _get_food_preferences,
    "update_food_preferences": _update_food_preferences,
    "list_menu": _list_menu,
    "create_order_draft": _create_order_draft,
    "get_current_order_draft": _get_current_order_draft,
    "update_order_draft": _update_order_draft,
    "cancel_order_draft": _cancel_order_draft,
    "query_orders": _query_orders,
    "get_order_detail": _get_order_detail,
    "cancel_order": _cancel_order,
    "remind_order": _remind_order,
    "search_faq": _search_faq,
}


def execute_tool(ctx: ToolContext, name: str, args_json: str) -> Dict[str, Any]:
    """执行工具并返回结构化结果；参数错误绝不触发下游业务 API。"""
    handler = _TOOL_HANDLERS.get(name)
    if handler is None:
        return {"ok": False, "error": {"code": "UNKNOWN_TOOL", "message": f"未知工具 {name}"}}
    started = time.perf_counter()
    try:
        remaining(ctx.deadline)
        raw_args = json.loads(args_json) if args_json else {}
        if not isinstance(raw_args, dict):
            return {
                "ok": False,
                "error": {"code": "INVALID_ARGUMENT", "message": "工具参数必须是对象"},
            }
        args = _ARG_MODELS[name].model_validate(raw_args).model_dump(exclude_none=True)
        return {"ok": True, "data": handler(ctx, args)}
    except BudgetExceeded:
        return {
            "ok": False,
            "error": {
                "code": "DEADLINE_EXCEEDED",
                "category": "agent_deadline",
                "message": "本轮时间已用完，未继续执行工具",
            },
        }
    except json.JSONDecodeError:
        return {"ok": False, "error": {"code": "INVALID_JSON", "message": "工具参数不是有效 JSON"}}
    except ValidationError as e:
        return {"ok": False, "error": {"code": "VALIDATION_ERROR", "message": e.errors()[0]["msg"]}}
    except JavaApiError as e:
        return {
            "ok": False,
            "error": {"code": "BACKEND_ERROR", "category": e.category, "message": e.msg},
        }
    finally:
        ctx.record_stage_timing(f"tool:{name}", (time.perf_counter() - started) * 1000)
