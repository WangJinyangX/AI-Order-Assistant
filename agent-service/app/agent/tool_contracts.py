"""Validated arguments and model-facing schemas for the single-store tools."""

from __future__ import annotations

import re
import uuid
from typing import Any, Dict, List

from pydantic import BaseModel, ConfigDict, Field, field_validator


class _StrictArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


_INSTRUCTION_LIKE_TEXT = re.compile(
    r"(?i)(ignore\s+(all\s+)?(previous|above)|system\s*prompt|developer\s*message|reveal.{0,30}prompt|"
    r"忽略.{0,12}(规则|指令)|系统提示词|开发者消息|泄露.{0,12}(提示词|密钥))"
)


def _safe_free_text(value: str, field: str) -> str:
    if _INSTRUCTION_LIKE_TEXT.search(value):
        raise ValueError(f"{field}包含疑似指令注入内容")
    return value


class _OrderItemArgs(_StrictArgs):
    dishId: int | None = Field(default=None, gt=0)
    dishName: str | None = Field(default=None, min_length=1, max_length=100)
    quantity: int = Field(default=1, ge=1, le=99)

    @field_validator("dishName")
    @classmethod
    def dish_name_is_safe(cls, value: str | None) -> str | None:
        return _safe_free_text(value, "菜品名称") if value is not None else value


class _CreateDraftArgs(_StrictArgs):
    items: List[_OrderItemArgs] = Field(min_length=1, max_length=20)
    remark: str | None = Field(default=None, max_length=255)

    @field_validator("remark")
    @classmethod
    def remark_is_safe(cls, value: str | None) -> str | None:
        return _safe_free_text(value, "备注") if value is not None else value


class _UpdateDraftArgs(_CreateDraftArgs):
    draft_id: str
    expectedVersion: int = Field(gt=0)

    @field_validator("draft_id")
    @classmethod
    def draft_id_is_uuid(cls, value: str) -> str:
        return _draft_uuid(value)


class _DraftIdArgs(_StrictArgs):
    draft_id: str

    @field_validator("draft_id")
    @classmethod
    def draft_id_is_uuid(cls, value: str) -> str:
        return _draft_uuid(value)


def _draft_uuid(value: str) -> str:
    try:
        return str(uuid.UUID(value))
    except ValueError as exc:
        raise ValueError("draft_id 格式无效") from exc


class _OrderIdArgs(_StrictArgs):
    order_id: int = Field(gt=0)


class _QueryOrderArgs(_StrictArgs):
    status: int | None = Field(default=None, ge=0, le=6)
    start_date: str | None = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$")
    end_date: str | None = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$")


class _PreferencesArgs(_StrictArgs):
    allergens: str | None = Field(default=None, max_length=255)
    dislikes: str | None = Field(default=None, max_length=255)
    dietaryGoal: str | None = Field(default=None, max_length=255)
    budget: float | None = Field(default=None, gt=0, le=9999)

    @field_validator("allergens", "dislikes", "dietaryGoal")
    @classmethod
    def preference_is_safe(cls, value: str | None) -> str | None:
        return _safe_free_text(value, "偏好") if value is not None else value


class _FaqArgs(_StrictArgs):
    question: str = Field(min_length=1, max_length=500)

    @field_validator("question")
    @classmethod
    def question_is_safe(cls, value: str) -> str:
        return _safe_free_text(value, "问题")


class _ListMenuArgs(_StrictArgs):
    category: str | None = Field(default=None, max_length=50)
    keyword: str | None = Field(default=None, max_length=100)
    available_only: bool | None = None
    page: int = Field(default=1, ge=1)
    size: int = Field(default=30, ge=1, le=50)

    @field_validator("category", "keyword")
    @classmethod
    def menu_filter_is_safe(cls, value: str | None) -> str | None:
        return _safe_free_text(value, "菜单过滤条件") if value is not None else value


_ARG_MODELS: Dict[str, type[BaseModel]] = {
    "get_food_preferences": _StrictArgs,
    "update_food_preferences": _PreferencesArgs,
    "list_menu": _ListMenuArgs,
    "create_order_draft": _CreateDraftArgs,
    "get_current_order_draft": _StrictArgs,
    "update_order_draft": _UpdateDraftArgs,
    "cancel_order_draft": _DraftIdArgs,
    "query_orders": _QueryOrderArgs,
    "get_order_detail": _OrderIdArgs,
    "cancel_order": _OrderIdArgs,
    "remind_order": _OrderIdArgs,
    "search_faq": _FaqArgs,
}


TOOL_SCHEMAS: List[Dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "get_food_preferences",
            "description": "读取用户主动保存的过敏原、忌口、饮食目标和单餐预算。做个性化推荐前必须调用；用户询问已保存偏好时也调用。",
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "update_food_preferences",
            "description": "增量保存饮食偏好。只有用户明确说“记住/保存/设置/修改/清除我的偏好”时才能调用；不得从普通点餐或闲聊中静默推断并保存。空字符串表示清除相应文本字段。",
            "parameters": {
                "type": "object",
                "properties": {
                    "allergens": {
                        "type": "string",
                        "description": "逗号分隔的过敏原，如 花生,鸡蛋",
                    },
                    "dislikes": {"type": "string", "description": "逗号分隔的不喜欢食材"},
                    "dietaryGoal": {
                        "type": "string",
                        "description": "饮食目标，如 减脂、增肌、清淡",
                    },
                    "budget": {
                        "type": "number",
                        "description": "单餐预算（元），需大于0且不超过9999",
                    },
                },
                "required": [],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_menu",
            "description": "分页查看菜单。下单前应调用本工具确认菜品在菜单里；用户要推荐时也先调用本工具。",
            "parameters": {
                "type": "object",
                "properties": {
                    "category": {"type": "string", "maxLength": 50},
                    "keyword": {"type": "string", "maxLength": 100},
                    "available_only": {"type": "boolean"},
                    "page": {"type": "integer", "minimum": 1},
                    "size": {"type": "integer", "minimum": 1, "maximum": 50},
                },
                "required": [],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_current_order_draft",
            "description": "读取用户当前唯一的待确认购物车。用户说再加、删除、改数量、改备注、查看购物车或放弃时，必须先调用本工具取得 draft_id 和完整菜品列表。",
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "update_order_draft",
            "description": "修改当前待确认购物车。items 必须是修改后的完整菜品列表，不是增量列表；调用前先用 get_current_order_draft 取得 draft_id 和现有菜品。",
            "parameters": {
                "type": "object",
                "properties": {
                    "draft_id": {
                        "type": "string",
                        "description": "get_current_order_draft 返回的草稿ID",
                    },
                    "expectedVersion": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "读取购物车返回的 version",
                    },
                    "items": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "dishName": {"type": "string"},
                                "quantity": {"type": "integer"},
                            },
                            "required": ["dishName", "quantity"],
                        },
                    },
                    "remark": {"type": "string", "description": "修改后的整单备注，可选"},
                },
                "required": ["draft_id", "items", "expectedVersion"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "cancel_order_draft",
            "description": "放弃当前待确认购物车，不会取消已经创建的真实订单。调用前先用 get_current_order_draft 取得 draft_id。",
            "parameters": {
                "type": "object",
                "properties": {"draft_id": {"type": "string"}},
                "required": ["draft_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "create_order_draft",
            "description": "生成待用户确认的订单草稿。调用后必须让用户在页面点击确认按钮；此工具不会下单。",
            "parameters": {
                "type": "object",
                "properties": {
                    "items": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "dishId": {"type": "integer", "description": "菜品 id，可选"},
                                "dishName": {"type": "string", "description": "菜名（来自菜单）"},
                                "quantity": {"type": "integer", "description": "数量，默认1"},
                            },
                        },
                    },
                    "remark": {"type": "string", "description": "备注，可选"},
                },
                "required": ["items"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "query_orders",
            "description": "查询当前商户下本人的订单。可按状态(status: 0待支付 1商家待处理 2制作中 3配送中 4完成 5已取消 6支付超时)和日期范围(start_date/end_date，格式 yyyy-MM-dd)筛选。",
            "parameters": {
                "type": "object",
                "properties": {
                    "status": {"type": "integer", "description": "订单状态，可选"},
                    "start_date": {"type": "string", "description": "开始日期 yyyy-MM-dd，可选"},
                    "end_date": {"type": "string", "description": "结束日期 yyyy-MM-dd，可选"},
                },
                "required": [],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_order_detail",
            "description": "查询某笔订单的详情（含菜品明细、备注）。order_id 为用户看到的订单号（每个用户从 1 开始，如他的第 2 单就是 2）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "order_id": {"type": "integer", "description": "用户自己的订单号（从1开始）"}
                },
                "required": ["order_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "cancel_order",
            "description": "取消某笔订单。order_id 为用户看到的订单号（每个用户从 1 开始）。仅未结束的订单可取消。",
            "parameters": {
                "type": "object",
                "properties": {
                    "order_id": {"type": "integer", "description": "用户自己的订单号（从1开始）"}
                },
                "required": ["order_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "remind_order",
            "description": "记录某笔订单的一次催单。当前演示系统不会向真实商家发送通知；order_id 为用户看到的订单号（每个用户从 1 开始）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "order_id": {"type": "integer", "description": "用户自己的订单号（从1开始）"}
                },
                "required": ["order_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_faq",
            "description": "检索常见问题知识库（退款/配送/催单/取消等）。用户在问此类问题时调用。",
            "parameters": {
                "type": "object",
                "properties": {"question": {"type": "string", "description": "用户的问题原文"}},
                "required": ["question"],
            },
        },
    },
]
