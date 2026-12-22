"""Business tool implementations and their scoped Java client/context."""

from __future__ import annotations

import time
from threading import Lock
from typing import Any, Dict, List

from ..budget import current, remaining
from ..config import settings
from ..gateway.java_client import JavaApiError
from ..rag.faq_store import search_faq
from ..rag.runtime_policy import runtime_faq_item
from ..schemas import FoodPreferenceData, MenuPageData, OrderData, OrderPageData


ORDER_STATUS = {
    0: "待支付",
    1: "商家待处理",
    2: "制作中",
    3: "配送中",
    4: "完成",
    5: "已取消",
    6: "支付超时",
}


class ToolContext:
    def __init__(
        self,
        jwt_token: str = "",
        request_id: str = "",
        merchant_id: int | None = None,
        deadline: float | None = None,
        capabilities: dict[str, Any] | None = None,
    ):
        self.jwt_token = jwt_token  # 用户 JWT，回调 Java 时携带
        self.request_id = request_id
        self.capabilities = capabilities
        budget = current.get()
        self.merchant_id = (
            merchant_id if merchant_id is not None else (budget.merchant if budget else None)
        )
        self.deadline = deadline if deadline is not None else (budget.deadline if budget else None)
        self.pending_confirmation: Dict[str, Any] | None = None
        self.citations: List[Dict[str, str]] = []  # search_faq 命中时填充
        self.stage_timings: List[Dict[str, Any]] = []
        self._stage_timing_lock = Lock()

    def record_stage_timing(self, stage: str, elapsed_ms: float) -> None:
        """Keep only code-defined stage names and durations; never retain payloads."""
        with self._stage_timing_lock:
            self.stage_timings.append({"stage": stage, "latencyMs": round(max(elapsed_ms, 0), 4)})


def _money(v) -> str:
    try:
        return f"¥{float(v):.2f}"
    except (TypeError, ValueError):
        return f"¥{v}"


def _client(ctx: ToolContext) -> "JavaClient":
    from ..gateway.java_client import JavaClient

    return JavaClient(
        timeout=settings.java_timeout,
        request_id=ctx.request_id,
        merchant_id=ctx.merchant_id,
        deadline=ctx.deadline,
    )


def _fmt_order(o: Dict[str, Any]) -> str:
    status = ORDER_STATUS.get(o.get("status"), str(o.get("status")))
    items = "、".join(f"{i.get('dishName')}x{i.get('quantity')}" for i in (o.get("items") or []))
    seq = o.get("userSeq") or o.get("id")
    parts = [
        f"订单 #{seq} | {status} | 合计 {_money(o.get('totalAmount'))}",
        f"菜品：{items}",
        f"下单时间 {o.get('createTime')}",
    ]
    if o.get("paymentStatus"):
        payment_status = {
            "UNPAID": "待支付", "SIMULATED_PAID": "已模拟支付", "PAID": "已支付",
            "PARTIALLY_REFUNDED": "部分退款", "REFUNDING": "退款处理中",
            "REFUNDED": "已退款", "SIMULATED_REFUNDED": "已模拟退款",
            "UNKNOWN": "渠道结果待核实", "CLOSED": "支付已关闭", "NO_CHARGE": "免支付",
        }.get(o["paymentStatus"], "支付状态待核实")
        parts.append("支付状态：" + payment_status)
    if o.get("deliverAt"):
        parts.append(f"预计送达 {o.get('deliverAt')}")
    if o.get("deliverTime"):
        parts.append(f"实际送达 {o.get('deliverTime')}")
    return " | ".join(parts)


# ---------- 工具实现 ----------


def _list_menu(ctx: ToolContext, args: Dict[str, Any]) -> str:
    params = {"page": args["page"], "size": args["size"]}
    for source, target in (
        ("category", "category"),
        ("keyword", "keyword"),
        ("available_only", "availableOnly"),
    ):
        if args.get(source) is not None:
            params[target] = args[source]
    data = _client(ctx).get(
        "/dish/list", token=ctx.jwt_token, params=params, response_type=MenuPageData
    )
    items = data["items"]
    if not items:
        return "当前菜单为空。"
    lines = [f"【菜单 第{data['page']}页】"]
    for d in items:
        sold_out = d["status"] == 0 or d["stock"] <= 0
        base = f"· {d['name']} {_money(d['price'])}（{d['category']}）"
        allergen_note = f"；过敏原：{d.get('allergens')}" if d.get("allergens") else ""
        if sold_out:
            lines.append(base + allergen_note + " - ⚠️ 已售罄/下架，不可下单")
        else:
            lines.append(
                base
                + (f" - {d.get('description')}" if d.get("description") else "")
                + allergen_note
            )
    return "\n".join(lines)


def _get_food_preferences(ctx: ToolContext, args: Dict[str, Any]) -> str:
    data = _client(ctx).get(
        "/user/preferences", token=ctx.jwt_token, response_type=FoodPreferenceData
    )
    return "用户已保存的饮食偏好：" + _format_preferences(data)


def _update_food_preferences(ctx: ToolContext, args: Dict[str, Any]) -> str:
    # 增量合并，避免用户只更新一个字段时意外清空其他已保存偏好。
    current = _client(ctx).get(
        "/user/preferences", token=ctx.jwt_token, response_type=FoodPreferenceData
    )
    field_names = ("allergens", "dislikes", "dietaryGoal", "budget")
    body = {name: args[name] if name in args else current.get(name) for name in field_names}
    data = _client(ctx).put(
        "/user/preferences", token=ctx.jwt_token, json=body, response_type=FoodPreferenceData
    )
    return "饮食偏好已保存：" + _format_preferences(data)


def _format_preferences(data: Dict[str, Any]) -> str:
    return (
        f"过敏原={data.get('allergens') or '未设置'}；"
        f"不喜欢的食材={data.get('dislikes') or '未设置'}；"
        f"饮食目标={data.get('dietaryGoal') or '未设置'}；"
        f"单餐预算={_money(data.get('budget')) if data.get('budget') is not None else '未设置'}。"
    )


def _create_order_draft(ctx: ToolContext, args: Dict[str, Any]) -> str:
    items = args["items"]
    body = {"items": items, "remark": args.get("remark")}
    data = _client(ctx).post("/order/drafts", token=ctx.jwt_token, json=body)
    total = _money(data.get("totalAmount"))
    names = "、".join(f"{i.get('dishName')}x{i.get('quantity')}" for i in (data.get("items") or []))
    ctx.pending_confirmation = _draft_meta(data)
    return f"已生成确认单：{names}，合计 {total}。请提示用户点击页面上的“确认下单”按钮；不得声称已下单。"


def _get_current_order_draft(ctx: ToolContext, args: Dict[str, Any]) -> str:
    drafts = _client(ctx).get(
        "/order/drafts/pending", token=ctx.jwt_token, response_type=list[dict[str, Any]]
    )
    if not drafts:
        return "当前没有待确认购物车。"
    data = drafts[0]
    ctx.pending_confirmation = _draft_meta(data)
    names = "、".join(f"{i.get('dishName')}x{i.get('quantity')}" for i in (data.get("items") or []))
    return (
        f"当前购物车 draft_id={data.get('id')} expectedVersion={data.get('version')}：{names}，合计 {_money(data.get('totalAmount'))}。"
        "如需修改，必须把修改后的完整菜品列表传给 update_order_draft。"
    )


def _update_order_draft(ctx: ToolContext, args: Dict[str, Any]) -> str:
    draft_id = args["draft_id"]
    items = args["items"]
    data = _client(ctx).put(
        f"/order/drafts/{draft_id}",
        token=ctx.jwt_token,
        json={
            "items": items,
            "remark": args.get("remark"),
            "expectedVersion": args["expectedVersion"],
        },
    )
    ctx.pending_confirmation = _draft_meta(data)
    names = "、".join(f"{i.get('dishName')}x{i.get('quantity')}" for i in (data.get("items") or []))
    return (
        f"购物车已更新：{names}，合计 {_money(data.get('totalAmount'))}。"
        "请提示用户检查最新内容并点击页面上的“确认下单”按钮。"
    )


def _cancel_order_draft(ctx: ToolContext, args: Dict[str, Any]) -> str:
    draft_id = args["draft_id"]
    _client(ctx).delete(f"/order/drafts/{draft_id}", token=ctx.jwt_token)
    ctx.pending_confirmation = {"draftId": draft_id, "status": "cancelled"}
    return "当前待确认购物车已放弃，不会创建订单。"


def _draft_meta(data: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "draftId": data.get("id"),
        "items": data.get("items") or [],
        "totalAmount": data.get("totalAmount"),
        "remark": data.get("remark"),
        "expiresAt": data.get("expiresAt"),
        "status": "pending",
        "version": data.get("version"),
        "merchantId": data.get("merchantId"),
    }


def _query_orders(ctx: ToolContext, args: Dict[str, Any]) -> str:
    params = {}
    if args.get("status") is not None:
        params["status"] = args["status"]
    if args.get("start_date"):
        params["startDate"] = args["start_date"]
    if args.get("end_date"):
        params["endDate"] = args["end_date"]
    data = _client(ctx).get(
        "/order/list", token=ctx.jwt_token, params=params, response_type=OrderPageData
    )
    orders = data["items"]
    if not orders:
        return "该条件下没有订单。"
    lines = [_fmt_order(o) for o in orders]
    total = data["total"]
    suffix = ""
    if total > len(orders):
        suffix = f"\n共 {total} 笔，当前仅展示最近 {len(orders)} 笔；如需更早订单，请提供日期范围。"
    return "订单列表：\n" + "\n".join(lines) + suffix


def _get_order_detail(ctx: ToolContext, args: Dict[str, Any]) -> str:
    order_id = args["order_id"]
    data = _client(ctx).get(f"/order/{order_id}", token=ctx.jwt_token, response_type=OrderData)
    lines = [_fmt_order(data)]
    lines.append("明细：")
    for i in data.get("items") or []:
        lines.append(f"  · {i.get('dishName')} x{i.get('quantity')} {_money(i.get('amount'))}")
    if data.get("remark"):
        lines.append(f"备注：{data.get('remark')}")
    return "\n".join(lines)


def _cancel_order(ctx: ToolContext, args: Dict[str, Any]) -> str:
    order_id = args["order_id"]
    data = _client(ctx).get(f"/order/{order_id}", token=ctx.jwt_token, response_type=OrderData)
    if data.get("status") not in (0, 1):
        raise JavaApiError("制作开始后不能取消")
    ctx.pending_confirmation = {
        "action": "cancel_order",
        "orderSeq": order_id,
        "merchantId": ctx.merchant_id,
        "totalAmount": data.get("totalAmount"),
    }
    return f"已准备取消订单 #{order_id}，请用户在页面点击确认取消；订单尚未取消。"


def _remind_order(ctx: ToolContext, args: Dict[str, Any]) -> str:
    order_id = args["order_id"]
    data = _client(ctx).post(f"/order/{order_id}/remind", token=ctx.jwt_token)
    count = data.get("remindCount")
    return (
        f"已记录订单 #{order_id} 的催单（第 {count} 次）。"
        "商户可查看站内通知；是否阅读或收到短信以实际通知记录为准。"
    )


def _search_faq(ctx: ToolContext, args: Dict[str, Any]) -> str:
    question = args["question"]
    started = time.perf_counter()
    try:
        remaining(ctx.deadline)
        hits = [
            (runtime_faq_item(item, ctx.capabilities), score)
            for item, score in search_faq(question, settings.faq_threshold)
        ]
    finally:
        ctx.record_stage_timing("faq_retrieval", (time.perf_counter() - started) * 1000)
    if not hits:
        return "知识库中没有找到匹配的常见问题。"
    for item, _score in hits[:2]:
        ctx.citations.append({"title": item["title"], "content": item["answer"]})
    parts = [f"【{item['title']}】\n{item['answer']}" for item, _score in hits[:2]]
    return "以下为知识库相关内容（可据此回答用户）：\n" + "\n\n".join(parts)
