import json
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from app.agent.campus.runner import CampusRequest, _confirmed_cart_reply, run


class ConfirmedCartCompletionTest(unittest.TestCase):
    def setUp(self):
        self.searched = {
            ("SKU", 21): {"merchantName": "茶间", "name": "奶茶 / 标准份"},
            ("SKU", 22): {"merchantName": "另一间店", "name": "奶茶 / 标准份"},
        }
        self.calls = [
            {"tool": "search_campus_menu", "status": "ok"},
            {"tool": "get_campus_cart", "status": "ok"},
            {"tool": "prepare_campus_cart", "status": "ok",
             "item": {"productType": "SKU", "productId": 21, "quantity": 2}},
        ]

    def test_only_confirms_the_exact_completed_cart_write(self):
        reply = _confirmed_cart_reply("把刚才茶间的奶茶加入购物车，两杯。", self.calls, self.searched)
        self.assertIn("茶间的奶茶", reply)
        self.assertIn("数量 2", reply)
        for message in (
            "把另一间店的奶茶加入购物车，两杯。",
            "把茶间的奶茶加入购物车，一杯。",
            "把茶间的奶茶加入购物车，两杯，并报价。",
            "把茶间的奶茶和布丁加入购物车，两杯。",
        ):
            with self.subTest(message=message):
                self.assertIsNone(_confirmed_cart_reply(message, self.calls, self.searched))

    def test_a_failed_or_ambiguous_write_has_no_success_reply(self):
        message = "把茶间的奶茶加入购物车，两杯。"
        self.calls[-1]["status"] = "error"
        self.assertIsNone(_confirmed_cart_reply(message, self.calls, self.searched))
        self.calls[-1]["status"] = "ok"
        self.searched[("SKU", 23)] = {"merchantName": "茶间", "name": "奶茶 / 大杯"}
        self.assertIsNone(_confirmed_cart_reply(message, self.calls, self.searched))


class CartCompletionRecoveryTest(unittest.TestCase):
    def setUp(self):
        self.products = [
            {"type": "SKU", "id": 21, "merchantName": "茶间", "name": "奶茶 / 标准份"},
            {"type": "SKU", "id": 22, "merchantName": "另一间店", "name": "奶茶 / 标准份"},
        ]
        self.message = "把茶间的奶茶加入购物车，两杯。"

    @staticmethod
    def response(*calls, content=""):
        return SimpleNamespace(content=content, tool_calls=[
            SimpleNamespace(id=str(index), function=SimpleNamespace(name=name, arguments=json.dumps(args)))
            for index, (name, args) in enumerate(calls)
        ])

    def evaluate(self, message, extra=(), *, max_iterations=5, cart=None, second_cart=None,
                 write_result=None):
        req = CampusRequest(userId=1, campusId=2, fulfillmentMode="PICKUP", message=message,
                            jwtToken="offline-token", requestId="cart-completion-test",
                            deadlineEpochMs=int((time.time() + 30) * 1000))
        read_calls = [("search_campus_menu", {"keyword": "奶茶"}), ("get_campus_cart", {})]
        read_results = [{"ok": True, "data": self.products}, {"ok": True, "data": cart or []}]
        if second_cart is not None:
            read_calls.append(("get_campus_cart", {}))
            read_results.append({"ok": True, "data": second_cart})
        reads = self.response(*read_calls)
        early_text = self.response(content="请在页面核对购物车。")
        with patch("app.agent.campus.runner._conversation", return_value=[]), patch(
            "app.agent.campus.runner.chat_with_tools", side_effect=[reads, early_text, *extra]
        ) as model, patch("app.agent.campus.runner.execute", side_effect=[
            *read_results, write_result or {"ok": True, "data": {}}
        ]) as execute, patch("app.agent.campus.runner.settings") as settings:
            settings.max_iterations = max_iterations
            settings.evaluation_run_id = None
            result = run(req)
        return result, model, execute

    def test_exact_selection_finishes_after_model_omits_authorized_tool(self):
        write = self.response(("prepare_campus_cart", {"productType": "SKU", "productId": 21,
                                                     "quantity": 2, "expectedVersion": 0}))
        result, model, execute = self.evaluate(self.message, [write])
        self.assertEqual("java_cart", result["completionSource"])
        self.assertEqual(3, model.call_count)
        self.assertEqual(3, execute.call_count)
        self.assertEqual(["prepare_campus_cart"], [tool["function"]["name"] for tool in model.call_args.args[1]])
        self.assertEqual("prepare_campus_cart", result["toolCalls"][-1]["tool"])

    def test_read_only_and_ambiguous_requests_are_not_retried(self):
        for message in ("茶间有什么奶茶？", "把奶茶加入购物车，两杯。", "如果把茶间的奶茶加入购物车，两杯。"):
            with self.subTest(message=message):
                _, model, execute = self.evaluate(message)
                self.assertEqual(2, model.call_count)
                self.assertEqual(2, execute.call_count)
        self.products.append({"type": "SKU", "id": 23, "merchantName": "茶间", "name": "奶茶 / 大杯"})
        _, model, execute = self.evaluate(self.message)
        self.assertEqual(2, model.call_count)
        self.assertEqual(2, execute.call_count)

    def test_retry_never_writes_wrong_target_or_repeats(self):
        wrong = self.response(("prepare_campus_cart", {"productType": "SKU", "productId": 22,
                                                     "quantity": 2, "expectedVersion": 0}))
        for reply in (wrong, self.response(content="已完成。")):
            with self.subTest(reply=reply):
                result, model, execute = self.evaluate(self.message, [reply])
                self.assertEqual("needs_input", result["outcome"])
                self.assertIn("尚未完成加购", result["reply"])
                self.assertEqual(3, model.call_count)
                self.assertEqual(2, execute.call_count)
        result, model, execute = self.evaluate(self.message, max_iterations=2)
        self.assertEqual("needs_input", result["outcome"])
        self.assertEqual(2, model.call_count)
        self.assertEqual(2, execute.call_count)

    def test_recovery_binds_exact_latest_cart_version_and_blank_remark(self):
        row = {"product_type": "SKU", "product_id": 21, "version": 4, "remark": ""}
        base = {"productType": "SKU", "productId": 21, "quantity": 2}
        for arguments in (base, {**base, "expectedVersion": 3}, {**base, "expectedVersion": 5},
                          {**base, "expectedVersion": 4, "remark": "加冰"}):
            with self.subTest(arguments=arguments):
                result, model, execute = self.evaluate(self.message, [self.response(("prepare_campus_cart", arguments))],
                                                        cart=[row])
                self.assertEqual("needs_input", result["outcome"])
                self.assertEqual(3, model.call_count)
                self.assertEqual(2, execute.call_count)
        write = self.response(("prepare_campus_cart", {**base, "expectedVersion": 5}))
        result, model, execute = self.evaluate(self.message, [write], cart=[row], second_cart=[{**row, "version": 5}])
        self.assertEqual("java_cart", result["completionSource"])
        self.assertEqual(4, execute.call_count)

    def test_recovery_never_overwrites_unverified_or_existing_remarks(self):
        row = {"product_type": "SKU", "product_id": 21, "version": 4, "remark": ""}
        for cart in ([{**row, "remark": "少糖"}], [{key: value for key, value in row.items() if key != "remark"}],
                     [{**row, "version": None}], [row, row], [{"version": 4}]):
            with self.subTest(cart=cart):
                result, model, execute = self.evaluate(self.message, cart=cart)
                self.assertEqual("needs_input", result["outcome"])
                self.assertEqual(2, model.call_count)
                self.assertEqual(2, execute.call_count)

    def test_absent_item_can_only_use_new_version_and_no_remark(self):
        base = {"productType": "SKU", "productId": 21, "quantity": 2}
        for arguments in ({**base, "expectedVersion": 5}, {**base, "remark": "加冰"}):
            result, _, execute = self.evaluate(self.message, [self.response(("prepare_campus_cart", arguments))])
            self.assertEqual("needs_input", result["outcome"])
            self.assertEqual(2, execute.call_count)
        result, _, execute = self.evaluate(self.message, [self.response(("prepare_campus_cart", base))])
        self.assertEqual("java_cart", result["completionSource"])
        self.assertEqual(3, execute.call_count)

    def test_recovery_preserves_java_version_conflict_as_degraded_without_retry(self):
        row = {"product_type": "SKU", "product_id": 21, "version": 4, "remark": ""}
        write = self.response(("prepare_campus_cart", {"productType": "SKU", "productId": 21,
                                                     "quantity": 2, "expectedVersion": 4}))
        result, model, execute = self.evaluate(self.message, [write], cart=[row], write_result={
            "ok": False, "errorCategory": "cart_version_conflict", "message": "版本已变化"})
        self.assertEqual("degraded", result["outcome"])
        self.assertEqual("cart_version_conflict", result["toolCalls"][-1]["errorCategory"])
        self.assertEqual(3, model.call_count)
        self.assertEqual(3, execute.call_count)
