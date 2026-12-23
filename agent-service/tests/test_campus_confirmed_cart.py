import json
import time
import unittest
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import patch

from app.agent.campus.runner import CampusRequest, _confirmed_cart_reply, run
from app.budget import BudgetExceeded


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
                 write_result=None, search_only=False, cart_read_result=None, remaining_calls=None,
                 evaluation_events=None):
        req = CampusRequest(userId=1, campusId=2, fulfillmentMode="PICKUP", message=message,
                            jwtToken="offline-token", requestId="cart-completion-test",
                            deadlineEpochMs=int((time.time() + 30) * 1000))
        read_calls = [("search_campus_menu", {"keyword": "奶茶"})]
        read_results = [{"ok": True, "data": self.products},
                        cart_read_result if cart_read_result is not None else {"ok": True, "data": cart or []}]
        if not search_only:
            read_calls.append(("get_campus_cart", {}))
        if second_cart is not None:
            read_calls.append(("get_campus_cart", {}))
            read_results.append({"ok": True, "data": second_cart})
        reads = self.response(*read_calls)
        early_text = self.response(content="请在页面核对购物车。")
        budget_check = (patch("app.agent.campus.runner.remaining", side_effect=remaining_calls)
                        if remaining_calls is not None else nullcontext())
        trace = (patch("app.agent.campus.runner.record_evaluation_event", side_effect=evaluation_events.append)
                 if evaluation_events is not None else nullcontext())
        with budget_check, trace, patch("app.agent.campus.runner._conversation", return_value=[]), patch(
            "app.agent.campus.runner.chat_with_tools", side_effect=[reads, early_text, *extra]
        ) as model, patch("app.agent.campus.runner.execute", side_effect=[
            *read_results, write_result or {"ok": True, "data": {}}
        ]) as execute, patch("app.agent.campus.runner.settings") as settings:
            settings.max_iterations = max_iterations
            settings.evaluation_run_id = "synthetic-cart-test" if evaluation_events is not None else None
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

    def test_search_only_early_reply_reads_cart_and_finishes_exact_write(self):
        write = self.response(("prepare_campus_cart", {"productType": "SKU", "productId": 21,
                                                     "quantity": 2, "expectedVersion": 4}))
        row = {"product_type": "SKU", "product_id": 21, "version": 4, "remark": ""}
        events = []
        result, model, execute = self.evaluate(self.message, [write], search_only=True, cart=[row],
                                               evaluation_events=events)
        self.assertEqual("java_cart", result["completionSource"])
        self.assertEqual([("tool", "search_campus_menu", True), ("tool", "get_campus_cart", True),
                          ("tool", "prepare_campus_cart", True)],
                         [(event["stage"], event["tool"], event["ok"]) for event in events])
        self.assertEqual(3, model.call_count)
        self.assertEqual(["search_campus_menu", "get_campus_cart", "prepare_campus_cart"],
                         [call.args[1] for call in execute.call_args_list])
        self.assertEqual(["prepare_campus_cart"],
                         [tool["function"]["name"] for tool in model.call_args.args[1]])
        self.assertEqual(["search_campus_menu", "get_campus_cart", "prepare_campus_cart"],
                         [call["tool"] for call in result["toolCalls"]])

    def test_search_only_read_failure_or_unverified_snapshot_never_writes(self):
        row = {"product_type": "SKU", "product_id": 21, "version": 4, "remark": ""}
        for snapshot in ([{**row, "remark": "少糖"}], [{**row, "version": None}], [row, row]):
            with self.subTest(snapshot=snapshot):
                result, model, execute = self.evaluate(self.message, search_only=True, cart=snapshot)
                self.assertEqual("needs_input", result["outcome"])
                self.assertEqual(2, model.call_count)
                self.assertEqual(["search_campus_menu", "get_campus_cart"],
                                 [call.args[1] for call in execute.call_args_list])
        result, model, execute = self.evaluate(self.message, search_only=True, cart_read_result={
            "ok": False, "errorCategory": "tool_rejected", "message": "读取失败"})
        self.assertEqual("degraded", result["outcome"])
        self.assertEqual({"tool": "get_campus_cart", "status": "error", "errorCategory": "tool_rejected"},
                         result["toolCalls"][-1])
        self.assertEqual(2, model.call_count)
        self.assertEqual(2, execute.call_count)

    def test_search_only_no_read_for_ambiguous_or_read_only_requests(self):
        for message in ("茶间有什么奶茶？", "把奶茶加入购物车，两杯。", "如果把茶间的奶茶加入购物车，两杯。"):
            with self.subTest(message=message):
                _, model, execute = self.evaluate(message, search_only=True)
                self.assertEqual(2, model.call_count)
                self.assertEqual(1, execute.call_count)
        self.products.append({"type": "SKU", "id": 23, "merchantName": "茶间", "name": "奶茶 / 大杯"})
        _, model, execute = self.evaluate(self.message, search_only=True)
        self.assertEqual(2, model.call_count)
        self.assertEqual(1, execute.call_count)

    def test_search_only_deadline_and_iteration_exhaustion_prevent_write(self):
        result, model, execute = self.evaluate(self.message, search_only=True, max_iterations=2)
        self.assertEqual("needs_input", result["outcome"])
        self.assertEqual(2, model.call_count)
        self.assertEqual(1, execute.call_count)
        for category in ("agent_deadline", "agent_token_budget"):
            for remaining_calls, expected_reads in (([30, 30, 30, BudgetExceeded(category)], 1),
                                                    ([30, 30, 30, 30, BudgetExceeded(category)], 2)):
                with self.subTest(category=category, expected_reads=expected_reads):
                    result, model, execute = self.evaluate(self.message, search_only=True,
                                                            remaining_calls=remaining_calls)
                    self.assertNotEqual("completed", result["outcome"])
                    self.assertEqual(2, model.call_count)
                    self.assertEqual(expected_reads, execute.call_count)

    def test_search_only_recovery_refuses_wrong_version_or_extra_write(self):
        row = {"product_type": "SKU", "product_id": 21, "version": 4, "remark": ""}
        args = {"productType": "SKU", "productId": 21, "quantity": 2, "expectedVersion": 4}
        for reply in (self.response(("prepare_campus_cart", {**args, "expectedVersion": 3})),
                      self.response(("prepare_campus_cart", {**args, "remark": "少糖"})),
                      self.response(("prepare_campus_cart", args), ("prepare_campus_cart", args))):
            with self.subTest(reply=reply):
                result, model, execute = self.evaluate(self.message, [reply], search_only=True, cart=[row])
                self.assertEqual("needs_input", result["outcome"])
                self.assertEqual(3, model.call_count)
                self.assertEqual(["search_campus_menu", "get_campus_cart"],
                                 [call.args[1] for call in execute.call_args_list])

    def test_search_only_concurrent_cart_version_conflict_is_not_retried(self):
        row = {"product_type": "SKU", "product_id": 21, "version": 4, "remark": ""}
        write = self.response(("prepare_campus_cart", {"productType": "SKU", "productId": 21,
                                                     "quantity": 2, "expectedVersion": 4}))
        result, model, execute = self.evaluate(self.message, [write], search_only=True, cart=[row],
            write_result={"ok": False, "errorCategory": "cart_version_conflict", "message": "版本已变化"})
        self.assertEqual("degraded", result["outcome"])
        self.assertEqual("cart_version_conflict", result["toolCalls"][-1]["errorCategory"])
        self.assertEqual(3, model.call_count)
        self.assertEqual(["search_campus_menu", "get_campus_cart", "prepare_campus_cart"],
                         [call.args[1] for call in execute.call_args_list])

    def test_search_only_new_item_and_model_decline_preserve_bounded_completion(self):
        write = self.response(("prepare_campus_cart", {"productType": "SKU", "productId": 21,
                                                     "quantity": 2, "expectedVersion": 0}))
        result, model, execute = self.evaluate(self.message, [write], search_only=True)
        self.assertEqual("java_cart", result["completionSource"])
        self.assertEqual(3, model.call_count)
        self.assertEqual(3, execute.call_count)
        result, model, execute = self.evaluate(self.message, [self.response(content="请确认")], search_only=True)
        self.assertEqual("needs_input", result["outcome"])
        self.assertEqual(3, model.call_count)
        self.assertEqual(2, execute.call_count)
