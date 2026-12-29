"""A transport disconnect after a synthetic committed cart mutation is not a rejection."""

import json
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import httpx

from app.agent.campus.runner import CampusRequest, run


def call(name, args):
    return SimpleNamespace(id=name, function=SimpleNamespace(name=name, arguments=json.dumps(args)))


class CartWriteOutcomeTest(unittest.TestCase):
    def exercise(self, failure, partial=False):
        cart = {}
        requests = []
        req = CampusRequest(
            userId=1, campusId=2, fulfillmentMode="PICKUP", message="把刚才的组合加入购物车，每样一份。",
            jwtToken="offline-test", requestId="offline-cart", deadlineEpochMs=int((time.time() + 60) * 1000),
        )

        def transport(request):
            path = request.url.path
            requests.append(path)
            if path.endswith("/checkouts/quotes"):
                return httpx.Response(200, json={"code": 1, "data": {"id": "earlier"}})
            if not path.endswith("/prepare-cart"):
                self.fail(f"unexpected request: {path}")
            item = json.loads(request.content)["item"]
            if partial and item["productId"] == 1:
                cart[1] = (1, 1)
                return httpx.Response(200, json={"code": 1, "data": 101})
            if failure == "not_started":
                raise httpx.PoolTimeout("no connection allocated")
            cart[item["productId"]] = (item["quantity"], 1)
            if failure == "unreadable":
                return httpx.Response(200, content=b"{")
            raise httpx.ReadError("reply disconnected")

        writes = [call("prepare_campus_cart", {"productType": "SKU", "productId": key,
                                              "quantity": 1, "expectedVersion": 0})
                  for key in ([1, 2, 3] if partial else [2, 3])]
        response = SimpleNamespace(content="", tool_calls=[call("quote_campus_cart", {"merchantIds": [8]}), *writes])
        with httpx.Client(transport=httpx.MockTransport(transport)) as client, patch(
            "app.gateway.java_client._http_client", return_value=client
        ), patch("app.agent.campus.runner._conversation", return_value=[]), patch(
            "app.agent.campus.runner.chat_with_tools", side_effect=[
                response, SimpleNamespace(content="全部已完成", tool_calls=[])
            ]
        ) as model:
            result = run(req)

        self.assertEqual(1, model.call_count)
        self.assertEqual(2 if partial else 1, sum(path.endswith("/prepare-cart") for path in requests))
        self.assertNotIn(3, cart)
        self.assertEqual("degraded", result["outcome"])
        return result, cart

    def test_post_commit_reply_loss_and_unreadable_reply_remain_unknown(self):
        for failure in ("lost", "unreadable"):
            for partial in (False, True):
                with self.subTest(failure=failure, partial=partial):
                    result, cart = self.exercise(failure, partial)
                    self.assertEqual((1, 1), cart[2])
                    writes = [c for c in result["toolCalls"] if c["tool"] == "prepare_campus_cart"]
                    self.assertEqual(["ok", "unknown"] if partial else ["unknown"], [c["status"] for c in writes])
                    self.assertEqual(2, writes[-1]["item"]["productId"])
                    self.assertNotIn("quote", result)
                    self.assertIn("不要重复", result["reply"])

    def test_pre_dispatch_pool_timeout_is_not_an_uncertain_commit(self):
        result, cart = self.exercise("not_started")
        self.assertEqual({}, cart)
        self.assertEqual("not_started", result["toolCalls"][-1]["status"])


if __name__ == "__main__":
    unittest.main()
