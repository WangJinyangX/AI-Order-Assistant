"""Bind the disposable cart acknowledgement model fixture to real command syntax."""
import json
from pathlib import Path
import runpy
import unittest

from app.agent.campus.authorization import _authorizes_cart_write, _matches_quantity


ROOT = Path(__file__).resolve().parents[2]
PLAN = runpy.run_path(str(ROOT / "scripts/acceptance/campus_eval_fixture.py"))["plan"]
TITLE = "奶茶m5a01b"
PROMPT = f"请帮我把{TITLE}加入购物车，两杯。"


def user(content=PROMPT):
    return [{"role": "user", "content": content}]


def result(messages, name, data, serial):
    call_id = f"fixture_{serial}"
    return messages + [
        {"role": "assistant", "content": None, "tool_calls": [
            {"id": call_id, "function": {"name": name}},
        ]},
        {"role": "tool", "tool_call_id": call_id, "content": json.dumps({"data": data})},
    ]


class CartAckFixtureTest(unittest.TestCase):
    def target(self, title=f"{TITLE} / 默认规格", ident=21, product_type="SKU"):
        return {"name": title, "id": ident, "type": product_type, "merchantName": "合成验收店"}

    def cart_row(self, ident=21, version=7, product_type="SKU"):
        return {"product_type": product_type, "product_id": ident, "version": version}

    def test_generated_prompt_uses_existing_authorized_command_and_quantity(self):
        self.assertTrue(_authorizes_cart_write(PROMPT))
        self.assertTrue(_matches_quantity(PROMPT, 2))
        self.assertFalse(_matches_quantity(PROMPT, 1))
        self.assertFalse(_authorizes_cart_write(f"请帮我把验收商品【{TITLE}】加入购物车，两杯。"))
        browser = (ROOT / "scripts/browser/test-campus-browser.cjs").read_text(encoding="utf8")
        self.assertIn('fill("请帮我把奶茶" + suffix + "加入购物车，两杯。")', browser)

    def test_same_fixture_searches_exact_target_and_uses_current_cart_version(self):
        messages = user()
        self.assertEqual(PLAN(messages), [("search_campus_menu", {"keyword": TITLE})])
        messages = result(messages, "search_campus_menu", [
            self.target(), self.target(TITLE + "其他 / 默认规格", ident=22),
        ], 1)
        self.assertEqual(PLAN(messages), [("get_campus_cart", {})])
        messages = result(messages, "get_campus_cart", [
            self.cart_row(version=99, product_type="BUNDLE"), self.cart_row(),
        ], 2)
        self.assertEqual(PLAN(messages), [("prepare_campus_cart", {
            "productType": "SKU", "productId": 21, "quantity": 2, "expectedVersion": 7,
        })])

    def test_exact_fixture_cannot_choose_missing_or_ambiguous_product(self):
        for products in (
            [self.target(TITLE + "其他 / 默认规格", ident=22)],
            [self.target(TITLE)],
            [self.target(f"{TITLE} / 大杯")],
            [self.target(), self.target(ident=22)],
            [self.target(), self.target(f"{TITLE} / 大杯", ident=22)],
            [self.target(TITLE, product_type="BUNDLE"), self.target()],
            [self.target(product_type="BUNDLE")],
        ):
            with self.subTest(products=len(products)):
                messages = result(user(), "search_campus_menu", products, 1)
                messages = result(messages, "get_campus_cart", [self.cart_row()], 2)
                self.assertIsInstance(PLAN(messages), str)

    def test_exact_fixture_requires_unambiguous_existing_cart_version(self):
        for rows in ([], [self.cart_row(product_type="BUNDLE")], [self.cart_row(ident=99)],
                     [self.cart_row(version=0)], [self.cart_row(version="7")],
                     [self.cart_row(), self.cart_row(version=8)]):
            with self.subTest(rows=len(rows)):
                messages = result(user(), "search_campus_menu", [self.target()], 1)
                messages = result(messages, "get_campus_cart", rows, 2)
                self.assertIsInstance(PLAN(messages), str)


if __name__ == "__main__":
    unittest.main()
