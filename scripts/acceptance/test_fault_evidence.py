import json
import unittest
from unittest.mock import patch

from fault_evidence import provider_hits


class ProviderEvidenceTest(unittest.TestCase):
    def test_missing_or_stale_request(self):
        for logs in ("", '{"requestId":"previous","mode":"rate"}'):
            with self.assertRaises(AssertionError):
                provider_hits(logs, "current", "rate")

    def test_wrong_route_even_if_a_retry_matched(self):
        wrong = '{"requestId":"current","mode":"disconnect"}'
        for logs in (wrong, wrong + '\n{"requestId":"current","mode":"rate"}'):
            with self.assertRaises(AssertionError):
                provider_hits(logs, "current", "rate")

    def test_matching_retries(self):
        logs = '{"requestId":"previous","mode":"rate"}\n' + (
            '{"requestId":"current","mode":"timeout"}\n' * 2
        )
        self.assertEqual(provider_hits(logs, "current", "timeout"), 2)

class CartFixtureServicesGate(unittest.TestCase):
    def test_actual_complete_fixture_includes_healthy_agent_and_six_exact_images(self):
        from verify_cart_fixture_services import validate, PROJECT, SERVICES
        rows = {}
        for i, n in enumerate(sorted(SERVICES), 1):
            rows[n] = {"containerId":format(i,"064x"),"imageId":"sha256:"+"a"*64,
                "expectedImageId":"sha256:"+"a"*64,"project":PROJECT,"service":n,
                "state":"exited" if n=="migrate" else "running",
                "exit":0,"health":"none" if n=="migrate" else "healthy"}
        validate(rows)
        for bad in ({k:v for k,v in rows.items() if k!="agent"},
                    rows|{"agent":rows["agent"]|{"health":"starting"}},
                    rows|{"agent":rows["agent"]|{"imageId":"sha256:"+"b"*64}},
                    rows|{"agent":rows["agent"]|{"project":"other"}},
                    rows|{"migrate":rows["migrate"]|{"exit":1}}):
            with self.subTest(bad=bad),self.assertRaises(ValueError):
                validate(bad)


    def test_one_shot_missing_health_and_running_missing_health_rejected(self):
        from verify_cart_fixture_services import inspect_receipt, validate, PROJECT, SERVICES
        image = "sha256:" + "a" * 64
        def record(name, cid, health_marker):
            state = {"Status": "exited" if name == "migrate" else "running", "ExitCode": 0,
                     "Error": "never retain raw State diagnostics"}
            if health_marker != "missing":
                state["Health"] = health_marker
            return {"containerId": cid, "imageId": image, "state": state,
                    "project": PROJECT, "service": name}
        ids = {name: format(i,"064x") for i,name in enumerate(sorted(SERVICES), 1)}
        for migrate_health in ("missing", None):
            original = {name: record(name, cid, migrate_health if name=="migrate" else {"Status":"healthy"})
                        for name,cid in ids.items()}
            rows = {name: inspect_receipt(json.dumps(row),ids[name],image) for name,row in original.items()}
            validate(rows)
            self.assertEqual(rows["migrate"]["health"], "none")
            self.assertNotIn("Error", rows["migrate"])
            self.assertNotIn("Health", rows["migrate"])
            no_health = record("agent", ids["agent"], "missing")
            self.assertRaises(ValueError, validate, rows | {"agent":inspect_receipt(json.dumps(no_health),ids["agent"],image)})
            for wrong_state in ({"Status":"exited","ExitCode":True}, {"Status":"exited","ExitCode":"0"},
                                {"Status":"running","ExitCode":0,"Health":"malformed"}):
                bad = original["migrate"] | {"state":wrong_state}
                with self.assertRaises(ValueError):
                    inspect_receipt(json.dumps(bad),ids["migrate"],image)
            with self.assertRaises(ValueError):
                inspect_receipt(json.dumps(original["migrate"]),ids["agent"],image)

    def test_capture_reads_complete_daemon_shape_and_scoped_metadata_only(self):
        from verify_cart_fixture_services import capture, PROJECT, SERVICES, STACK, INSPECT_FORMAT
        ids={name:format(i,"064x") for i,name in enumerate(sorted(SERVICES),1)}
        image = "sha256:" + "a"*64
        calls=[]
        def response(*args):
            calls.append(args)
            if args==tuple(STACK)+("config","--format","json"):
                return json.dumps({"services":{n:{"image":n} for n in SERVICES}})
            if args[:len(STACK)]==tuple(STACK):
                self.assertEqual(args[len(STACK):len(STACK)+3],("ps","-a","-q"))
                return ids[args[-1]]
            if args[:3]==("docker","image","inspect"):
                return image
            self.assertEqual(args[:5],("docker","container","inspect","--format",INSPECT_FORMAT))
            name=next(n for n,cid in ids.items() if cid==args[-1])
            state={"Status":"exited" if name=="migrate" else "running","ExitCode":0}
            if name!="migrate":state["Health"]={"Status":"healthy","Log":[{"Output":"not in report"}]}
            return json.dumps({"containerId":ids[name],"imageId":image,"state":state,
                               "project":PROJECT,"service":name})
        progress={}
        with patch("verify_cart_fixture_services.command",side_effect=response):
            rows=capture({},progress)
        self.assertEqual(set(rows),SERVICES)
        self.assertEqual(rows["migrate"]["health"],"none")
        self.assertEqual(progress["phase"],"validate-complete-stack")
        self.assertTrue(all("Log" not in row for row in rows.values()))
        self.assertNotIn(".State.Health",INSPECT_FORMAT)
        self.assertNotIn(".Config.Env",INSPECT_FORMAT)
        self.assertEqual(sum(1 for a in calls if a[:3]==("docker","container","inspect")),6)
