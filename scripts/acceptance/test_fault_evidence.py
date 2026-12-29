import unittest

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
