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
