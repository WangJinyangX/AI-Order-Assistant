"""Optional public mismatch projection must never replace the V2 hard gate."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("v2_public_diag_gate", ROOT / "scripts/verify-container-distribution.py")
gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gate)


class PublicV2MismatchReviewTests(unittest.TestCase):
    def fixture(self):
        lock = json.loads((ROOT / "licenses/container-distribution.lock.json").read_text(encoding="utf-8"))
        restricted = next(x for x in lock["approvedOsDatabases"]
                          if x["sha256"] == gate.PUBLIC_V2_REVIEW_DB_SHA256)
        expected = restricted["requiredLayerProof"]
        image = {"imageId": "sha256:" + "a" * 64, "platform": "linux/amd64",
                 "repoTags": ["ai-order-assistant-proxy:latest"]}
        item = {"index": 5, "sha256": "b" * 64, "diffId": "sha256:" + "c" * 64}
        proof = {k: expected[k] for k in ("memberCount", "transactionMtimeCount",
                                         "logLineCount", "logHeaderIndices", "baseDiffIDs")}
        proof.update(canonicalSHA256="d" * 64, independentCanonicalAgreement=True, layerDiffID=item["diffId"])
        inventory = {"diffId": item["diffId"], "files": [
            {"path": restricted["path"], "sha256": restricted["sha256"], "bytes": restricted["databaseBytes"]},
            *[{**elf, "elf": True} for elf in restricted["expectedElfFiles"]]]}
        rows = [{"name": elf["path"], "type": "0", "headerSHA256": "e" * 64, "digest": elf["sha256"]}
                for elf in restricted["expectedElfFiles"]]
        rows.extend([{"name": "usr/lib", "type": "5", "headerSHA256": "f" * 64},
                     {"name": "etc/shadow", "type": "0", "headerSHA256": "1" * 64, "digest": "2" * 64},
                     {"name": "etc/passwd", "type": "0", "headerSHA256": "1" * 64, "digest": "2" * 64},
                     {"name": "var/log/apk.log", "type": "0", "headerSHA256": "1" * 64, "digest": "3" * 64}])
        while len(rows) < proof["memberCount"]:
            rows.append({"name": "unreviewed/" + str(len(rows)), "type": "0",
                         "headerSHA256": "4" * 64, "digest": "5" * 64})
        review = gate.apk_upgrade.public_member_fingerprints(rows, set(expected["transactionMtimePaths"]))
        env = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": "WangJinyangX/AI-Order-Assistant",
               "GITHUB_JOB": "scan", "RUNNER_OS": "Linux", "GITHUB_SHA": "6" * 40,
               "GITHUB_RUN_ID": "7", "GITHUB_RUN_ATTEMPT": "1"}
        identity = gate.public_v2_review_context(restricted, image, env)
        return restricted, image, item, inventory, proof, review, identity

    def test_known_public_only_and_original_mismatch_is_still_failure(self):
        f = self.fixture()
        observation = gate.public_v2_mismatch_review(*f)
        self.assertIsNotNone(observation)
        self.assertFalse(observation["promotionAllowed"])
        self.assertTrue(observation["independentCanonicalAgreement"])
        self.assertEqual(len(observation["knownPublicMemberFingerprints"]), 23)
        self.assertEqual(observation["unprojectedMemberCount"], 66)
        rendered = json.dumps(observation)
        for forbidden in ("etc/shadow", "etc/passwd", "var/log/apk.log", "unreviewed/",
                          "1" * 64, "2" * 64, "3" * 64, "4" * 64, "5" * 64):
            self.assertNotIn(forbidden, rendered)
        with self.assertRaisesRegex(ValueError, "lacks its exact whole-layer proof"):
            gate.verify_restricted_apk_proof(f[0], f[4])

    def test_unknown_or_unbound_never_becomes_public_observation(self):
        for scenario in ("no-host", "same-canonical", "wrong-base", "wrong-elf",
                         "bad-shape", "unknown-path", "duplicate-ordinal", "wrong-elf-digest"):
            with self.subTest(scenario=scenario):
                f = list(self.fixture())
                if scenario == "no-host": f[6] = None
                if scenario == "same-canonical": f[4]["canonicalSHA256"] = f[0]["requiredLayerProof"]["canonicalSHA256"]
                if scenario == "wrong-base": f[4]["baseDiffIDs"] = ["sha256:"+"7"*64]*5
                if scenario == "wrong-elf": f[3]["files"][1]["sha256"] = "7"*64
                if scenario == "bad-shape": f[5]["unreviewed"] = "private"
                if scenario == "unknown-path": f[5]["knownPublicMemberFingerprints"][0]["publicPathSHA256"] = "7"*64
                if scenario == "duplicate-ordinal": f[5]["knownPublicMemberFingerprints"][1]["ordinal"] = 0
                if scenario == "wrong-elf-digest": f[5]["knownPublicMemberFingerprints"][0]["publicContentSHA256"] = "7"*64
                self.assertIsNone(gate.public_v2_mismatch_review(*f))

    def test_host_and_exact_public_image_scope(self):
        f = self.fixture()
        self.assertIsNotNone(f[6])
        self.assertIsNone(gate.public_v2_review_context(f[0], f[1], {}))
        image = copy.deepcopy(f[1])
        image["repoTags"].append("other")
        self.assertIsNone(gate.public_v2_review_context(f[0], image, {
            "GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": "WangJinyangX/AI-Order-Assistant",
            "GITHUB_JOB": "scan", "RUNNER_OS": "Linux", "GITHUB_SHA": "6"*40,
            "GITHUB_RUN_ID": "7", "GITHUB_RUN_ATTEMPT": "1"}))

    def test_only_actual_historical_and_independent_current_canonical_pass(self):
        for key in ("canonicalSHA256", "alternate"):
            f = self.fixture()
            f[4]["canonicalSHA256"] = (f[0]["requiredLayerProof"]["canonicalSHA256"] if key != "alternate"
                                      else f[0]["independentReviewedCanonicalAlternative"]["canonicalSHA256"])
            gate.verify_restricted_apk_proof(f[0], f[4])
            gate.verify_v2_inventory(f[3], f[0], f[4])
            self.assertIsNone(gate.public_v2_mismatch_review(*f))
        f = self.fixture()
        with self.assertRaises(ValueError):
            gate.verify_restricted_apk_proof(f[0], f[4])

    def test_alternate_only_exact_db_and_provenance_never_waives_original_shape(self):
        for case in ("other-db", "other-path", "other-size", "other-kind", "unknown-alt",
                     "unbound-formal", "unbound-local", "changed-base", "changed-member-count",
                     "changed-time-count", "changed-log", "missing-independent"):
            with self.subTest(case=case):
                f = self.fixture()
                r, proof = f[0], f[4]
                proof["canonicalSHA256"] = r["independentReviewedCanonicalAlternative"]["canonicalSHA256"]
                if case == "other-db": r["sha256"] = "1" * 64
                elif case == "other-path": r["path"] = "other"
                elif case == "other-size": r["databaseBytes"] = 1
                elif case == "other-kind": r["requiredLayerProof"]["kind"] = "caddy-alpine-apk-upgrade-v1"
                elif case == "unknown-alt": r["independentReviewedCanonicalAlternative"]["canonicalSHA256"] = "7" * 64
                elif case == "unbound-formal": r["independentReviewedCanonicalAlternative"]["formalProjectionSHA256"] = "7" * 64
                elif case == "unbound-local": r["independentReviewedCanonicalAlternative"]["independentLocalReceiptSHA256"] = "7" * 64
                elif case == "changed-base": proof["baseDiffIDs"] = ["sha256:"+"7"*64]*5
                elif case == "changed-member-count": proof["memberCount"] -= 1
                elif case == "changed-time-count": proof["transactionMtimeCount"] -= 1
                elif case == "changed-log": proof["logHeaderIndices"] = [1,2]
                else: proof["independentCanonicalAgreement"] = False
                with self.assertRaises(ValueError):
                    gate.verify_restricted_apk_proof(r, proof)


if __name__ == "__main__":
    unittest.main()
