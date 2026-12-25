import unittest
from scanner.l1warden import (
    NAVAX_PER_DAY,
    analyze_validators,
    compute_nakamoto,
    decode_address,
    decode_address_array,
    evaluate_checks,
)


class TestL1WardenScanner(unittest.TestCase):
    def test_nakamoto_coefficients(self):
        self.assertEqual(compute_nakamoto([20, 20, 20, 20, 20], 33.4), 2)
        self.assertEqual(compute_nakamoto([20, 20, 20, 20, 20], 67.0), 4)
        self.assertEqual(compute_nakamoto([50, 25, 25], 33.4), 1)
        self.assertEqual(compute_nakamoto([], 33.4), 0)

    def test_acp77_quorum_halt_runway_and_deactivation(self):
        validators = [
            {
                "weight": "100",
                "balance": str(int(10 * NAVAX_PER_DAY)),  # 10 days
                "deactivationOwner": {"threshold": "1", "addresses": ["P-avax1abc"]},
            },
            {
                "weight": "100",
                "balance": str(int(20 * NAVAX_PER_DAY)),  # 20 days -> cumulative 50% >= 33.4%
                "deactivationOwner": {"threshold": "1", "addresses": ["P-avax1abc"]},
            },
            {
                "weight": "200",
                "balance": str(int(120 * NAVAX_PER_DAY)),
                "deactivationOwner": {"threshold": "2", "addresses": ["P-avax1x", "P-avax1y"]},
            },
        ]
        summary = analyze_validators(validators, is_l1=True)
        self.assertEqual(summary["count"], 3)
        self.assertEqual(summary["minRunwayDays"], 10.0)
        self.assertEqual(summary["quorumHaltRunwayDays"], 20.0)
        self.assertEqual(summary["lowRunwayCount30d"], 2)
        self.assertTrue(summary["deactivationSingleKeyHalt"])
        self.assertEqual(summary["deactivationMaxControlPct"], 50.0)

    def test_decode_helpers(self):
        self.assertIsNone(decode_address("0x" + "0" * 64))
        self.assertEqual(
            decode_address("0x" + "0" * 24 + "0feedc0de0000000000000000000000000000000"),
            "0x0feedc0de0000000000000000000000000000000",
        )
        # ABI-encoded dynamic array of 1 address
        encoded = (
            "0x"
            + f"{32:064x}"
            + f"{1:064x}"
            + "0" * 24
            + "1111111111111111111111111111111111111111"
        )
        self.assertEqual(
            decode_address_array(encoded),
            ["0x1111111111111111111111111111111111111111"],
        )

    def test_evaluate_checks_flags_critical_eoa_and_runway(self):
        rec = {
            "pchain": {"isL1": True, "conversionID": "P3i431eheisXnG5uQh", "managerAddress": "0x0feedc0de0000000000000000000000000000000", "managerChainID": "abc"},
            "validators": {
                "count": 3,
                "totalWeight": 300,
                "top1WeightPct": 40.0,
                "nakamoto33": 1,
                "nakamoto67": 2,
                "minRunwayDays": 5.0,
                "quorumHaltRunwayDays": 12.0,
                "lowRunwayCount30d": 2,
                "deactivationMaxControlPct": 100.0,
                "deactivationController": "1-of-1:P-avax1abc",
                "deactivationSingleKeyHalt": True,
            },
            "evm": {"rpcReachable": True, "warpEnabled": True, "teleporterDeployed": True, "feeManagerActive": False, "rewardManagerActive": False, "rewardAddress": None},
            "validatorManagerGov": {
                "owner": {"address": "0x1234567890abcdef1234567890abcdef12345678", "kind": "EOA", "detail": "EOA"},
                "proxyAdmin": {"address": None, "kind": "UNKNOWN", "detail": "n/a"},
            },
        }
        checks, score, grade = evaluate_checks(rec)
        crits = {c["id"] for c in checks if c["status"] == "CRITICAL"}
        self.assertTrue({"V01", "V02", "V03", "E01", "E02", "G01"}.issubset(crits))
        self.assertEqual(grade, "D")
        self.assertLess(score, 40)


if __name__ == "__main__":
    unittest.main()
