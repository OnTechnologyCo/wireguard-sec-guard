import unittest
from pathlib import Path

from cli.wireguard_sec_guard import audit_wireguard_conf, main


SAMPLES = Path(__file__).parent / "samples"


class TestWireguardSecGuard(unittest.TestCase):
    def test_hardened_wg0_scores_100(self) -> None:
        text = (SAMPLES / "hardened_wg0.conf").read_text(encoding="utf-8")
        report = audit_wireguard_conf(text)
        self.assertEqual(report["score"], 100)
        self.assertEqual(report["grade"], "WIREGUARD_HARDENED")
        self.assertEqual(report["findingCount"], 0)
        self.assertEqual(main([str(SAMPLES / "hardened_wg0.conf")]), 0)

    def test_vulnerable_wg0_catches_all_8_rules(self) -> None:
        text = (SAMPLES / "vulnerable_wg0.conf").read_text(encoding="utf-8")
        report = audit_wireguard_conf(text)
        rule_ids = {f["rule_id"] for f in report["findings"]}
        expected = {f"WGR-00{i}" for i in range(1, 9)}
        self.assertEqual(rule_ids, expected)
        self.assertEqual(report["score"], 0)
        self.assertEqual(report["grade"], "AT_RISK")
        self.assertEqual(main([str(SAMPLES / "vulnerable_wg0.conf")]), 1)


if __name__ == "__main__":
    unittest.main()
