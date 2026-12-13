"""Offline tests for tools/evaluate_lineage.py."""

import io
import json
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "skills" / "ipinfo" / "scripts"))
from evaluate_lineage import PREDICTIONS, evaluate, main, render
from verdict_engine import build_verdict

CASES = [
    {"label": "宽带接入", "evidence": {"ptr": "ftth.example.invalid"}},
    {"label": "宽带接入", "evidence": {"ip_api": {"hosting": True}}},
    {"label": "宽带接入", "evidence": {"ip_api": {"mobile": True}, "ip_rdap": {"name": "dsl"}}},
    {"label": "宽带接入", "evidence": {}},
    {"label": "托管", "evidence": {
        "ip_rdap": {"name": "COGENT-A", "entities": [{"roles": ["registrant"], "fn": ["Cogent Communications, LLC"]}]},
        "peeringdb": {"info_type": "Cable/DSL/ISP", "ix_count": 0, "fac_count": 1},
        "proxycheck": {"type": "Hosting"},
        "ping0_cn_telemetry": {"ip_type": "家庭宽带 IP"},
    }},
    {"label": "移动接入", "evidence": {
        "ip_api": {"mobile": True},
        "proxycheck": {"type": "Wireless"},
        "ping0_cn_telemetry": {"ip_type": "家庭宽带 IP"},
    }},
]


class EvaluateLineageTests(unittest.TestCase):
    def test_confusion_matrix_and_render(self):
        m = evaluate(CASES)
        self.assertEqual(m["宽带接入"]["宽带接入"], 1)
        self.assertEqual(m["宽带接入"]["托管"], 1)
        self.assertEqual(m["宽带接入"]["证据冲突"], 1)
        self.assertEqual(m["宽带接入"]["证据不足"], 1)
        self.assertEqual(m["托管"]["托管"], 1)
        self.assertEqual(m["移动接入"]["移动接入"], 1)
        txt = render(m)
        self.assertIn("样本 6，已判 4，覆盖率 66.7%，判对 3，错分 1", txt)
        self.assertNotIn("example.invalid", txt)

    def test_rejects_unredacted_or_invalid_inputs(self):
        for bad in (
            None, [], [{"label": "不明", "evidence": {}}],
            [{"label": "托管", "evidence": {"ip_rdap": {"contacts": ["PRIVATE"]}}}],
            [{"label": "托管", "evidence": {"peeringdb": {"ix_count": -1}}}],
            [{"label": "托管", "evidence": {"network_info": {"asns": ["bad"]}}}],
            [{"label": "托管", "evidence": {"verdict": {"lineage": {"label": "疑似宽带接入"}}}}],
            [{"label": "托管", "evidence": {"source_status": {"ip_rdap": {"state": "ok", "reason": "SECRET"}}}}],
            [{"label": "托管", "evidence": {"source_status": {"ip_rdap": {"state": "bogus"}}}}],
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                evaluate(bad)

    def test_extended_schema_parity_with_verdict_engine(self):
        # Verify region_routing country + source_status parity with build_verdict.
        tmo_ev = {
            "network_info": {"asns": [21928]},
            "as_overview": {"holder": "TMOBILE-AS21928 - T-Mobile USA, Inc."},
            "ip_rdap": {"handle": "NET-TMO", "name": "TMO9", "entities": [{"roles": ["registrant"], "fn": ["T-Mobile USA, Inc."]}]},
            "region_routing": {"registry_country": "US", "geo_country": "US", "rir_mismatch": False, "country_mismatch": False},
            "source_status": {"ptr": {"state": "empty"}},
            "ip_api": {"mobile": True, "hosting": False},
            "proxycheck": {"type": "Wireless"},
        }
        v_direct = build_verdict(tmo_ev)["lineage"]
        self.assertEqual(v_direct["label"], "疑似移动接入")
        self.assertEqual(v_direct["confidence"], "高")
        m = evaluate([{"label": "移动接入", "evidence": tmo_ev}])
        self.assertEqual(m["移动接入"][PREDICTIONS[v_direct["label"]]], 1)

    def test_cli_offline_and_safe_errors(self):
        out = io.StringIO()
        with patch.object(Path, "read_text", return_value=json.dumps(CASES)), \
             patch("socket.getaddrinfo", side_effect=AssertionError("network")), \
             redirect_stdout(out):
            self.assertEqual(main(["samples.json"]), 0)
        self.assertIn("混淆矩阵", out.getvalue())

        err = io.StringIO()
        with patch.object(Path, "read_text", return_value='[{"label":"SECRET","evidence":{}}]'), \
             redirect_stderr(err), self.assertRaises(SystemExit) as cm:
            main(["samples.json"])
        self.assertEqual(cm.exception.code, 2)
        self.assertNotIn("SECRET", err.getvalue())


if __name__ == "__main__":
    unittest.main()
