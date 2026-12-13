"""Offline tests for Table, Markdown, CSV, and HTML report renderers."""

import copy
import csv
import io
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "skills" / "ipinfo" / "scripts"))
from report_render import render_csv, render_html, render_markdown, render_table

RENDERERS = (render_table, render_markdown, render_csv, render_html)


def csv_rows(results):
    return list(csv.DictReader(io.StringIO(render_csv(results), newline="")))


class ReportRenderTests(unittest.TestCase):
    def setUp(self):
        self.record = {
            "ip": "192.0.2.8",
            "observed_at": "2026-01-01T02:00:00Z",
            "network_info": {"asns": [64496, 64497], "prefix": "192.0.2.0/24"},
            "region_routing": {"registry_country": "JP", "geo_country": "SG"},
            "peeringdb": {"info_type": "Cable/DSL/ISP", "ix_count": 2, "fac_count": 3},
            "fcrdns": {"status": "ok", "verified": True},
            "dnsbl_summary": {
                "total": 10, "checked": 7, "listed": 2, "policy": 1, "tor": 0,
                "unknown": 3, "not_listed": 4,
            },
            "verdict": {
                "lineage": {"label": "疑似宽带接入", "confidence": "低", "archetype_hint": "运营商宽带接入", "reasons": ["有宽带标签"]},
                "risk": {"label": "存在风险信号", "confidence": "中", "reasons": ["有名单命中"]},
                "conflicts": ["注册国与定位不同"],
                "gaps": ["DNSBL 有 3 项受限名单未知"],
            },
            "ip_rdap": {"entities": [{"fn": ["RAW-CONTACT"]}]},
            "rwhois_output": "RAW-TELEPHONE",
        }
        self.error = {"ip": "192.0.2.10", "error": "示例错误"}

    def test_all_renderers_preserve_order_and_strip_raw_pii(self):
        data = [self.record, self.error]
        snapshot = copy.deepcopy(data)
        for fn in RENDERERS:
            with self.subTest(renderer=fn.__name__):
                out = fn(data)
                self.assertLess(out.index("192.0.2.8"), out.index("192.0.2.10"))
                for token in ("疑似宽带接入", "存在风险信号", "7/10", "AS64496", "Cable/DSL/ISP", "通过", "示例错误"):
                    self.assertIn(token, out)
                self.assertNotIn("RAW-", out)
                self.assertEqual(snapshot, data)

    def test_csv_formula_neutralization_and_no_crcrlf(self):
        data = [{"ip": "192.0.2.10", "error": s + "SUM(A1)"} for s in ("=", "+", "-", "@", "\ufeff=", "＋")]
        rows = csv_rows(data)
        for row in rows:
            self.assertTrue(row["错误"].startswith("'"))
        self.assertNotIn("\r\r\n", render_csv(data))

    def test_html_and_markdown_escape_markup_and_scrub_credentials(self):
        self.record["verdict"]["risk"]["label"] = 'x|y<script>alert(1)</script>'
        bad = {"ip": "192.0.2.8:8080:user:SECRET", "error": "\x1b[31mhttps://u:SECRET@host/ api_key=SECRET\nTRACE"}
        md = render_markdown([self.record, bad])
        page = render_html([self.record, bad])
        self.assertNotIn("<script>", md)
        self.assertNotIn("<script", page)
        for out in (md, page, render_table([bad]), render_csv([bad])):
            self.assertNotIn("SECRET", out)
            self.assertNotIn("\x1b", out)
            self.assertNotIn("TRACE", out)

    def test_empty_and_ipv6_views(self):
        for fn in RENDERERS:
            self.assertTrue(fn([]))
            v6 = fn([{"ip": "2001:db8::1", "ip_version": 6}])
            self.assertIn("不适用", v6)
            self.assertNotIn("缺少 DNSBL", v6)

    def test_high_confidence_renders_across_all_formats(self):
        rec = copy.deepcopy(self.record)
        rec["verdict"]["lineage"]["label"] = "疑似移动接入"
        rec["verdict"]["lineage"]["confidence"] = "高"
        rec["verdict"]["lineage"]["grade"] = "A+"
        rec["verdict"]["risk"]["grade"] = "B"
        for fn in RENDERERS:
            with self.subTest(renderer=fn.__name__):
                out = fn([rec])
                self.assertIn("疑似移动接入", out)
                self.assertIn("高", out)
                self.assertIn("A+", out)
        rows = csv_rows([rec])
        self.assertEqual(rows[0]["血统评级"], "A+")
        self.assertEqual(rows[0]["纯净度评级"], "B")


if __name__ == "__main__":
    unittest.main()
