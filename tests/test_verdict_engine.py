"""Offline tests for the 5-layer dual-axis verdict engine."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "skills" / "ipinfo" / "scripts"))
from dns_checks import summarize_dnsbl
from verdict_engine import build_verdict, compare_asn_rdap_orgs

PROXY_NO = {"proxycheck": {"proxy": "no"}, "ip_api": {"proxy": False}}


def run_verdict(zones=None, **report):
    if zones is not None:
        rows = {}
        for z, val in zones.items():
            rows[z] = val if isinstance(val, dict) else {"state": val}
        report.update(dnsbl_doh=rows, dnsbl_summary=summarize_dnsbl(rows))
    return build_verdict(report)


class VerdictEngineTests(unittest.TestCase):
    def test_asn_vs_rdap_org_consistency(self):
        self.assertTrue(compare_asn_rdap_orgs("COMCAST-7922 - Comcast Cable Communications, LLC", ["Comcast IP Services, L.L.C."]))
        self.assertTrue(compare_asn_rdap_orgs("TMOBILE-AS21928 - T-Mobile USA, Inc.", ["T-Mobile USA, Inc."]))
        self.assertFalse(compare_asn_rdap_orgs("NETLAB-GLOBAL - NetLab Global LLC", ["Cogent Communications, LLC"]))
        self.assertIsNone(compare_asn_rdap_orgs("", ["Example Org"]))

    def test_peeringdb_spoofed_shell_isp_vs_legit_isp(self):
        # Shell ASN declares Cable/DSL/ISP with IX=0 while RDAP is Cogent and proxycheck is Hosting.
        shell = run_verdict(
            ip_rdap={"handle": "NET-38", "name": "COGENT-A", "entities": [{"roles": ["registrant"], "fn": ["Cogent Communications, LLC"]}]},
            as_overview={"holder": "NETLAB - NetLab Global LLC"},
            network_info={"asns": [979]},
            peeringdb={"info_type": "Cable/DSL/ISP", "ix_count": 0, "fac_count": 1},
            proxycheck={"proxy": "no", "type": "Hosting"},
            ping0_cn_telemetry={"ip_type": "家庭宽带 IP"},
        )
        self.assertEqual(shell["lineage"]["label"], "疑似机房或托管")
        self.assertTrue(shell["lineage"]["meta"].get("peeringdb_spoof_suspected"))
        self.assertTrue(any("IX=0" in c for c in shell["conflicts"]))
        self.assertTrue(any("不一致" in c for c in shell["conflicts"]))

        # Genuine ISP with matching org and IX>0 corroborates broadband access.
        legit = run_verdict(
            ip_rdap={"handle": "HKCABLE", "name": "HKCABLE-BROADBAND", "entities": [{"roles": ["registrant"], "fn": ["i-CABLE Network Limited"]}]},
            as_overview={"holder": "HKCABLE-AS-AP Hong Kong Cable Television Ltd."},
            network_info={"asns": [9908]},
            peeringdb={"info_type": "Cable/DSL/ISP", "ix_count": 3, "fac_count": 4},
            ptr="125-59-104-111.hkcable.com.hk",
            proxycheck={"proxy": "no", "type": "Residential"},
        )
        self.assertEqual(legit["lineage"]["label"], "疑似宽带接入")
        self.assertEqual(legit["lineage"]["confidence"], "中")
        self.assertIn("PeeringDB", legit["lineage"]["signals"]["宽带接入特征"])

    def test_mobile_ip_does_not_conflict_with_ping0_or_peeringdb_isp(self):
        r = run_verdict(
            ip_rdap={"handle": "NET-TMO", "name": "TMO9", "entities": [{"roles": ["registrant"], "fn": ["T-Mobile USA, Inc."]}]},
            as_overview={"holder": "TMOBILE-AS21928 - T-Mobile USA, Inc."},
            network_info={"asns": [21928]},
            peeringdb={"info_type": "Cable/DSL/ISP", "ix_count": 9, "fac_count": 16},
            ip_api={"mobile": True, "hosting": False},
            proxycheck={"proxy": "no", "type": "Wireless"},
            ping0_cn_telemetry={"ip_type": "家庭宽带 IP"},
            source_status={"ptr": {"state": "empty"}},
            ptr=None,
        )
        self.assertEqual(r["lineage"]["label"], "疑似移动接入")
        self.assertEqual(r["lineage"]["confidence"], "中")
        self.assertFalse(r["lineage"]["conflicts"])

    def test_apnic_org_match_ignores_individual_tech_contact_and_uses_remarks(self):
        r = run_verdict(
            ip_rdap={
                "handle": "125.59.96.0 - 125.59.111.255",
                "name": "HKCABLE-HK",
                "remarks": [["Hong Kong Cable Television Limited"]],
                "entities": [{"roles": ["technical", "administrative"], "fn": ["Example Person"]}],
            },
            as_overview={"holder": "HKCABLE2-HK-AP - HK Cable TV Ltd"},
            network_info={"asns": [9908]},
            peeringdb={"info_type": "Cable/DSL/ISP", "ix_count": 3, "fac_count": 5},
            ptr="125-59-104-111.hkcable.com.hk",
            proxycheck={"proxy": "no", "type": "Residential"},
        )
        self.assertEqual(r["lineage"]["label"], "疑似宽带接入")
        self.assertEqual(r["lineage"]["confidence"], "中")
        self.assertTrue(r["lineage"]["meta"]["asn_rdap_org_match"])
        self.assertFalse(r["lineage"]["conflicts"])

    def test_slash24_hosting_neighborhood_conflicts_with_single_access_ip(self):
        r = run_verdict(
            ip_rdap={"handle": "EX", "name": "EXAMPLE-BROADBAND"},
            ptr="dyn-1.example.invalid",
            network_info={"asns": [64500]},
            deep_slash24_ptr={"neighborhood_type": "hosting", "neighborhood_ratio": 0.82},
        )
        self.assertTrue(r["lineage"]["meta"].get("neighborhood_conflict"))
        self.assertEqual(r["lineage"]["confidence"], "低")
        self.assertTrue(any("/24" in c for c in r["conflicts"]))

    def test_claimed_country_and_ai_geo_restriction_notes(self):
        r = run_verdict(
            claimed_country="US",
            region_routing={"registry_country": "HK", "geo_country": "HK"},
            network_info={"asns": [9908]},
        )
        self.assertTrue(any("宣称地区 US 不符" in c for c in r["conflicts"]))
        self.assertTrue(any("AI 平台" in s for s in r["lineage"]["reasons"]))

    def test_risk_axis_tiers_restricted_doh_and_cn_telemetry(self):
        # 1. Clean open DNSBLs + 3 restricted public-DoH unknowns + 2 proxy denials -> medium confidence.
        clean_zones = {
            "bl.blocklist.de": {"state": "not_listed"},
            "dnsbl.dronebl.org": {"state": "not_listed"},
            "bl.spamcop.net": {"state": "not_listed"},
            "psbl.surriel.com": {"state": "not_listed"},
            "dnsbl-1.uceprotect.net": {"state": "not_listed"},
            "all.s5h.net": {"state": "not_listed"},
            "torexit.dan.me.uk": {"state": "not_listed"},
            "zen.spamhaus.org": {"state": "unknown", "restricted": True},
            "pbl.spamhaus.org": {"state": "unknown", "restricted": True},
            "b.barracudacentral.org": {"state": "unknown", "restricted": True},
        }
        clean = run_verdict(clean_zones, **PROXY_NO)
        self.assertEqual(clean["risk"]["label"], "可用来源未见明确风险")
        self.assertEqual(clean["risk"]["confidence"], "中")

        # Any non-restricted DNSBL failure drops confidence to 低.
        clean_zones["all.s5h.net"] = {"state": "unknown"}
        degraded = run_verdict(clean_zones, **PROXY_NO)
        self.assertEqual(degraded["risk"]["confidence"], "低")

        # 2. Multiple attack DNSBLs reach medium confidence.
        multi_bl = run_verdict({"bl.blocklist.de": "listed", "dnsbl.dronebl.org": "listed"})
        self.assertEqual(multi_bl["risk"]["label"], "存在风险信号")
        self.assertEqual(multi_bl["risk"]["confidence"], "中")

        # 3. CleanIP airport + Ping0 extreme sharing -> medium risk without echoing untrusted text.
        airport = run_verdict(
            {"bl.blocklist.de": "not_listed"},
            **PROXY_NO,
            cleanip_cn_telemetry={"airport_text": "机场节点 UNTRUSTED_RAW"},
            ping0_cn_telemetry={"shared_users": "10000+ (极度风险) UNTRUSTED_P0"},
        )
        self.assertEqual(airport["risk"]["label"], "存在风险信号")
        self.assertEqual(airport["risk"]["confidence"], "中")
        self.assertNotIn("UNTRUSTED", " ".join(airport["risk"]["reasons"]))

        # 4. Negated CleanIP airport phrase must NOT trigger airport sharing signal.
        neg = run_verdict(
            {"bl.blocklist.de": "not_listed"},
            **PROXY_NO,
            cleanip_cn_telemetry={"airport_text": "该 IP 非机场节点"},
            ping0_cn_telemetry={"risk": "75% 高风险"},
        )
        self.assertNotIn("中文出海共享遥测", neg["risk"]["signals"])
        self.assertIn("中文出海风控遥测", neg["risk"]["signals"])

    def test_ipv6_risk_is_unevaluated(self):
        r = run_verdict({"bl.blocklist.de": "listed"}, ip_version=6)
        self.assertEqual(r["risk"]["label"], "未评估")
        self.assertEqual(r["risk"]["confidence"], "不适用")


if __name__ == "__main__":
    unittest.main()
