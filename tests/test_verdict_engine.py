"""Offline tests for the 5-layer dual-axis verdict engine."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "skills" / "ipinfo" / "scripts"))
from dns_checks import summarize_dnsbl
from verdict_engine import (
    build_verdict,
    compare_asn_rdap_orgs,
    parse_cleanip_airport_status,
    parse_ping0_sharing,
)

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
            region_routing={"registry_country": "US", "geo_country": "US"},
            peeringdb={"info_type": "Cable/DSL/ISP", "ix_count": 9, "fac_count": 16},
            ip_api={"mobile": True, "hosting": False},
            proxycheck={"proxy": "no", "type": "Wireless"},
            ping0_cn_telemetry={"ip_type": "家庭宽带 IP"},
            source_status={"ptr": {"state": "empty"}},
            ptr=None,
        )
        self.assertEqual(r["lineage"]["label"], "疑似移动接入")
        self.assertEqual(r["lineage"]["confidence"], "高")
        self.assertTrue(any("高置信度仅代表运营商网络归属" in s for s in r["lineage"]["reasons"]))
        self.assertFalse(r["lineage"]["conflicts"])

        # Lame/unresponsive reverse DNS (SERVFAIL) on mobile carrier caps at 中 (does not crash to 低).
        r_lame = run_verdict(
            ip_rdap={"handle": "NET-TMO", "name": "TMO9", "entities": [{"roles": ["registrant"], "fn": ["T-Mobile USA, Inc."]}]},
            as_overview={"holder": "TMOBILE-AS21928 - T-Mobile USA, Inc."},
            network_info={"asns": [21928]},
            region_routing={"registry_country": "US", "geo_country": "US"},
            peeringdb={"info_type": "Cable/DSL/ISP", "ix_count": 9, "fac_count": 16},
            ip_api={"mobile": True, "hosting": False},
            proxycheck={"proxy": "no", "type": "Wireless"},
            source_status={"ptr": {"state": "unknown"}},
            deep_slash24_ptr={"dead_reverse_zone": True, "unknown_count": 31},
            ptr=None,
        )
        self.assertEqual(r_lame["lineage"]["label"], "疑似移动接入")
        self.assertEqual(r_lame["lineage"]["confidence"], "中")
        self.assertTrue(any("无法确定目标 PTR" in g for g in r_lame["gaps"]))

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

    def test_cleanip_3state_and_ping0_adversarial_negatives(self):
        for text, expected in (
            ("本地址不是机场节点。", "no"),
            ("未检测到机场节点。", "no"),
            ("机场节点：否。", "no"),
            ("什么是机场节点？", "unknown"),
            ("什么是机场节点？本 IP 属于机场节点：多时区活动。", "yes"),
        ):
            with self.subTest(text=text):
                self.assertEqual(parse_cleanip_airport_status(text), expected)

        self.assertEqual(parse_ping0_sharing("1-5 (非高风险)"), (1, None))
        self.assertEqual(parse_ping0_sharing("1-5（非高风险）"), (1, None))
        self.assertEqual(parse_ping0_sharing("1-10 (低风险，2026 年统计)"), (1, "低风险"))
        self.assertEqual(parse_ping0_sharing("10000+ (极度风险)"), (10000, "极度风险"))

        # Combined negative CleanIP + negative Ping0 MUST NOT trigger risk.
        clean_zones = {
            "bl.blocklist.de": {"state": "not_listed"},
            "dnsbl.dronebl.org": {"state": "not_listed"},
            "bl.spamcop.net": {"state": "not_listed"},
            "psbl.surriel.com": {"state": "not_listed"},
        }
        r = run_verdict(
            clean_zones,
            **PROXY_NO,
            cleanip_cn_telemetry={"airport_text": "未检测到机场节点。什么是机场节点？"},
            ping0_cn_telemetry={"shared_users": "1-10 (低风险，2026 年统计)", "risk": "40%"},
        )
        self.assertEqual(r["risk"]["label"], "可用来源未见明确风险")
        self.assertNotIn("中文出海共享遥测", r["risk"]["signals"])

        r_neg_high = run_verdict(
            clean_zones,
            **PROXY_NO,
            cleanip_cn_telemetry={"airport_text": "机场节点：否。"},
            ping0_cn_telemetry={"shared_users": "1-5 (非高风险)"},
        )
        self.assertEqual(r_neg_high["risk"]["label"], "可用来源未见明确风险")
        self.assertNotIn("中文出海共享遥测", r_neg_high["risk"]["signals"])

    def test_wholesale_as2914_is_order_independent(self):
        base = {"network_info": {"asns": [2914]}, "region_routing": {"geo_country": "US"}}
        # Access cues from PTR or proxycheck behave identically without conflict flip-flops.
        r_ptr = run_verdict(**base, ptr="dyn-1.dsl.example.invalid")
        r_pc = run_verdict(**base, proxycheck={"type": "Residential"})
        self.assertEqual(r_ptr["lineage"]["label"], "疑似宽带接入")
        self.assertEqual(r_pc["lineage"]["label"], "疑似宽带接入")
        self.assertEqual(r_ptr["lineage"]["confidence"], "低")
        self.assertEqual(r_pc["lineage"]["confidence"], "低")

        # Mobile cues from RDAP or ip-api behave identically and stay capped at 低 on wholesale ASN.
        r_rdap = run_verdict(**base, ip_rdap={"handle": "M", "name": "MOBILE-POOL"})
        r_api = run_verdict(**base, ip_api={"mobile": True}, proxycheck={"type": "Wireless"})
        self.assertEqual(r_rdap["lineage"]["label"], "疑似移动接入")
        self.assertEqual(r_api["lineage"]["label"], "疑似移动接入")
        self.assertEqual(r_api["lineage"]["confidence"], "低")

        # Wholesale ASN alone without downstream access evidence classifies as hosting/transit.
        r_alone = run_verdict(**base)
        self.assertEqual(r_alone["lineage"]["label"], "疑似机房或托管")

    def test_no_bare_word_brand_false_positive_and_out_of_market_conflict(self):
        # 'Spectrum Medical' on an unrelated ASN must NOT trigger Charter Spectrum broadband.
        med = run_verdict(
            ip_rdap={"handle": "NET-MED", "name": "SPECTRUM-MED", "entities": [{"roles": ["registrant"], "fn": ["Spectrum Medical Inc"]}]},
            ptr="lab.spectrum.example.invalid",
            network_info={"asns": [64500]},
            as_overview={"holder": "SPECTRUM-MED - Spectrum Medical Inc"},
        )
        self.assertEqual(med["lineage"]["label"], "证据不足")

        # Out-of-market domestic carrier (JP AS2527 appearing in US) must flag conflict.
        oom = run_verdict(
            network_info={"asns": [2527]},
            region_routing={"registry_country": "US", "geo_country": "US"},
            ping0_cn_telemetry={"ip_type": "家庭宽带 IP"},
        )
        self.assertTrue(any("不视为当地自营家宽" in c for c in oom["conflicts"]))
        self.assertNotIn("Ping0", oom["lineage"]["signals"].get("宽带接入特征", []))

    def test_high_confidence_requires_fcrdns_for_fixed_and_excludes_mixed_telecom(self):
        fixed_base = dict(
            ip_rdap={"handle": "HKCABLE", "name": "HKCABLE-BROADBAND", "entities": [{"roles": ["registrant"], "fn": ["i-CABLE Network Limited"]}]},
            as_overview={"holder": "HKCABLE-AS-AP Hong Kong Cable Television Ltd."},
            network_info={"asns": [9908]},
            region_routing={"registry_country": "HK", "geo_country": "HK"},
            peeringdb={"info_type": "Cable/DSL/ISP", "ix_count": 3, "fac_count": 4},
            ptr="125-59-104-111.hkcable.com.hk",
            proxycheck={"proxy": "no", "type": "Residential"},
        )
        no_fc = run_verdict(**fixed_base)
        self.assertEqual(no_fc["lineage"]["confidence"], "中")
        with_fc = run_verdict(**fixed_base, fcrdns={"status": "ok", "verified": True})
        self.assertEqual(with_fc["lineage"]["confidence"], "高")

        # Mixed fixed/corp telecom (JP AS2527) never elevates to 高 even with FCrDNS=True.
        mixed = run_verdict(
            ip_rdap={"handle": "SONET", "name": "SO-NET", "entities": [{"roles": ["registrant"], "fn": ["Sony Network Communications Inc."]}]},
            as_overview={"holder": "SONET - Sony Network Communications Inc."},
            network_info={"asns": [2527]},
            region_routing={"registry_country": "JP", "geo_country": "JP"},
            peeringdb={"info_type": "Cable/DSL/ISP", "ix_count": 5, "fac_count": 8},
            ptr="182-171-80-193.tokyo.ap.nuro.jp",
            fcrdns={"status": "ok", "verified": True},
            proxycheck={"proxy": "no", "type": "Residential"},
        )
        self.assertEqual(mixed["lineage"]["label"], "疑似宽带接入")
        self.assertEqual(mixed["lineage"]["confidence"], "中")
        self.assertEqual(mixed["lineage"]["grade"], "A")

    def test_dual_axis_intuitive_grades_and_slash24_overrides_proxycheck_business(self):
        # 1. HKT Netvigator (119.237.242.186 pattern): full /24 100% dynamic PTR with zero slicing
        #    beats single-source proxycheck="Business" -> ① A+ lineage (高), B risk on single-source Residential Proxy.
        hkt = run_verdict(
            {
                "bl.blocklist.de": {"state": "not_listed"},
                "dnsbl.dronebl.org": {"state": "not_listed"},
                "bl.spamcop.net": {"state": "not_listed"},
                "psbl.surriel.com": {"state": "not_listed"},
                "dnsbl-1.uceprotect.net": {"state": "not_listed"},
                "all.s5h.net": {"state": "not_listed"},
                "torexit.dan.me.uk": {"state": "not_listed"},
            },
            ip_rdap={"handle": "119.237.0.0 - 119.237.255.255", "name": "NETVIGATOR"},
            as_overview={"holder": "HKTIMS-AP - HKT Limited"},
            network_info={"asns": [4760]},
            region_routing={"registry_country": "HK", "geo_country": "HK"},
            peeringdb={"info_type": "Cable/DSL/ISP", "ix_count": 2, "fac_count": 0},
            ptr="n119237242186.netvigator.com",
            fcrdns={"status": "ok", "verified": True},
            deep_slash24_ptr={"neighborhood_type": "dynamic", "neighborhood_ratio": 1.0, "detected_slicing": None},
            proxycheck={"proxy": "no", "type": "Business", "risk": 0},
            ip_api={"proxy": False, "hosting": False, "mobile": False},
            scamalytics={"score": 1, "risk": "low", "Residential Proxy": "Yes"},
        )
        self.assertEqual(hkt["lineage"]["label"], "疑似宽带接入")
        self.assertEqual(hkt["lineage"]["confidence"], "高")
        self.assertEqual(hkt["lineage"]["grade"], "A+")
        self.assertTrue(hkt["lineage"]["archetype_hint"].startswith("①"))
        self.assertEqual(hkt["risk"]["label"], "存在风险信号")
        self.assertEqual(hkt["risk"]["grade"], "B")

        # 2. Corporate sliced VPS (NURO Biz pattern): /28 slicing -> ③ B+ lineage, CleanIP airport -> C risk.
        nuro = run_verdict(
            {"bl.blocklist.de": {"state": "not_listed"}},
            ip_rdap={"handle": "SONET", "name": "SO-NET", "entities": [{"roles": ["registrant"], "fn": ["Sony Network Communications Inc."]}]},
            as_overview={"holder": "SONET - Sony Network Communications Inc."},
            network_info={"asns": [2527]},
            region_routing={"registry_country": "JP", "geo_country": "JP"},
            ptr="182-171-80-193.tokyo.ap.nuro.jp",
            fcrdns={"status": "ok", "verified": False},
            deep_slash24_ptr={"neighborhood_type": "dynamic", "neighborhood_ratio": 0.92, "detected_slicing": "/28 (16-IP blocks)"},
            proxycheck={"proxy": "no", "type": "Business"},
            cleanip_cn_telemetry={"airport_status": "yes"},
        )
        self.assertEqual(nuro["lineage"]["grade"], "B+")
        self.assertTrue(nuro["lineage"]["archetype_hint"].startswith("③"))
        self.assertEqual(nuro["risk"]["grade"], "C")

        # 3. Spoofed shell ASN -> ⑥ D lineage; clean 6+ DNSBL + 3 proxy denials -> A+ risk.
        shell = run_verdict(
            {
                "bl.blocklist.de": {"state": "not_listed"},
                "dnsbl.dronebl.org": {"state": "not_listed"},
                "bl.spamcop.net": {"state": "not_listed"},
                "psbl.surriel.com": {"state": "not_listed"},
                "dnsbl-1.uceprotect.net": {"state": "not_listed"},
                "all.s5h.net": {"state": "not_listed"},
            },
            ip_rdap={"handle": "NET-38", "name": "COGENT-A", "entities": [{"roles": ["registrant"], "fn": ["Cogent Communications, LLC"]}]},
            as_overview={"holder": "SHELL-AS - Shell LLC"},
            network_info={"asns": [214483]},
            region_routing={"rir_mismatch": True},
            peeringdb={"info_type": "Cable/DSL/ISP", "ix_count": 0, "fac_count": 2},
            proxycheck={"proxy": "no", "type": "Hosting"},
            ip_api={"proxy": False},
            scamalytics={"Public Proxy": "No", "Web Proxy": "No", "Residential Proxy": "No", "Anonymizing VPN": "No", "Tor Exit Node": "No"},
        )
        self.assertEqual(shell["lineage"]["grade"], "D")
        self.assertTrue(shell["lineage"]["archetype_hint"].startswith("⑥"))
        self.assertEqual(shell["risk"]["grade"], "A+")

    def test_ping0_moderate_sharing_and_slash28_spike_detection(self):
        self.assertEqual(parse_ping0_sharing("100 - 1000 (风险)"), (100, "风险"))
        self.assertEqual(parse_ping0_sharing("1-5 (非高风险)"), (1, None))
        self.assertEqual(parse_ping0_sharing("1-10 (极好)"), (1, None))

        clean_zones = {
            "bl.blocklist.de": {"state": "not_listed"},
            "dnsbl.dronebl.org": {"state": "not_listed"},
            "bl.spamcop.net": {"state": "not_listed"},
            "psbl.surriel.com": {"state": "not_listed"},
            "dnsbl-1.uceprotect.net": {"state": "not_listed"},
            "all.s5h.net": {"state": "not_listed"},
        }
        kt = run_verdict(
            clean_zones,
            **PROXY_NO,
            ping0_cn_telemetry={"shared_users": "100 - 1000 (风险)", "shared_users_min": 100, "shared_users_tier": "风险", "risk": "32%"},
            deep_slash28_ping0_contrast={
                "175.194.35.5": {"shared_users": "1 - 10 (极好)", "shared_users_min": 1},
                "175.194.35.9": {"shared_users": "1 - 10 (极好)", "shared_users_min": 1},
            },
        )
        self.assertEqual(kt["risk"]["label"], "存在风险信号")
        self.assertEqual(kt["risk"]["grade"], "B")
        self.assertTrue(any("单点可能已被用作共享节点" in s for s in kt["risk"]["reasons"]))

    def test_apnic_org_fallback_and_ipv6_enriched_verdict(self):
        # ETPI APNIC RDAP lacking registrant -> uses technical org "Eastern Telecom IP Networks" (zero false conflict).
        etpi = run_verdict(
            ip_rdap={
                "handle": "49.157.47.0 - 49.157.47.255",
                "name": "DSL-Network",
                "entities": [{"roles": ["technical"], "fn": ["Eastern Telecom IP Networks"]}],
            },
            as_overview={"holder": "ETPI-IDS-AS-AP - Eastern Telecoms Phils., Inc."},
            network_info={"asns": [9658]},
            region_routing={"registry_country": "PH", "geo_country": "PH"},
            ptr="155.47.157.49.dsl.static.eastern-tele.com",
        )
        self.assertTrue(etpi["lineage"]["meta"]["asn_rdap_org_match"])
        self.assertFalse(any("不一致" in c for c in etpi["conflicts"]))

        # China Telecom IPv6 SLAAC consumer broadband -> A+ lineage (中), AI geo note for CN, risk 未评估.
        ct6 = run_verdict(
            ip_version=6,
            ip_rdap={"handle": "240e:300::/24", "name": "CT-IPV6-BROADBAND-ADDRESS"},
            rir_whois={"records": ["descr: Chinatelecom IPv6 address for fixed broadband"]},
            as_overview={"holder": "CHINANET-BACKBONE No.31,Jin-rong Street"},
            network_info={"asns": [4134]},
            peeringdb={"info_type": "Cable/DSL/ISP", "ix_count": 5, "fac_count": 10},
            region_routing={"registry_country": "CN", "geo_country": None},
            ipv6_profile={"prefix64": "240e:386:db94:1200::/64", "iid_kind": "randomized_slaac", "summary": "随机化 64 位接口标识"},
            source_status={"ptr": {"state": "empty"}},
            ip_api={"proxy": False, "hosting": False, "mobile": False},
        )
        self.assertEqual(ct6["lineage"]["label"], "疑似宽带接入")
        self.assertEqual(ct6["lineage"]["confidence"], "中")
        self.assertEqual(ct6["lineage"]["grade"], "A+")
        self.assertTrue(ct6["lineage"]["meta"]["asn_rdap_org_match"])
        self.assertTrue(any("AI 平台" in s for s in ct6["lineage"]["reasons"]))
        self.assertEqual(ct6["risk"]["label"], "未评估")

        # IPv6 with explicit proxycheck proxy=yes surfaces risk signal.
        v6_proxy = run_verdict(ip_version=6, proxycheck={"proxy": "yes", "type": "VPN"})
        self.assertEqual(v6_proxy["risk"]["label"], "存在风险信号")
        self.assertEqual(v6_proxy["risk"]["grade"], "B")

        # Global cloud/Anycast (Google AS15169) with geo country_mismatch must stay C cloud/DC, NEVER ⑥ D shell ASN.
        g_anycast = run_verdict(
            ip_version=6,
            ip_rdap={"handle": "NET6-GOGL", "name": "GOOGLE-IPV6", "entities": [{"roles": ["registrant"], "fn": ["Google LLC"]}]},
            as_overview={"holder": "GOOGLE - Google LLC"},
            network_info={"asns": [15169]},
            region_routing={"registry_country": "US", "geo_country": "CA", "country_mismatch": True},
            peeringdb={"info_type": "Content", "ix_count": 152, "fac_count": 135},
        )
        self.assertEqual(g_anycast["lineage"]["grade"], "C")
        self.assertEqual(g_anycast["lineage"]["archetype_hint"], "机房 / 数据中心 / 云基础设施")


if __name__ == "__main__":
    unittest.main()
