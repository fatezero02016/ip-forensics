"""Offline unit tests for 10-zone DoH DNSBL, FCrDNS, and /24 PTR profiling."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "skills" / "ipinfo" / "scripts"))
from dns_checks import (
    DNSBLS,
    classify_dnsbl,
    classify_ptr_host,
    detect_subnet_slicing,
    ptr_base_domain,
    summarize_dnsbl,
    summarize_slash24_ptrs,
    verify_fcrdns_payload,
)


def a_resp(*addrs, name=None, qname=None):
    rows = [{"type": 1, "data": addr, **({"name": name} if name else {})} for addr in addrs]
    payload = {"Status": 0, "Answer": rows}
    if qname is not None:
        payload["Question"] = [{"type": 1, "name": qname}]
    return payload


class DnsChecksTests(unittest.TestCase):
    def test_all_ten_zones_and_tiers(self):
        expected = {
            "zen.spamhaus.org": ("127.0.0.4", "listed", "abuse"),
            "pbl.spamhaus.org": ("127.0.0.10", "policy", "policy"),
            "b.barracudacentral.org": ("127.0.0.2", "listed", "abuse"),
            "bl.blocklist.de": ("127.0.0.2", "listed", "abuse"),
            "dnsbl.dronebl.org": ("127.0.0.8", "listed", "abuse"),
            "bl.spamcop.net": ("127.0.0.2", "listed", "mail"),
            "psbl.surriel.com": ("127.0.0.2", "listed", "mail"),
            "dnsbl-1.uceprotect.net": ("127.0.0.2", "listed", "mail"),
            "all.s5h.net": ("127.0.0.2", "listed", "mail"),
            "torexit.dan.me.uk": ("127.0.0.100", "tor", "tor"),
        }
        self.assertCountEqual(DNSBLS, expected)
        for zone, (code, state, tier) in expected.items():
            with self.subTest(zone=zone):
                res = classify_dnsbl(zone, a_resp(code))
                self.assertEqual(res["state"], state)
                self.assertEqual(res["tier"], tier)

    def test_restricted_vs_open_nxdomain_and_spamhaus_refusal(self):
        for z in ("bl.blocklist.de", "psbl.surriel.com", "bl.spamcop.net"):
            res = classify_dnsbl(z, {"Status": 3})
            self.assertEqual(res["state"], "not_listed")
            self.assertFalse(res.get("restricted"))
        for z in ("zen.spamhaus.org", "pbl.spamhaus.org", "b.barracudacentral.org"):
            res = classify_dnsbl(z, {"Status": 3})
            self.assertEqual(res["state"], "unknown")
            self.assertTrue(res.get("restricted"))
        refused = classify_dnsbl("zen.spamhaus.org", a_resp("127.255.255.254"))
        self.assertEqual(refused["state"], "unknown")
        self.assertTrue(refused.get("restricted"))

    def test_dnsbl_rejects_mismatched_question_refusal_truncated_and_dead_sorbs(self):
        q = "4.3.2.1.bl.blocklist.de"
        self.assertEqual(classify_dnsbl("bl.blocklist.de", a_resp("127.0.0.2", name=q + ".", qname=q + "."), q)["state"], "listed")
        self.assertEqual(classify_dnsbl("bl.blocklist.de", a_resp("127.0.0.2", name="9.9.9.9.bl.blocklist.de", qname=q), q)["state"], "unknown")
        self.assertEqual(classify_dnsbl("dnsbl.sorbs.net", a_resp("127.0.0.2"))["state"], "unknown")
        self.assertEqual(classify_dnsbl("bl.spamcop.net", dict(a_resp("127.0.0.2"), TC=True))["state"], "unknown")
        self.assertEqual(classify_dnsbl("bl.spamcop.net", {"Status": 2})["state"], "unknown")
        self.assertEqual(classify_dnsbl("bl.spamcop.net", {"error": "timeout"})["state"], "unknown")

    def test_summarize_dnsbl_separates_tiers_and_restricted_unknowns(self):
        rows = {
            "bl.blocklist.de": classify_dnsbl("bl.blocklist.de", a_resp("127.0.0.2")),
            "psbl.surriel.com": classify_dnsbl("psbl.surriel.com", a_resp("127.0.0.2")),
            "bl.spamcop.net": classify_dnsbl("bl.spamcop.net", {"Status": 3}),
            "pbl.spamhaus.org": classify_dnsbl("pbl.spamhaus.org", a_resp("127.0.0.10")),
            "torexit.dan.me.uk": classify_dnsbl("torexit.dan.me.uk", a_resp("127.0.0.100")),
            "zen.spamhaus.org": classify_dnsbl("zen.spamhaus.org", {"Status": 3}),
            "all.s5h.net": classify_dnsbl("all.s5h.net", {"error": "timeout"}),
        }
        s = summarize_dnsbl(rows)
        self.assertEqual(s["total"], 7)
        self.assertEqual(s["checked"], 5)
        self.assertEqual(s["listed"], 2)
        self.assertEqual(s["abuse_listed"], 1)
        self.assertEqual(s["mail_listed"], 1)
        self.assertEqual(s["policy"], 1)
        self.assertEqual(s["tor"], 1)
        self.assertEqual(s["unknown"], 2)
        self.assertEqual(s["restricted_unknown"], 1)
        self.assertEqual(s["error_unknown"], 1)

    def test_fcrdns_ipv4_ipv6_cname_and_mismatch(self):
        ok4 = verify_fcrdns_payload("192.0.2.10", "host.example.net", {
            "Status": 0,
            "Question": [{"type": 1, "name": "host.example.net."}],
            "Answer": [
                {"type": 5, "name": "host.example.net.", "data": "alias.example.net."},
                {"type": 1, "name": "alias.example.net.", "data": "192.0.2.10"},
            ],
        })
        self.assertTrue(ok4["verified"])
        mismatch = verify_fcrdns_payload("192.0.2.10", "host.example.net", {
            "Status": 0, "Answer": [{"type": 1, "name": "host.example.net", "data": "198.51.100.1"}]
        })
        self.assertEqual(mismatch["status"], "ok")
        self.assertFalse(mismatch["verified"])
        ok6 = verify_fcrdns_payload("2001:4860:4860::8888", "dns.google", {
            "Status": 0, "Answer": [{"type": 28, "name": "dns.google", "data": "2001:4860:4860:0:0:0:0:8888"}]
        })
        self.assertTrue(ok6["verified"])
        nx = verify_fcrdns_payload("192.0.2.10", "stale.example.net", {"Status": 3})
        self.assertFalse(nx["verified"])

    def test_ptr_classification_and_base_domain(self):
        self.assertEqual(ptr_base_domain("182-171-80-193.tokyo.ap.nuro.jp"), "nuro.jp")
        self.assertEqual(ptr_base_domain("125-59-104-111.hkcable.com.hk"), "hkcable.com.hk")
        self.assertEqual(classify_ptr_host("c-73-1-2-3.hsd1.ca.comcast.net")[0], "dynamic")
        self.assertEqual(classify_ptr_host("ec2-1-2-3-4.compute-1.amazonaws.com")[0], "hosting")
        self.assertEqual(classify_ptr_host("vps123.example.invalid")[0], "hosting")
        self.assertEqual(classify_ptr_host("exit01.tor.example.invalid")[0], "anon")
        self.assertEqual(classify_ptr_host("lte-12-34.carrier.example.invalid")[0], "mobile")
        self.assertEqual(classify_ptr_host("static-biz-1.example.invalid")[0], "static")

    def test_slash24_summary_detects_slicing_and_neighborhood_majority(self):
        obs = []
        for i in range(256):
            if i % 16 in (0, 15):
                obs.append(("empty", None))
            else:
                obs.append(("ok", f"vps-{i}.example-cloud.invalid"))
        s = summarize_slash24_ptrs("192.0.2", obs)
        self.assertTrue(s["detected_slicing"].startswith("/28"))
        self.assertEqual(s["neighborhood_type"], "hosting")
        self.assertEqual(s["neighborhood_ratio"], 1.0)
        self.assertFalse(s["dead_reverse_zone"])

        dead = summarize_slash24_ptrs("192.0.2", [("unknown", None)] * 32, dead_reverse_zone=True)
        self.assertTrue(dead["dead_reverse_zone"])
        self.assertIsNone(dead["detected_slicing"])
        self.assertEqual(detect_subnet_slicing([i for i in range(256) if i % 16 in (0, 15)])[:3], "/28")


if __name__ == "__main__":
    unittest.main()
