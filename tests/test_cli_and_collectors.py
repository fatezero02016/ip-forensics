"""End-to-end offline tests for CLI, collectors, PeeringDB, FCrDNS, and Fake-IP RWHOIS."""

import csv
import io
import json
import socket
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "skills" / "ipinfo" / "scripts"))
import ip_forensics as app

V4 = "1.1.1.1"
V6 = "2001:4860:4860::8888"


class TransportTests(unittest.TestCase):
    def test_ripestat_semaphore_caps_concurrency_at_8(self):
        release = threading.Event()
        ready = threading.Event()
        lock = threading.Lock()
        active = peak = 0

        def reply(url, **kw):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
                if active == 8:
                    ready.set()
            try:
                self.assertTrue(release.wait(5))
                return 200, url, '{"status":"ok","data":{}}'
            finally:
                with lock:
                    active -= 1

        with patch.object(app, "http_get_full", side_effect=reply), ThreadPoolExecutor(16) as pool:
            jobs = [pool.submit(app.fetch_json, "https://stat.ripe.net/data/test") for _ in range(16)]
            try:
                self.assertTrue(ready.wait(3))
                self.assertFalse(app._RIPE_SLOTS.acquire(blocking=False))
            finally:
                release.set()
            self.assertTrue(all(j.result()["status"] == "ok" for j in jobs))
        self.assertEqual(peak, 8)


class CollectorAndCliTests(unittest.TestCase):
    def setUp(self):
        def stub(obj, key, **kw):
            p = patch.object(obj, key, **kw)
            self.addCleanup(p.stop)
            return p.start()

        self.open = stub(app.urllib.request, "urlopen", side_effect=AssertionError("real HTTP"))
        self.connect = stub(socket, "create_connection", side_effect=AssertionError("real TCP"))
        self.resolve = stub(socket, "getaddrinfo", side_effect=AssertionError("real DNS"))
        self.ptr = stub(socket, "gethostbyaddr", side_effect=socket.timeout("timeout"))
        self._whois_patch = patch.object(app, "tcp_whois_ex", return_value=("ERROR: timeout", None))
        self.addCleanup(self._whois_patch.stop)
        self.whois = self._whois_patch.start()
        self.fetch = stub(app, "fetch_json", return_value={"error": "timed out"})

    def tearDown(self):
        self.open.assert_not_called()

    def test_invalid_and_private_ips_never_touch_network(self):
        for bad in ("bad", "127.0.0.1", "10.0.0.1", "100.64.0.1", "198.18.0.1", "::1", "fe80::1%eth0", "::ffff:1.1.1.1"):
            self.assertIn("error", app.inspect_ip(bad, deep=True))
        self.fetch.assert_not_called()
        self.whois.assert_not_called()

    def test_rwhois_fakeip_bypass_ipv6_literal_and_ssrf_block(self):
        self.resolve.side_effect = None
        self.resolve.return_value = [(2, 1, 6, "", ("198.18.1.16", 4321))]
        # Private fallback rejected when DoH fails
        self.assertIn("non-public", app.rwhois_query("private.invalid", 4321, V4))
        self.assertIn("unsupported", app.rwhois_query("example.invalid", 80, V4))
        self.assertIn("non-public", app.rwhois_query("[::1]", 4321, V4))

        class _FakeSock:
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def settimeout(self, t):
                pass
            def sendall(self, data):
                pass
            def recv(self, n):
                return b"network:Org-Name:Example Colo\n%ok\n"

        self.connect.side_effect = None
        self.connect.return_value = _FakeSock()
        with patch.object(app, "doh_resolve", return_value={
            "Status": 0,
            "Question": [{"type": 1, "name": "rwhois.cogentco.com."}],
            "Answer": [{"type": 1, "name": "rwhois.cogentco.com.", "data": "66.28.0.14"}],
        }):
            out = app.rwhois_query("rwhois.cogentco.com", 4321, V4)
        self.assertIn("Example Colo", out)
        self.connect.assert_called_once_with(("66.28.0.14", 4321), timeout=10)
        self.connect.reset_mock()
        out6 = app.rwhois_query("[2001:4860:4860::8888]", 4321, V4)
        self.assertIn("Example Colo", out6)
        self.connect.assert_called_once_with(("2001:4860:4860::8888", 4321), timeout=10)

    def test_404_empty_semantics_and_rdap_parent_hop2_partial(self):
        def reply(url, *args, **kw):
            if "rdap.org" in url:
                return {
                    "_final_url": "https://rdap.arin.net/registry/ip/" + V4,
                    "handle": "CHILD", "name": "CHILD-NET", "country": "US",
                    "startAddress": "1.1.1.0", "endAddress": "1.1.1.255",
                    "links": [{"rel": "up", "href": "https://rdap.arin.net/registry/ip/p1"}],
                }
            if url.endswith("/p1"):
                return {
                    "_final_url": url, "handle": "P1", "name": "PARENT1",
                    "startAddress": "1.0.0.0", "endAddress": "1.255.255.255",
                    "links": [{"rel": "up", "href": "https://rdap.arin.net/registry/ip/p2"}],
                }
            if url.endswith("/p2"):
                return {"_status": 500, "error": "HTTP Error 500"}
            if "network-info" in url:
                return {"data": {"prefix": "1.1.1.0/24", "asns": [64500]}}
            if "peeringdb.com" in url:
                return {"data": []}
            if "shodan.io" in url:
                return {"_status": 404, "_error_body": '{"detail":"No information available"}', "error": "HTTP Error 404"}
            if "greynoise.io" in url:
                return {"_status": 404, "_error_body": '{"ip":"1.1.1.1","noise":false,"message":"IP not observed scanning the internet"}', "error": "HTTP Error 404"}
            return {"error": "timeout"}

        self.fetch.side_effect = reply
        r = app.inspect_ip(V4, web_scrape=False)
        self.assertEqual(len(r["ip_rdap_parents"]), 1)
        self.assertEqual(r["source_status"]["rdap_parents"]["state"], "partial")
        self.assertEqual(r["source_status"]["shodan_internetdb"]["state"], "empty")
        self.assertEqual(r["source_status"]["greynoise"]["state"], "empty")
        self.assertEqual(r["source_status"]["peeringdb"]["state"], "empty")

        # Generic HTML gateway 404 MUST remain error (never promoted to empty).
        def gateway_404(url, *args, **kw):
            if "shodan.io" in url or "greynoise.io" in url:
                return {"_status": 404, "_error_body": "<html>404 Not Found</html>", "error": "HTTP Error 404"}
            return {"error": "timeout"}

        self.fetch.side_effect = gateway_404
        r2 = app.inspect_ip(V4, web_scrape=False)
        self.assertEqual(r2["source_status"]["shodan_internetdb"]["state"], "error")
        self.assertEqual(r2["source_status"]["greynoise"]["state"], "error")

    def test_invalid_rdap_does_not_leak_country_and_rejects_abuse_or_unrelated_parent(self):
        # 1. Invalid ip_rdap range with JP abuse contact + APNIC WHOIS TW -> must pick TW/TWNIC, NOT JP!
        def bad_rdap_reply(url, *args, **kw):
            if "rdap.org" in url:
                return {
                    "_final_url": "https://rdap.apnic.net/ip/" + V4,
                    "handle": "WRONG", "name": "WRONG-JP", "country": "JP",
                    "startAddress": "198.51.100.0", "endAddress": "198.51.100.255",
                    "entities": [{"roles": ["abuse"], "vcardArray": ["vcard", [["adr", {"label": "Tokyo\nJapan"}, "text", [""] * 7]]]}],
                }
            if "twnic.rdap.apnic.net" in url:
                return {"_final_url": url, "handle": "TW-OK", "name": "TWNIC-NET"}
            return {"error": "timeout"}

        self.fetch.side_effect = bad_rdap_reply
        self.whois.return_value = ("inetnum: 1.1.1.0 - 1.1.1.255\ncountry: TW\nsource: APNIC\n", None)
        r = app.inspect_ip(V4, web_scrape=False)
        self.assertEqual(r["source_status"]["ip_rdap"]["state"], "unknown")
        self.assertEqual(r["region_routing"]["registry_country"], "TW")
        self.assertEqual(r["region_routing"]["nir"], "TWNIC")

        # 2. Valid ip_rdap with abuse=Japan BEFORE registrant=Taiwan + unrelated parent CIDR -> TW & parent rejected.
        def abuse_first_reply(url, *args, **kw):
            if "rdap.org" in url:
                return {
                    "_final_url": "https://rdap.apnic.net/ip/" + V4,
                    "handle": "OK-TW", "name": "TW-NET",
                    "startAddress": "1.1.1.0", "endAddress": "1.1.1.255",
                    "entities": [
                        {"roles": ["abuse"], "vcardArray": ["vcard", [["adr", {"label": "Tokyo\nJapan"}, "text", [""] * 7]]]},
                        {"roles": ["registrant"], "vcardArray": ["vcard", [["adr", {"label": "Taipei\nTaiwan"}, "text", [""] * 7]]]},
                    ],
                    "links": [{"rel": "up", "href": "https://rdap.apnic.net/ip/unrelated"}],
                }
            if url.endswith("/unrelated"):
                return {
                    "_final_url": url, "handle": "UNREL", "name": "HOSTING-UNRELATED",
                    "startAddress": "198.51.100.0", "endAddress": "198.51.100.255",
                }
            return {"error": "timeout"}

        self.fetch.side_effect = abuse_first_reply
        self.whois.return_value = ("ERROR: timeout", None)
        r2 = app.inspect_ip(V4, web_scrape=False)
        self.assertEqual(r2["region_routing"]["registry_country"], "TW")
        self.assertEqual(r2["ip_rdap_parents"], [])
        self.assertEqual(r2["source_status"]["rdap_parents"]["state"], "unknown")

    def test_cleanip_ping0_html_parsers_and_proxycheck_type_only(self):
        # CleanIP negative + FAQ + empty generated_at
        with patch.object(app, "http_get", return_value=(
            200,
            "<html>CleanIP 评分 91 未检测到机场节点。什么是机场节点？报告生成 · </html>",
        )):
            c = app.fetch_cleanip(V4)
        self.assertEqual(c["score"], 91)
        self.assertEqual(c["airport_status"], "no")
        self.assertNotIn("airport_text", c)
        self.assertNotIn("generated_at", c)

        # CleanIP skeleton page with empty generated_at -> {} -> _observe marks unknown
        with patch.object(app, "http_get", return_value=(200, "<html>报告生成 · </html>")):
            skeleton = app.fetch_cleanip(V4)
        self.assertEqual(skeleton, {})
        dummy = {"ip": V4, "source_status": {}}
        self.assertEqual(app._observe(dummy, "cleanip_cn_telemetry", skeleton), {})
        self.assertEqual(dummy["source_status"]["cleanip_cn_telemetry"]["state"], "unknown")

        # CleanIP positive after FAQ picks the positive clause
        with patch.object(app, "http_get", return_value=(
            200,
            "<html>什么是机场节点？本地址已被标记为机场节点：多时区活动。</html>",
        )):
            c_pos = app.fetch_cleanip(V4)
        self.assertEqual(c_pos["airport_status"], "yes")
        self.assertIn("多时区活动", c_pos["airport_text"])

        # Ping0 bounded risk + year-immune sharing parser
        pad = " " * 5100
        with patch.object(app, "http_get", return_value=(
            200,
            f"<html>{pad}IP 类型 家庭宽带 IP 风控值 40% 共享人数 1-10 (低风险，2026 年统计) 原生 IP 原生 IP</html>",
        )):
            p0 = app.fetch_ping0(V4)
        self.assertEqual(p0["risk"], "40%")
        self.assertEqual(p0["shared_users_min"], 1)
        self.assertEqual(p0["shared_users_tier"], "低风险")

        # proxycheck with type="Hosting" and missing "proxy" key still marks ok and feeds lineage
        def pc_only(url, *args, **kw):
            if "proxycheck.io" in url:
                return {"status": "ok", V4: {"type": "Hosting"}}
            return {"error": "timeout"}

        self.fetch.side_effect = pc_only
        r_pc = app.inspect_ip(V4, web_scrape=False)
        self.assertEqual(r_pc["source_status"]["proxycheck"]["state"], "ok")
        self.assertEqual(r_pc["verdict"]["lineage"]["label"], "疑似机房或托管")

    def test_whois_truncation_partial_and_doh_ptr_primary(self):
        # 1. Partial WHOIS timeout reports partial instead of ok.
        class _TruncSock:
            def __init__(self):
                self.calls = 0
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def settimeout(self, t):
                pass
            def sendall(self, data):
                pass
            def recv(self, n):
                self.calls += 1
                if self.calls == 1:
                    return b"inetnum: 1.1.1.0 - 1.1.1.255\ncountry: AU\n"
                raise socket.timeout("timed out")

        self.connect.side_effect = None
        self.connect.return_value = _TruncSock()
        self._whois_patch.stop()
        try:
            raw, trunc = app.tcp_whois_ex("whois.apnic.net", 43, V4, timeout=5)
        finally:
            self.whois = self._whois_patch.start()
        self.assertIn("country: AU", raw)
        self.assertIn("truncated", trunc)
        rec = {"source_status": {}}
        app._whois_status(rec, "rir_whois", raw, trunc)
        self.assertEqual(rec["source_status"]["rir_whois"]["state"], "partial")
        self.assertEqual(rec["source_status"]["rir_whois"]["cause"], "timeout")

        # 2. DoH PTR primary returns ok/empty without touching OS socket.gethostbyaddr, and skips OS on HTTP 429.
        self.ptr.reset_mock()
        with patch.object(app, "doh_resolve", return_value={
            "Status": 0,
            "Question": [{"type": 12, "name": "1.1.1.1.in-addr.arpa."}],
            "Answer": [{"type": 12, "name": "1.1.1.1.in-addr.arpa.", "data": "one.one.one.one."}],
        }):
            self.assertEqual(app.ptr_observation(V4), ("ok", "one.one.one.one"))
        self.ptr.assert_not_called()

        with patch.object(app, "doh_resolve", return_value={"Status": 3}):
            self.assertEqual(app.ptr_observation(V4), ("empty", None))
        self.ptr.assert_not_called()

        with patch.object(app, "doh_resolve", return_value={"_status": 429, "error": "HTTP Error 429"}):
            self.assertEqual(app.ptr_observation(V4), ("unknown", None))
        self.ptr.assert_not_called()

    def test_ipv6_basic_extracts_entity_country_and_verifies_fcrdns(self):
        def reply(url, *args, **kw):
            if "rdap.org" in url:
                return {
                    "_final_url": "https://rdap.arin.net/registry/ip/" + V6,
                    "handle": "NET6-GOGL", "name": "GOOGLE-IPV6",
                    "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [
                        ["fn", {}, "text", "Google LLC"],
                        ["adr", {"label": "Mountain View\nCA\nUnited States"}, "text", ["", "", "", "", "", "", ""]],
                    ]]}],
                }
            if "dns.google/resolve" in url and "type=PTR" in url:
                return {"Status": 0, "Answer": [{"type": 12, "data": "dns.google."}]}
            if "dns.google/resolve" in url and "type=AAAA" in url:
                return {"Status": 0, "Answer": [{"type": 28, "name": "dns.google", "data": V6}]}
            return {"error": "timeout"}

        self.fetch.side_effect = reply
        r = app.inspect_ip(V6, deep=True)
        self.assertEqual(r["region_routing"]["registry_country"], "US")
        self.assertEqual(r["ptr"], "dns.google")
        self.assertTrue(r["fcrdns"]["verified"])
        self.assertEqual(r["verdict"]["lineage"]["label"], "疑似机房或托管")
        self.assertEqual(r["verdict"]["risk"]["label"], "未评估")

    def test_ipv6_iana_fallback_and_enriched_collection(self):
        v6_cn = "240e:386:db94:1200:947e:8e5b:cc6d:a778"

        def reply(url, *args, **kw):
            if "rdap.org" in url:
                return {"_status": -1, "error": "ERROR: timed out"}
            if "rdap.apnic.net/ip/" in url:
                return {
                    "_final_url": url,
                    "handle": "240e:300::/24",
                    "name": "CT-IPV6-BROADBAND-ADDRESS",
                    "country": "CN",
                }
            if "network-info" in url:
                return {"data": {"prefix": "240e:380::/29", "asns": [4134]}}
            if "as-overview" in url:
                return {"data": {"holder": "CHINANET-BACKBONE No.31,Jin-rong Street", "block": {"desc": "Assigned by APNIC"}}}
            if "peeringdb.com" in url:
                return {"data": [{"asn": 4134, "name": "China Telecom", "info_type": "Cable/DSL/ISP", "ix_count": 5, "fac_count": 10}]}
            if "ip-api.com" in url:
                return {"status": "success", "query": v6_cn, "countryCode": "CN", "as": "AS4134 CHINANET", "mobile": False, "proxy": False, "hosting": False}
            if "dns.google/resolve" in url and "type=PTR" in url:
                return {"Status": 3}
            return {"error": "timeout"}

        def fake_whois(host, port, query, **kw):
            if host == "whois.iana.org":
                return "whois:        whois.apnic.net\n", None
            if host == "whois.apnic.net":
                return "inet6num: 240e:300::/24\ndescr: Chinatelecom IPv6 address for fixed broadband\ncountry: CN\n", None
            return "ERROR: timeout", None

        self.fetch.side_effect = reply
        self.whois.side_effect = fake_whois
        r = app.inspect_ip(v6_cn, deep=True)
        self.assertEqual(r["region_routing"]["ip_rir"], "APNIC")
        self.assertEqual(r["region_routing"]["registry_country"], "CN")
        self.assertEqual(r["region_routing"]["geo_country"], "CN")
        self.assertEqual(r["ipv6_profile"]["iid_kind"], "randomized_slaac")
        self.assertEqual(r["verdict"]["lineage"]["label"], "疑似宽带接入")
        self.assertEqual(r["verdict"]["lineage"]["confidence"], "中")
        self.assertEqual(r["verdict"]["lineage"]["grade"], "A+")
        self.assertEqual(r["verdict"]["risk"]["label"], "未评估")

    def test_collect_deep_with_slicing_neighborhood_and_dead_zone(self):
        r = {"ip": "192.0.2.17", "ip_version": 4, "source_status": {}, "rwhois_referral": None}

        def fake_ptr(addr):
            last = int(addr.split(".")[-1])
            if last % 16 in (0, 15):
                return "empty", None
            if last == 1:
                return "ok", "mail.corp.co.jp"
            return "ok", f"192-0-2-{last}.tokyo.ap.nuro.jp"

        with patch.object(app, "ptr_observation", side_effect=fake_ptr), \
             patch.object(app, "fetch_json", return_value={"ports": [22, 443], "hostnames": ["x.invalid"]}), \
             patch.object(app, "query_nir_details", return_value={"nir": "JPNIC", "records": ["[Organization] Corp"]}):
            app._collect_deep(r, web_scrape=False, ip_rir="APNIC", effective_country="JP",
                              nir_cc="JP", nir_entry=app.NIR_MAP["JP"])
        self.assertTrue(r["deep_slash24_ptr"]["detected_slicing"].startswith("/28"))
        self.assertEqual(r["deep_slash24_ptr"]["neighborhood_type"], "dynamic")
        self.assertIn("192.0.2.1 (mail.corp.co.jp) [JPNIC]", r["deep_regional_slash24_neighbors"])

        # Dead reverse zone short-circuits at 32 probes even with 1 stray empty reply (31/32 unknown).
        calls = []
        def mostly_fail(addr):
            calls.append(addr)
            return ("empty", None) if addr.endswith(".176") else ("unknown", None)

        with patch.object(app, "ptr_observation", side_effect=mostly_fail):
            dead = app.scan_slash24_ptrs("192.0.2.1")
        self.assertTrue(dead["dead_reverse_zone"])
        self.assertEqual(len(calls), 32)

    def test_cli_batch_claimed_country_and_exports(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            files = [base / ("out." + ext) for ext in ("json", "md", "html", "csv")]
            argv = ["cli", V6, "bad", V4, V6, "--country", "us", "--table", "--no-web-scrape"]
            for opt, p in zip(("--json", "--markdown", "--html", "--csv"), files):
                argv.extend([opt, str(p)])
            out = io.StringIO()
            with redirect_stdout(out), patch.object(sys, "argv", argv):
                self.assertEqual(app.main(), 1)
            rows = json.loads(files[0].read_text(encoding="utf-8"))
            self.assertEqual([r["ip"] for r in rows], [V6, "bad", V4, V6])
            self.assertEqual(rows[0]["claimed_country"], "US")
            self.assertTrue(files[3].read_bytes().startswith(b"\xef\xbb\xbf"))
            with files[3].open(encoding="utf-8-sig", newline="") as f:
                self.assertEqual([row[0] for row in list(csv.reader(f))[1:]], [V6, "bad", V4, V6])

        # Invalid --country rejected before any lookups.
        with redirect_stderr(io.StringIO()), patch.object(sys, "argv", ["cli", V4, "--country", "USA"]):
            with self.assertRaises(SystemExit) as cm:
                app.main()
            self.assertEqual(cm.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
