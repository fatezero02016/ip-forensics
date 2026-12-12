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
        self.whois = stub(app, "tcp_whois", return_value="ERROR: timeout")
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
                    "links": [{"rel": "up", "href": "https://rdap.arin.net/registry/ip/p1"}],
                }
            if url.endswith("/p1"):
                return {
                    "_final_url": url, "handle": "P1", "name": "PARENT1",
                    "links": [{"rel": "up", "href": "https://rdap.arin.net/registry/ip/p2"}],
                }
            if url.endswith("/p2"):
                return {"_status": 500, "error": "HTTP Error 500"}
            if "network-info" in url:
                return {"data": {"prefix": "1.1.1.0/24", "asns": [64500]}}
            if "peeringdb.com" in url:
                return {"data": []}
            if "shodan.io" in url or "greynoise.io" in url:
                return {"_status": 404, "error": "HTTP Error 404: Not Found"}
            return {"error": "timeout"}

        self.fetch.side_effect = reply
        r = app.inspect_ip(V4, web_scrape=False)
        self.assertEqual(len(r["ip_rdap_parents"]), 1)
        self.assertEqual(r["source_status"]["rdap_parents"]["state"], "partial")
        self.assertEqual(r["source_status"]["shodan_internetdb"]["state"], "empty")
        self.assertEqual(r["source_status"]["greynoise"]["state"], "empty")
        self.assertEqual(r["source_status"]["peeringdb"]["state"], "empty")

    def test_ipv6_basic_extracts_entity_country_and_verifies_fcrdns(self):
        self.ptr.side_effect = None
        self.ptr.return_value = ("dns.google", [], [])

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
            if "dns.google/resolve" in url:
                return {"Status": 0, "Answer": [{"type": 28, "name": "dns.google", "data": V6}]}
            return {"error": "timeout"}

        self.fetch.side_effect = reply
        r = app.inspect_ip(V6, deep=True)
        self.assertEqual(r["region_routing"]["registry_country"], "US")
        self.assertTrue(r["fcrdns"]["verified"])
        self.assertEqual(r["verdict"]["lineage"]["label"], "疑似机房或托管")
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

        # Dead reverse zone short-circuits at 32 probes.
        calls = []
        def all_fail(addr):
            calls.append(addr)
            return "unknown", None

        with patch.object(app, "ptr_observation", side_effect=all_fail):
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
