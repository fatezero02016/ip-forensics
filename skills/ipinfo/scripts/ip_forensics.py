#!/usr/bin/env python3
"""
ip_forensics.py (v1.2.1) - Truly Global Passive OSINT & Network Forensics for IPv4.
Zero external dependencies (Python 3 standard library only).

Global Region-First Architecture:
  1. Validates public routable IPv4 (guards against RFC1918/CGNAT/bogon).
  2. Identifies authoritative RIR via IANA RDAP bootstrap (rdap.org) +
     authoritative IANA WHOIS (whois.iana.org) fallback — ZERO guessing.
  3. Routes WHOIS / RDAP / RWHOIS / NIR queries strictly to the matched
     regional databases across all 5 RIRs (ARIN, RIPE, APNIC, LACNIC, AFRINIC)
     and all 9 official NIRs (JPNIC, KRNIC/KISA, TWNIC, CNNIC, IDNIC, VNNIC,
     IRINN, NIC.br/Registro.br, NIC.mx), with smart multi-encoding decoding.
  4. Detects BOTH Cross-RIR Shell-ASN Mismatches (excluding legacy 16-bit ASNs)
     AND Registry-vs-GeoIP Country Mismatches (geofeed-painted leased blocks).
  5. Combines global threat/proxy intel (DoH DNSBL + Tor exit, Shodan,
     GreyNoise, OTX, Scamalytics, proxycheck, ip-api, ipinfo/ipwho.is) with
     optional China-outbound airport telemetry (CleanIP, Ping0).

Usage:
  python ip_forensics.py <IP> --deep
  python ip_forensics.py <IP1> <IP2> --json out.json
"""

import argparse
import concurrent.futures
import ipaddress
import json
import re
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

UA_BROWSER = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
UA_API = "curl/8.0"

DNSBLS = [
    "zen.spamhaus.org",
    "pbl.spamhaus.org",
    "b.barracudacentral.org",
    "bl.spamcop.net",
    "dnsbl.sorbs.net",
    "dul.dnsbl.sorbs.net",
    "dnsbl-1.uceprotect.net",
    "dnsbl.dronebl.org",
    "all.s5h.net",
    "torexit.dan.me.uk",
]

# Official National Internet Registries (NIRs) worldwide (APNIC 7 + LACNIC 2)
NIR_MAP: Dict[str, Dict[str, str]] = {
    "JP": {"nir": "JPNIC", "rir": "APNIC", "whois": "whois.nic.ad.jp", "mode": "jpnic"},
    "KR": {
        "nir": "KRNIC/KISA",
        "rir": "APNIC",
        "whois": "whois.kisa.or.kr",
        "rdap": "https://krnic.rdap.apnic.net/ip/{ip}",
        "mode": "kisa",
    },
    "TW": {
        "nir": "TWNIC",
        "rir": "APNIC",
        "rdap": "https://twnic.rdap.apnic.net/ip/{ip}",
        "mode": "apnic_rdap_nir",
    },
    "CN": {"nir": "CNNIC (via APNIC)", "rir": "APNIC", "mode": "apnic_mirror"},
    "ID": {"nir": "IDNIC (via APNIC)", "rir": "APNIC", "mode": "apnic_mirror"},
    "VN": {"nir": "VNNIC (via APNIC)", "rir": "APNIC", "mode": "apnic_mirror"},
    "IN": {"nir": "IRINN (via APNIC)", "rir": "APNIC", "mode": "apnic_mirror"},
    "BR": {
        "nir": "NIC.br/Registro.br",
        "rir": "LACNIC",
        "whois": "whois.registro.br",
        "rdap": "https://rdap.registro.br/ip/{ip}",
        "mode": "registro_br",
    },
    "MX": {
        "nir": "NIC.mx (via LACNIC)",
        "rir": "LACNIC",
        "whois": "whois.lacnic.net",
        "mode": "lacnic_mirror",
    },
}

RIR_WHOIS_SERVERS: Dict[str, Tuple[str, str]] = {
    "ARIN": ("whois.arin.net", "n + {ip}"),
    "RIPE": ("whois.ripe.net", "-B {ip}"),
    "APNIC": ("whois.apnic.net", "{ip}"),
    "LACNIC": ("whois.lacnic.net", "{ip}"),
    "AFRINIC": ("whois.afrinic.net", "-B {ip}"),
}

MULTI_PART_SLDS = {
    "co", "com", "net", "org", "ne", "or", "ac", "go", "gov", "edu", "res", "ad",
}


def decode_whois_bytes(raw: bytes, hint_country: str = "") -> str:
    """Decode raw WHOIS bytes cleanly across UTF-8, ISO-8859-1 (BR/EU/LATAM), CP949 (KR), EUC-JP (JP)."""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    cc = (hint_country or "").upper()
    candidates = []
    if cc == "KR":
        candidates = ["cp949", "euc-kr", "latin-1"]
    elif cc == "JP":
        candidates = ["iso2022_jp", "euc-jp", "shift_jis", "latin-1"]
    elif cc in ("CN", "TW"):
        candidates = ["gb18030", "big5", "latin-1"]
    else:
        candidates = ["latin-1", "cp1252"]
    for enc in candidates:
        try:
            return raw.decode(enc)
        except Exception:
            continue
    return raw.decode("utf-8", errors="replace")


def http_get_full(
    url: str,
    timeout: int = 15,
    accept: Optional[str] = None,
    api_ua: bool = False,
) -> Tuple[int, str, str]:
    headers = {"User-Agent": UA_API if api_ua else UA_BROWSER}
    if accept:
        headers["Accept"] = accept
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return (
                resp.status,
                resp.geturl(),
                resp.read().decode("utf-8", errors="replace"),
            )
    except urllib.error.HTTPError as e:
        return e.code, url, f"HTTP Error {e.code}: {e.reason}"
    except Exception as e:
        return -1, url, f"ERROR: {e}"


def http_get(
    url: str, timeout: int = 15, accept_json: bool = False, api_ua: bool = False
) -> Tuple[int, str]:
    acc = "application/rdap+json, application/json" if accept_json else None
    st, _, body = http_get_full(url, timeout=timeout, accept=acc, api_ua=api_ua)
    return st, body


def fetch_json(url: str, timeout: int = 15) -> Dict[str, Any]:
    st, final_url, body = http_get_full(
        url,
        timeout=timeout,
        accept="application/rdap+json, application/json",
        api_ua=True,
    )
    if st != 200:
        return {"_status": st, "_url": final_url, "error": body}
    try:
        data = json.loads(body)
        if isinstance(data, dict):
            data["_final_url"] = final_url
            return data
        return {"_list": data, "_final_url": final_url}
    except Exception as e:
        return {"_status": st, "_url": final_url, "error": f"JSON decode error: {e}"}


def tcp_whois(
    host: str, port: int, query: str, timeout: int = 10, hint_country: str = ""
) -> str:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(5)
            sock.sendall((query + "\r\n").encode("utf-8"))
            chunks = []
            while True:
                try:
                    data = sock.recv(4096)
                    if not data:
                        break
                    chunks.append(data)
                except socket.timeout:
                    break
            return decode_whois_bytes(b"".join(chunks), hint_country=hint_country)
    except Exception as e:
        return f"ERROR: {e}"


def rwhois_query(host: str, port: int, query: str, timeout: int = 10) -> str:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(5)
            try:
                sock.recv(4096)
            except socket.timeout:
                pass
            sock.sendall((query + "\r\n").encode("utf-8"))
            chunks = []
            while True:
                try:
                    data = sock.recv(4096)
                    if not data:
                        break
                    txt = decode_whois_bytes(data)
                    chunks.append(txt)
                    if "%ok" in txt or "%error" in txt:
                        break
                except socket.timeout:
                    break
            return "".join(chunks).strip()
    except Exception as e:
        return f"ERROR: {e}"


def strip_html(html: str) -> str:
    cleaned = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", html, flags=re.S | re.I)
    cleaned = re.sub(r"<[^>]+>", " ", cleaned)
    return re.sub(r"\s+", " ", cleaned).strip()


def ptr_lookup(ip: str) -> Optional[str]:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return None


def doh_resolve(name: str, qtype: str = "A") -> Dict[str, Any]:
    url = f"https://dns.google/resolve?name={urllib.parse.quote(name)}&type={qtype}"
    return fetch_json(url, timeout=10)


def infer_rir_from_url_or_text(text: str) -> Optional[str]:
    low = (text or "").lower()
    if "arin.net" in low or "assigned by arin" in low:
        return "ARIN"
    if "ripe.net" in low or "assigned by ripe" in low:
        return "RIPE"
    if "apnic.net" in low or "assigned by apnic" in low or "nic.ad.jp" in low:
        return "APNIC"
    if (
        "lacnic.net" in low
        or "registro.br" in low
        or "nic.mx" in low
        or "assigned by lacnic" in low
    ):
        return "LACNIC"
    if "afrinic.net" in low or "assigned by afrinic" in low:
        return "AFRINIC"
    return None


def iana_discover_rir(ip: str) -> Optional[str]:
    """Query authoritative IANA WHOIS (whois.iana.org:43) to determine the exact RIR."""
    raw = tcp_whois("whois.iana.org", 43, ip, timeout=8)
    for line in raw.splitlines():
        if line.lower().startswith(("refer:", "whois:")):
            rir = infer_rir_from_url_or_text(line)
            if rir:
                return rir
    return None


def extract_whois_country(raw: str) -> str:
    """Extract authoritative 2-letter country code from RIR WHOIS text."""
    for pat in [r"(?im)^country:\s*([A-Z]{2})\b", r"(?im)^Country:\s*([A-Z]{2})\b"]:
        m = re.search(pat, raw)
        if m and m.group(1).upper() not in ("EU", "ZZ", "AP"):
            return m.group(1).upper()
    return ""


def detect_nir_from_whois_text(raw: str) -> Optional[str]:
    """Detect NIR even if GeoIP points to a different country (geofeed-spoofed block)."""
    if re.search(r"(?im)^source:\s*jpnic\b|whois\.nic\.ad\.jp", raw):
        return "JP"
    if re.search(r"(?im)^source:\s*krnic\b|whois\.kisa\.or\.kr|\bkrnic\b", raw):
        return "KR"
    if re.search(r"(?im)whois\.registro\.br|\bnic\.br\b", raw):
        return "BR"
    if re.search(r"(?im)^source:\s*twnic\b|whois\.twnic|\btwnic\b", raw):
        return "TW"
    if re.search(r"(?im)^source:\s*cnnic\b|\bcnnic\b", raw):
        return "CN"
    if re.search(r"(?im)^source:\s*idnic\b|\bidnic\b", raw):
        return "ID"
    if re.search(r"(?im)^source:\s*vnnic\b|\bvnnic\b", raw):
        return "VN"
    if re.search(r"(?im)^source:\s*irinn\b|\birinn\b", raw):
        return "IN"
    if re.search(r"(?im)\bnicmx\b|nic\.mx", raw):
        return "MX"
    return None


def summarize_rdap(data: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(data, dict) or "error" in data:
        return data
    out: Dict[str, Any] = {
        "source_url": data.get("_final_url"),
        "handle": data.get("handle"),
        "name": data.get("name"),
        "start": data.get("startAddress"),
        "end": data.get("endAddress"),
        "country": data.get("country"),
        "parentHandle": data.get("parentHandle"),
        "type": data.get("type"),
        "cidrs": data.get("cidr0_cidrs"),
        "events": data.get("events"),
        "remarks": [
            r.get("description")
            for r in data.get("remarks", [])
            if isinstance(r, dict) and r.get("description")
        ][:4],
        "entities": [],
    }
    for ent in data.get("entities", []):
        if not isinstance(ent, dict):
            continue
        vcard = (
            ent.get("vcardArray", [None, []])[1]
            if isinstance(ent.get("vcardArray"), list)
            and len(ent.get("vcardArray", [])) > 1
            else []
        )
        fn = [x[3] for x in vcard if isinstance(x, list) and len(x) > 3 and x[0] == "fn"]
        adr = [
            (x[1].get("label") if isinstance(x[1], dict) else None) or x[3]
            for x in vcard
            if isinstance(x, list) and len(x) > 3 and x[0] == "adr"
        ]
        out["entities"].append(
            {
                "handle": ent.get("handle"),
                "roles": ent.get("roles"),
                "fn": fn,
                "adr": adr,
            }
        )
    return out


def parse_whois_key_lines(text: str, keys: List[str], limit: int = 30) -> List[str]:
    out = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or s.startswith("%"):
            continue
        if any(k.lower() in s.lower() for k in keys):
            out.append(s)
            if len(out) >= limit:
                break
    return out


def query_authoritative_rir_whois(
    rir: str, ip: str, hint_country: str = ""
) -> Tuple[str, str]:
    host, tmpl = RIR_WHOIS_SERVERS.get(rir, ("whois.arin.net", "n + {ip}"))
    raw = tcp_whois(host, 43, tmpl.format(ip=ip), hint_country=hint_country)
    return host, raw


def query_nir_details(country: str, ip: str) -> Dict[str, Any]:
    cc = (country or "").upper()
    info = NIR_MAP.get(cc)
    if not info:
        return {}

    out: Dict[str, Any] = {"nir": info["nir"], "country": cc}
    mode = info["mode"]

    if mode == "jpnic":
        jp_raw = tcp_whois("whois.nic.ad.jp", 43, f"{ip}/e", hint_country="JP")
        out["whois_server"] = "whois.nic.ad.jp"
        out["records"] = parse_whois_key_lines(
            jp_raw,
            [
                "[Network Number]", "[Network Name]", "[Organization]",
                "[Administrative Contact]", "[Technical Contact]",
                "[Nameserver]", "[Assigned Date]", "[Last Update]", "[Allocation]",
            ],
            limit=20,
        )
        m_hdl = re.search(r"\[Administrative Contact\]\s+(\S+)", jp_raw)
        if m_hdl:
            c_raw = tcp_whois(
                "whois.nic.ad.jp", 43, f"{m_hdl.group(1)}/e", hint_country="JP"
            )
            out["contact"] = parse_whois_key_lines(
                c_raw,
                [
                    "[Group Handle]", "[Group Name]", "[E-Mail]",
                    "[Organization]", "[Last Update]", "@",
                ],
                limit=10,
            )

    elif mode == "kisa":
        k_raw = tcp_whois("whois.kisa.or.kr", 43, ip, hint_country="KR")
        out["whois_server"] = "whois.kisa.or.kr"
        out["records"] = parse_whois_key_lines(
            k_raw,
            [
                "IPv4", "서비스명", "기관명", "기관고유번호", "주소",
                "연결 ISP", "할당일자", "등록일자",
                "Network", "Organization", "Address", "Service",
            ],
            limit=25,
        )
        rd = fetch_json(info["rdap"].format(ip=ip), timeout=10)
        if "error" not in rd:
            out["nir_rdap"] = summarize_rdap(rd)

    elif mode == "apnic_rdap_nir":
        rd = fetch_json(info["rdap"].format(ip=ip), timeout=10)
        if "error" not in rd:
            out["nir_rdap"] = summarize_rdap(rd)
        else:
            out["note"] = f"NIR RDAP error: {rd.get('error')}"

    elif mode == "registro_br":
        br_raw = tcp_whois("whois.registro.br", 43, ip, hint_country="BR")
        out["whois_server"] = "whois.registro.br"
        out["records"] = parse_whois_key_lines(
            br_raw,
            [
                "inetnum:", "aut-num:", "owner:", "ownerid:", "responsible:",
                "country:", "address:", "inetrev:", "nserver:",
                "created:", "changed:", "abuse-c:",
            ],
            limit=25,
        )
        rd = fetch_json(info["rdap"].format(ip=ip), timeout=10)
        if "error" not in rd:
            out["nir_rdap"] = summarize_rdap(rd)

    elif mode in ("apnic_mirror", "lacnic_mirror"):
        out["note"] = f"Sub-allocation mirrored directly in {info['rir']} WHOIS/RDAP."

    return out


def check_dnsbls_doh(ip: str) -> Dict[str, Any]:
    rev = ".".join(reversed(ip.split(".")))
    results: Dict[str, Any] = {}

    def _one(bl: str) -> Tuple[str, Any]:
        d = doh_resolve(f"{rev}.{bl}", "A")
        if "error" in d:
            return bl, {"error": d["error"]}
        answers = [a.get("data") for a in d.get("Answer", []) if isinstance(a, dict)]
        return bl, {"status": d.get("Status"), "answers": answers}

    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        for bl, val in ex.map(_one, DNSBLS):
            results[bl] = val
    return results


def detect_subnet_slicing(missing_indices: List[int]) -> Optional[str]:
    mset = set(missing_indices)
    for bits, size in [(29, 8), (28, 16), (27, 32), (26, 64), (25, 128)]:
        expected = set()
        for base in range(0, 256, size):
            expected.add(base)
            expected.add(base + size - 1)
        if expected.issubset(mset) and len(mset - expected) <= 4:
            return f"/{bits} ({size}-IP blocks: network+broadcast missing at every {size} boundary)"
    return None


def ptr_base_domain(hostname: str) -> str:
    """Extract registrable base domain cleanly across 3-label US PTRs and multi-part ccTLDs."""
    parts = [p for p in hostname.lower().rstrip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    # Handle multi-part ccTLDs like .co.uk, .com.hk, .ne.jp, .com.br, .com.au
    if len(parts[-1]) == 2 and parts[-2] in MULTI_PART_SLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def scan_slash24_ptrs(ip: str) -> Dict[str, Any]:
    prefix3 = ".".join(ip.split(".")[:3])
    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as ex:
        ptrs = dict(ex.map(lambda i: (i, ptr_lookup(f"{prefix3}.{i}")), range(256)))
    missing = [i for i in range(256) if ptrs[i] is None]
    present = [(i, ptrs[i]) for i in range(256) if ptrs[i] is not None]

    # Group by registrable base domain (works cleanly for 3-label comcast.net AND 4-label ap.nuro.jp / hkcable.com.hk)
    base_counts: Dict[str, int] = {}
    for _, host in present:
        bd = ptr_base_domain(host)
        base_counts[bd] = base_counts.get(bd, 0) + 1
    dominant_base = (
        max(base_counts.items(), key=lambda kv: kv[1])[0] if base_counts else None
    )
    custom_ptrs = []
    if dominant_base and base_counts.get(dominant_base, 0) >= 8:
        custom_ptrs = [
            (i, host) for i, host in present if ptr_base_domain(host) != dominant_base
        ]

    return {
        "subnet": f"{prefix3}.0/24",
        "present_count": len(present),
        "missing_count": len(missing),
        "missing_indices": missing,
        "detected_slicing": detect_subnet_slicing(missing),
        "dominant_ptr_base": dominant_base,
        "custom_ptrs": custom_ptrs[:40],
        "custom_ptr_total": len(custom_ptrs),
    }


def fetch_cleanip(ip: str) -> Dict[str, Any]:
    status, body = http_get(f"https://cleanip.io/{ip}", timeout=15)
    if status != 200:
        return {"error": body}
    txt = strip_html(body)
    out: Dict[str, Any] = {}
    m_score = re.search(r"CleanIP\s*评分\s*(\d+)", txt)
    if m_score:
        out["score"] = int(m_score.group(1))
    m_dev = re.search(r"估计设备数\s*·\s*([^\s]+(?:\s*台)?)", txt)
    if m_dev:
        out["estimated_devices"] = m_dev.group(1)
    m_grade = re.search(r"覆盖置信度\s*\d+%\s*AI\s*(\d+)\s*([A-F]\+?)\s*/\s*100", txt)
    if m_grade:
        out["score"] = int(m_grade.group(1))
        out["grade"] = m_grade.group(2)
    if "机场节点" in txt:
        m_air = re.search(r"(机场节点[^。]{0,120}。)", txt)
        out["airport_flag"] = m_air.group(1) if m_air else "机场节点"
    m_gen = re.search(r"报告生成\s*·\s*([0-9\-:\sUTC]+)", txt)
    if m_gen:
        out["generated_at"] = m_gen.group(1).strip()
    m_same = re.search(r"同一网段\s+([0-9./]+).*?同一运营网络", txt)
    if m_same:
        neighbors = re.findall(r"(\d+\.\d+\.\d+\.\d+)\s+\S+\s+(\d+)", m_same.group(0))
        out["same_slash24_scores"] = neighbors[:10]
    return out


def fetch_ping0(ip: str) -> Dict[str, Any]:
    status, body = http_get(f"https://ping0.cc/ip/{ip}", timeout=15)
    if status != 200:
        return {"error": body}
    txt = strip_html(body)
    if len(body) < 5000 or not txt:
        return {
            "note": "unavailable / rate-limited or gated (verify manually at ping0.cc if needed)"
        }
    out: Dict[str, Any] = {}
    m_type = re.search(r"IP 类型.{0,12}?(家庭宽带 IP|IDC机房 IP|数据中心 IP|商宽 IP)", txt)
    if m_type:
        out["ip_type"] = m_type.group(1)
    m_risk = re.search(r"风控值[^0-9]{0,20}([0-9]+%\s*[^\s]{1,12})", txt)
    if m_risk:
        out["risk"] = m_risk.group(1).strip()
    m_native = re.search(r"原生 IP.{0,12}?(原生 IP|广播 IP)", txt)
    if m_native:
        out["native"] = m_native.group(1)
    m_share = re.search(r"共享人数[^0-9]{0,20}([0-9][0-9\-\+\s]{0,12}\([^)]+\))", txt)
    if m_share:
        out["shared_users"] = m_share.group(1).strip()
    m_scenes = re.search(r"适用场景.{0,12}?(.{1,180}?)(?:关闭|ASN 历史)", txt)
    if m_scenes:
        out["scenarios"] = m_scenes.group(1).strip()
    return out


def fetch_scamalytics(ip: str) -> Dict[str, Any]:
    status, body = http_get(f"https://scamalytics.com/ip/{ip}", timeout=15)
    if status != 200:
        return {"error": body}
    txt = strip_html(body)
    out: Dict[str, Any] = {}
    m_json = re.search(
        r'\{\s*"ip"\s*:\s*"[^"]+"\s*,\s*"score"\s*:\s*"(\d+)"\s*,\s*"risk"\s*:\s*"([^"]+)"',
        txt,
    )
    if m_json:
        out["score"] = int(m_json.group(1))
        out["risk"] = m_json.group(2)
    m_bl = re.search(r'"is_blacklisted_external"\s*:\s*(true|false)', txt)
    if m_bl:
        out["is_blacklisted_external"] = m_bl.group(1) == "true"
    for label in [
        "Datacenter",
        "Anonymizing VPN",
        "Tor Exit Node",
        "Public Proxy",
        "Web Proxy",
        "Residential Proxy",
    ]:
        m = re.search(rf"{re.escape(label)}\s+(Yes|No|Unknown)", txt)
        if m:
            out[label] = m.group(1)
    return out


def fetch_iprisk(ip: str) -> Dict[str, Any]:
    status, body = http_get(f"https://iprisk.top/ip/{ip}?lang=en", timeout=15)
    if status != 200:
        return {"error": body}
    txt = strip_html(body)
    out: Dict[str, Any] = {}
    m_title = re.search(r"IP Reputation Check:\s*(\d+/100)\s*·\s*([^|]+)", txt)
    if m_title:
        out["score"] = m_title.group(1)
        out["ip_type"] = m_title.group(2).strip()
    m_chk = re.search(r"Checked[：:]\s*([0-9\-:\s]+)", txt)
    if m_chk:
        out["checked_at"] = m_chk.group(1).strip()
    return out


def inspect_ip(ip: str, deep: bool = False, web_scrape: bool = True) -> Dict[str, Any]:
    addr_obj = ipaddress.IPv4Address(ip)
    if not addr_obj.is_global:
        return {
            "ip": ip,
            "error": (
                f"Non-public / special-use IPv4 address "
                f"(private={addr_obj.is_private}, loopback={addr_obj.is_loopback}, "
                f"reserved={addr_obj.is_reserved}, multicast={addr_obj.is_multicast})"
            ),
        }

    result: Dict[str, Any] = {"ip": ip}

    # =========================================================================
    # PHASE 1: AUTHORITATIVE GLOBAL RIR & REGION IDENTIFICATION FIRST
    # =========================================================================
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        fut_ptr = ex.submit(ptr_lookup, ip)
        fut_rdap = ex.submit(fetch_json, f"https://rdap.org/ip/{ip}", 12)
        fut_ni = ex.submit(
            fetch_json,
            f"https://stat.ripe.net/data/network-info/data.json?resource={ip}",
            12,
        )
        fut_ipapi = ex.submit(
            fetch_json, f"http://ip-api.com/json/{ip}?fields=66846719", 12
        )
        fut_ipinfo = ex.submit(fetch_json, f"https://ipinfo.io/{ip}/json", 10)
        fut_ipwhois = ex.submit(fetch_json, f"https://ipwho.is/{ip}", 10)

        result["ptr"] = fut_ptr.result()
        rdap_raw = fut_rdap.result()
        ni = fut_ni.result().get("data", {})
        ia = fut_ipapi.result()
        ii = fut_ipinfo.result()
        iw = fut_ipwhois.result()

    result["network_info"] = ni
    prefix = ni.get("prefix")
    asns = ni.get("asns") or []
    asn = asns[0] if asns else None

    rdap_country = (
        (rdap_raw.get("country") or "").upper()
        if isinstance(rdap_raw, dict) and "error" not in rdap_raw
        else ""
    )
    geo_country = (
        (ia.get("countryCode") if isinstance(ia, dict) and "error" not in ia else None)
        or (ii.get("country") if isinstance(ii, dict) and "error" not in ii else None)
        or (iw.get("country_code") if isinstance(iw, dict) and iw.get("success") is not False else None)
        or rdap_country
        or ""
    ).upper()

    # Authoritative RIR discovery: rdap.org redirect URL -> authoritative IANA WHOIS fallback!
    ip_rir = infer_rir_from_url_or_text(rdap_raw.get("_final_url", ""))
    if not ip_rir:
        ip_rir = iana_discover_rir(ip) or "ARIN"

    # If rdap.org failed (e.g. LACNIC/Registro.br 406 or timeout), retry direct authoritative RDAP
    if "error" in rdap_raw:
        direct_rdap_urls = {
            "ARIN": f"https://rdap.arin.net/registry/ip/{ip}",
            "RIPE": f"https://rdap.db.ripe.net/ip/{ip}",
            "APNIC": f"https://rdap.apnic.net/ip/{ip}",
            "LACNIC": f"https://rdap.registro.br/ip/{ip}" if geo_country == "BR" else f"https://rdap.lacnic.net/rdap/ip/{ip}",
            "AFRINIC": f"https://rdap.afrinic.net/rdap/ip/{ip}",
        }
        rdap_raw = fetch_json(direct_rdap_urls.get(ip_rir, f"https://rdap.arin.net/registry/ip/{ip}"), 12)
        if isinstance(rdap_raw, dict) and "error" not in rdap_raw:
            ip_rir = infer_rir_from_url_or_text(rdap_raw.get("_final_url", "")) or ip_rir
            if rdap_raw.get("country"):
                rdap_country = rdap_raw["country"].upper()

    result["ip_rdap"] = summarize_rdap(rdap_raw)

    # Walk up RDAP parent blocks
    parents = []
    cur = rdap_raw
    for _ in range(2):
        ups = (
            [l.get("href") for l in cur.get("links", []) if l.get("rel") == "up"]
            if isinstance(cur, dict)
            else []
        )
        if not ups:
            break
        cur = fetch_json(ups[0], 10)
        parents.append(summarize_rdap(cur))
    result["ip_rdap_parents"] = parents

    # =========================================================================
    # PHASE 2: REGION-ROUTED REGISTRY + BGP + GLOBAL & REGIONAL INTEL
    # =========================================================================
    prelim_country = rdap_country or geo_country
    queried_registries: List[str] = [f"{ip_rir} WHOIS/RDAP"]

    with concurrent.futures.ThreadPoolExecutor(max_workers=14) as ex:
        fut_rir_whois = ex.submit(
            query_authoritative_rir_whois, ip_rir, ip, prelim_country
        )
        fut_as_ov = (
            ex.submit(
                fetch_json,
                f"https://stat.ripe.net/data/as-overview/data.json?resource=AS{asn}",
            )
            if asn
            else None
        )
        fut_as_pfx = (
            ex.submit(
                fetch_json,
                f"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}",
            )
            if asn
            else None
        )
        fut_rpki = (
            ex.submit(
                fetch_json,
                f"https://stat.ripe.net/data/rpki-validation/data.json?resource={asn}&prefix={prefix}",
            )
            if (asn and prefix)
            else None
        )
        fut_rs = (
            ex.submit(
                fetch_json,
                f"https://stat.ripe.net/data/routing-status/data.json?resource={prefix}",
            )
            if prefix
            else None
        )
        fut_rh = (
            ex.submit(
                fetch_json,
                f"https://stat.ripe.net/data/routing-history/data.json?resource={ip}&starttime=2015-01-01T00:00:00",
            )
            if prefix
            else None
        )
        fut_lg = (
            ex.submit(
                fetch_json,
                f"https://stat.ripe.net/data/looking-glass/data.json?resource={prefix}",
            )
            if prefix
            else None
        )
        fut_radb = (
            ex.submit(tcp_whois, "whois.radb.net", 43, f"-r {prefix}")
            if prefix
            else None
        )
        fut_dnsbl = ex.submit(check_dnsbls_doh, ip)
        fut_shodan = ex.submit(fetch_json, f"https://internetdb.shodan.io/{ip}", 10)
        fut_gn = ex.submit(
            fetch_json, f"https://api.greynoise.io/v3/community/{ip}", 10
        )
        fut_otx = ex.submit(
            fetch_json,
            f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general",
            12,
        )
        fut_pcheck = ex.submit(
            fetch_json, f"https://proxycheck.io/v2/{ip}?vpn=1&asn=1", 12
        )
        fut_ipapi_is = ex.submit(fetch_json, f"https://api.ipapi.is/?q={ip}", 12)
        fut_cleanip = ex.submit(fetch_cleanip, ip) if web_scrape else None
        fut_ping0 = ex.submit(fetch_ping0, ip) if web_scrape else None
        fut_scam = ex.submit(fetch_scamalytics, ip) if web_scrape else None
        fut_iprisk = ex.submit(fetch_iprisk, ip) if web_scrape else None

        # Parse authoritative RIR WHOIS & detect real registry country / referrals / NIR!
        rir_host, rir_raw = fut_rir_whois.result()
        whois_country = extract_whois_country(rir_raw)
        whois_nir_cc = detect_nir_from_whois_text(rir_raw)
        registry_country = rdap_country or whois_country or whois_nir_cc or ""
        effective_country = registry_country or geo_country

        result["rir_whois"] = {
            "rir": ip_rir,
            "server": rir_host,
            "records": parse_whois_key_lines(
                rir_raw,
                [
                    "NetRange", "CIDR", "NetName", "NetType", "Organization",
                    "RegDate", "Updated", "Comment:", "ReferralServer",
                    "OrgName", "inetnum:", "netname:", "descr:", "country:",
                    "owner:", "ownerid:", "aut-num:", "org:", "org-name:",
                    "address:", "status:", "mnt-by:", "created:",
                    "last-modified:", "changed:", "remarks:", "route:", "origin:", "source:",
                ],
                limit=35,
            ),
        }

        # Auto-follow ANY rwhois:// referral (Cogent, Charter, Cox, etc.)
        m_rwhois = re.search(r"ReferralServer:\s*rwhois://([^:\s/]+):(\d+)", rir_raw)
        if m_rwhois:
            ref_target = f"{m_rwhois.group(1)}:{m_rwhois.group(2)}"
            queried_registries.append(f"RWHOIS({ref_target})")
            result["rwhois_referral"] = ref_target
            result["rwhois_output"] = rwhois_query(
                m_rwhois.group(1), int(m_rwhois.group(2)), ip
            )

        # Auto-follow cross-RIR transfer referral (e.g. ARIN legacy block transferred to RIPE/APNIC/LACNIC/AFRINIC)
        m_xref = re.search(
            r"(?:ReferralServer|refer):\s*(?:whois://)?(whois\.(?:ripe|apnic|lacnic|afrinic|arin)\.net)",
            rir_raw,
            flags=re.I,
        )
        if m_xref and m_xref.group(1).lower() != rir_host.lower():
            xref_host = m_xref.group(1).lower()
            xref_rir = infer_rir_from_url_or_text(xref_host) or xref_host
            queried_registries.append(f"Referral({xref_rir})")
            xref_q = f"-B {ip}" if xref_rir in ("RIPE", "AFRINIC") else ip
            xref_raw = tcp_whois(xref_host, 43, xref_q)
            xref_cc = extract_whois_country(xref_raw)
            if xref_cc:
                registry_country = xref_cc
                effective_country = xref_cc
            result["referral_whois"] = {
                "rir": xref_rir,
                "server": xref_host,
                "records": parse_whois_key_lines(
                    xref_raw,
                    [
                        "inetnum:", "netname:", "descr:", "country:", "owner:",
                        "org:", "org-name:", "address:", "status:", "mnt-by:",
                        "created:", "last-modified:", "remarks:", "route:", "origin:", "source:",
                    ],
                    limit=30,
                ),
            }

        # Route to matching NIR (triggered by registry country OR WHOIS NIR tag even if GeoIP drifted!)
        nir_cc = whois_nir_cc or effective_country
        nir_entry = NIR_MAP.get(nir_cc)
        if nir_entry:
            queried_registries.append(nir_entry["nir"])
            result["nir_whois"] = query_nir_details(nir_cc, ip)

        # ASN overview & cross-RIR ASN WHOIS check
        as_ov = fut_as_ov.result().get("data", {}) if fut_as_ov else {}
        asn_rir = infer_rir_from_url_or_text((as_ov.get("block") or {}).get("desc", ""))
        result["as_overview"] = {
            "holder": as_ov.get("holder"),
            "rir_block": (as_ov.get("block") or {}).get("desc"),
            "asn_rir": asn_rir,
            "announced": as_ov.get("announced"),
        }
        if fut_as_pfx:
            pfxs = fut_as_pfx.result().get("data", {}).get("prefixes", [])
            result["as_announced_prefix_count"] = len(pfxs)
            result["as_sample_prefixes"] = [p.get("prefix") for p in pfxs[:10]]

        asn_num = int(asn) if (asn and str(asn).isdigit()) else 0
        is_legacy_arin_16bit = asn_rir == "ARIN" and 0 < asn_num < 65536
        is_real_rir_mismatch = bool(
            asn_rir and ip_rir and asn_rir != ip_rir and not is_legacy_arin_16bit
        )

        if asn and (asn_rir == "RIPE" or is_real_rir_mismatch):
            asn_host, _ = RIR_WHOIS_SERVERS.get(
                asn_rir or "RIPE", ("whois.ripe.net", "-B {ip}")
            )
            asn_query = (
                f"-B AS{asn}"
                if asn_rir in ("RIPE", "AFRINIC")
                else (f"a + {asn}" if asn_rir == "ARIN" else f"AS{asn}")
            )
            queried_registries.append(f"{asn_rir} ASN(AS{asn})")
            asn_raw = tcp_whois(asn_host, 43, asn_query)
            result["asn_whois"] = {
                "rir": asn_rir,
                "server": asn_host,
                "records": parse_whois_key_lines(
                    asn_raw,
                    [
                        "aut-num:", "as-name:", "ASName:", "OrgName:", "org:",
                        "org-name:", "reg-nr:", "country:", "Country:", "address:",
                        "Address:", "remarks:", "Comment:", "import:", "mnt-by:",
                        "created:", "RegDate:", "last-modified:", "Updated:",
                    ],
                    limit=35,
                ),
            }

        # Flag Registry vs GeoIP country mismatch (catches leased blocks geofeed-painted abroad!)
        country_mismatch = bool(
            registry_country
            and geo_country
            and registry_country != geo_country
        )

        result["region_routing"] = {
            "geo_country": geo_country,
            "registry_country": registry_country,
            "country_mismatch": country_mismatch,
            "ip_rir": ip_rir,
            "nir": nir_entry["nir"] if nir_entry else None,
            "asn_rir": asn_rir,
            "rir_mismatch": is_real_rir_mismatch,
            "queried_registries": queried_registries,
        }

        # BGP / RPKI / RADB (global IRR mirror) / History
        if fut_rpki:
            rpki_d = fut_rpki.result().get("data", {})
            result["rpki"] = {
                "status": rpki_d.get("status"),
                "validating_roas": rpki_d.get("validating_roas"),
            }
        if fut_rs:
            rs_d = fut_rs.result().get("data", {})
            result["routing_status"] = {
                "first_seen": rs_d.get("first_seen"),
                "last_seen": rs_d.get("last_seen"),
                "visibility": (rs_d.get("visibility") or {}).get("v4"),
                "origins": rs_d.get("origins"),
                "less_specifics": rs_d.get("less_specifics"),
            }
        if fut_rh:
            hist = []
            for o in fut_rh.result().get("data", {}).get("by_origin", []):
                for p in o.get("prefixes", []):
                    tl = p.get("timelines", [])
                    if tl:
                        hist.append(
                            f"AS{o.get('origin')} {p.get('prefix')} "
                            f"[{tl[0]['starttime'][:10]} .. {tl[-1]['endtime'][:10]}] "
                            f"peers={tl[-1]['full_peers_seeing']}"
                        )
            result["routing_history"] = hist[:20]
        if fut_lg:
            paths = set()
            for rrc in fut_lg.result().get("data", {}).get("rrcs", []):
                for peer in rrc.get("peers", []):
                    if peer.get("as_path"):
                        paths.add(peer.get("as_path"))
            result["sample_as_paths"] = sorted(paths)[:8]
        if fut_radb:
            radb_raw = fut_radb.result()
            result["radb_routes"] = parse_whois_key_lines(
                radb_raw,
                [
                    "route:", "origin:", "descr:", "mnt-by:",
                    "changed:", "last-modified:", "source:",
                ],
                limit=35,
            )

        # Global DNSBL + Tor + Passive threat intel
        result["dnsbl_doh"] = fut_dnsbl.result()
        result["shodan_internetdb"] = fut_shodan.result()
        result["greynoise"] = fut_gn.result()
        otx_d = fut_otx.result()
        result["otx"] = (
            {
                "reputation": otx_d.get("reputation"),
                "pulse_count": (otx_d.get("pulse_info") or {}).get("count"),
                "city": otx_d.get("city"),
                "country": otx_d.get("country_code2"),
                "asn": otx_d.get("asn"),
            }
            if "error" not in otx_d
            else otx_d
        )

        result["ipinfo"] = ii
        if "error" in ii and isinstance(iw, dict) and iw.get("success") is not False:
            result["ipwhois_fallback"] = {
                "country": iw.get("country_code"),
                "region": iw.get("region"),
                "city": iw.get("city"),
                "connection": iw.get("connection"),
            }
        result["ip_api"] = (
            {
                k: ia.get(k)
                for k in [
                    "countryCode", "regionName", "city", "zip",
                    "isp", "org", "as", "reverse", "mobile", "proxy", "hosting",
                ]
            }
            if "error" not in ia
            else ia
        )
        pc_raw = fut_pcheck.result()
        result["proxycheck"] = pc_raw.get(ip, pc_raw) if isinstance(pc_raw, dict) else pc_raw
        result["ipapi_is"] = fut_ipapi_is.result()

        if web_scrape:
            result["scamalytics"] = fut_scam.result() if fut_scam else {}
            result["iprisk"] = fut_iprisk.result() if fut_iprisk else {}
            # China-outbound airport / sharing telemetry (supplemental to global checks)
            result["cleanip_cn_telemetry"] = fut_cleanip.result() if fut_cleanip else {}
            result["ping0_cn_telemetry"] = fut_ping0.result() if fut_ping0 else {}

    # =========================================================================
    # PHASE 3: DEEP MODE (/24 PTR SLICING + /28 SHODAN + GLOBAL NEIGHBOR WHOIS)
    # =========================================================================
    if deep:
        s24 = scan_slash24_ptrs(ip)
        result["deep_slash24_ptr"] = s24

        parts = [int(x) for x in ip.split(".")]
        prefix3 = f"{parts[0]}.{parts[1]}.{parts[2]}"
        base28 = (parts[3] // 16) * 16
        sibling_range = range(base28, base28 + 16)

        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
            shodan_sibs = list(
                ex.map(
                    lambda i: (
                        f"{prefix3}.{i}",
                        fetch_json(f"https://internetdb.shodan.io/{prefix3}.{i}", 10),
                    ),
                    sibling_range,
                )
            )
        result["deep_slash28_shodan"] = {
            addr: (
                {
                    "ports": d.get("ports"),
                    "hostnames": d.get("hostnames"),
                    "cpes": d.get("cpes"),
                    "tags": d.get("tags"),
                    "vulns": d.get("vulns"),
                }
                if "error" not in d
                else {"status": d.get("_status")}
            )
            for addr, d in shodan_sibs
        }

        if web_scrape:
            usable = [i for i in range(base28 + 1, base28 + 15) if i != parts[3]]
            sample_idxs = sorted(
                set([usable[0], usable[len(usable) // 3], usable[(2 * len(usable)) // 3], usable[-1]])
            )
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
                p0_sibs = list(
                    ex.map(
                        lambda i: (f"{prefix3}.{i}", fetch_ping0(f"{prefix3}.{i}")),
                        sample_idxs,
                    )
                )
            result["deep_slash28_ping0_contrast"] = dict(p0_sibs)

        # Globally universal custom-PTR neighbor lookup (RWHOIS -> NIR -> RIR)
        if s24.get("custom_ptrs"):
            seen_blocks = set()
            corp_neighbors = {}
            rwhois_ref = result.get("rwhois_referral")
            for idx, host in s24["custom_ptrs"]:
                blk = idx // 16
                if blk in seen_blocks:
                    continue
                seen_blocks.add(blk)
                addr = f"{prefix3}.{idx}"
                if rwhois_ref and ":" in rwhois_ref:
                    rh, rp = rwhois_ref.split(":", 1)
                    rw_out = rwhois_query(rh, int(rp), addr)
                    corp_neighbors[f"{addr} ({host}) [RWHOIS]"] = [
                        l.strip() for l in rw_out.splitlines() if l.strip() and not l.startswith("%")
                    ][:6]
                elif nir_entry and nir_entry["mode"] in ("jpnic", "kisa", "registro_br"):
                    nd = query_nir_details(nir_cc, addr)
                    corp_neighbors[f"{addr} ({host}) [{nd.get('nir')}]"] = nd.get("records", [])[:6]
                else:
                    _, nraw = query_authoritative_rir_whois(ip_rir, addr, effective_country)
                    corp_neighbors[f"{addr} ({host}) [{ip_rir}]"] = parse_whois_key_lines(
                        nraw,
                        ["NetRange", "CIDR", "NetName", "Organization", "inetnum:", "netname:", "descr:", "owner:"],
                        limit=6,
                    )
                if len(corp_neighbors) >= 3:
                    break
            result["deep_regional_slash24_neighbors"] = corp_neighbors

    return result


def print_summary(r: Dict[str, Any]) -> None:
    print("=" * 78)
    if "error" in r:
        print(f"IP: {r['ip']}  |  ERROR: {r['error']}")
        return

    print(f"IP: {r['ip']}  |  PTR: {r.get('ptr')}")
    rr = r.get("region_routing", {})
    flags = []
    if rr.get("country_mismatch"):
        flags.append("[GEO/REGISTRY COUNTRY MISMATCH!]")
    if rr.get("rir_mismatch"):
        flags.append("[CROSS-RIR ASN MISMATCH!]")
    flag_str = (" " + " ".join(flags)) if flags else ""
    print(
        f"Region Routing: geo={rr.get('geo_country')}  registry={rr.get('registry_country')}  "
        f"IP_RIR={rr.get('ip_rir')}  NIR={rr.get('nir')}  ASN_RIR={rr.get('asn_rir')}{flag_str}"
    )
    print(f"  Queried Registries: {rr.get('queried_registries')}")

    ni = r.get("network_info", {})
    aso = r.get("as_overview", {})
    print(
        f"BGP: prefix={ni.get('prefix')}  origin=AS{ni.get('asns')}  "
        f"holder={aso.get('holder')}  ASN_prefixes={r.get('as_announced_prefix_count')}"
    )
    print(f"RPKI: {r.get('rpki')}")
    if r.get("sample_as_paths"):
        print(f"AS Paths (sample): {r['sample_as_paths'][:5]}")

    rd = r.get("ip_rdap", {})
    print(
        f"RDAP ({rd.get('source_url')}): handle={rd.get('handle')} name={rd.get('name')} "
        f"cidrs={rd.get('cidrs')} country={rd.get('country')} type={rd.get('type')}"
    )
    if rd.get("events"):
        print(f"  Events: {rd['events']}")
    if rd.get("entities"):
        print(f"  Entities: {rd['entities']}")
    for i, pr in enumerate(r.get("ip_rdap_parents", []), 1):
        print(
            f"  Parent {i}: handle={pr.get('handle')} name={pr.get('name')} "
            f"cidrs={pr.get('cidrs')} entities={pr.get('entities')}"
        )

    rw = r.get("rir_whois", {})
    if rw.get("records"):
        print(f"{rw.get('rir')} WHOIS ({rw.get('server')}):")
        for ln in rw["records"][:20]:
            print(f"  {ln}")

    if r.get("rwhois_output"):
        print(f"RWHOIS ({r.get('rwhois_referral')}):")
        for ln in r["rwhois_output"].splitlines():
            print(f"  {ln}")

    if r.get("referral_whois"):
        xf = r["referral_whois"]
        print(f"Cross-RIR Referral WHOIS ({xf.get('rir')} / {xf.get('server')}):")
        for ln in xf.get("records", [])[:18]:
            print(f"  {ln}")

    if r.get("nir_whois"):
        nw = r["nir_whois"]
        print(f"NIR Registry ({nw.get('nir')} / country={nw.get('country')}):")
        if nw.get("note"):
            print(f"  Note: {nw['note']}")
        for ln in nw.get("records", [])[:18]:
            print(f"  {ln}")
        if nw.get("contact"):
            print("  Contact:")
            for ln in nw["contact"][:8]:
                print(f"    {ln}")
        if nw.get("nir_rdap"):
            nrd = nw["nir_rdap"]
            print(
                f"  NIR RDAP ({nrd.get('source_url')}): handle={nrd.get('handle')} "
                f"name={nrd.get('name')} cidrs={nrd.get('cidrs')} events={nrd.get('events')}"
            )

    if r.get("asn_whois"):
        aw = r["asn_whois"]
        print(f"Origin ASN WHOIS ({aw.get('rir')} / {aw.get('server')}):")
        for ln in aw.get("records", [])[:22]:
            print(f"  {ln}")

    if r.get("radb_routes"):
        print("Global IRR Routes (via RADB):")
        for ln in r["radb_routes"][:20]:
            print(f"  {ln}")
    if r.get("routing_history"):
        print("BGP Routing History (2015+):")
        for ln in r["routing_history"][:12]:
            print(f"  {ln}")

    listed = {
        k: v for k, v in (r.get("dnsbl_doh") or {}).items() if v.get("answers")
    }
    print(f"DNSBL + Tor Exit (DoH dns.google): {'CLEAN (0/10)' if not listed else listed}")

    print(f"Shodan InternetDB: {r.get('shodan_internetdb')}")
    print(f"GreyNoise: {r.get('greynoise')}  |  OTX: {r.get('otx')}")
    print(f"ipinfo: {r.get('ipinfo')}")
    if r.get("ipwhois_fallback"):
        print(f"ipwho.is (fallback): {r.get('ipwhois_fallback')}")
    print(f"ip-api: {r.get('ip_api')}")
    print(f"proxycheck: {r.get('proxycheck')}")
    if r.get("scamalytics"):
        print(f"Scamalytics: {r.get('scamalytics')}")
    if r.get("iprisk"):
        print(f"IPRisk: {r.get('iprisk')}")
    if r.get("cleanip_cn_telemetry"):
        print(f"CleanIP (CN-outbound telemetry): {r.get('cleanip_cn_telemetry')}")
    if r.get("ping0_cn_telemetry"):
        print(f"Ping0 (CN-outbound telemetry): {r.get('ping0_cn_telemetry')}")

    if r.get("deep_slash24_ptr"):
        s24 = r["deep_slash24_ptr"]
        print(
            f"\n[DEEP] /24 PTR Map ({s24['subnet']}): present={s24['present_count']} "
            f"missing={s24['missing_count']} slicing={s24['detected_slicing']} "
            f"dominant_base={s24['dominant_ptr_base']}"
        )
        print(f"  Missing indices: {s24['missing_indices'][:40]}")
        if s24["custom_ptrs"]:
            print(
                f"  Custom non-template PTRs ({s24['custom_ptr_total']}): "
                f"{s24['custom_ptrs'][:15]}"
            )
    if r.get("deep_regional_slash24_neighbors"):
        print("[DEEP] Regional Registry Neighbors in /24:")
        for k, v in r["deep_regional_slash24_neighbors"].items():
            print(f"  {k}: {' | '.join(v)}")
    if r.get("deep_slash28_shodan"):
        print("[DEEP] Sibling /28 Shodan InternetDB:")
        for addr, info in r["deep_slash28_shodan"].items():
            if info.get("ports") or info.get("hostnames"):
                print(
                    f"  {addr}: ports={info.get('ports')} "
                    f"hostnames={info.get('hostnames')} cpes={info.get('cpes')}"
                )
            else:
                print(f"  {addr}: {info}")
    if r.get("deep_slash28_ping0_contrast"):
        print("[DEEP] Sibling /28 Ping0 Contrast:")
        for addr, info in r["deep_slash28_ping0_contrast"].items():
            print(f"  {addr}: {info}")


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(
        description="Truly global passive OSINT & network forensics for IPv4 (5 RIRs + 9 NIRs)."
    )
    parser.add_argument("ips", nargs="+", help="One or more IPv4 addresses to inspect.")
    parser.add_argument(
        "--deep",
        action="store_true",
        help="Run full /24 PTR slicing scan, /28 sibling Shodan, regional neighbor lookup, and Ping0 contrast.",
    )
    parser.add_argument(
        "--no-web-scrape",
        action="store_true",
        help="Skip CleanIP, Ping0, Scamalytics, and IPRisk HTML fetches.",
    )
    parser.add_argument("--json", dest="json_path", help="Write full JSON output to file.")
    args = parser.parse_args()

    results = []
    if len(args.ips) == 1:
        results.append(
            inspect_ip(args.ips[0], deep=args.deep, web_scrape=not args.no_web_scrape)
        )
    else:
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=min(6, len(args.ips))
        ) as ex:
            futs = [
                ex.submit(inspect_ip, ip, args.deep, not args.no_web_scrape)
                for ip in args.ips
            ]
            for f in futs:
                results.append(f.result())

    for r in results:
        print_summary(r)

    if args.json_path:
        with open(args.json_path, "w", encoding="utf-8") as fh:
            json.dump(results, fh, indent=2, ensure_ascii=False)
        print(f"\nSaved full JSON report to: {args.json_path}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
