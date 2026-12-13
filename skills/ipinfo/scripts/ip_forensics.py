#!/usr/bin/env python3
"""IP Forensics (v1.5.1) — Global region-first passive OSINT & dual-axis auditor.

Python 3.8+, standard library only, zero required API keys.
Supports IPv4 full 5-layer forensics (RIR/NIR/RWHOIS, BGP/RPKI/PeeringDB,
Country x Carrier x Role KB, DoH DNSBL/PTR/FCrDNS, multi-source reputation,
optional --deep /24 PTR geometry & neighborhood profiling) plus enriched IPv6
registration, WHOIS, BGP/RPKI/PeeringDB, FCrDNS, and IID structure profiling.
"""

import argparse
import concurrent.futures
import ipaddress
import json
import re
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from contextlib import nullcontext
from datetime import datetime, timezone
from pathlib import Path
from threading import BoundedSemaphore
from typing import Any, Dict, List, Optional, Tuple

if __package__:
    from .dns_checks import (
        DNSBLS,
        classify_dnsbl,
        parse_doh_ptr_payload,
        profile_ipv6_address,
        summarize_dnsbl,
        summarize_slash24_ptrs,
        verify_fcrdns_payload,
    )
    from .report_render import (
        history_summary,
        render_csv,
        render_html,
        render_markdown,
        render_table,
    )
    from .verdict_engine import (
        build_verdict,
        parse_cleanip_airport_clause,
        parse_ping0_sharing,
    )
else:
    from dns_checks import (
        DNSBLS,
        classify_dnsbl,
        parse_doh_ptr_payload,
        profile_ipv6_address,
        summarize_dnsbl,
        summarize_slash24_ptrs,
        verify_fcrdns_payload,
    )
    from report_render import (
        history_summary,
        render_csv,
        render_html,
        render_markdown,
        render_table,
    )
    from verdict_engine import (
        build_verdict,
        parse_cleanip_airport_clause,
        parse_ping0_sharing,
    )

VERSION = "1.5.1"
UA_BROWSER = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
UA_API = "curl/8.0"
_RIPE_SLOTS = BoundedSemaphore(8)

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

_COUNTRY_NAMES = {
    "united states": "US", "united states of america": "US", "usa": "US",
    "united kingdom": "GB", "great britain": "GB", "canada": "CA",
    "japan": "JP", "hong kong": "HK", "singapore": "SG", "taiwan": "TW",
    "south korea": "KR", "korea, republic of": "KR", "republic of korea": "KR",
    "china": "CN", "germany": "DE", "france": "FR", "netherlands": "NL",
    "australia": "AU", "brazil": "BR", "mexico": "MX", "india": "IN",
    "switzerland": "CH", "sweden": "SE", "ireland": "IE", "italy": "IT",
    "spain": "ES", "poland": "PL", "south africa": "ZA", "indonesia": "ID",
    "vietnam": "VN", "malaysia": "MY", "thailand": "TH", "philippines": "PH",
}


def decode_whois_bytes(raw: bytes, hint_country: str = "") -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    cc = (hint_country or "").upper()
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


def is_public(address: Any) -> bool:
    return (
        address.is_global
        and not address.is_multicast
        and not address.is_reserved
        and not address.is_loopback
        and not address.is_link_local
        and not getattr(address, "is_site_local", False)
        and not getattr(address, "ipv4_mapped", None)
    )


def http_get_full(
    url: str,
    timeout: int = 15,
    accept: Optional[str] = None,
    api_ua: bool = False,
) -> Tuple[int, str, str]:
    headers = {"User-Agent": UA_API if api_ua else UA_BROWSER}
    if accept:
        headers["Accept"] = accept
    try:
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return (
                resp.status,
                resp.geturl(),
                resp.read().decode("utf-8", errors="replace"),
            )
    except urllib.error.HTTPError as e:
        err_body = ""
        try:
            err_body = e.read(4096).decode("utf-8", errors="replace").strip()
        except Exception:
            pass
        return e.code, url, err_body or f"HTTP Error {e.code}: {e.reason}"
    except Exception as e:
        return -1, url, f"ERROR: {e}"


def http_get(
    url: str, timeout: int = 15, accept_json: bool = False, api_ua: bool = False
) -> Tuple[int, str]:
    acc = "application/rdap+json, application/json" if accept_json else None
    st, _, body = http_get_full(url, timeout=timeout, accept=acc, api_ua=api_ua)
    return st, body


def fetch_json(url: str, timeout: int = 15) -> Dict[str, Any]:
    with _RIPE_SLOTS if url.startswith("https://stat.ripe.net/") else nullcontext():
        st, final_url, body = http_get_full(
            url,
            timeout=timeout,
            accept="application/rdap+json, application/json",
            api_ua=True,
        )
    if st != 200:
        err_msg = body if body.startswith(("HTTP Error", "ERROR:")) else f"HTTP Error {st}: {body[:200]}"
        out: Dict[str, Any] = {"_status": st, "_url": final_url, "error": err_msg}
        if body and not body.startswith("ERROR:"):
            out["_error_body"] = body[:2048]
        return out
    try:
        data = json.loads(body)
        if isinstance(data, dict):
            data["_final_url"] = final_url
            return data
        return {"_list": data, "_final_url": final_url}
    except Exception as e:
        return {"_status": st, "_url": final_url, "error": f"JSON decode error: {e}"}


def doh_resolve(name: str, qtype: str = "A") -> Dict[str, Any]:
    url = f"https://dns.google/resolve?name={urllib.parse.quote(name)}&type={qtype}"
    return fetch_json(url, timeout=10)


def tcp_whois_ex(
    host: str, port: int, query: str, timeout: int = 10, hint_country: str = ""
) -> Tuple[str, Optional[str]]:
    """Query WHOIS and report whether output was truncated by timeout or byte limit."""
    deadline = time.monotonic() + timeout
    max_bytes = 131072
    trunc_reason: Optional[str] = None
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.sendall((query + "\r\n").encode("utf-8"))
            chunks: List[bytes] = []
            received = 0
            completed = False
            while received < max_bytes:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    if not chunks:
                        return "ERROR: WHOIS timeout", None
                    trunc_reason = "WHOIS response truncated by deadline"
                    break
                sock.settimeout(min(5, rem))
                try:
                    data = sock.recv(min(4096, max_bytes - received))
                    if not data:
                        completed = True
                        break
                    chunks.append(data)
                    received += len(data)
                except socket.timeout:
                    if not chunks:
                        return "ERROR: WHOIS timeout", None
                    trunc_reason = "WHOIS response truncated by timeout"
                    break
            if not completed and received >= max_bytes and trunc_reason is None:
                trunc_reason = "WHOIS response truncated at byte limit"
            return decode_whois_bytes(b"".join(chunks), hint_country=hint_country), trunc_reason
    except Exception as e:
        return f"ERROR: {e}", None


def tcp_whois(
    host: str, port: int, query: str, timeout: int = 10, hint_country: str = ""
) -> str:
    return tcp_whois_ex(host, port, query, timeout=timeout, hint_country=hint_country)[0]


def rwhois_query_ex(host: str, port: int, query: str, timeout: int = 10) -> Tuple[str, Optional[str]]:
    """Follow TCP:4321 RWHOIS referral with DoH-first SSRF protection & truncation tracking."""
    if port != 4321 or not isinstance(host, str):
        return "ERROR: unsupported RWHOIS referral", None
    host = host.strip()
    target_ip: Optional[str] = None
    try:
        literal = ipaddress.ip_address(host.strip("[]"))
        if not is_public(literal):
            return "ERROR: non-public RWHOIS referral", None
        target_ip = str(literal)
    except ValueError:
        if not re.fullmatch(r"[a-zA-Z0-9.-]{1,253}", host):
            return "ERROR: unsupported RWHOIS referral", None

    try:
        if not target_ip:
            expected_host = host.rstrip(".").lower()
            for qtype, rtype in (("A", 1), ("AAAA", 28)):
                payload = doh_resolve(host, qtype)
                if not (isinstance(payload, dict) and payload.get("Status") == 0
                        and isinstance(payload.get("Answer"), list)):
                    continue
                questions = payload.get("Question")
                if questions is not None:
                    if not (isinstance(questions, list) and len(questions) == 1
                            and isinstance(questions[0], dict)
                            and str(questions[0].get("name", "")).rstrip(".").lower() == expected_host
                            and questions[0].get("type") == rtype):
                        continue
                valid_names = {expected_host}
                found: List[str] = []
                for row in payload["Answer"]:
                    if not isinstance(row, dict) or not isinstance(row.get("data"), str):
                        continue
                    rname = str(row.get("name", "")).rstrip(".").lower()
                    if rname and rname not in valid_names:
                        continue
                    if row.get("type") == 5:
                        valid_names.add(row["data"].rstrip(".").lower())
                    elif row.get("type") == rtype:
                        try:
                            addr = ipaddress.ip_address(row["data"].strip())
                        except ValueError:
                            continue
                        if not is_public(addr):
                            return "ERROR: non-public RWHOIS referral", None
                        found.append(str(addr))
                if found:
                    target_ip = found[0]
                    break
            if not target_ip:
                addresses = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
                if not addresses or any(
                    not is_public(ipaddress.ip_address(item[4][0])) for item in addresses
                ):
                    return "ERROR: non-public RWHOIS referral", None
                target_ip = addresses[0][4][0]

        deadline = time.monotonic() + timeout
        max_bytes = 65536
        trunc_reason: Optional[str] = None
        completed = False
        with socket.create_connection((target_ip, port), timeout=timeout) as sock:
            sock.settimeout(min(3, max(0.5, deadline - time.monotonic())))
            try:
                sock.recv(4096)
            except socket.timeout:
                pass
            sock.sendall((query + "\r\n").encode("utf-8"))
            chunks: List[str] = []
            received = 0
            while received < max_bytes:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    trunc_reason = "RWHOIS response truncated by deadline"
                    break
                sock.settimeout(min(5, rem))
                try:
                    data = sock.recv(min(4096, max_bytes - received))
                    if not data:
                        completed = True
                        break
                    received += len(data)
                    txt = decode_whois_bytes(data)
                    chunks.append(txt)
                    if "%ok" in txt or "%error" in txt:
                        completed = True
                        break
                except socket.timeout:
                    trunc_reason = "RWHOIS response truncated by timeout"
                    break
            if not completed and received >= max_bytes and trunc_reason is None:
                trunc_reason = "RWHOIS response truncated at byte limit"
            out = "".join(chunks).strip()
            if not out and trunc_reason:
                return "ERROR: RWHOIS timeout", None
            return out, (trunc_reason if not completed else None)
    except Exception as e:
        return f"ERROR: {e}", None


def rwhois_query(host: str, port: int, query: str, timeout: int = 10) -> str:
    return rwhois_query_ex(host, port, query, timeout=timeout)[0]


def strip_html(html_text: str) -> str:
    cleaned = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", html_text, flags=re.S | re.I)
    cleaned = re.sub(r"<[^>]+>", " ", cleaned)
    return re.sub(r"\s+", " ", cleaned).strip()


def _os_ptr_observation(ip: str) -> Tuple[str, Optional[str]]:
    try:
        name = socket.gethostbyaddr(ip)[0]
        return ("ok", name) if name and name != ip else ("unknown", None)
    except socket.herror as exc:
        if exc.errno in (1, 4, 11001, 11004):
            return "empty", None
        return "unknown", None
    except socket.gaierror as exc:
        if exc.errno in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", -9999)):
            return "empty", None
        return "unknown", None
    except (OSError, UnicodeError):
        return "unknown", None


def ptr_observation(ip: str) -> Tuple[str, Optional[str]]:
    """Prefer public DoH PTR (fast, immune to Windows NetBIOS & Fake-IP); OS fallback on transport error."""
    try:
        rev = ipaddress.ip_address(ip).reverse_pointer
    except ValueError:
        return "unknown", None
    try:
        payload = doh_resolve(rev, "PTR")
    except (OSError, ValueError):
        payload = {"error": "DoH transport error", "_status": -1}
    if isinstance(payload, dict) and "error" not in payload:
        return parse_doh_ptr_payload(ip, payload)
    # Fall back to OS resolver only on transport/mocked errors, never on DoH 429/5xx rate limits.
    if isinstance(payload, dict) and payload.get("_status") in (None, -1):
        return _os_ptr_observation(ip)
    return "unknown", None


def infer_rir_from_url_or_text(text: str) -> Optional[str]:
    low = (text or "").lower().strip()
    if "://" in low:
        try:
            low = urllib.parse.urlsplit(low).hostname or ""
        except ValueError:
            return None
    else:
        assigned = re.search(r"\bassigned by (arin|ripe|apnic|lacnic|afrinic)\b", low)
        if assigned:
            return assigned[1].upper()
        low = re.sub(r"^(refer|whois):\s*", "", low)
    host = low.rstrip(".")
    for rir, names in (
        ("ARIN", ("arin.net",)),
        ("RIPE", ("ripe.net",)),
        ("APNIC", ("apnic.net", "nic.ad.jp")),
        ("AFRINIC", ("afrinic.net",)),
        ("LACNIC", ("lacnic.net", "registro.br", "nic.mx")),
    ):
        if any(host == name or host.endswith("." + name) for name in names):
            return rir
    return None


def iana_discover_rir(ip: str) -> Optional[str]:
    raw = tcp_whois("whois.iana.org", 43, ip, timeout=8)
    for line in raw.splitlines():
        if line.lower().startswith(("refer:", "whois:")):
            rir = infer_rir_from_url_or_text(line)
            if rir:
                return rir
    return None


def _dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _records(value: Any) -> List[dict]:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _country(value: Any) -> str:
    cc = value.strip().upper() if isinstance(value, str) else ""
    return cc if re.fullmatch("[A-Z]{2}", cc) and cc not in ("ZZ", "EU", "AP") else ""


def _extract_rdap_entity_country(summary: dict) -> str:
    """Extract fallback country ONLY from entities with explicit role='registrant'."""
    for ent in _records(summary.get("entities")):
        roles = {str(x).lower() for x in (ent.get("roles") or []) if isinstance(x, str)}
        if "registrant" not in roles:
            continue
        for adr in ent.get("adr") or []:
            cand = ""
            if isinstance(adr, list) and len(adr) >= 7 and isinstance(adr[6], str):
                cand = adr[6].strip()
            elif isinstance(adr, str):
                lines = [ln.strip() for ln in adr.splitlines() if ln.strip()]
                if lines:
                    cand = lines[-1]
            if not cand:
                continue
            cc = _country(cand) or _COUNTRY_NAMES.get(cand.lower(), "")
            if cc:
                return cc
    return ""


def _parse_rdap_bounds(data: dict) -> Optional[Tuple[Any, Any]]:
    try:
        start = ipaddress.ip_address(data.get("startAddress"))
        end = ipaddress.ip_address(data.get("endAddress"))
        if start.version != end.version or start > end:
            return None
        return start, end
    except (TypeError, ValueError):
        return None


def _valid_parent_rdap(target_addr: Any, child_bounds: Optional[Tuple[Any, Any]], parent_raw: dict, seen_keys: set) -> bool:
    """Verify parent RDAP record is same IP version, contains target & child, and isn't duplicate."""
    p_bounds = _parse_rdap_bounds(parent_raw)
    if not p_bounds:
        return False
    p_start, p_end = p_bounds
    if p_start.version != target_addr.version:
        return False
    if not (p_start <= target_addr <= p_end):
        return False
    if child_bounds is not None:
        c_start, c_end = child_bounds
        if not (p_start <= c_start and c_end <= p_end):
            return False
    key = (str(parent_raw.get("handle") or ""), str(p_start), str(p_end))
    if key in seen_keys:
        return False
    seen_keys.add(key)
    return True


def extract_whois_country(raw: str) -> str:
    for cc in re.findall(r"(?im)^country:[ \t]*([A-Z]{2})\b", raw):
        norm = _country(cc)
        if norm:
            return norm
    return ""


def detect_nir_from_whois_text(raw: str) -> Optional[str]:
    checks = (
        ("JP", r"(?im)^source:\s*jpnic\b|whois\.nic\.ad\.jp"),
        ("KR", r"(?im)^source:\s*krnic\b|whois\.kisa\.or\.kr|\bkrnic\b"),
        ("BR", r"(?im)whois\.registro\.br|\bnic\.br\b"),
        ("TW", r"(?im)^source:\s*twnic\b|whois\.twnic|\btwnic\b"),
        ("CN", r"(?im)^source:\s*cnnic\b|\bcnnic\b"),
        ("ID", r"(?im)^source:\s*idnic\b|\bidnic\b"),
        ("VN", r"(?im)^source:\s*vnnic\b|\bvnnic\b"),
        ("IN", r"(?im)^source:\s*irinn\b|\birinn\b"),
        ("MX", r"(?im)\bnicmx\b|nic\.mx"),
    )
    for cc, pat in checks:
        if re.search(pat, raw):
            return cc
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
            r.get("description") for r in _records(data.get("remarks")) if r.get("description")
        ][:4],
        "entities": [],
    }
    for ent in _records(data.get("entities")):
        va = ent.get("vcardArray")
        vcard = va[1] if isinstance(va, list) and len(va) > 1 and isinstance(va[1], list) else []
        fn = [x[3] for x in vcard if isinstance(x, list) and len(x) > 3 and x[0] == "fn"]
        adr = [
            (x[1].get("label") if isinstance(x[1], dict) else None) or x[3]
            for x in vcard
            if isinstance(x, list) and len(x) > 3 and x[0] == "adr"
        ]
        out["entities"].append({
            "handle": ent.get("handle"),
            "roles": ent.get("roles"),
            "fn": fn,
            "adr": adr,
        })
    return out


def parse_whois_key_lines(text: str, keys: List[str], limit: int = 30) -> List[str]:
    out: List[str] = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith(("#", "%")):
            continue
        if any(k.lower() in s.lower() for k in keys):
            out.append(s)
            if len(out) >= limit:
                break
    return out


def query_authoritative_rir_whois(rir: str, ip: str, hint_country: str = "") -> Tuple[str, str, Optional[str]]:
    if rir not in RIR_WHOIS_SERVERS:
        return "", "ERROR: unresolved RIR", None
    host, tmpl = RIR_WHOIS_SERVERS[rir]
    raw, trunc = tcp_whois_ex(host, 43, tmpl.format(ip=ip), hint_country=hint_country)
    return host, raw, trunc


def query_nir_details(country: str, ip: str) -> Dict[str, Any]:
    cc = (country or "").upper()
    info = NIR_MAP.get(cc)
    if not info:
        return {}
    mode = info["mode"]
    out: Dict[str, Any] = {"nir": info["nir"], "country": cc, "mode": mode}

    if mode == "jpnic":
        jp_raw, trunc = tcp_whois_ex("whois.nic.ad.jp", 43, f"{ip}/e", hint_country="JP")
        if jp_raw.startswith("ERROR:"):
            out["whois_error"] = jp_raw
        elif trunc:
            out["whois_truncated"] = trunc
        out["whois_server"] = "whois.nic.ad.jp"
        out["records"] = parse_whois_key_lines(
            jp_raw,
            ["[Network Number]", "[Network Name]", "[Organization]",
             "[Administrative Contact]", "[Technical Contact]",
             "[Nameserver]", "[Assigned Date]", "[Last Update]", "[Allocation]"],
            limit=20,
        )
        m_hdl = re.search(r"\[Administrative Contact\]\s+(\S+)", jp_raw)
        if m_hdl:
            c_raw = tcp_whois("whois.nic.ad.jp", 43, f"{m_hdl.group(1)}/e", hint_country="JP")
            out["contact"] = parse_whois_key_lines(
                c_raw,
                ["[Group Handle]", "[Group Name]", "[E-Mail]", "[Organization]", "[Last Update]", "@"],
                limit=10,
            )
    elif mode == "kisa":
        k_raw, trunc = tcp_whois_ex("whois.kisa.or.kr", 43, ip, hint_country="KR")
        if k_raw.startswith("ERROR:"):
            out["whois_error"] = k_raw
        elif trunc:
            out["whois_truncated"] = trunc
        out["whois_server"] = "whois.kisa.or.kr"
        out["records"] = parse_whois_key_lines(
            k_raw,
            ["IPv4", "서비스명", "기관명", "기관고유번호", "주소", "연결 ISP", "할당일자", "등록일자",
             "Network", "Organization", "Address", "Service"],
            limit=25,
        )
        out["nir_rdap"] = summarize_rdap(fetch_json(info["rdap"].format(ip=ip), timeout=10))
    elif mode == "apnic_rdap_nir":
        out["nir_rdap"] = summarize_rdap(fetch_json(info["rdap"].format(ip=ip), timeout=10))
    elif mode == "registro_br":
        br_raw, trunc = tcp_whois_ex("whois.registro.br", 43, ip, hint_country="BR")
        if br_raw.startswith("ERROR:"):
            out["whois_error"] = br_raw
        elif trunc:
            out["whois_truncated"] = trunc
        out["whois_server"] = "whois.registro.br"
        out["records"] = parse_whois_key_lines(
            br_raw,
            ["inetnum:", "aut-num:", "owner:", "ownerid:", "responsible:",
             "country:", "address:", "inetrev:", "nserver:", "created:", "changed:", "abuse-c:"],
            limit=25,
        )
        out["nir_rdap"] = summarize_rdap(fetch_json(info["rdap"].format(ip=ip), timeout=10))
    elif mode in ("apnic_mirror", "lacnic_mirror"):
        out["note"] = f"Regional data only ({info['rir']}). No separate NIR query."
    return out


def fetch_peeringdb(asn: str) -> Dict[str, Any]:
    raw = fetch_json(f"https://www.peeringdb.com/api/net?asn={asn}", timeout=10)
    if "error" in raw:
        return raw
    rows = _records(raw.get("data"))
    if not rows:
        return {"_empty_record": True, "reason": "ASN not listed in PeeringDB"}
    net = rows[0]
    ix_count = net.get("ix_count")
    if ix_count is None and isinstance(net.get("netixlan_set"), list):
        ix_count = len(net["netixlan_set"])
    fac_count = net.get("fac_count")
    if fac_count is None and isinstance(net.get("netfac_set"), list):
        fac_count = len(net["netfac_set"])
    return {
        "asn": net.get("asn"),
        "name": net.get("name"),
        "aka": net.get("aka"),
        "info_type": net.get("info_type"),
        "info_scope": net.get("info_scope"),
        "info_traffic": net.get("info_traffic"),
        "policy_general": net.get("policy_general"),
        "ix_count": ix_count,
        "fac_count": fac_count,
        "website": net.get("website"),
    }


def check_dnsbls_doh(ip: str) -> Dict[str, Any]:
    rev = ".".join(reversed(ip.split(".")))

    def _one(zone: str) -> Tuple[str, Any]:
        try:
            payload = doh_resolve(f"{rev}.{zone}", "A")
        except (OSError, ValueError) as exc:
            payload = {"error": str(exc)}
        return zone, classify_dnsbl(zone, payload, f"{rev}.{zone}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=len(DNSBLS)) as ex:
        return dict(ex.map(_one, DNSBLS))


def verify_fcrdns(ip: str, ptr_host: Optional[str]) -> Dict[str, Any]:
    if not ptr_host:
        return {"status": "skipped", "verified": False, "resolved_ips": [], "reason": "no PTR hostname"}
    qtype = "A" if ":" not in ip else "AAAA"
    try:
        payload = doh_resolve(ptr_host, qtype)
    except (OSError, ValueError) as exc:
        payload = {"error": str(exc)}
    return verify_fcrdns_payload(ip, ptr_host, payload)


def scan_slash24_ptrs(ip: str) -> Dict[str, Any]:
    """Scan all 256 /24 PTRs over DoH with a 32-probe dead-zone short-circuit."""
    prefix3 = ".".join(ip.split(".")[:3])
    probe_indices = list(range(0, 256, 8))
    results: List[Optional[Tuple[str, Optional[str]]]] = [None] * 256

    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
        probe_obs = list(ex.map(lambda i: ptr_observation(f"{prefix3}.{i}"), probe_indices))
        for idx, obs in zip(probe_indices, probe_obs):
            results[idx] = obs
        unknown_probes = sum(1 for st, _ in probe_obs if st == "unknown")
        present_probes = sum(1 for _, host in probe_obs if host is not None)
        if present_probes == 0 and unknown_probes >= 28:
            return summarize_slash24_ptrs(prefix3, probe_obs, dead_reverse_zone=True)
        rest_indices = [i for i in range(256) if results[i] is None]
        rest_obs = list(ex.map(lambda i: ptr_observation(f"{prefix3}.{i}"), rest_indices))
        for idx, obs in zip(rest_indices, rest_obs):
            results[idx] = obs

    final_obs: List[Tuple[str, Optional[str]]] = [
        obs if obs is not None else ("unknown", None) for obs in results
    ]
    return summarize_slash24_ptrs(prefix3, final_obs, dead_reverse_zone=False)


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
    if m_dev and m_dev.group(1).strip():
        out["estimated_devices"] = m_dev.group(1).strip()
    m_grade = re.search(r"覆盖置信度\s*\d+%\s*AI\s*(\d+)\s*([A-F]\+?)\s*/\s*100", txt)
    if m_grade:
        out["score"] = int(m_grade.group(1))
        out["grade"] = m_grade.group(2)

    air_status, air_clause = parse_cleanip_airport_clause(txt)
    if air_status in ("yes", "no"):
        out["airport_status"] = air_status
        if air_status == "yes" and air_clause:
            out["airport_text"] = air_clause

    m_gen = re.search(r"报告生成\s*·\s*([0-9]{4}-[0-9]{2}-[0-9]{2}[0-9\-:\sUTC]*)", txt)
    if m_gen and m_gen.group(1).strip():
        out["generated_at"] = m_gen.group(1).strip()
    m_same = re.search(r"同一网段\s+([0-9./]+).*?同一运营网络", txt)
    if m_same:
        neighbors = re.findall(r"(\d+\.\d+\.\d+\.\d+)\s+\S+\s+(\d+)", m_same.group(0))[:10]
        if neighbors:
            out["same_slash24_scores"] = neighbors
    return out


def fetch_ping0(ip: str) -> Dict[str, Any]:
    status, body = http_get(f"https://ping0.cc/ip/{ip}", timeout=15)
    if status != 200:
        return {"error": body}
    txt = strip_html(body)
    if len(body) < 5000 or not txt:
        return {"note": "unavailable / rate-limited or gated (verify manually at ping0.cc if needed)"}
    out: Dict[str, Any] = {}
    m_type = re.search(r"IP 类型.{0,12}?(家庭宽带 IP|IDC机房 IP|数据中心 IP|商宽 IP)", txt)
    if m_type:
        out["ip_type"] = m_type.group(1)
    # Bounded risk regex so adjacent field labels like '共享人数' are never swallowed.
    m_risk = re.search(r"风控值[^0-9]{0,20}([0-9]+%(?:\s*(?:极度风险|高风险|中风险|低风险|极低风险|风险))?)", txt)
    if m_risk:
        out["risk"] = m_risk.group(1).strip()
    m_native = re.search(r"原生 IP.{0,12}?(原生 IP|广播 IP)", txt)
    if m_native:
        out["native"] = m_native.group(1)
    m_share = re.search(r"共享人数[^0-9]{0,20}([0-9][0-9\-\+\s]{0,16}[(\（][^)\）]{1,40}[)\）])", txt)
    if m_share:
        share_raw = m_share.group(1).strip()
        out["shared_users"] = share_raw
        min_u, tier = parse_ping0_sharing(share_raw)
        if min_u is not None:
            out["shared_users_min"] = min_u
        if tier is not None:
            out["shared_users_tier"] = tier
    m_scenes = re.search(r"适用场景.{0,12}?(.{1,180}?)(?:关闭|ASN 历史)", txt)
    if m_scenes and m_scenes.group(1).strip():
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
    for label in (
        "Datacenter", "Anonymizing VPN", "Tor Exit Node",
        "Public Proxy", "Web Proxy", "Residential Proxy",
    ):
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
    m_chk = re.search(r"Checked[：:]\s*([0-9]{4}-[0-9\-:\s]+)", txt)
    if m_chk and m_chk.group(1).strip():
        out["checked_at"] = m_chk.group(1).strip()
    return out


def _status(r: dict, key: str, state: str, reason: str = "") -> None:
    entry: Dict[str, Any] = {"state": state}
    if reason:
        entry["reason"] = str(reason)[:240]
        if state in ("error", "unknown", "partial"):
            text = entry["reason"].lower()
            if re.search(r"timeout|timed out|10060|超时|deadline", text):
                entry["cause"] = "timeout"
            elif re.search(r"\b429\b|rate.limit|quota|too many requests", text):
                entry["cause"] = "rate_limited"
            elif re.search(r"\b(?:401|403)\b|denied|refused|forbidden", text):
                entry["cause"] = "denied"
            elif "maintenance" in text:
                entry["cause"] = "maintenance"
    r["source_status"][key] = entry


def _is_verified_404_empty(key: str, data: dict) -> bool:
    """Confirm HTTP 404 is an explicit provider 'not indexed' JSON response, not a proxy/path error."""
    if data.get("_status") != 404:
        return False
    raw_body = data.get("_error_body")
    if not isinstance(raw_body, str) or not raw_body.strip():
        return False
    try:
        parsed = json.loads(raw_body)
    except (TypeError, ValueError):
        return False
    if not isinstance(parsed, dict):
        return False
    if key == "greynoise":
        msg = str(parsed.get("message") or "").lower()
        return ("not observed" in msg or "not found" in msg
                or parsed.get("noise") is False or parsed.get("riot") is False)
    if key == "shodan_internetdb":
        detail = str(parsed.get("detail") or "").lower()
        return "no information available" in detail
    return False


def _observe(r: dict, key: str, payload: Any, fields: tuple = (), verify_404_empty: bool = False) -> dict:
    data = _dict(payload)
    if data.get("_empty_record") is True:
        _status(r, key, "empty", data.get("reason") or "no record")
        return {}
    if verify_404_empty and _is_verified_404_empty(key, data):
        _status(r, key, "empty", "confirmed no record (HTTP 404 JSON)")
        return {}
    if "error" in data or data.get("success") is False or data.get("status") in ("fail", "error", "denied"):
        _status(r, key, "error", data.get("error") or data.get("message") or data.get("status") or "source error")
        return {}
    if key in ("ip_api", "ipinfo", "ipwhois", "ipapi_is", "greynoise", "shodan_internetdb"):
        subject = data.get("query" if key == "ip_api" else "ip")
        if subject is not None and subject != r["ip"]:
            _status(r, key, "unknown", "response refers to another IP")
            return {}
    if key == "ip_rdap" and ("startAddress" in data or "endAddress" in data):
        bounds = _parse_rdap_bounds(data)
        try:
            target = ipaddress.ip_address(r["ip"])
            if not bounds or bounds[0].version != target.version or not (bounds[0] <= target <= bounds[1]):
                raise ValueError("unrelated RDAP range")
        except (TypeError, ValueError):
            _status(r, key, "unknown", "invalid or unrelated RDAP range")
            return {}
    usable = (
        any(data.get(field) not in (None, "", [], {}) for field in fields)
        if fields
        else any(
            data.get(k) not in (None, "", [], {})
            for k in data
            if not k.startswith("_") and k != "note"
        )
    )
    if not usable:
        _status(r, key, "unknown", data.get("note") or "no usable fields")
        return {}
    _status(r, key, "ok")
    return data


def _ripe(r: dict, name: str, payload: dict, field: str = "") -> dict:
    payload = _dict(payload)
    data = payload.get("data")
    code = payload.get("status_code", 200)
    if ("error" in payload or payload.get("status", "ok") != "ok"
            or type(code) is not int or not 200 <= code < 300):
        reason = payload.get("error") or "{} {} {}".format(
            payload.get("status", "error"), code, payload.get("messages") or ""
        )
        _status(r, name, "error", reason)
        return {}
    if not isinstance(data, dict):
        _status(r, name, "unknown", "missing RIPEstat data")
        return {}
    if field and not isinstance(data.get(field), list):
        _status(r, name, "unknown", f"missing or invalid {field}")
        return {}
    if not data or (field and not data[field]):
        _status(r, name, "empty")
    else:
        _status(r, name, "ok")
    return data


def _record_history(r: dict, routes: dict, transfers: dict) -> None:
    history = _ripe(r, "routing_history", routes, "by_origin")
    origins = _records(history.get("by_origin"))
    r["routing_history_by_origin"] = origins
    r["routing_window"] = {k: history.get(k) for k in ("query_starttime", "query_endtime")}
    lines: List[str] = []
    partial = len(origins) != len(history.get("by_origin", []))
    for origin in origins:
        prefixes = _records(origin.get("prefixes"))
        if not prefixes or len(prefixes) != len(origin["prefixes"]):
            partial = True
        for prefix in prefixes:
            periods = _records(prefix.get("timelines"))
            if not periods or len(periods) != len(prefix["timelines"]):
                partial = True
            for part in periods:
                start = part.get("starttime")
                end = part.get("endtime")
                if not end:
                    partial = True
                if not start or not prefix.get("prefix") or origin.get("origin") is None:
                    partial = True
                    continue
                lines.append(
                    f"AS{origin['origin']} {prefix['prefix']} [{start} .. {end or '?'}] "
                    f"peers={part.get('full_peers_seeing', '?')}"
                )
    if not lines and history.get("by_origin"):
        _status(r, "routing_history", "unknown", "no valid intervals")
    elif partial:
        _status(r, "routing_history", "partial", "incomplete route intervals")
    r["routing_history"] = lines

    registry = _ripe(r, "transfer_history", transfers, "transfers")
    params = _dict(registry.get("parameters"))
    r["transfer_window"] = {k: params.get(k) for k in ("earliest_time", "latest_time")}
    entries = _records(registry.get("transfers"))
    r["transfer_history"] = [
        x for x in entries
        if x.get("transferTime") and (x.get("recipientResource") or x.get("sourceResource"))
    ]
    if len(r["transfer_history"]) != len(registry.get("transfers", [])):
        _status(r, "transfer_history", "partial" if r["transfer_history"] else "unknown",
                "incomplete transfer records")


def _network_info(r: dict, payload: dict) -> dict:
    info = _ripe(r, "network_info", payload)
    asns = info.get("asns")
    if not isinstance(asns, list):
        asns = []
    clean = [v for v in asns if re.fullmatch(r"[0-9]{1,10}", str(v)) and 0 < int(v) < 2**32]
    prefix = info.get("prefix")
    if prefix:
        try:
            network = ipaddress.ip_network(prefix)
            if ipaddress.ip_address(r["ip"]) not in network:
                raise ValueError("unrelated route")
            prefix = str(network)
        except (TypeError, ValueError):
            _status(r, "network_info", "unknown", "invalid or unrelated route")
            return {"prefix": None, "asns": []}
    if info and (not prefix or not clean):
        _status(r, "network_info", "empty" if not prefix and not clean else "partial")
    return {**info, "asns": clean, "prefix": prefix or None}


def _whois_status(r: dict, name: str, raw: str, trunc_reason: Optional[str] = None) -> None:
    lines = [line.strip() for line in raw.splitlines() if line.strip()]
    errors = [line for line in lines if re.match(r"^%?\s*error\b", line, re.I)]
    if errors:
        failed = next((line for line in errors if not re.match(r"^%error:\s*101\b", line, re.I)), None)
        _status(r, name, "error" if failed else "empty", failed or errors[0])
    elif not any(not line.startswith(("%", "#")) for line in lines):
        _status(r, name, "unknown", "empty WHOIS reply or notices only")
    elif trunc_reason:
        _status(r, name, "partial", trunc_reason)
    else:
        _status(r, name, "ok")


def _select_nir(rir: Optional[str], country: str, raw: str) -> Tuple[str, Optional[dict]]:
    for cc in (detect_nir_from_whois_text(raw), country):
        entry = NIR_MAP.get(cc)
        if entry and entry["rir"] == rir:
            return cc, entry
    return "", None


def _collect_base(r: dict) -> Tuple[str, str, str, Optional[str]]:
    ip = r["ip"]
    target_addr = ipaddress.ip_address(ip)
    ipv4 = target_addr.version == 4
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        f_ptr = ex.submit(ptr_observation, ip)
        f_rdap = ex.submit(fetch_json, f"https://rdap.org/ip/{ip}", 12)
        base = "https://stat.ripe.net/data"
        f_net = ex.submit(fetch_json, f"{base}/network-info/data.json?resource={ip}", 12)
        f_routes = ex.submit(fetch_json, f"{base}/routing-history/data.json?resource={ip}&starttime=2015-01-01T00:00:00")
        f_transfers = ex.submit(fetch_json, f"{base}/transfer-history/data.json?resource={ip}")
        fields = "status,message,query,countryCode,regionName,city,zip,isp,org,as,reverse,mobile,proxy,hosting"
        f_ia = ex.submit(fetch_json, f"http://ip-api.com/json/{ip}?fields={fields}", 12)
        f_ii = ex.submit(fetch_json, f"https://ipinfo.io/{ip}/json", 10)
        f_iw = ex.submit(fetch_json, f"https://ipwho.is/{ip}", 10) if ipv4 else None

        ptr_state, r["ptr"] = f_ptr.result()
        _status(r, "ptr", ptr_state)
        f_fc = ex.submit(verify_fcrdns, ip, r["ptr"]) if r["ptr"] else None

        r["network_info"] = _network_info(r, f_net.result())
        _record_history(r, f_routes.result(), f_transfers.result())
        raw = _dict(f_rdap.result())
        geo_country = ""
        ia = _observe(r, "ip_api", f_ia.result(), ("countryCode", "as", "hosting", "proxy", "mobile"))
        ii = _observe(r, "ipinfo", f_ii.result(), ("country", "org", "hostname"))
        iw = _observe(r, "ipwhois", f_iw.result(), ("country_code", "connection")) if f_iw else {}
        r["ipinfo"] = f_ii.result()
        r["ip_api"] = (
            {k: ia.get(k) for k in (
                "countryCode", "regionName", "city", "zip", "isp", "org", "as",
                "reverse", "mobile", "proxy", "hosting",
            )} if ia else f_ia.result()
        )
        if not ii and iw:
            r["ipwhois_fallback"] = {
                "country": iw.get("country_code"),
                "region": iw.get("region"),
                "city": iw.get("city"),
                "connection": iw.get("connection"),
            }
        sources = {
            "ip-api": _country(ia.get("countryCode")),
            "ipinfo": _country(ii.get("country")),
            "ipwho.is": _country(iw.get("country_code")),
        }
        r["geo_sources"] = {name: cc for name, cc in sources.items() if cc}
        if r["geo_sources"]:
            counts: Dict[str, int] = {}
            for cc in r["geo_sources"].values():
                counts[cc] = counts.get(cc, 0) + 1
            geo_country = max(r["geo_sources"].values(), key=lambda cc: counts[cc])

        if f_fc:
            r["fcrdns"] = f_fc.result()
            _status(r, "fcrdns", r["fcrdns"]["status"], r["fcrdns"].get("reason", ""))
        else:
            r["fcrdns"] = {"status": "skipped", "verified": False, "resolved_ips": [], "reason": "no PTR hostname"}
            _status(r, "fcrdns", "skipped", "no PTR hostname")

    ip_rir = infer_rir_from_url_or_text(str(raw.get("_final_url", "")))
    if not ip_rir:
        ip_rir = iana_discover_rir(ip)
        _status(r, "iana_whois", "ok" if ip_rir else "unknown")
    if "error" in raw and ip_rir:
        _status(r, "rdap_bootstrap", "error", raw["error"])
        hosts = {
            "ARIN": "rdap.arin.net/registry", "RIPE": "rdap.db.ripe.net",
            "APNIC": "rdap.apnic.net", "LACNIC": "rdap.lacnic.net/rdap",
            "AFRINIC": "rdap.afrinic.net/rdap",
        }
        raw = fetch_json(f"https://{hosts[ip_rir]}/ip/{ip}", 12)
        ip_rir = infer_rir_from_url_or_text(str(raw.get("_final_url", ""))) or ip_rir

    record = _observe(r, "ip_rdap", raw, ("handle", "name", "startAddress", "country"))
    r["ip_rdap"] = summarize_rdap(raw)

    # Validate parent RDAP chain: IP version, containment of target & child, and dedup.
    parents: List[dict] = []
    cur = record
    cur_bounds = _parse_rdap_bounds(record) if record else None
    seen_keys = set()
    if record and cur_bounds:
        seen_keys.add((str(record.get("handle") or ""), str(cur_bounds[0]), str(cur_bounds[1])))
    for _ in range(2 if (ipv4 and record) else 0):
        parent = next(
            (item.get("href") for item in _records(cur.get("links"))
             if item.get("rel") == "up" and isinstance(item.get("href"), str)),
            "",
        )
        if not parent:
            break
        if not re.fullmatch(
            r"https://(?:[\w-]+\.)*(?:arin\.net|ripe\.net|apnic\.net|lacnic\.net|"
            r"afrinic\.net|registro\.br|nic\.mx)/[^\s]*",
            parent,
            re.I,
        ):
            _status(r, "rdap_parents", "partial" if parents else "skipped", "untrusted parent link")
            break
        nxt = fetch_json(parent, 10)
        ok_parent = _observe(r, "rdap_parents", nxt, ("handle", "name", "startAddress"))
        if not ok_parent:
            if parents:
                err_reason = r["source_status"]["rdap_parents"].get("reason", "parent lookup incomplete")
                _status(r, "rdap_parents", "partial", err_reason)
            break
        if not _valid_parent_rdap(target_addr, cur_bounds, ok_parent, seen_keys):
            _status(r, "rdap_parents", "partial" if parents else "unknown", "unrelated or invalid parent RDAP range")
            break
        parents.append(summarize_rdap(nxt))
        cur = ok_parent
        cur_bounds = _parse_rdap_bounds(ok_parent)
    r["ip_rdap_parents"] = parents

    # Strictly derive country ONLY from validated record (never from rejected RDAP).
    rdap_cc = _country(record.get("country")) if record else ""
    rdap_entity_cc = _extract_rdap_entity_country(r["ip_rdap"]) if (record and not rdap_cc) else ""
    return rdap_cc, rdap_entity_cc, geo_country, ip_rir


def _collect_ipv4(
    result: dict,
    rdap_country: str,
    rdap_entity_country: str,
    geo_country: str,
    ip_rir: Optional[str],
    deep: bool,
    web_scrape: bool,
) -> None:
    ip = result["ip"]
    ni = result["network_info"]
    prefix = ni.get("prefix")
    asns = ni.get("asns") or []
    asn = str(asns[0]) if asns else None
    prelim_country = rdap_country or geo_country or rdap_entity_country
    queried_registries = [f"{ip_rir} WHOIS/RDAP"] if ip_rir else []
    regional_rir = ip_rir

    with concurrent.futures.ThreadPoolExecutor(max_workers=15) as ex:
        fut_rir_whois = ex.submit(query_authoritative_rir_whois, ip_rir, ip, prelim_country) if ip_rir else None
        fut_as_ov = ex.submit(fetch_json, f"https://stat.ripe.net/data/as-overview/data.json?resource=AS{asn}") if asn else None
        fut_as_pfx = ex.submit(fetch_json, f"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}") if asn else None
        fut_pdb = ex.submit(fetch_peeringdb, asn) if asn else None
        fut_rpki = ex.submit(fetch_json, f"https://stat.ripe.net/data/rpki-validation/data.json?resource={asn}&prefix={prefix}") if (asn and prefix) else None
        fut_rs = ex.submit(fetch_json, f"https://stat.ripe.net/data/routing-status/data.json?resource={prefix}") if prefix else None
        fut_lg = ex.submit(fetch_json, f"https://stat.ripe.net/data/looking-glass/data.json?resource={prefix}") if prefix else None
        fut_radb = ex.submit(tcp_whois_ex, "whois.radb.net", 43, f"-r {prefix}") if prefix else None
        fut_dnsbl = ex.submit(check_dnsbls_doh, ip)
        fut_shodan = ex.submit(fetch_json, f"https://internetdb.shodan.io/{ip}", 10)
        fut_gn = ex.submit(fetch_json, f"https://api.greynoise.io/v3/community/{ip}", 10)
        fut_otx = ex.submit(fetch_json, f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general", 12)
        fut_pcheck = ex.submit(fetch_json, f"https://proxycheck.io/v2/{ip}?vpn=1&asn=1&risk=1", 12)
        fut_ipapi_is = ex.submit(fetch_json, f"https://api.ipapi.is/?q={ip}", 12)
        fut_cleanip = ex.submit(fetch_cleanip, ip) if web_scrape else None
        fut_ping0 = ex.submit(fetch_ping0, ip) if web_scrape else None
        fut_scam = ex.submit(fetch_scamalytics, ip) if web_scrape else None
        fut_iprisk = ex.submit(fetch_iprisk, ip) if web_scrape else None

        rir_host, rir_raw, rir_trunc = fut_rir_whois.result() if fut_rir_whois else ("", "", None)
        if ip_rir:
            _whois_status(result, "rir_whois", rir_raw, rir_trunc)
        else:
            _status(result, "rir_whois", "unknown", "RIR discovery failed")
        if result["source_status"]["rir_whois"]["state"] not in ("ok", "partial"):
            rir_raw = ""
        whois_country = extract_whois_country(rir_raw)
        # Authoritative allocation country (RDAP top-level / WHOIS) beats entity mailing address.
        registry_country = rdap_country or whois_country or rdap_entity_country
        registered = {
            "RDAP": rdap_country,
            "WHOIS": whois_country,
            "RDAP_ENTITY": rdap_entity_country if not (rdap_country or whois_country) else "",
        }
        effective_country = registry_country or geo_country
        regional_raw = rir_raw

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

        m_rwhois = re.search(r"ReferralServer:\s*rwhois://([^:\s/]+):(\d+)", rir_raw)
        if m_rwhois and m_rwhois.group(2) == "4321":
            ref_target = f"{m_rwhois.group(1)}:{m_rwhois.group(2)}"
            result["rwhois_referral"] = ref_target
            rw_out, rw_trunc = rwhois_query_ex(m_rwhois.group(1), 4321, ip)
            result["rwhois_output"] = rw_out
            if rw_out.startswith(("ERROR: non-public", "ERROR: unsupported")):
                _status(result, "rwhois", "skipped", rw_out)
            else:
                queried_registries.append(f"RWHOIS({ref_target})")
                _whois_status(result, "rwhois", rw_out, rw_trunc)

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
            xref_raw, xref_trunc = tcp_whois_ex(xref_host, 43, xref_q)
            _whois_status(result, "referral_whois", xref_raw, xref_trunc)
            if result["source_status"]["referral_whois"]["state"] in ("ok", "partial"):
                regional_rir, regional_raw = xref_rir, xref_raw
                xref_cc = extract_whois_country(xref_raw)
                if xref_cc:
                    registered["referral"] = xref_cc
                    registry_country = xref_cc
                    effective_country = xref_cc
            result["referral_whois"] = {
                "rir": xref_rir,
                "server": xref_host,
                "records": parse_whois_key_lines(
                    xref_raw,
                    ["inetnum:", "netname:", "descr:", "country:", "owner:",
                     "org:", "org-name:", "address:", "status:", "mnt-by:",
                     "created:", "last-modified:", "remarks:", "route:", "origin:", "source:"],
                    limit=30,
                ),
            }

        nir_cc, nir_entry = _select_nir(regional_rir, registry_country, regional_raw)
        nir_mode = "none"
        if nir_entry:
            details = query_nir_details(nir_cc, ip)
            result["nir_whois"] = details
            if nir_entry["mode"] in ("apnic_mirror", "lacnic_mirror"):
                nir_mode = "regional_only"
                _status(result, "nir", "skipped", details["note"])
            else:
                nir_mode = "additional"
                queried_registries.append(nir_entry["nir"])
                nir_rdap = _dict(details.get("nir_rdap"))
                has_data = bool(details.get("records") or nir_rdap.get("handle") or nir_rdap.get("name"))
                error = details.get("whois_error") or nir_rdap.get("error")
                trunc = details.get("whois_truncated")
                if error:
                    _status(result, "nir", "partial" if has_data else "error", error)
                elif trunc:
                    _status(result, "nir", "partial", trunc)
                else:
                    _status(result, "nir", "ok" if has_data else "unknown")

        as_ov = _ripe(result, "as_overview", fut_as_ov.result()) if fut_as_ov else {}
        asn_rir = infer_rir_from_url_or_text(str(_dict(as_ov.get("block")).get("desc") or ""))
        result["as_overview"] = {
            "holder": as_ov.get("holder"),
            "rir_block": _dict(as_ov.get("block")).get("desc"),
            "asn_rir": asn_rir,
            "announced": as_ov.get("announced"),
        }
        if fut_as_pfx:
            pfxs = _records(_ripe(result, "as_prefixes", fut_as_pfx.result(), "prefixes").get("prefixes"))
            if result["source_status"]["as_prefixes"]["state"] in ("ok", "empty"):
                result["as_announced_prefix_count"] = len(pfxs)
            result["as_sample_prefixes"] = [p.get("prefix") for p in pfxs[:10]]
        if fut_pdb:
            result["peeringdb"] = fut_pdb.result()
            _observe(result, "peeringdb", result["peeringdb"], ("name", "info_type"))

        asn_num = int(asn) if (asn and asn.isdigit()) else 0
        is_legacy_arin_16bit = asn_rir == "ARIN" and 0 < asn_num < 65536
        is_real_rir_mismatch = bool(
            asn_rir and regional_rir and asn_rir != regional_rir and not is_legacy_arin_16bit
        )
        if asn and (asn_rir == "RIPE" or is_real_rir_mismatch):
            asn_host, _ = RIR_WHOIS_SERVERS.get(asn_rir or "RIPE", ("whois.ripe.net", "-B {ip}"))
            asn_q = (
                f"-B AS{asn}" if asn_rir in ("RIPE", "AFRINIC")
                else (f"a + {asn}" if asn_rir == "ARIN" else f"AS{asn}")
            )
            queried_registries.append(f"{asn_rir} ASN(AS{asn})")
            asn_raw, asn_trunc = tcp_whois_ex(asn_host, 43, asn_q)
            result["asn_whois"] = {
                "rir": asn_rir,
                "server": asn_host,
                "records": parse_whois_key_lines(
                    asn_raw,
                    ["aut-num:", "as-name:", "ASName:", "OrgName:", "org:",
                     "org-name:", "reg-nr:", "country:", "Country:", "address:",
                     "Address:", "remarks:", "Comment:", "import:", "mnt-by:",
                     "created:", "RegDate:", "last-modified:", "Updated:"],
                    limit=35,
                ),
            }
            _whois_status(result, "asn_whois", asn_raw, asn_trunc)

        country_mismatch = registry_country != geo_country if (registry_country and geo_country) else None
        result["region_routing"] = {
            "geo_country": geo_country,
            "registry_country": registry_country,
            "registry_sources": {name: cc for name, cc in registered.items() if cc},
            "country_mismatch": country_mismatch,
            "ip_rir": ip_rir,
            "nir_mode": nir_mode,
            "regional_rir": regional_rir,
            "nir": nir_entry["nir"] if nir_entry else None,
            "asn_rir": asn_rir,
            "rir_mismatch": is_real_rir_mismatch if (ip_rir and asn_rir) else None,
            "queried_registries": queried_registries,
        }

        if fut_rpki:
            rpki_d = _ripe(result, "rpki", fut_rpki.result())
            result["rpki"] = {
                "asn": asn, "prefix": prefix,
                "status": rpki_d.get("status"),
                "validating_roas": rpki_d.get("validating_roas"),
            }
        if fut_rs:
            rs_d = _ripe(result, "routing_status", fut_rs.result())
            result["routing_status"] = {
                "first_seen": rs_d.get("first_seen"),
                "last_seen": rs_d.get("last_seen"),
                "visibility": _dict(rs_d.get("visibility")).get("v4"),
                "origins": rs_d.get("origins"),
                "less_specifics": rs_d.get("less_specifics"),
            }
        if fut_lg:
            paths = set()
            for rrc in _records(_ripe(result, "looking_glass", fut_lg.result(), "rrcs").get("rrcs")):
                for peer in _records(rrc.get("peers")):
                    if peer.get("as_path"):
                        paths.add(str(peer["as_path"]))
            result["sample_as_paths"] = sorted(paths)[:8]
        if fut_radb:
            radb_raw, radb_trunc = fut_radb.result()
            result["radb_routes"] = parse_whois_key_lines(
                radb_raw,
                ["route:", "origin:", "descr:", "mnt-by:", "changed:", "last-modified:", "source:"],
                limit=35,
            )
            _whois_status(result, "radb", radb_raw, radb_trunc)

        result["dnsbl_doh"] = fut_dnsbl.result()
        summary = summarize_dnsbl(result["dnsbl_doh"])
        result["dnsbl_summary"] = summary
        _status(result, "dnsbl", "unknown" if not summary["checked"] else "partial" if summary["unknown"] else "ok")

        result["shodan_internetdb"] = fut_shodan.result()
        result["greynoise"] = fut_gn.result()
        _observe(result, "shodan_internetdb", result["shodan_internetdb"],
                 ("ip", "ports", "hostnames", "tags"), verify_404_empty=True)
        _observe(result, "greynoise", result["greynoise"],
                 ("classification", "noise", "riot"), verify_404_empty=True)

        otx_d = fut_otx.result()
        _observe(result, "otx", otx_d, ("reputation", "pulse_info", "asn", "country_code2"))
        result["otx"] = (
            {
                "reputation": otx_d.get("reputation"),
                "pulse_count": _dict(otx_d.get("pulse_info")).get("count"),
                "city": otx_d.get("city"),
                "country": otx_d.get("country_code2"),
                "asn": otx_d.get("asn"),
            } if "error" not in otx_d else otx_d
        )

        pc_raw = fut_pcheck.result()
        result["proxycheck"] = pc_raw.get(ip, pc_raw) if pc_raw.get("status") not in ("denied", "error") else pc_raw
        # Accept type/risk even if proxy field is absent (fixes Codex A-4).
        _observe(result, "proxycheck", result["proxycheck"], ("proxy", "type", "risk"))

        result["ipapi_is"] = fut_ipapi_is.result()
        is_flags = ("is_datacenter", "is_proxy", "is_vpn", "is_tor", "is_abuser")
        ipapi = _observe(result, "ipapi_is", result["ipapi_is"], ("asn", "company") + is_flags)
        if ipapi and not any(isinstance(ipapi.get(f), bool) for f in is_flags):
            _status(result, "ipapi_is", "partial", "basic registration only, no reputation flags")

        for source, job in (
            ("scamalytics", fut_scam), ("iprisk", fut_iprisk),
            ("cleanip_cn_telemetry", fut_cleanip), ("ping0_cn_telemetry", fut_ping0),
        ):
            if job:
                result[source] = job.result()
                _observe(result, source, result[source])
            else:
                _status(result, source, "skipped", "--no-web-scrape")

    if deep:
        _collect_deep(result, web_scrape, regional_rir, effective_country, nir_cc, nir_entry)


def _collect_deep(
    result: dict,
    web_scrape: bool,
    ip_rir: Optional[str],
    effective_country: str,
    nir_cc: str,
    nir_entry: Optional[dict],
) -> None:
    ip = result["ip"]
    s24 = scan_slash24_ptrs(ip)
    result["deep_slash24_ptr"] = s24
    _status(result, "deep_ptr", "partial" if (s24["unknown_count"] or s24["dead_reverse_zone"]) else "ok")

    parts = [int(x) for x in ip.split(".")]
    prefix3 = f"{parts[0]}.{parts[1]}.{parts[2]}"
    base28 = (parts[3] // 16) * 16
    sibling_range = range(base28, base28 + 16)

    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
        shodan_sibs = list(
            ex.map(
                lambda i: (f"{prefix3}.{i}", fetch_json(f"https://internetdb.shodan.io/{prefix3}.{i}", 10)),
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
            } if "error" not in d else {"status": d.get("_status")}
        )
        for addr, d in shodan_sibs
    }

    if web_scrape:
        usable = [i for i in range(base28 + 1, base28 + 15) if i != parts[3]]
        sample_idxs = sorted({
            usable[0], usable[len(usable) // 3], usable[(2 * len(usable)) // 3], usable[-1]
        })
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
            p0_sibs = list(ex.map(lambda i: (f"{prefix3}.{i}", fetch_ping0(f"{prefix3}.{i}")), sample_idxs))
        result["deep_slash28_ping0_contrast"] = dict(p0_sibs)

    if s24.get("custom_ptrs") and ip_rir:
        seen_blocks = set()
        corp_neighbors: Dict[str, List[str]] = {}
        rwhois_ref = (
            result.get("rwhois_referral")
            if result["source_status"].get("rwhois", {}).get("state") in ("ok", "partial") else None
        )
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
                _, nraw, _ = query_authoritative_rir_whois(ip_rir, addr, effective_country)
                corp_neighbors[f"{addr} ({host}) [{ip_rir}]"] = parse_whois_key_lines(
                    nraw,
                    ["NetRange", "CIDR", "NetName", "Organization", "inetnum:", "netname:", "descr:", "owner:"],
                    limit=6,
                )
            if len(corp_neighbors) >= 3:
                break
        result["deep_regional_slash24_neighbors"] = corp_neighbors


def _collect_ipv6(
    result: dict,
    rdap_country: str,
    rdap_entity_country: str,
    geo_country: str,
    ip_rir: Optional[str],
) -> None:
    """Enriched IPv6 collection: IID profile, RIR WHOIS, BGP/RPKI/PeeringDB, and proxycheck."""
    ip = result["ip"]
    result["ipv6_profile"] = profile_ipv6_address(ip)
    ni = result["network_info"]
    prefix = ni.get("prefix")
    asns = ni.get("asns") or []
    asn = str(asns[0]) if asns else None
    prelim_country = rdap_country or geo_country or rdap_entity_country
    queried_registries = [f"{ip_rir} WHOIS/RDAP"] if ip_rir else []

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        fut_rir_whois = ex.submit(query_authoritative_rir_whois, ip_rir, ip, prelim_country) if ip_rir else None
        fut_as_ov = ex.submit(fetch_json, f"https://stat.ripe.net/data/as-overview/data.json?resource=AS{asn}") if asn else None
        fut_as_pfx = ex.submit(fetch_json, f"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}") if asn else None
        fut_pdb = ex.submit(fetch_peeringdb, asn) if asn else None
        fut_rpki = ex.submit(fetch_json, f"https://stat.ripe.net/data/rpki-validation/data.json?resource={asn}&prefix={prefix}") if (asn and prefix) else None
        fut_pcheck = ex.submit(fetch_json, f"https://proxycheck.io/v2/{ip}?vpn=1&asn=1&risk=1", 12)

        rir_host, rir_raw, rir_trunc = fut_rir_whois.result() if fut_rir_whois else ("", "", None)
        if ip_rir:
            _whois_status(result, "rir_whois", rir_raw, rir_trunc)
        else:
            _status(result, "rir_whois", "unknown", "RIR discovery failed")
        if result["source_status"]["rir_whois"]["state"] not in ("ok", "partial"):
            rir_raw = ""
        whois_country = extract_whois_country(rir_raw)
        registry_country = rdap_country or whois_country or rdap_entity_country
        registered = {
            "RDAP": rdap_country,
            "WHOIS": whois_country,
            "RDAP_ENTITY": rdap_entity_country if not (rdap_country or whois_country) else "",
        }
        result["rir_whois"] = {
            "rir": ip_rir,
            "server": rir_host,
            "records": parse_whois_key_lines(
                rir_raw,
                [
                    "NetRange", "CIDR", "NetName", "NetType", "Organization", "OrgName",
                    "inet6num:", "netname:", "descr:", "country:", "owner:", "aut-num:",
                    "org:", "org-name:", "status:", "mnt-by:", "created:", "last-modified:",
                    "remarks:", "route6:", "origin:", "source:",
                ],
                limit=30,
            ),
        }

        as_ov = _ripe(result, "as_overview", fut_as_ov.result()) if fut_as_ov else {}
        asn_rir = infer_rir_from_url_or_text(str(_dict(as_ov.get("block")).get("desc") or ""))
        result["as_overview"] = {
            "holder": as_ov.get("holder"),
            "rir_block": _dict(as_ov.get("block")).get("desc"),
            "asn_rir": asn_rir,
            "announced": as_ov.get("announced"),
        }
        if fut_as_pfx:
            pfxs = _records(_ripe(result, "as_prefixes", fut_as_pfx.result(), "prefixes").get("prefixes"))
            if result["source_status"]["as_prefixes"]["state"] in ("ok", "empty"):
                result["as_announced_prefix_count"] = len(pfxs)
            result["as_sample_prefixes"] = [p.get("prefix") for p in pfxs[:10]]
        if fut_pdb:
            result["peeringdb"] = fut_pdb.result()
            _observe(result, "peeringdb", result["peeringdb"], ("name", "info_type"))
        if fut_rpki:
            rpki_d = _ripe(result, "rpki", fut_rpki.result())
            result["rpki"] = {
                "asn": asn, "prefix": prefix,
                "status": rpki_d.get("status"),
                "validating_roas": rpki_d.get("validating_roas"),
            }

        pc_raw = fut_pcheck.result()
        result["proxycheck"] = pc_raw.get(ip, pc_raw) if pc_raw.get("status") not in ("denied", "error") else pc_raw
        _observe(result, "proxycheck", result["proxycheck"], ("proxy", "type", "risk"))

    asn_num = int(asn) if (asn and asn.isdigit()) else 0
    is_legacy_arin_16bit = asn_rir == "ARIN" and 0 < asn_num < 65536
    is_real_rir_mismatch = bool(asn_rir and ip_rir and asn_rir != ip_rir and not is_legacy_arin_16bit)
    country_mismatch = registry_country != geo_country if (registry_country and geo_country) else None
    result["region_routing"] = {
        "ip_rir": ip_rir,
        "regional_rir": ip_rir,
        "registry_country": registry_country,
        "geo_country": geo_country or None,
        "registry_sources": {name: cc for name, cc in registered.items() if cc},
        "country_mismatch": country_mismatch,
        "nir_mode": "none",
        "nir": None,
        "asn_rir": asn_rir,
        "rir_mismatch": is_real_rir_mismatch if (ip_rir and asn_rir) else None,
        "queried_registries": queried_registries,
    }
    result["dnsbl_summary"] = summarize_dnsbl({})
    for group in ("dnsbl", "ipv4_reputation", "deep_ptr"):
        _status(result, group, "skipped", "IPv6 mode (IPv4 DNSBL & /24 sweep not applicable)")


def inspect_ip(
    ip: str,
    deep: bool = False,
    web_scrape: bool = True,
    claimed_country: Optional[str] = None,
) -> Dict[str, Any]:
    observed = datetime.now(timezone.utc).isoformat(timespec="seconds")
    try:
        if "%" in ip:
            raise ValueError("scoped address")
        address = ipaddress.ip_address(ip)
    except ValueError:
        safe = ip if re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}", ip) else "[invalid input]"
        return {
            "ip": safe, "tool_version": VERSION, "observed_at": observed,
            "error": "Invalid IPv4 or IPv6 address",
        }
    if not is_public(address):
        return {
            "ip": ip, "tool_version": VERSION, "observed_at": observed,
            "error": f"Non-public / special-use IPv{address.version} address (skipped)",
        }

    result: Dict[str, Any] = {
        "ip": str(address),
        "ip_version": address.version,
        "tool_version": VERSION,
        "observed_at": observed,
        "source_status": {},
    }
    if claimed_country:
        norm_cc = _country(claimed_country)
        if norm_cc:
            result["claimed_country"] = norm_cc

    rdap_country, rdap_entity_country, geo_country, ip_rir = _collect_base(result)
    if address.version == 4:
        _collect_ipv4(result, rdap_country, rdap_entity_country, geo_country, ip_rir, deep, web_scrape)
    else:
        _collect_ipv6(result, rdap_country, rdap_entity_country, geo_country, ip_rir)
    result["verdict"] = build_verdict(result)
    return result


def print_summary(r: Dict[str, Any]) -> None:
    print("=" * 78)
    if "error" in r:
        print(f"IP: {r['ip']}  |  ERROR: {r['error']}")
        return

    fc = r.get("fcrdns") or {}
    fc_str = f"  |  FCrDNS: {'PASS' if fc.get('verified') else fc.get('reason', fc.get('status'))}" if r.get("ptr") else ""
    print(f"IP: {r['ip']}  |  PTR: {r.get('ptr')}{fc_str}")

    verdict = r.get("verdict")
    if verdict:
        print(f"观测时间 {r['observed_at']}")
        lin = verdict["lineage"]
        rsk = verdict["risk"]
        if lin.get("archetype_hint"):
            print(f"核心归类  {lin['archetype_hint']}")
        for axis, title in ((lin, "IP 血统"), (rsk, "纯净度")):
            g_str = f"{axis['grade_label']}  ·  " if axis.get("grade_label") else ""
            print(f"{title:6s}  {g_str}{axis['label']}（置信度 {axis['confidence']}）")
            for reason in axis["reasons"]:
                print(f"  - {reason}")
        for key, title in (("conflicts", "冲突"), ("gaps", "缺口")):
            for item in verdict[key]:
                print(f"  {title}  {item}")

    for source, status in r.get("source_status", {}).items():
        if status.get("cause"):
            print(f"  {source}  {status['state']} ({status['cause']})")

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
        f"BGP: prefix={ni.get('prefix')}  origins={ni.get('asns')}  "
        f"holder={aso.get('holder')}  ASN_prefixes={r.get('as_announced_prefix_count')}"
    )
    pdb = r.get("peeringdb")
    if isinstance(pdb, dict) and "error" not in pdb and not pdb.get("_empty_record"):
        print(
            f"PeeringDB: name={pdb.get('name')}  type={pdb.get('info_type')}  "
            f"scope={pdb.get('info_scope')}  IX={pdb.get('ix_count')}  Fac={pdb.get('fac_count')}"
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
        print(f"  Parent {i}: handle={pr.get('handle')} name={pr.get('name')} cidrs={pr.get('cidrs')} entities={pr.get('entities')}")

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
            print(f"  NIR RDAP ({nrd.get('source_url')}): handle={nrd.get('handle')} name={nrd.get('name')} cidrs={nrd.get('cidrs')} events={nrd.get('events')}")
    if r.get("asn_whois"):
        aw = r["asn_whois"]
        print(f"Origin ASN WHOIS ({aw.get('rir')} / {aw.get('server')}):")
        for ln in aw.get("records", [])[:22]:
            print(f"  {ln}")
    if r.get("radb_routes"):
        print("Global IRR Routes (via RADB):")
        for ln in r["radb_routes"][:20]:
            print(f"  {ln}")

    statuses = r.get("source_status") or {}
    history = r.get("routing_history") or []
    print(f"BGP 宣告区间（2015 年起） {history_summary(r, 'routing_history')} · {statuses.get('routing_history', {}).get('state', 'unknown')}")
    for line in history[:12]:
        print(f"  {line}")
    if len(history) > 12:
        print("  仅显示前 12 条，完整区间见 JSON")

    transfers = r.get("transfer_history") or []
    print(f"登记转移记录（含上级资源） {history_summary(r, 'transfer_history')} · {statuses.get('transfer_history', {}).get('state', 'unknown')}")
    for row in transfers[:12]:
        src_h = row.get("sourceHolderName") or "未提供"
        dst_h = row.get("recipientHolderName") or "未提供"
        src_cc = row.get("sourceCountryCode") or ""
        dst_cc = row.get("recipientCountryCode") or ""
        src_tag = f"{src_h} ({src_cc})" if src_cc else src_h
        dst_tag = f"{dst_h} ({dst_cc})" if dst_cc else dst_h
        ttype = f" [{row['transferType']}]" if row.get("transferType") else ""
        print(f"  {row.get('transferTime')}{ttype} {row.get('sourceResource') or '—'} {src_tag} → {row.get('recipientResource') or '—'} {dst_tag}")
    if len(transfers) > 12:
        print("  仅显示前 12 条，完整记录见 JSON")

    if r.get("ip_version") == 6:
        v6p = r.get("ipv6_profile") or {}
        if v6p:
            print(f"IPv6 Profile: /64={v6p.get('prefix64')}  |  IID={v6p.get('iid_kind')} ({v6p.get('summary')})")
        if r.get("ipinfo") and "error" not in r["ipinfo"]:
            print(f"ipinfo: {r['ipinfo']}")
        if r.get("ip_api") and "error" not in r["ip_api"]:
            print(f"ip-api: {r['ip_api']}")
        if r.get("proxycheck") and "error" not in r["proxycheck"]:
            print(f"proxycheck: {r['proxycheck']}")
        print("IPv6 模式：未执行 IPv4 DNSBL 或 /24 邻域分析")
        return

    rows = r.get("dnsbl_doh") or {}
    totals = summarize_dnsbl(rows)
    print(
        "DNSBL + Tor  有效 {checked}/{total} · 命中 {listed} (攻击 {abuse_listed} / 邮件 {mail_listed}) · "
        "未命中 {not_listed} · 邮件策略 {policy} · Tor {tor} · 未知 {unknown} (受限 {restricted_unknown})".format(**totals)
    )
    for zone, row in rows.items():
        if row.get("state") != "not_listed":
            print(f"  {zone}  {row.get('state', 'unknown')}  {row.get('answers', [])}  {row.get('reason', '')}")

    print(f"Shodan InternetDB: {r.get('shodan_internetdb')}")
    print(f"GreyNoise: {r.get('greynoise')}  |  OTX: {r.get('otx')}")
    print(f"ipinfo: {r.get('ipinfo')}")
    if r.get("ipwhois_fallback"):
        print(f"ipwho.is (fallback): {r.get('ipwhois_fallback')}")
    print(f"ip-api: {r.get('ip_api')}")
    print(f"ipapi.is: {r.get('ipapi_is')}")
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
            f"missing={s24['missing_count']} unknown={s24['unknown_count']} "
            f"slicing={s24['detected_slicing']} neighborhood={s24['neighborhood_type']}({s24['neighborhood_ratio']:.0%}) "
            f"dominant_base={s24['dominant_ptr_base']}"
        )
        print(f"  Host Types: {s24.get('host_type_counts')}")
        print(f"  Missing indices: {s24['missing_indices'][:40]}")
        if s24["custom_ptrs"]:
            print(f"  Custom non-template PTRs ({s24['custom_ptr_total']}): {s24['custom_ptrs'][:15]}")
    if r.get("deep_regional_slash24_neighbors"):
        print("[DEEP] Regional Registry Neighbors in /24:")
        for k, v in r["deep_regional_slash24_neighbors"].items():
            print(f"  {k}: {' | '.join(v)}")
    if r.get("deep_slash28_shodan"):
        print("[DEEP] Sibling /28 Shodan InternetDB:")
        for addr, info in r["deep_slash28_shodan"].items():
            if info.get("ports") or info.get("hostnames"):
                print(f"  {addr}: ports={info.get('ports')} hostnames={info.get('hostnames')} cpes={info.get('cpes')}")
            else:
                print(f"  {addr}: {info}")
    if r.get("deep_slash28_ping0_contrast"):
        print("[DEEP] Sibling /28 Ping0 Contrast:")
        for addr, info in r["deep_slash28_ping0_contrast"].items():
            print(f"  {addr}: {info}")


def _inspect_safe(ip: str, deep: bool, web_scrape: bool, claimed_country: Optional[str]) -> dict:
    try:
        return inspect_ip(ip, deep=deep, web_scrape=web_scrape, claimed_country=claimed_country)
    except (OSError, ValueError, TypeError, LookupError, AttributeError, OverflowError) as exc:
        return {
            "ip": ip,
            "tool_version": VERSION,
            "observed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "error": f"Collection failed ({type(exc).__name__}): {exc}",
        }


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(
        description="IP Forensics · Global 5-layer passive IPv4 forensics and basic IPv6 reports"
    )
    parser.add_argument("--version", action="version", version=f"IP Forensics {VERSION}")
    parser.add_argument("ips", nargs="+", help="One or more public IPv4 or IPv6 addresses.")
    parser.add_argument("--deep", action="store_true", help="Include IPv4 /24 PTR geometry, host-type profiling, and /28 sibling context.")
    parser.add_argument("--no-web-scrape", action="store_true", help="Skip CleanIP, Ping0, Scamalytics, and IPRisk HTML fetches.")
    parser.add_argument("--country", "--claimed-country", dest="claimed_country", metavar="CC",
                        help="Optional 2-letter ISO country code claimed by a vendor (e.g. US, JP) to verify mismatches.")
    parser.add_argument("--table", action="store_true", help="Print compact comparison table instead of verbose summary.")
    parser.add_argument("--json", type=Path, metavar="PATH", help="Save full evidence as a JSON array.")
    parser.add_argument("--markdown", type=Path, metavar="PATH", help="Save a Markdown summary.")
    parser.add_argument("--csv", type=Path, metavar="PATH", help="Save a UTF-8 CSV with BOM.")
    parser.add_argument("--html", type=Path, metavar="PATH", help="Save a standalone HTML report.")
    args = parser.parse_args()

    claimed_cc: Optional[str] = None
    if args.claimed_country is not None:
        claimed_cc = _country(args.claimed_country)
        if not claimed_cc:
            parser.error("--country requires a valid 2-letter ISO country code (e.g. US, JP, DE).")

    formats = (
        (args.json, lambda rows: json.dumps(rows, ensure_ascii=False, indent=2), "utf-8"),
        (args.markdown, render_markdown, "utf-8"),
        (args.csv, render_csv, "utf-8-sig"),
        (args.html, render_html, "utf-8"),
    )
    paths = [path.resolve() for path, _, _ in formats if path]
    if len(paths) != len(set(paths)):
        parser.error("Each output format requires a different file.")
    for path in paths:
        if path.is_dir() or not path.parent.is_dir():
            parser.error(f"Invalid output file or missing parent directory: {path}")

    unique = list(dict.fromkeys(args.ips))
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(6, len(unique))) as ex:
        jobs = {ip: ex.submit(_inspect_safe, ip, args.deep, not args.no_web_scrape, claimed_cc) for ip in unique}
        results = [jobs[ip].result() for ip in args.ips]

    if args.table:
        print(render_table(results))
    else:
        for result in results:
            print_summary(result)

    for path, render, encoding in formats:
        if path:
            try:
                contents = render(results)
                with path.open("w", encoding=encoding, newline="") as out:
                    out.write(contents)
            except OSError as exc:
                print(f"Could not write {path}: {exc}", file=sys.stderr)
                return 2
    return 1 if any("error" in r for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
