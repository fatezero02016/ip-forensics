"""Offline DNSBL, DoH PTR, FCrDNS, and /24 PTR geometry/classification helpers.

Python 3.8+, standard library only. Zero network I/O in this module.
"""

import ipaddress
import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

try:
    from .carrier_kb import CONSUMER_PTR_DOMAINS, HOSTING_PTR_DOMAINS
except ImportError:
    from carrier_kb import CONSUMER_PTR_DOMAINS, HOSTING_PTR_DOMAINS

_ZEN = "zen.spamhaus.org"
_PBL = "pbl.spamhaus.org"
_BRBL = "b.barracudacentral.org"
_TOR = "torexit.dan.me.uk"
_POLICY_CODES = frozenset({"127.0.0.10", "127.0.0.11"})

DNSBL_SPECS: Dict[str, Dict[str, Any]] = {
    _ZEN: {
        "tier": "abuse",
        "restricted": True,
        "codes": frozenset({"127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.9"}) | _POLICY_CODES,
    },
    _PBL: {
        "tier": "policy",
        "restricted": True,
        "codes": _POLICY_CODES,
    },
    _BRBL: {
        "tier": "abuse",
        "restricted": True,
        "codes": frozenset({"127.0.0.2"}),
    },
    "bl.blocklist.de": {
        "tier": "abuse",
        "restricted": False,
        "codes": frozenset({"127.0.0.2"}),
    },
    "dnsbl.dronebl.org": {
        "tier": "abuse",
        "restricted": False,
        "codes": frozenset("127.0.0.%d" % n for n in (3, *range(5, 20), 255)),
    },
    "bl.spamcop.net": {
        "tier": "mail",
        "restricted": False,
        "codes": frozenset({"127.0.0.2"}),
    },
    "psbl.surriel.com": {
        "tier": "mail",
        "restricted": False,
        "codes": frozenset({"127.0.0.2"}),
    },
    "dnsbl-1.uceprotect.net": {
        "tier": "mail",
        "restricted": False,
        "codes": frozenset({"127.0.0.2"}),
    },
    "all.s5h.net": {
        "tier": "mail",
        "restricted": False,
        "codes": frozenset({"127.0.0.2"}),
    },
    _TOR: {
        "tier": "tor",
        "restricted": False,
        "codes": frozenset({"127.0.0.100"}),
    },
}

DNSBLS: List[str] = list(DNSBL_SPECS.keys())
ABUSE_AND_MAIL_ZONES: Tuple[str, ...] = tuple(
    z for z, spec in DNSBL_SPECS.items() if spec["tier"] in ("abuse", "mail")
)
ATTACK_ABUSE_ZONES: Tuple[str, ...] = tuple(
    z for z, spec in DNSBL_SPECS.items() if spec["tier"] == "abuse"
)
MAIL_ZONES: Tuple[str, ...] = tuple(
    z for z, spec in DNSBL_SPECS.items() if spec["tier"] == "mail"
)

MULTI_PART_SLDS = frozenset({
    "co", "com", "net", "org", "ne", "or", "ac", "go", "gov", "edu", "res", "ad", "gr",
})

_ANON_PTR_TOKENS = frozenset({
    "vpn", "proxy", "proxies", "tor", "exit", "relay", "socks", "shadowsocks", "wireguard",
})
_HOSTING_PTR_TOKENS = frozenset({
    "server", "servers", "srv", "vps", "vds", "cloud", "compute", "dedi",
    "dedicated", "colo", "colocation", "hosting", "hosted", "hoster",
    "datacenter", "datacentre", "dc", "rack", "node", "iaas", "ec2",
})
_MOBILE_PTR_TOKENS = frozenset({
    "mobile", "lte", "cellular", "wireless", "wimax", "gprs", "umts", "3g", "4g", "5g",
})
_DYNAMIC_PTR_TOKENS = frozenset({
    "dynamic", "dyn", "dhcp", "pool", "pools", "ppp", "pppoe", "adsl", "dsl",
    "xdsl", "vdsl", "cable", "catv", "fttx", "ftth", "fttb", "fiber", "fibre",
    "broadband", "bb", "res", "resi", "residential", "cust", "customer",
    "customers", "home", "subscriber", "cpe", "dial", "dialup", "docsis", "fios", "hsd",
})
_STATIC_PTR_TOKENS = frozenset({
    "static", "fixed", "biz", "business", "corp", "corporate", "enterprise", "office",
})
_MAIL_PTR_TOKENS = frozenset({"mail", "smtp", "mx", "mta", "email", "webmail"})


def _valid_rr(row: Any, rtype: int, zone: Optional[str] = None, expected: Optional[str] = None) -> bool:
    if not isinstance(row, dict):
        return False
    if type(row.get("type")) is not int or row["type"] != rtype:
        return False
    if "name" not in row:
        return expected is None
    name = row["name"]
    if not isinstance(name, str):
        return False
    norm = name.rstrip(".").lower()
    if zone is not None and not norm.endswith("." + zone):
        return False
    return expected is None or norm == expected


def parse_doh_ptr_payload(ip: str, payload: Any) -> Tuple[str, Optional[str]]:
    """Parse a dns.google DoH PTR (type=12) response cleanly without OS NetBIOS delays."""
    try:
        expected = ipaddress.ip_address(ip).reverse_pointer.lower()
    except ValueError:
        return "unknown", None
    data = payload if isinstance(payload, dict) else {}
    if "error" in data:
        return "unknown", None
    status = data.get("Status")
    if type(status) is not int or data.get("TC"):
        return "unknown", None
    questions = data.get("Question")
    if questions is not None:
        if not (isinstance(questions, list) and len(questions) == 1
                and _valid_rr(questions[0], 12, expected=expected)):
            return "unknown", None
    if status == 3:
        return "empty", None
    if status != 0:
        return "unknown", None
    records = data.get("Answer")
    if not records:
        return "empty", None
    if not isinstance(records, list):
        return "unknown", None
    valid_names = {expected}
    for row in records:
        if not isinstance(row, dict) or not isinstance(row.get("data"), str):
            continue
        rname = str(row.get("name", "")).rstrip(".").lower()
        if rname and rname not in valid_names:
            continue
        if row.get("type") == 5:
            valid_names.add(row["data"].rstrip(".").lower())
        elif row.get("type") == 12:
            host = row["data"].strip().rstrip(".")
            if host and host != ip:
                return "ok", host
    return "empty", None


def classify_dnsbl(zone: str, payload: Any, expected_name: Optional[str] = None) -> Dict[str, Any]:
    """Classify one dns.google DoH DNSBL A-record response with strict validation."""
    zone = zone.rstrip(".").lower()
    spec = DNSBL_SPECS.get(zone)
    data = payload if isinstance(payload, dict) else {}
    status = data.get("Status")
    records = data.get("Answer", [])
    answers = (
        [row["data"] for row in records if isinstance(row, dict) and isinstance(row.get("data"), str)]
        if isinstance(records, list)
        else []
    )
    tier = spec["tier"] if spec else "unknown"

    def make(state: str, reason: str, **extra: Any) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "status": status,
            "answers": answers,
            "state": state,
            "tier": tier,
            "reason": reason,
        }
        out.update(extra)
        return out

    if "error" in data:
        err = str(data["error"])
        return make("unknown", "DoH error: " + err, error=err)
    if spec is None:
        return make("unknown", "Unsupported DNSBL zone")
    if type(status) is not int or not isinstance(records, list):
        return make("unknown", "Malformed DoH response")
    if data.get("TC"):
        return make("unknown", "Truncated DNS response")
    if status not in (0, 3):
        code_name = {2: "SERVFAIL", 5: "REFUSED"}.get(status, "RCODE %d" % status)
        return make("unknown", "DNS " + code_name)

    expected = expected_name.rstrip(".").lower() if expected_name is not None else None
    if "Question" in data or expected is not None:
        questions = data.get("Question")
        if not isinstance(questions, list) or len(questions) != 1:
            return make("unknown", "Missing or ambiguous DNS question")
        q = questions[0]
        if not _valid_rr(q, 1, zone=zone, expected=expected) or "name" not in q:
            return make("unknown", "DNS question does not match requested A lookup")
        expected = q["name"].rstrip(".").lower()

    if status == 3:
        if records:
            return make("unknown", "NXDOMAIN with conflicting answer records")
        if spec["restricted"]:
            return make("unknown", "NXDOMAIN via public DoH, resolver access unverified", restricted=True)
        return make("not_listed", "NXDOMAIN")

    if not records:
        return make("unknown", "NOERROR without a DNSBL A record")
    if len(answers) != len(records) or not all(_valid_rr(row, 1, zone=zone, expected=expected) for row in records):
        return make("unknown", "Malformed, mismatched or non-A DNS response")

    codes = set(answers)
    if any(code.startswith("127.255.255.") for code in codes):
        if spec["restricted"] and codes <= {"127.255.255.254"}:
            return make("unknown", "DNSBL public resolver query refused (127.255.255.254)", restricted=True)
        return make("unknown", "DNSBL resolver, query or quota error")
    if not codes.issubset(spec["codes"]):
        return make("unknown", "Unexpected DNSBL response code")
    if zone == _TOR:
        return make("tor", "Tor exit signal (not abuse by itself)")
    if zone in {_ZEN, _PBL} and (codes & _POLICY_CODES):
        if codes <= _POLICY_CODES:
            return make("policy", "PBL direct-mail policy signal (not abuse)")
        return make("listed", "ZEN abuse listing plus separate PBL policy signal")
    return make("listed", "Recognized DNSBL listing code")


def summarize_dnsbl(results: Mapping[str, Any]) -> Dict[str, int]:
    """Summarize DNSBL coverage, separating restricted public-DoH unknowns from errors."""
    counts = dict.fromkeys(
        ("listed", "abuse_listed", "mail_listed", "not_listed", "policy", "tor", "unknown", "restricted_unknown"),
        0,
    )
    for zone, row in results.items():
        if not isinstance(row, dict):
            counts["unknown"] += 1
            continue
        state = row.get("state")
        if not isinstance(state, str) or state not in ("listed", "not_listed", "policy", "tor", "unknown"):
            state = "unknown"
        counts[state] += 1
        if state == "unknown" and row.get("restricted") is True:
            counts["restricted_unknown"] += 1
        elif state == "listed":
            tier = row.get("tier") or (DNSBL_SPECS.get(zone) or {}).get("tier")
            if tier == "abuse":
                counts["abuse_listed"] += 1
            elif tier == "mail":
                counts["mail_listed"] += 1
    total = len(results)
    checked = total - counts["unknown"]
    counts["total"] = total
    counts["checked"] = checked
    counts["error_unknown"] = max(0, counts["unknown"] - counts["restricted_unknown"])
    return counts


def verify_fcrdns_payload(ip: str, ptr_host: str, payload: Any) -> Dict[str, Any]:
    """Verify Forward-Confirmed rDNS (FCrDNS) from a DoH A/AAAA JSON payload."""
    try:
        target = ipaddress.ip_address(ip)
    except ValueError:
        return {"status": "error", "verified": False, "resolved_ips": [], "reason": "invalid target IP"}
    expected_rtype = 1 if target.version == 4 else 28
    expected_host = (ptr_host or "").strip().rstrip(".").lower()
    if not expected_host:
        return {"status": "skipped", "verified": False, "resolved_ips": [], "reason": "no PTR hostname"}
    data = payload if isinstance(payload, dict) else {}
    if "error" in data:
        return {"status": "error", "verified": False, "resolved_ips": [], "reason": str(data["error"])}
    status = data.get("Status")
    if status == 3:
        return {"status": "ok", "verified": False, "resolved_ips": [], "reason": "forward DNS NXDOMAIN"}
    if status != 0 or not isinstance(data.get("Answer"), list):
        return {"status": "unknown", "verified": False, "resolved_ips": [], "reason": f"forward DNS status={status}"}
    questions = data.get("Question")
    if questions is not None:
        if not (isinstance(questions, list) and len(questions) == 1
                and _valid_rr(questions[0], expected_rtype, expected=expected_host)):
            return {"status": "unknown", "verified": False, "resolved_ips": [], "reason": "mismatched forward DNS question"}
    valid_names = {expected_host}
    resolved: List[str] = []
    for row in data["Answer"]:
        if not isinstance(row, dict) or not isinstance(row.get("data"), str):
            continue
        rname = str(row.get("name", "")).rstrip(".").lower()
        if rname and rname not in valid_names:
            continue
        if row.get("type") == 5:
            valid_names.add(row["data"].rstrip(".").lower())
        elif row.get("type") == expected_rtype:
            try:
                addr = ipaddress.ip_address(row["data"].strip())
                resolved.append(str(addr))
            except ValueError:
                continue
    verified = str(target) in resolved
    reason = "forward DNS matches IP" if verified else (
        "forward DNS resolves to different IP(s)" if resolved else "no matching forward A/AAAA record"
    )
    return {"status": "ok", "verified": verified, "resolved_ips": resolved[:8], "reason": reason}


def ptr_base_domain(hostname: str) -> str:
    """Extract registrable base domain across standard TLDs and multi-part ccTLDs."""
    parts = [p for p in hostname.lower().rstrip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    if len(parts[-1]) == 2 and parts[-2] in MULTI_PART_SLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def classify_ptr_host(hostname: Optional[str]) -> Tuple[str, List[str]]:
    """Classify one PTR hostname into anon/hosting/mobile/dynamic/static/mail/other."""
    if not isinstance(hostname, str) or not hostname.strip():
        return "", []
    low = hostname.strip().rstrip(".").lower()
    base = ptr_base_domain(low)
    parts = low.split(".")
    last3 = ".".join(parts[-3:]) if len(parts) >= 3 else low

    prefix = low[: -len(base)].rstrip(".") if low.endswith("." + base) else low
    raw_toks = [t for t in re.split(r"[.\-_]+", prefix) if t]
    toks = set()
    for t in raw_toks:
        toks.add(t)
        trimmed = t.strip("0123456789")
        if trimmed:
            toks.add(trimmed)

    if toks & _ANON_PTR_TOKENS:
        return "anon", sorted(toks & _ANON_PTR_TOKENS)
    if base in HOSTING_PTR_DOMAINS or last3 in HOSTING_PTR_DOMAINS:
        return "hosting", [base]
    if toks & _MOBILE_PTR_TOKENS:
        return "mobile", sorted(toks & _MOBILE_PTR_TOKENS)
    if toks & _HOSTING_PTR_TOKENS:
        return "hosting", sorted(toks & _HOSTING_PTR_TOKENS)
    if toks & _DYNAMIC_PTR_TOKENS:
        return "dynamic", sorted(toks & _DYNAMIC_PTR_TOKENS)
    if toks & _STATIC_PTR_TOKENS:
        return "static", sorted(toks & _STATIC_PTR_TOKENS)
    if base in CONSUMER_PTR_DOMAINS or last3 in CONSUMER_PTR_DOMAINS:
        return "dynamic", [base]
    if toks & _MAIL_PTR_TOKENS:
        return "mail", sorted(toks & _MAIL_PTR_TOKENS)
    return "other", []


def detect_subnet_slicing(missing_indices: Sequence[int]) -> Optional[str]:
    """Detect repeating /29../25 network+broadcast PTR gaps across a /24."""
    mset = set(missing_indices)
    for bits, size in ((29, 8), (28, 16), (27, 32), (26, 64), (25, 128)):
        expected = set()
        for base in range(0, 256, size):
            expected.add(base)
            expected.add(base + size - 1)
        if expected.issubset(mset) and len(mset - expected) <= 4:
            return f"/{bits} ({size}-IP blocks: repeating boundary gaps at every {size} offset)"
    return None


def summarize_slash24_ptrs(
    prefix3: str,
    observations: Sequence[Tuple[str, Optional[str]]],
    dead_reverse_zone: bool = False,
) -> Dict[str, Any]:
    """Combine /24 boundary-slicing detection with host-type neighborhood profiling."""
    missing = [i for i, (st, _) in enumerate(observations) if st == "empty"]
    unknown = [i for i, (st, _) in enumerate(observations) if st == "unknown"]
    present = [(i, host) for i, (_, host) in enumerate(observations) if host is not None]

    base_counts: Dict[str, int] = {}
    kind_counts: Dict[str, int] = dict.fromkeys(
        ("anon", "hosting", "mobile", "dynamic", "static", "mail", "other"), 0
    )
    for _, host in present:
        bd = ptr_base_domain(host)
        base_counts[bd] = base_counts.get(bd, 0) + 1
        kind, _ = classify_ptr_host(host)
        if kind in kind_counts:
            kind_counts[kind] += 1

    sorted_domains = sorted(base_counts.items(), key=lambda kv: (-kv[1], kv[0]))
    dominant_base = sorted_domains[0][0] if sorted_domains else None
    custom_ptrs: List[Tuple[int, str]] = []
    if dominant_base and base_counts[dominant_base] >= 8 and base_counts[dominant_base] * 2 > len(present):
        custom_ptrs = [(i, host) for i, host in present if ptr_base_domain(host) != dominant_base]

    named = len(present)
    neighborhood_type = "unknown"
    neighborhood_ratio = 0.0
    if named >= 32:
        ranked = sorted(
            ((k, kind_counts[k]) for k in ("hosting", "anon", "dynamic", "mobile", "static")),
            key=lambda kv: -kv[1],
        )
        top_kind, top_n = ranked[0]
        if top_n * 2 > named:
            neighborhood_type = top_kind
            neighborhood_ratio = round(top_n / named, 3)
        else:
            neighborhood_type = "mixed"

    return {
        "subnet": f"{prefix3}.0/24",
        "asked": len(observations),
        "present_count": named,
        "missing_count": len(missing),
        "unknown_count": len(unknown),
        "dead_reverse_zone": dead_reverse_zone,
        "missing_indices": missing,
        "unknown_indices": unknown,
        "detected_slicing": None if (unknown or dead_reverse_zone or len(observations) < 256) else detect_subnet_slicing(missing),
        "dominant_ptr_base": dominant_base,
        "top_domains": [{"domain": d, "count": n} for d, n in sorted_domains[:5]],
        "host_type_counts": kind_counts,
        "neighborhood_type": neighborhood_type,
        "neighborhood_ratio": neighborhood_ratio,
        "custom_ptrs": custom_ptrs[:40],
        "custom_ptr_total": len(custom_ptrs),
    }


def profile_ipv6_address(ip: str) -> Dict[str, Any]:
    """Classify the 64-bit IPv6 interface identifier (IID) structure strictly offline."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return {}
    if addr.version != 6:
        return {}
    raw = int(addr)
    iid = raw & ((1 << 64) - 1)
    prefix64 = str(ipaddress.IPv6Network(f"{addr}/64", strict=False))
    if iid == 0:
        kind = "subnet_router_anycast"
        desc = "全零接口标识（::0 子网路由器任播地址）"
    elif iid <= 0xFFFF:
        kind = "low_static"
        desc = "低位手工静态后缀（常见于服务器、网关或机房 VPS 配置）"
    elif ((iid >> 24) & 0xFFFF) == 0xFFFE:
        kind = "eui64"
        desc = "EUI-64 硬件 MAC 派生后缀（含 ff:fe，常见于路由器或固定终端）"
    elif (iid & 0xFFFFFFFF00000000) == 0 and (iid & 0xFFFFFFFF) <= 0xFFFFFF:
        kind = "low_static"
        desc = "低位静态接口标识（常见于固定配置主机）"
    else:
        kind = "randomized_slaac"
        desc = "随机化 64 位接口标识（典型客户端 SLAAC 隐私扩展临时地址或 DHCPv6 分配）"
    return {"prefix64": prefix64, "iid_kind": kind, "summary": desc}
