"""Five-layer offline dual-axis IP forensics verdict engine.

Separates:
  - Axis A (lineage): Country x ASN x Carrier business role, ASN-vs-RDAP org
    consistency, PeeringDB bidirectional verification, FCrDNS, /24 neighborhood
    congruence, and order-independent two-phase evidence synthesis.
  - Axis B (risk): 10-zone DoH DNSBL (attack vs mail vs policy vs Tor), global
    proxy/VPN/abuse feeds, and 3-state China-outbound shared-exit telemetry.

Python 3.8+, standard library only. Zero network I/O.
"""

import re
from typing import Any, Dict, List, Optional, Set, Tuple

try:
    from .carrier_kb import ORG_ALIAS_GROUPS, lookup_carrier_policy
    from .dns_checks import ABUSE_AND_MAIL_ZONES, ATTACK_ABUSE_ZONES, MAIL_ZONES, classify_ptr_host
except ImportError:
    from carrier_kb import ORG_ALIAS_GROUPS, lookup_carrier_policy
    from dns_checks import ABUSE_AND_MAIL_ZONES, ATTACK_ABUSE_ZONES, MAIL_ZONES, classify_ptr_host

AI_GEO_RESTRICTED_COUNTRIES = frozenset({"CN", "HK", "MO", "RU", "BY", "IR", "KP", "SY", "CU"})

_LEGAL_SUFFIX_RE = re.compile(
    r"\b(?:inc|incorporated|llc|l\.l\.c|ltd|limited|corp|corporation|co|company|"
    r"gmbh|ag|sa|s\.a|sas|sarl|bv|b\.v|nv|n\.v|plc|pty|pte|kk|k\.k|kabushiki|kaisha|"
    r"holdings|group|international|global|networks|network|communications|telecom|"
    r"telecommunications|services|technologies|technology|solutions|internet|cable)\b",
    re.I,
)

# Strictly technical/infrastructure tokens & unambiguous full corporate names
# (no bare generic words like "spectrum", "orange", "free", "sky", "cox").
_HOSTING_TOKENS = frozenset({
    "hosting", "hosted", "datacenter", "datacentre", "colo", "colocation",
    "vps", "vds", "dedicated", "iaas", "cloudvps",
})
_HOSTING_CUES = (
    "data center", "cogent communications", "cogent-a", "cogentco",
    "psinet", "hurricane electric", "digitalocean", "vultr", "linode",
    "hetzner", "ovhcloud", "ovh sas", "choopa", "leaseweb", "zenlayer",
    "quadranet", "psychz", "m247", "datacamp", "amazon technologies",
    "amazonaws", "google llc", "google cloud", "microsoft corporation",
    "oracle corporation", "alibaba cloud", "tencent cloud", "cloudflare",
    "akamai connected cloud", "scaleway", "contabo", "colocrossing",
)
_ACCESS_TOKENS = frozenset({
    "broadband", "ftth", "fttx", "fttb", "adsl", "vdsl", "dsl", "residential",
    "pppoe", "fios", "docsis", "hinet", "dialup", "cpe",
})
_ACCESS_CUES = (
    "hkcable", "i-cable", "hong kong cable television", "comcast cable",
    "comcast ip services", "charter communications", "cox communications",
    "verizon fios", "frontier communications", "british telecommunications",
    "virgin media", "deutsche telekom", "orange france", "vodafoneziggo",
    "sony network communications", "hong kong broadband", "chunghwa telecom",
    "korea telecom", "sk broadband", "telefonica brasil", "telefônica brasil",
)
_MOBILE_TOKENS = frozenset({"mobile", "lte", "cellular", "wireless", "wimax", "gprs", "umts"})
_MOBILE_CUES = (
    "tmobile", "t-mobile usa", "t-mobile", "verizon wireless", "cellco partnership",
    "at&t mobility", "cingular wireless", "ntt docomo", "softbank mobile",
    "kddi mobile", "china mobile hong kong", "csl mobile", "taiwan mobile",
    "safaricom", "vodacom",
)

# 3-state CleanIP airport text parser (rejects prefix/suffix negations and FAQ/questions).
_AIRPORT_FAQ_RE = re.compile(
    r"什么是\s*机场节点|机场节点\s*是什么|机场节点\s*说明|关于\s*机场节点|[?？]\s*$"
)
_AIRPORT_NEG_RE = re.compile(
    r"(?:非|不是|并非|未发现|未检测到|未识别为|不属于|无)\s*机场节点"
    r"|机场节点\s*[：:\-\s]{0,4}(?:否|无|不是|非|未发现|未检测到|no|false)\b",
    re.I,
)


def parse_cleanip_airport_clause(text: str) -> Tuple[str, Optional[str]]:
    """Return ('yes'|'no'|'unknown', matched_positive_clause) for CleanIP airport mentions."""
    if not isinstance(text, str) or "机场节点" not in text:
        return "unknown", None
    clauses = re.findall(r"[^。！？!?\n]+[。！？!?\n]?", text)
    first_yes: Optional[str] = None
    saw_no = False
    for raw_clause in clauses:
        clause = raw_clause.strip()
        if "机场节点" not in clause:
            continue
        if _AIRPORT_FAQ_RE.search(clause):
            continue
        if _AIRPORT_NEG_RE.search(clause):
            saw_no = True
        elif first_yes is None:
            first_yes = clause[:160]
    if first_yes is not None:
        return "yes", first_yes
    if saw_no:
        return "no", None
    return "unknown", None


def parse_cleanip_airport_status(text: str) -> str:
    """Return 'yes', 'no', or 'unknown' for CleanIP airport mentions across clauses."""
    return parse_cleanip_airport_clause(text)[0]


def parse_ping0_sharing(shared_text: str) -> Tuple[Optional[int], Optional[str]]:
    """Parse Ping0 shared_users safely without confusing years or '非高风险'."""
    if not isinstance(shared_text, str) or not shared_text.strip():
        return None, None
    s = shared_text.strip()
    m_split = re.search(r"[(\（]", s)
    head = s[:m_split.start()] if m_split else s
    tail = s[m_split.end():] if m_split else ""
    # Only extract user count from the leading range BEFORE '(' / '（'.
    m_num = re.match(r"^\s*(\d+)(?:\s*-\s*(\d+))?\s*\+?", head)
    min_users = int(m_num.group(1)) if m_num else None

    tier: Optional[str] = None
    paren_body = re.split(r"[)\）]", tail, maxsplit=1)[0] if m_split else ""
    if paren_body:
        m_tier = re.search(
            r"(?<![非无不])(?<!不是)(?<!未见)(极度风险|高风险|中风险|低风险|极低风险|(?<![极高中低度])风险)",
            paren_body,
        )
        if m_tier:
            tier = m_tier.group(1)
    return min_users, tier


def _record(report: dict, key: str) -> dict:
    statuses = report.get("source_status")
    if isinstance(statuses, dict):
        st = statuses.get(key)
        if isinstance(st, dict) and st.get("state") in ("error", "unknown", "empty", "skipped"):
            return {}
    value = report.get(key)
    if not isinstance(value, dict) or "error" in value:
        return {}
    if value.get("status") in ("fail", "error", "denied") or value.get("success") is False:
        return {}
    return value


def _status_state(report: dict, key: str, default: str = "ok") -> str:
    statuses = report.get("source_status")
    if isinstance(statuses, dict):
        entry = statuses.get(key)
        if isinstance(entry, dict) and isinstance(entry.get("state"), str):
            return entry["state"]
    return default


def _match_text_classes(text: str) -> Set[str]:
    low = text.lower()
    if not low.strip():
        return set()
    tokens = set(re.findall(r"[a-z]+", low))
    out: Set[str] = set()
    if (tokens & _HOSTING_TOKENS) or any(c in low for c in _HOSTING_CUES):
        out.add("hosting")
    if (tokens & _ACCESS_TOKENS) or any(c in low for c in _ACCESS_CUES):
        out.add("access")
    if (tokens & _MOBILE_TOKENS) or any(c in low for c in _MOBILE_CUES):
        out.add("mobile")
    return out


_GENERIC_CONTACT_RE = re.compile(
    r"^(?:ip\s*manager|hostmaster|postmaster|noc|abuse|admin|administrator|network\s*operations?|"
    r"technical\s*contact|example\s*person|irt-[a-z0-9-]+)$",
    re.I,
)


def _rdap_org_names(rdap: dict, whois_records: Optional[List[str]] = None) -> List[str]:
    """Extract registrant org names (registrant -> remarks -> WHOIS descr/OrgName -> org-like tech/admin)."""
    registrants: List[str] = []
    tech_admin: List[str] = []
    entities = rdap.get("entities")
    if isinstance(entities, list):
        for ent in entities:
            if not isinstance(ent, dict):
                continue
            roles = {str(x).lower() for x in (ent.get("roles") or []) if isinstance(x, str)}
            fns = [fn.strip() for fn in (ent.get("fn") or []) if isinstance(fn, str) and fn.strip()]
            if "registrant" in roles or not roles:
                registrants.extend(fns)
            elif roles & {"administrative", "technical"}:
                for fn in fns:
                    if not _GENERIC_CONTACT_RE.match(fn):
                        tech_admin.append(fn)
    if registrants:
        return registrants
    fallback: List[str] = []
    for remark in rdap.get("remarks") or []:
        if isinstance(remark, list):
            for line in remark[:2]:
                if isinstance(line, str) and line.strip():
                    fallback.append(line.strip())
        elif isinstance(remark, str) and remark.strip():
            fallback.append(remark.strip())
    if isinstance(whois_records, list):
        for ln in whois_records:
            if isinstance(ln, str) and re.match(r"^(?:descr|OrgName|org-name|Organization|owner):", ln, re.I):
                val = ln.split(":", 1)[1].strip()
                if val:
                    fallback.append(val)
    if fallback:
        return fallback
    # Final fallback for APNIC records lacking registrant/remarks (e.g. "Eastern Telecom IP Networks").
    return [
        fn for fn in tech_admin
        if any(w in fn.lower() for w in (
            "telecom", "network", "communications", "internet", "cable", "mobile",
            "wireless", "broadband", "chinanet", "kornet", "unicom", "corp", "ltd", "inc", "llc",
        ))
    ]


def _rdap_text(rdap: dict) -> str:
    parts = [str(rdap.get(k) or "") for k in ("name", "type", "handle")]
    parts.extend(_rdap_org_names(rdap))
    for remark in rdap.get("remarks") or []:
        if isinstance(remark, list):
            parts.extend(str(x) for x in remark[:2] if isinstance(x, str))
        elif isinstance(remark, str):
            parts.append(remark)
    return " ".join(p for p in parts if p)


def _normalize_org(name: str) -> Set[str]:
    cleaned = re.sub(r"[^a-z0-9& ]+", " ", (name or "").lower())
    cleaned = _LEGAL_SUFFIX_RE.sub(" ", cleaned)
    toks: Set[str] = set()
    for t in cleaned.split():
        if len(t) >= 2:
            toks.add(t)
            stripped = t.rstrip("0123456789")
            if len(stripped) >= 3:
                toks.add(stripped)
    return toks


def compare_asn_rdap_orgs(asn_holder: str, rdap_orgs: List[str], rdap_name: str = "") -> Optional[bool]:
    """Check whether the BGP ASN holder and RDAP registrant refer to the same org."""
    if not asn_holder or not (rdap_orgs or rdap_name):
        return None
    holder_body = re.sub(r"^[A-Z0-9_-]{2,24}\s*-\s*", "", asn_holder.strip())
    a_low = asn_holder.lower()
    b_candidates = [o for o in rdap_orgs if o]
    if rdap_name:
        b_candidates.append(rdap_name)
    b_low = " ".join(b_candidates).lower()

    for group in ORG_ALIAS_GROUPS:
        if any(alias in a_low for alias in group) and any(alias in b_low for alias in group):
            return True

    a_toks = _normalize_org(holder_body) | _normalize_org(asn_holder)
    b_toks: Set[str] = set()
    for cand in b_candidates:
        b_toks |= _normalize_org(cand)
    if not a_toks or not b_toks:
        return None
    return bool(a_toks & b_toks)


def _axis(label: str, confidence: str, reasons: List[str]) -> Dict[str, Any]:
    return {"label": label, "confidence": confidence, "reasons": reasons}


def _evaluate_lineage(r: dict, conflicts: List[str], gaps: List[str], signals: dict) -> Dict[str, Any]:
    """Order-independent two-phase lineage evaluation."""
    access: Set[str] = set()
    hosting: Set[str] = set()
    mobile: Set[str] = set()
    reasons: List[str] = []
    meta: Dict[str, Any] = {}

    # =====================================================================
    # PHASE 1: Collect ALL primary evidence independently (zero cross-order deps)
    # =====================================================================
    rdap = _record(r, "ip_rdap")
    rir_whois = _record(r, "rir_whois")
    whois_recs = rir_whois.get("records") if isinstance(rir_whois.get("records"), list) else []
    direct_rdap_text = _rdap_text(rdap)
    rdap_orgs = _rdap_org_names(rdap, whois_recs)
    whois_descr_text = " ".join(
        ln.split(":", 1)[1].strip()
        for ln in whois_recs
        if isinstance(ln, str) and re.match(r"^(?:descr|netname|OrgName|org-name):", ln, re.I)
    )

    parent_parts: List[str] = []
    if _status_state(r, "rdap_parents", "ok") in ("ok", "partial"):
        for parent in (r.get("ip_rdap_parents") or []):
            if isinstance(parent, dict) and "error" not in parent:
                parent_parts.append(_rdap_text(parent))
    parent_rdap_text = " ".join(parent_parts)

    rwhois_raw = r.get("rwhois_output")
    if (not isinstance(rwhois_raw, str) or rwhois_raw.startswith("ERROR:")
            or _status_state(r, "rwhois", "ok") not in ("ok", "partial")):
        rwhois_raw = ""

    rdap_netname = str(rdap.get("name") or "")
    has_static_tag = bool(re.search(r"\b(?:static|fixed|business|biz|corp)\b", rdap_netname, re.I))
    has_lease_tag = bool(re.search(r"\blease\b|-lease\b", rdap_netname, re.I))
    if has_lease_tag:
        reasons.append("RDAP 网段名称含 LEASE 标识，提示可能为租赁地址段")
    if has_static_tag:
        reasons.append("RDAP 网段名称含固定/商宽词（STATIC/FIXED/BIZ），需与动态个人家宽区分")

    ni = _record(r, "network_info")
    net_asns = [str(a) for a in (ni.get("asns") or []) if str(a).isdigit()]
    if _status_state(r, "network_info", "unknown") == "empty" and not net_asns:
        conflicts.append("RIPEstat 全球 BGP 路由表未观测到该地址的有效宣告（unannounced）")
    as_holder = str(_record(r, "as_overview").get("holder") or "")

    org_consistent = compare_asn_rdap_orgs(as_holder, rdap_orgs, rdap_netname)
    meta["asn_rdap_org_match"] = org_consistent
    if org_consistent is False:
        conflicts.append("BGP 起源 ASN 持有机构与 RDAP 地址段登记机构不一致，提示可能为租用段、BYOIP 或跨组织托管")
    elif org_consistent is True:
        reasons.append("BGP 起源 ASN 持有机构与 RDAP 地址段登记机构一致")

    rr = _record(r, "region_routing")
    effective_cc = rr.get("geo_country") or rr.get("registry_country") or ""
    kb_match = lookup_carrier_policy(net_asns, effective_cc)
    meta["carrier_policy"] = kb_match
    if kb_match:
        st = kb_match["status"]
        if st == "cloud_datacenter":
            hosting.add("运营商知识库")
            reasons.append(f"AS{kb_match['asn']}（{kb_match['name']}）属云/机房基础设施运营商")
        elif st == "in_market_consumer_mobile":
            mobile.add("运营商知识库")
            reasons.append(f"AS{kb_match['asn']}（{kb_match['name']}）在目标市场属主流移动通信运营商")
        elif st == "in_market_consumer_fixed":
            access.add("运营商知识库")
            reasons.append(f"AS{kb_match['asn']}（{kb_match['name']}）在目标市场属主流消费宽带运营商")
        elif st == "in_market_mixed_telecom":
            access.add("运营商知识库")
            reasons.append(f"AS{kb_match['asn']}（{kb_match['name']}）在目标市场同时经营家庭宽带与企业固定专线，需结合同段特征区分")
        elif st == "out_of_market_carrier":
            conflicts.append(
                f"起源 AS{kb_match['asn']}（{kb_match['name']}）属 {'/'.join(kb_match['markets'])} 运营商，"
                f"与当前地区 {effective_cc} 不符，不视为当地自营家宽"
            )

    # Direct RDAP, WHOIS, ASN holder, RWHOIS text matching
    for source, text in (
        ("RDAP", direct_rdap_text),
        ("WHOIS", whois_descr_text),
        ("ASN", as_holder),
        ("RWHOIS", rwhois_raw),
    ):
        classes = _match_text_classes(text)
        if "hosting" in classes:
            hosting.add(source)
        if "access" in classes:
            access.add(source)
        if "mobile" in classes:
            mobile.add(source)

    # PTR & FCrDNS
    ptr = r.get("ptr")
    ptr_state = _status_state(r, "ptr", "ok")
    if ptr_state != "ok":
        ptr = None
    ptr_kind, _ = classify_ptr_host(ptr)
    fcrdns = _record(r, "fcrdns")
    if ptr:
        if ptr_kind in ("hosting", "anon"):
            hosting.add("PTR")
        elif ptr_kind == "mobile":
            mobile.add("PTR")
        elif ptr_kind == "dynamic":
            access.add("PTR")
        elif ptr_kind == "static":
            reasons.append("目标 PTR 含固定/企业线路特征词（static/fixed/biz）")
        if fcrdns and fcrdns.get("status") == "ok" and fcrdns.get("verified") is False:
            reasons.append("PTR 未通过正向 A/AAAA 回验（FCrDNS=false），反向主机名可信度降低")

    # Commercial / third-party classification APIs (all collected in Phase 1!)
    api = _record(r, "ip_api")
    if api.get("hosting") is True:
        hosting.add("ip-api")
    if api.get("mobile") is True:
        mobile.add("ip-api")

    pc = _record(r, "proxycheck")
    pc_type = str(pc.get("type") or "").strip().lower()
    if pc_type == "hosting":
        hosting.add("proxycheck")
    elif pc_type == "wireless":
        mobile.add("proxycheck")
    elif pc_type == "residential":
        access.add("proxycheck")
    elif pc_type == "business":
        reasons.append("proxycheck 将类型标为商宽/企业（Business，存在将部分固定宽带归为 Business 的情况，仅作辅助提示）")

    is_data = _record(r, "ipapi_is")
    company_type = _record(is_data, "company").get("type")
    asn_type = _record(is_data, "asn").get("type")
    if is_data.get("is_datacenter") is True or company_type == "hosting" or asn_type == "hosting":
        hosting.add("ipapi.is")
    if asn_type == "isp":
        reasons.append("ipapi.is 将 ASN 标为 ISP，仍需区分家庭、企业与托管")
        if company_type == "hosting":
            conflicts.append("ipapi.is 的 ASN 类型为 ISP，但使用组织类型为托管")
    if _record(r, "scamalytics").get("Datacenter") == "Yes":
        hosting.add("Scamalytics")

    pdb = _record(r, "peeringdb")
    pdb_type = str(pdb.get("info_type") or "").strip().lower()
    pdb_ix = pdb.get("ix_count")
    pdb_self_isp = pdb_type == "cable/dsl/isp"
    if pdb_type == "content":
        hosting.add("PeeringDB")
    elif pdb_type in ("nsp", "network services", "route server", "route collector"):
        reasons.append("PeeringDB 将该 ASN 标为传输/网络服务商（NSP），不区分住宅与托管")
    elif pdb_type in ("enterprise", "non-profit", "government"):
        reasons.append("PeeringDB 将该 ASN 标为企业/机构网络（Enterprise/Gov）")

    # =====================================================================
    # PHASE 2: Order-independent secondary/auxiliary & cross-layer resolution
    # =====================================================================
    is_wholesale = bool(kb_match and kb_match["status"] == "wholesale_transit")
    if is_wholesale:
        mkt_note = f"在 {effective_cc} 市场" if effective_cc else "在全球范围"
        reasons.append(
            f"AS{kb_match['asn']}（{kb_match['name']}）为骨干传输/批发网络，{mkt_note}不直接经营消费级自营家宽"
        )
        if not (access or mobile):
            hosting.add("骨干ASN")
        else:
            reasons.append("已存在接入侧线索，骨干 ASN 仅作承载层背景提示（不覆盖下游子分配证据）")

    parent_classes = _match_text_classes(parent_rdap_text)
    if "hosting" in parent_classes:
        if not (access or mobile):
            hosting.add("上级RDAP")
        else:
            reasons.append("上级地址块登记含骨干/托管机构，下游子分配用途请以子块实证为准")

    # Bidirectional PeeringDB check (evaluated after all Phase-1 signals are in)
    if pdb_self_isp:
        shell_cues = bool(hosting or rr.get("rir_mismatch") or org_consistent is False or is_wholesale)
        low_peering = isinstance(pdb_ix, int) and pdb_ix == 0
        if shell_cues and low_peering:
            conflicts.append("PeeringDB 自称 Cable/DSL/ISP，但 IX=0 且存在托管/跨区/机构不一致矛盾，警惕壳子 ASN 伪装双 ISP")
            meta["peeringdb_spoof_suspected"] = True
        elif mobile and not shell_cues:
            reasons.append("PeeringDB 将该移动运营商登记为 Cable/DSL/ISP（无独立移动分类，与移动接入一致）")
        elif not shell_cues:
            access.add("PeeringDB")
        else:
            reasons.append("PeeringDB 登记为 Cable/DSL/ISP，但与托管或登记差异并存，需核实是否托管静态 ISP")

    # Ping0 evaluated last so it NEVER overrides mobile/hosting/cross-RIR/wholesale
    ping_type = _record(r, "ping0_cn_telemetry").get("ip_type")
    if ping_type == "家庭宽带 IP":
        if mobile:
            reasons.append("Ping0 标为家庭宽带 IP（该站无独立移动分类，不与移动接入信号计为冲突）")
        elif hosting or rr.get("rir_mismatch") or org_consistent is False or is_wholesale or (
            kb_match and kb_match["status"] == "out_of_market_carrier"
        ):
            reasons.append("Ping0 标为家庭宽带 IP，但与托管、骨干、跨区或机构不一致证据矛盾，不采信为住宅依据")
        else:
            access.add("Ping0")
    elif ping_type in ("IDC机房 IP", "数据中心 IP"):
        hosting.add("Ping0")
    elif ping_type == "商宽 IP":
        reasons.append("Ping0 标为商宽 IP，未独立核实线路性质")

    # Deep /24 neighborhood analysis
    segment = _record(r, "deep_slash24_ptr")
    nb_type = segment.get("neighborhood_type")
    nb_ratio_raw = segment.get("neighborhood_ratio")
    nb_ratio = float(nb_ratio_raw) if isinstance(nb_ratio_raw, (int, float)) and not isinstance(nb_ratio_raw, bool) else 0.0
    strong_dynamic_pool = (
        nb_type == "dynamic"
        and nb_ratio >= 0.8
        and not segment.get("detected_slicing")
        and not has_static_tag
        and not has_lease_tag
        and ptr_kind != "static"
    )
    if pc_type == "business" and strong_dynamic_pool:
        reasons.append("全 /24 呈高占比统一动态宽带命名且无切段，不采信单库 Business 商宽标签")
    if segment.get("detected_slicing"):
        reasons.append("同 /24 段 PTR 存在周期性边界缺口（{}），需区分企业固定切段与个人家宽".format(segment["detected_slicing"]))
    if nb_type in ("hosting", "anon"):
        reasons.append("同 /24 段多数 PTR 呈{}特征（占比 {:.0%}）".format(
            "代理/匿名" if nb_type == "anon" else "机房/服务器", nb_ratio
        ))
        if (access or mobile) and not hosting:
            conflicts.append("单 IP 呈接入特征，但同 /24 邻域多数 PTR 呈机房/代理特征，疑似托管静态或洗白段")
            meta["neighborhood_conflict"] = True
    elif nb_type == "dynamic":
        reasons.append("同 /24 段多数 PTR 呈动态宽带命名（占比 {:.0%}）".format(nb_ratio))
    elif nb_type == "static":
        reasons.append("同 /24 段多数 PTR 呈固定/商宽命名（占比 {:.0%}）".format(nb_ratio))
    if segment.get("dead_reverse_zone"):
        gaps.append("同 /24 反向解析区无响应，已提前中止全段扫描")
    elif segment.get("unknown_count"):
        gaps.append("同段有 {} 个 PTR 反查失败，已停用周期切片推断".format(segment["unknown_count"]))

    # Geography, nativity, claimed-country, and AI geo-block checks
    for values, title in ((_record(r, "geo_sources"), "地理库"),
                          (_record(rr, "registry_sources"), "登记记录")):
        codes = [f"{provider} {cc}" for provider, cc in values.items()
                 if isinstance(cc, str) and re.fullmatch("[A-Z]{2}", cc)]
        if len({code[-2:] for code in codes}) > 1:
            conflicts.append(title + "国家/地区不一致：" + "、".join(codes))
    if rr.get("country_mismatch"):
        conflicts.append("注册国（{}）与地理定位（{}）不一致，提示可能为跨区广播或 Geofeed 漂移".format(
            rr.get("registry_country") or "—", rr.get("geo_country") or "—"
        ))
    if rr.get("rir_mismatch"):
        conflicts.append("IP 地址与起源 ASN 分属不同 RIR（{} vs {}），需核查跨区壳子 ASN".format(
            rr.get("regional_rir") or rr.get("ip_rir") or "—", rr.get("asn_rir") or "—"
        ))
    claimed = r.get("claimed_country")
    if isinstance(claimed, str) and re.fullmatch("[A-Z]{2}", claimed):
        reg_cc = rr.get("registry_country")
        geo_cc = rr.get("geo_country")
        mismatches = []
        if reg_cc and reg_cc != claimed:
            mismatches.append(f"注册国为 {reg_cc}")
        if geo_cc and geo_cc != claimed:
            mismatches.append(f"地理定位为 {geo_cc}")
        if mismatches:
            conflicts.append("与卖家宣称地区 {} 不符（{}）".format(claimed, "、".join(mismatches)))
        elif reg_cc == claimed or geo_cc == claimed:
            reasons.append(f"注册/定位与宣称地区 {claimed} 一致")

    ipv6_prof = _record(r, "ipv6_profile")
    if ipv6_prof.get("summary"):
        reasons.append("IPv6 接口标识特征：{}".format(ipv6_prof["summary"]))

    ai_cc = rr.get("geo_country") or rr.get("registry_country")
    if isinstance(ai_cc, str) and ai_cc in AI_GEO_RESTRICTED_COUNTRIES:
        reasons.append(f"当前地区 {ai_cc} 属于主流海外 AI 平台常见区域受限地区，与 IP 纯净度无关")

    if len(net_asns) > 1:
        conflicts.append("同时观测到多个起源 ASN，单一 ASN 详情不能代表全部起源")
    if not rdap.get("handle") and not rdap.get("name"):
        gaps.append("缺少有效 RDAP 登记")
    if not net_asns:
        gaps.append("缺少 BGP 起源 ASN")
    if not ptr:
        gaps.append("反向查询未返回 PTR 记录" if ptr_state == "empty" else "无法确定目标 PTR")

    for sources, desc in ((hosting, "托管特征"), (access, "宽带接入特征"), (mobile, "移动接入特征")):
        if sources:
            signals[desc] = sorted(sources)
            reasons.append("{}来自 {}".format(desc, "、".join(sorted(sources))))

    # =====================================================================
    # Final Axis A decision + qualitative confidence (低 / 中 / 高) + grade + archetype
    # =====================================================================
    if hosting and (access or mobile):
        conflicts.append("托管与接入证据并存，不能仅按 ISP 标签判为住宅")
        out = _axis("接入与托管信号冲突", "低", reasons)
        is_shell = bool(rr.get("rir_mismatch") or org_consistent is False or meta.get("peeringdb_spoof_suspected"))
        if is_shell:
            out["archetype_hint"] = "⑥ 精装壳子 ASN / 跨区洗白假双 ISP（存在冲突）"
            out["grade"], out["grade_label"] = "D", "D（疑似壳子 ASN / 跨区洗白假双 ISP）"
        else:
            out["archetype_hint"] = "④ 大运营商托管静态 ISP / 混合用途"
            out["grade"], out["grade_label"] = "C", "C（接入与托管信号冲突 / 疑似托管静态 ISP）"
        out["meta"] = meta
        return out
    if access and mobile:
        conflicts.append("固定宽带与移动接入信号并存")
        out = _axis("接入类型待核实", "低", reasons)
        out["archetype_hint"] = "接入类型待核实（固定/移动信号并存）"
        out["grade"], out["grade_label"] = "B", "B（接入类型待核实）"
        out["meta"] = meta
        return out

    for sources, label in ((hosting, "疑似机房或托管"), (mobile, "疑似移动接入"), (access, "疑似宽带接入")):
        if not sources:
            continue
        if label == "疑似移动接入":
            ptr_gap_texts = {
                "反向查询未返回 PTR 记录",
                "无法确定目标 PTR",
                "同 /24 反向解析区无响应，已提前中止全段扫描",
            }
            effective_gaps = [
                g for g in gaps
                if g not in ptr_gap_texts and not g.startswith("同段有 ")
            ]
            has_unverified_ptr_gap = any(
                g in ("无法确定目标 PTR", "同 /24 反向解析区无响应，已提前中止全段扫描") or g.startswith("同段有 ")
                for g in gaps
            )
        elif label == "疑似宽带接入" and r.get("ip_version") == 6 and ptr_state == "empty":
            # Consumer IPv6 SLAAC/DHCPv6-PD addresses normally have no PTR record.
            effective_gaps = [g for g in gaps if g != "反向查询未返回 PTR 记录"]
            has_unverified_ptr_gap = False
        else:
            effective_gaps = gaps
            has_unverified_ptr_gap = False
        non_ping0 = sources - {"Ping0"}
        pc_business_caution = (pc_type == "business") and not strong_dynamic_pool
        corp_fixed_cues = (
            bool(segment.get("detected_slicing"))
            or has_static_tag
            or pc_business_caution
            or nb_type == "static"
        )
        caution = (label in ("疑似宽带接入", "疑似移动接入") and is_wholesale) or (
            label == "疑似宽带接入" and (
                corp_fixed_cues
                or has_lease_tag
                or nb_type in ("hosting", "anon")
                or (fcrdns.get("status") == "ok" and fcrdns.get("verified") is False)
            )
        )

        # High confidence ("高") strictly for multi-source corroborated carrier lineage
        kb_supports_high = bool(kb_match) and (
            (label == "疑似移动接入" and kb_match["status"] == "in_market_consumer_mobile")
            or (label == "疑似宽带接入" and (
                kb_match["status"] == "in_market_consumer_fixed"
                or (kb_match["status"] == "in_market_mixed_telecom" and strong_dynamic_pool)
            ))
            or (label == "疑似机房或托管" and kb_match["status"] == "cloud_datacenter")
        )
        fcrdns_ok_for_high = (
            label != "疑似宽带接入" or (fcrdns.get("status") == "ok" and fcrdns.get("verified") is True)
        )
        if (len(non_ping0) >= 3 and kb_supports_high and org_consistent is True
                and not conflicts and not effective_gaps and not has_unverified_ptr_gap
                and not caution and fcrdns_ok_for_high):
            conf = "高"
            reasons.append("高置信度仅代表运营商网络归属已获多源一致验证，不证明物理独享、实际入户或平台可用性")
        elif len(non_ping0) >= 2 and not conflicts and not effective_gaps and not caution:
            conf = "中"
        else:
            conf = "低"

        out = _axis(label, conf, reasons)
        if label == "疑似机房或托管":
            is_known_cloud = bool(
                kb_match and kb_match["status"] == "cloud_datacenter" and org_consistent is not False
            )
            if not is_known_cloud and (
                rr.get("rir_mismatch") or meta.get("peeringdb_spoof_suspected") or rr.get("country_mismatch")
            ):
                out["archetype_hint"] = "⑥ 精装壳子 ASN / 跨区洗白假双 ISP"
                out["grade"], out["grade_label"] = "D", "D（精装壳子 ASN / 跨区洗白假双 ISP）"
            elif not is_known_cloud and (is_wholesale or has_lease_tag or org_consistent is False):
                out["archetype_hint"] = "⑤ 骨干/机房转租静态 ISP"
                out["grade"], out["grade_label"] = "C", "C（骨干/机房转租静态 ISP）"
            else:
                out["archetype_hint"] = "机房 / 数据中心 / 云基础设施"
                out["grade"], out["grade_label"] = "C", "C（数据中心/云基础设施）"
        elif label == "疑似移动接入":
            out["archetype_hint"] = "② 原生移动/蜂窝运营商接入"
            if conf == "高":
                out["grade"], out["grade_label"] = "A+", "A+（纯正原生移动段）"
            elif conf == "中":
                out["grade"], out["grade_label"] = "A", "A（原生移动运营商接入）"
            else:
                out["grade"], out["grade_label"] = "B+", "B+（移动接入特征，证据待补全）"
        else:
            if meta.get("neighborhood_conflict"):
                out["archetype_hint"] = "④ 疑似大运营商托管静态 ISP / 混合邻域"
                out["grade"], out["grade_label"] = "C", "C（单 IP 呈接入但同段偏托管）"
            elif corp_fixed_cues:
                out["archetype_hint"] = "③ 原生运营商企业固定线路 / 疑似切段 VPS（待核实独享性）"
                out["grade"], out["grade_label"] = "B+", "B+（原生运营商固定线路/待核独享）"
            elif strong_dynamic_pool:
                out["archetype_hint"] = "① 原生消费级宽带池（全 /24 呈统一动态命名、无切段）"
                if conf == "高":
                    out["grade"], out["grade_label"] = "A+", "A+（纯正原生家宽段）"
                elif conf == "中":
                    out["grade"], out["grade_label"] = "A", "A（原生消费宽带池）"
                else:
                    out["grade"], out["grade_label"] = "B+", "B+（宽带接入特征，存在辅助提醒）"
            elif kb_match and kb_match["status"] == "in_market_consumer_fixed" and not conflicts:
                out["archetype_hint"] = "① 原生消费级宽带池"
                if conf == "高":
                    out["grade"], out["grade_label"] = "A+", "A+（纯正原生家宽段）"
                elif conf == "中":
                    out["grade"], out["grade_label"] = "A", "A（原生消费宽带段）"
                else:
                    out["grade"], out["grade_label"] = "B+", "B+（原生宽带特征，证据待补全）"
            elif r.get("ip_version") == 6 and ipv6_prof.get("iid_kind") == "randomized_slaac" and not conflicts:
                out["archetype_hint"] = "① 原生运营商宽带 IPv6（客户端 SLAAC 临时地址）"
                if conf == "中":
                    out["grade"], out["grade_label"] = "A+", "A+（纯正原生宽带 IPv6）"
                else:
                    out["grade"], out["grade_label"] = "A", "A（原生运营商宽带 IPv6）"
            else:
                out["archetype_hint"] = "①/③ 原生运营商宽带接入（未区分家宽与商宽）"
                if conf == "中":
                    out["grade"], out["grade_label"] = "A", "A（原生运营商宽带段）"
                elif org_consistent is True and not conflicts:
                    out["grade"], out["grade_label"] = "B+", "B+（原生运营商宽带，细节待核）"
                else:
                    out["grade"], out["grade_label"] = "B", "B（宽带接入线索偏弱）"
        out["meta"] = meta
        return out

    reasons.append("现有信号不足以区分家庭接入、企业线路与托管用途")
    out = _axis("证据不足", "低", reasons)
    out["archetype_hint"] = "证据不足"
    out["grade"], out["grade_label"] = "—", "—（证据不足）"
    out["meta"] = meta
    return out


def _evaluate_risk(r: dict, conflicts: List[str], gaps: List[str], signals: dict) -> Dict[str, Any]:
    if r.get("ip_version") == 6:
        v6_reasons = ["IPv6 未执行 IPv4 DNSBL 与 /24 邻域扫描"]
        v6_flags: List[str] = []
        pc = _record(r, "proxycheck")
        if str(pc.get("proxy") or "").strip().lower() == "yes":
            v6_flags.append("proxycheck 标记代理")
        if _record(r, "ip_api").get("proxy") is True:
            v6_flags.append("ip-api 标记代理")
        if v6_flags:
            v6_reasons.append("IPv6 代理信号来自 " + "、".join(v6_flags))
            out = _axis("存在风险信号", "低", v6_reasons)
            out["grade"], out["grade_label"] = "B", "B（IPv6 存在单/局部代理信号，缺少 DNSBL 覆盖）"
            return out
        if str(pc.get("proxy") or "").strip().lower() == "no" or _record(r, "ip_api").get("proxy") is False:
            v6_reasons.append("可用 IPv6 API（ip-api/proxycheck）未标记代理，但因缺少 IPv6 DNSBL 覆盖仍保持未评估")
        out = _axis("未评估", "不适用", v6_reasons)
        out["grade"], out["grade_label"] = "—", "—（IPv6 未评估）"
        return out

    dns = _record(r, "dnsbl_summary")
    zones = _record(r, "dnsbl_doh")
    reasons: List[str] = []
    positive: Dict[str, Set[str]] = {}
    negative: Dict[str, Set[str]] = {}

    def flag(kind: str, source: str, *values: Any) -> None:
        normalized = [v.strip().lower() if isinstance(v, str) else v for v in values]
        if any(v is True or v in ("yes", "true") for v in normalized):
            positive.setdefault(kind, set()).add(source)
        elif values and all(v is False or v in ("no", "false") for v in normalized):
            negative.setdefault(kind, set()).add(source)

    attack_listed = [z for z in ATTACK_ABUSE_ZONES if _record(zones, z).get("state") == "listed"]
    mail_listed = [z for z in MAIL_ZONES if _record(zones, z).get("state") == "listed"]
    all_listed = attack_listed + mail_listed
    if attack_listed:
        for z in attack_listed:
            flag("攻击/滥用名单", z, True)
        reasons.append("命中 {} 项攻击/综合滥用名单（{}）".format(len(attack_listed), "、".join(attack_listed)))
    if mail_listed:
        for z in mail_listed:
            flag("邮件垃圾名单", z, True)
        note = "（注：UCEPROTECT L1 可能受同段邻居波及）" if "dnsbl-1.uceprotect.net" in mail_listed else ""
        reasons.append("命中 {} 项邮件垃圾名单（{}）{}".format(len(mail_listed), "、".join(mail_listed), note))
    elif not all_listed and dns.get("listed"):
        flag("攻击/滥用名单", "DNSBL", True)
        reasons.append("有 {} 项 DNSBL 名单命中".format(dns["listed"]))

    if dns.get("policy"):
        reasons.append("Spamhaus PBL 邮件直投策略命中，单独记录，不计为滥用")
    if dns.get("tor"):
        flag("Tor 出口", "Tor 出口名单", True)
    elif _record(zones, "torexit.dan.me.uk").get("state") == "not_listed":
        flag("Tor 出口", "Tor 出口名单", False)

    restricted_unknown = sorted(
        z for z, row in zones.items()
        if isinstance(row, dict) and row.get("state") == "unknown" and row.get("restricted") is True
    )
    total_unknown = dns.get("unknown") or 0
    error_unknown = max(0, total_unknown - len(restricted_unknown))
    if not dns.get("checked"):
        gaps.append("没有可判读的 DNSBL 结果")
    else:
        if error_unknown:
            gaps.append("DNSBL 有 {} 项未知（查询失败或无法判读）".format(error_unknown))
        if restricted_unknown:
            gaps.append(
                "DNSBL 有 {} 项受限名单在公共 DoH 下未知/未验证（{}）".format(
                    len(restricted_unknown), "、".join(restricted_unknown)
                )
            )

    broad = "综合代理"
    pc = _record(r, "proxycheck")
    pc_kind = str(pc.get("type", "")).strip().lower()
    category = {"vpn": "VPN", "tor": "Tor 出口"}.get(pc_kind, broad)
    flag(category, "proxycheck", pc.get("proxy"))
    pc_risk = pc.get("risk")
    if isinstance(pc_risk, (int, float)) and not isinstance(pc_risk, bool) and pc_risk >= 66:
        flag("高风险评级", "proxycheck", True)

    flag(broad, "ip-api", _record(r, "ip_api").get("proxy"))

    is_data = _record(r, "ipapi_is")
    for kind, key in (("公开代理", "is_proxy"), ("VPN", "is_vpn"), ("Tor 出口", "is_tor"), ("滥用", "is_abuser")):
        flag(kind, "ipapi.is", is_data.get(key))

    scam = _record(r, "scamalytics")
    flag("公开代理", "Scamalytics", scam.get("Public Proxy"))
    flag("网页或住宅代理", "Scamalytics", scam.get("Web Proxy"), scam.get("Residential Proxy"))
    flag("VPN", "Scamalytics", scam.get("Anonymizing VPN"))
    flag("Tor 出口", "Scamalytics", scam.get("Tor Exit Node"))
    flag("外部名单", "Scamalytics", scam.get("is_blacklisted_external"))
    if str(scam.get("risk", "")).lower() in ("high", "very high"):
        flag("高风险评级", "Scamalytics", True)

    if _record(r, "greynoise").get("classification") == "malicious":
        flag("滥用", "GreyNoise", True)

    # 3-state China-outbound shared-exit & risk telemetry (never echoing untrusted text)
    cleanip = _record(r, "cleanip_cn_telemetry")
    airport_status = cleanip.get("airport_status")
    if airport_status not in ("yes", "no", "unknown"):
        raw_air = cleanip.get("airport_text") or cleanip.get("airport_flag") or ""
        airport_status = parse_cleanip_airport_status(raw_air)
    if airport_status == "yes":
        flag("中文出海共享遥测", "CleanIP", True)
        reasons.append("CleanIP 标示机场/共享节点遥测（仅反映中文出海代理池观测，非全球黑名单）")
    elif cleanip.get("estimated_devices"):
        reasons.append("CleanIP 网页含设备数估计，无法据此确认精确人数或独享性")

    ping0 = _record(r, "ping0_cn_telemetry")
    p0_share = str(ping0.get("shared_users") or "")
    p0_min = ping0.get("shared_users_min")
    p0_tier = ping0.get("shared_users_tier")
    if p0_min is None and p0_tier is None and p0_share:
        p0_min, p0_tier = parse_ping0_sharing(p0_share)
    is_p0_high_share = (
        (type(p0_min) is int and p0_min >= 1000)
        or p0_tier in ("极度风险", "高风险")
    )
    is_p0_mid_share = (
        not is_p0_high_share
        and ((type(p0_min) is int and p0_min >= 100) or p0_tier == "风险")
    )
    if is_p0_high_share:
        flag("中文出海共享遥测", "Ping0", True)
        reasons.append("Ping0 网页遥测显示高共享等级（仅反映中文出海共享观测，无法据此确认精确人数）")
    elif is_p0_mid_share:
        flag("中文出海共享提示", "Ping0", True)
        reasons.append("Ping0 网页遥测显示百人级共享风险（仅反映中文出海共享观测，无法据此确认精确人数）")
    elif p0_share:
        reasons.append("Ping0 网页含共享人数估计，无法据此确认精确人数或独享性")

    # Detect single-IP sharing spike vs clean /28 neighbors (e.g. target 100+ while >=2 neighbors are 1-10)
    p0_sibs = r.get("deep_slash28_ping0_contrast")
    if isinstance(p0_sibs, dict) and type(p0_min) is int and p0_min >= 100:
        clean_sibs = 0
        for sib in p0_sibs.values():
            if not isinstance(sib, dict):
                continue
            s_min = sib.get("shared_users_min")
            if s_min is None and sib.get("shared_users"):
                s_min, _ = parse_ping0_sharing(str(sib["shared_users"]))
            if type(s_min) is int and s_min <= 10:
                clean_sibs += 1
        if clean_sibs >= 2:
            reasons.append(f"同 /28 有 {clean_sibs} 个邻居 Ping0 共享人数均为 1-10，唯独目标 IP 达 {p0_min}+，提示单点可能已被用作共享节点")

    p0_risk = str(ping0.get("risk") or "")
    m_p0_pct = re.match(r"\s*(\d+)%", p0_risk)
    if m_p0_pct and int(m_p0_pct.group(1)) >= 60:
        flag("中文出海风控遥测", "Ping0", True)
        reasons.append("Ping0 网页风控值偏高（仅反映中文出海站点评分，不等同于共享人数或全球黑名单）")

    for kind, sources in positive.items():
        yes = "、".join(sorted(sources))
        reasons.append("{}信号来自 {}".format(kind, yes))
        if negative.get(kind):
            no = "、".join(sorted(negative[kind]))
            conflicts.append("{} 与 {} 的{}标记不一致".format(yes, no, kind))
    for kind in sorted(positive.keys() | negative.keys()):
        signals[kind] = {
            "flagged": sorted(positive.get(kind, set())),
            "not_flagged": sorted(negative.get(kind, set())),
        }

    clear_zones = [z for z in ABUSE_AND_MAIL_ZONES if _record(zones, z).get("state") == "not_listed"]
    if all_listed or clear_zones:
        signals["DNSBL覆盖"] = {"flagged": all_listed, "not_flagged": clear_zones}
    if "Tor 出口" in positive:
        reasons.append("Tor 出口记录本身不代表恶意行为")
    if broad in positive:
        reasons.append("综合代理标记可能涵盖 VPN 或 Tor，不能凭此细判代理类型")

    if positive:
        kinds = set(positive) - {"Tor 出口"}
        label = "存在风险信号" if kinds else "存在 Tor 出口信号"
        supported = any(len(positive[k]) >= 2 and not negative.get(k) for k in (kinds or positive))
        conf = "中" if supported else "低"
        out = _axis(label, conf, reasons)
        severe_kinds = {"攻击/滥用名单", "滥用", "中文出海共享遥测", "中文出海风控遥测", "高风险评级"}
        if supported:
            out["grade"], out["grade_label"] = "D", "D（高危/多源确认风险或重度共享）"
        elif (set(positive) & severe_kinds) or len(positive) >= 2:
            out["grade"], out["grade_label"] = "C", "C（存在明确代理/共享或黑名单风险）"
        else:
            out["grade"], out["grade_label"] = "B", "B（整体偏干净，但存在单源风险提示）"
        return out

    proxy_no = negative.get(broad, set()).copy()
    for source in ("ipapi.is", "Scamalytics"):
        cats = ["公开代理", "VPN", "Tor 出口"]
        if source == "Scamalytics":
            cats.append("网页或住宅代理")
        if all(source in negative.get(k, set()) for k in cats):
            proxy_no.add(source)
    if proxy_no:
        reasons.append("未标记代理的来源有 " + "、".join(sorted(proxy_no)))
    if len(proxy_no) < 2:
        gaps.append("明确否定代理标记的来源不足两家")

    abuse_checked = bool(dns.get("checked") and dns.get("not_listed") and clear_zones)
    if not abuse_checked:
        gaps.append("没有可判读的滥用/垃圾名单未命中记录")
    else:
        reasons.append("本次未命中的公开 DNSBL 有 " + "、".join(clear_zones))

    if len(proxy_no) >= 2 and abuse_checked:
        conf = "中" if error_unknown == 0 and len(clear_zones) >= 4 else "低"
        out = _axis("可用来源未见明确风险", conf, reasons)
        if conf == "中" and len(clear_zones) >= 6 and len(proxy_no) >= 3:
            out["grade"], out["grade_label"] = "A+", "A+（极干净）"
        else:
            out["grade"], out["grade_label"] = "A", "A（干净，可用来源未见明确风险）"
        return out

    reasons.append("查询失败或未取得数据的来源均不能视作安全")
    out = _axis("证据不足", "低", reasons)
    out["grade"], out["grade_label"] = "—", "—（证据不足）"
    return out


def build_verdict(report: Dict[str, Any]) -> Dict[str, Any]:
    """Build two independent assessments (lineage & risk) strictly offline."""
    def assess(fn):
        conflicts: List[str] = []
        gaps: List[str] = []
        signals: dict = {}
        res = fn(report, conflicts, gaps, signals)
        res.update(signals=signals, conflicts=conflicts, gaps=gaps)
        return res

    lineage = assess(_evaluate_lineage)
    risk = assess(_evaluate_risk)
    conflicts = lineage["conflicts"] + risk["conflicts"]
    gaps = lineage["gaps"] + risk["gaps"]
    statuses = report.get("source_status")
    if isinstance(statuses, dict):
        missing = [
            key for key, detail in statuses.items()
            if isinstance(detail, dict) and detail.get("state") in ("error", "unknown", "partial")
        ]
        if missing:
            gaps.append("查询失败或资料不完整的来源有 " + "、".join(sorted(missing)))
    return {"lineage": lineage, "risk": risk, "conflicts": conflicts, "gaps": gaps}
