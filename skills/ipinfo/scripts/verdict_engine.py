"""Five-layer offline dual-axis IP forensics verdict engine.

Separates:
  - Axis A (lineage): Network origin, carrier/hosting/mobile identity, PeeringDB
    cross-verification, ASN-vs-RDAP organization consistency, nativity, and /24
    neighborhood congruence.
  - Axis B (risk): Global DNSBLs (attack vs mail vs policy vs Tor), global proxy/
    VPN/abuse feeds, and China-outbound shared-exit telemetry.

Python 3.8+, standard library only. Zero network I/O.
"""

import re
from typing import Any, Dict, List, Optional, Set, Tuple

try:
    from .dns_checks import ABUSE_AND_MAIL_ZONES, ATTACK_ABUSE_ZONES, MAIL_ZONES, classify_ptr_host
except ImportError:
    from dns_checks import ABUSE_AND_MAIL_ZONES, ATTACK_ABUSE_ZONES, MAIL_ZONES, classify_ptr_host


# Major Tier-1 wholesale transit / colocation backbones (rarely consumer home broadband).
NON_RES_BACKBONE_ASNS = frozenset({
    "174",   # Cogent Communications
    "2914",  # NTT Global
    "3356",  # Lumen / Level 3
    "3561",  # Savvis
    "6939",  # Hurricane Electric
    "3257",  # GTT
    "1299",  # Arelion / Telia Carrier
    "6461",  # Zayo
})

# Major Western AI platform geo-restricted jurisdictions (advisory context only).
AI_GEO_RESTRICTED_COUNTRIES = frozenset({"CN", "HK", "MO", "RU", "BY", "IR", "KP", "SY", "CU"})

# Curated consumer broadband & mobile carrier alias groups for ASN-vs-RDAP org matching.
_ORG_ALIAS_GROUPS = (
    ("comcast", "xfinity"),
    ("at&t", "att", "sbcglobal", "bellsouth", "pacific bell", "southwestern bell"),
    ("charter", "spectrum", "time warner", "bright house"),
    ("verizon", "cellco", "mci"),
    ("t-mobile", "tmobile", "sprint", "metropcs"),
    ("sony network", "so-net", "nuro"),
    ("i-cable", "hkcable", "hk cable", "hong kong cable", "wharf t&t"),
    ("pccw", "hkt", "netvigator"),
    ("chunghwa", "hinet"),
    ("softbank", "bbtec", "yahoo bb"),
    ("ntt communications", "ocn", "ntt east", "ntt west"),
    ("deutsche telekom", "t-online", "t-mobile de"),
    ("british telecommunications", "bt ", "btopenworld"),
    ("virgin media", "ntl", "telewest"),
    ("telefonica", "vivo", "movistar"),
    ("america movil", "telmex", "claro", "uninet"),
)

_LEGAL_SUFFIX_RE = re.compile(
    r"\b(?:inc|incorporated|llc|l\.l\.c|ltd|limited|corp|corporation|co|company|"
    r"gmbh|ag|sa|s\.a|sas|sarl|bv|b\.v|nv|n\.v|plc|pty|pte|kk|k\.k|kabushiki|kaisha|"
    r"holdings|group|international|global|networks|network|communications|telecom|"
    r"telecommunications|services|technologies|technology|solutions|internet|cable)\b",
    re.I,
)

_HOSTING_TOKENS = frozenset({
    "hosting", "hosted", "datacenter", "datacentre", "colo", "colocation",
    "vps", "vds", "dedicated", "iaas", "cloudvps", "rack",
})
_HOSTING_CUES = (
    "data center", "cogent communications", "cogent-a", "cogentco",
    "psinet", "hurricane electric", "digitalocean", "vultr", "linode",
    "hetzner", "ovhcloud", "ovh sas", "choopa", "leaseweb", "zenlayer",
    "quadranet", "psychz", "m247", "datacamp", "amazon technologies",
    "amazonaws", "google llc", "google cloud", "microsoft corporation",
    "oracle corporation", "alibaba", "tencent cloud", "cloudflare",
    "akamai connected cloud", "scaleway", "contabo", "colocrossing",
)
_ACCESS_TOKENS = frozenset({
    "broadband", "ftth", "fttx", "fttb", "adsl", "vdsl", "dsl", "residential",
    "cable", "pppoe", "fios", "docsis", "hinet", "dialup", "cpe",
})
_ACCESS_CUES = (
    "hkcable", "i-cable", "comcast", "xfinity", "spectrum", "cox communications",
    "charter communications", "verizon fios", "sbcglobal", "at&t services",
    "btopenworld", "virgin media", "deutsche telekom", "orange france", "proxad",
    "kpn", "vodafoneziggo", "ocn.ne.jp", "bbtec.net", "so-net", "ap.nuro.jp",
    "sony network communications", "netvigator", "hkbn", "chunghwa telecom",
    "korea telecom", "sk broadband", "telstra", "optus", "pldt", "telmex",
    "telefônica brasil", "claro brasil",
)
_MOBILE_TOKENS = frozenset({"mobile", "lte", "cellular", "wireless", "wimax", "gprs", "umts"})
_MOBILE_CUES = (
    "tmobile", "t-mobile", "verizon wireless", "cellco", "at&t mobility",
    "cingular", "ntt docomo", "softbank mobile", "kddi mobile", "cmhk",
    "csl mobile", "starhub mobile", "singtel mobile", "safaricom", "vodacom",
)

_POS_AIRPORT_RE = re.compile(r"(?<!非)(?<!不是)(?<!并非)(?<!未发现)(?<!无)机场节点")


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


def _rdap_org_names(rdap: dict) -> List[str]:
    """Extract organization names preferring role=registrant, then APNIC/RIPE remarks."""
    registrants: List[str] = []
    entities = rdap.get("entities")
    if isinstance(entities, list):
        for ent in entities:
            if not isinstance(ent, dict):
                continue
            roles = {str(x).lower() for x in (ent.get("roles") or []) if isinstance(x, str)}
            if "registrant" in roles or not roles:
                for fn in ent.get("fn") or []:
                    if isinstance(fn, str) and fn.strip():
                        registrants.append(fn.strip())
    if registrants:
        return registrants
    # APNIC/RIPE often put the org description in remarks[0] and omit role=registrant.
    fallback: List[str] = []
    for remark in rdap.get("remarks") or []:
        if isinstance(remark, list):
            for line in remark[:2]:
                if isinstance(line, str) and line.strip():
                    fallback.append(line.strip())
        elif isinstance(remark, str) and remark.strip():
            fallback.append(remark.strip())
    return fallback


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

    for group in _ORG_ALIAS_GROUPS:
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
    access: Set[str] = set()
    hosting: Set[str] = set()
    mobile: Set[str] = set()
    reasons: List[str] = []
    meta: Dict[str, Any] = {}

    # Layer 1: Registry (RDAP direct, RDAP parents, RWHOIS)
    rdap = _record(r, "ip_rdap")
    direct_rdap_text = _rdap_text(rdap)
    rdap_orgs = _rdap_org_names(rdap)
    parent_parts: List[str] = []
    for parent in (r.get("ip_rdap_parents") or []):
        if isinstance(parent, dict) and "error" not in parent:
            parent_parts.append(_rdap_text(parent))
    parent_rdap_text = " ".join(parent_parts)

    rwhois_raw = r.get("rwhois_output")
    if (not isinstance(rwhois_raw, str) or rwhois_raw.startswith("ERROR:")
            or _status_state(r, "rwhois", "ok") != "ok"):
        rwhois_raw = ""

    # Check STATIC/LEASE guard in RDAP network name (inspired by ipqc-toolkit Gate 3).
    rdap_netname = str(rdap.get("name") or "")
    has_static_tag = bool(re.search(r"\b(?:static|fixed|business|biz|corp)\b", rdap_netname, re.I))
    has_lease_tag = bool(re.search(r"\blease\b|-lease\b", rdap_netname, re.I))
    if has_lease_tag:
        reasons.append("RDAP 网段名称含 LEASE 标识，提示可能为租赁地址段")
    if has_static_tag:
        reasons.append("RDAP 网段名称含固定/商宽词（STATIC/FIXED/BIZ），需与动态个人家宽区分")

    # Layer 2: BGP / ASN / PeeringDB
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

    pdb = _record(r, "peeringdb")
    pdb_type = str(pdb.get("info_type") or "").strip().lower()
    pdb_ix = pdb.get("ix_count")
    pdb_fac = pdb.get("fac_count")
    pdb_self_isp = pdb_type == "cable/dsl/isp"
    pdb_hosting = pdb_type == "content"
    pdb_transit = pdb_type in ("nsp", "network services", "route server", "route collector")
    pdb_business = pdb_type in ("enterprise", "non-profit", "government")
    if pdb_hosting:
        hosting.add("PeeringDB")
    elif pdb_transit:
        reasons.append("PeeringDB 将该 ASN 标为传输/网络服务商（NSP），不区分住宅与托管")
    elif pdb_business:
        reasons.append("PeeringDB 将该 ASN 标为企业/机构网络（Enterprise/Gov）")

    # Layer 3+: PTR + FCrDNS + /24 neighborhood
    ptr = r.get("ptr")
    ptr_state = _status_state(r, "ptr", "ok")
    if ptr_state != "ok":
        ptr = None
    ptr_kind, ptr_cues = classify_ptr_host(ptr)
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

    for source, text in (
        ("RDAP", direct_rdap_text),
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

    # Parent RDAP & backbone ASN apply as hosting evidence when direct child does not prove consumer carrier.
    parent_classes = _match_text_classes(parent_rdap_text)
    if "hosting" in parent_classes:
        if not (access or mobile):
            hosting.add("上级RDAP")
        else:
            reasons.append("上级地址块登记含骨干/托管机构，请核实下游子分配关系")
    if any(a in NON_RES_BACKBONE_ASNS for a in net_asns):
        if not (access or mobile):
            hosting.add("骨干ASN")
        reasons.append("起源 ASN 属全球骨干传输网络（辅助信号，通常非个人家宽）")

    # Layer 3: Commercial / third-party classification databases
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

    rr = _record(r, "region_routing")
    # Bidirectional PeeringDB check:
    # 1) PeeringDB has no standalone Mobile category (e.g. T-Mobile is listed as Cable/DSL/ISP).
    # 2) Spoofed shell ASN: Cable/DSL/ISP with IX=0 + hosting/cross-RIR/org mismatch -> flag spoof.
    # 3) Legitimate fixed ISP: Cable/DSL/ISP with no contradictions -> corroborates access.
    if pdb_self_isp:
        shell_cues = bool(hosting or rr.get("rir_mismatch") or org_consistent is False)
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

    # Layer 4: Ping0 (demoted against authoritative mobile/hosting/cross-RIR evidence)
    ping_type = _record(r, "ping0_cn_telemetry").get("ip_type")
    if ping_type == "家庭宽带 IP":
        if mobile:
            reasons.append("Ping0 标为家庭宽带 IP（该站无独立移动分类，不与移动接入信号计为冲突）")
        elif hosting or rr.get("rir_mismatch") or org_consistent is False:
            reasons.append("Ping0 标为家庭宽带 IP，但与托管、跨区或机构不一致证据矛盾，不采信为住宅依据")
        else:
            access.add("Ping0")
    elif ping_type in ("IDC机房 IP", "数据中心 IP"):
        hosting.add("Ping0")
    elif ping_type == "商宽 IP":
        reasons.append("Ping0 标为商宽 IP，未独立核实线路性质")

    # Deep /24 neighborhood analysis (combines boundary slicing + yt1988 majority host-type check)
    segment = _record(r, "deep_slash24_ptr")
    nb_type = segment.get("neighborhood_type")
    if segment.get("detected_slicing"):
        reasons.append("同 /24 段 PTR 存在周期性边界缺口（{}），需区分企业固定切段与个人家宽".format(segment["detected_slicing"]))
    if nb_type in ("hosting", "anon"):
        reasons.append("同 /24 段多数 PTR 呈{}特征（占比 {:.0%}）".format(
            "代理/匿名" if nb_type == "anon" else "机房/服务器", segment.get("neighborhood_ratio", 0.0)
        ))
        if (access or mobile) and not hosting:
            conflicts.append("单 IP 呈接入特征，但同 /24 邻域多数 PTR 呈机房/代理特征，疑似托管静态或洗白段")
            meta["neighborhood_conflict"] = True
    elif nb_type == "dynamic":
        reasons.append("同 /24 段多数 PTR 呈动态宽带命名（占比 {:.0%}）".format(segment.get("neighborhood_ratio", 0.0)))
    elif nb_type == "static":
        reasons.append("同 /24 段多数 PTR 呈固定/商宽命名（占比 {:.0%}）".format(segment.get("neighborhood_ratio", 0.0)))
    if segment.get("dead_reverse_zone"):
        gaps.append("同 /24 反向解析区无响应，已提前中止全段扫描")
    elif segment.get("unknown_count"):
        gaps.append("同段有 {} 个 PTR 反查失败，已停用周期切片推断".format(segment["unknown_count"]))

    # Geography, nativity, and vendor claimed-country verification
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

    geo_cc = rr.get("geo_country")
    if isinstance(geo_cc, str) and geo_cc in AI_GEO_RESTRICTED_COUNTRIES:
        reasons.append(f"当前定位地区 {geo_cc} 属于主流海外 AI 平台常见区域受限地区，与 IP 纯净度无关")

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

    # Final Axis A decision + archetype hint
    if hosting and (access or mobile):
        conflicts.append("托管与接入证据并存，不能仅按 ISP 标签判为住宅")
        out = _axis("接入与托管信号冲突", "低", reasons)
        out["archetype_hint"] = "疑似壳子ASN/托管静态ISP（存在冲突）" if (
            rr.get("rir_mismatch") or org_consistent is False or meta.get("peeringdb_spoof_suspected")
        ) else "疑似混合用途/托管静态ISP"
        out["meta"] = meta
        return out
    if access and mobile:
        conflicts.append("固定宽带与移动接入信号并存")
        out = _axis("接入类型待核实", "低", reasons)
        out["archetype_hint"] = "接入类型待核实"
        out["meta"] = meta
        return out
    for sources, label in ((hosting, "疑似机房或托管"), (mobile, "疑似移动接入"), (access, "疑似宽带接入")):
        if sources:
            effective_gaps = (
                [g for g in gaps if g != "反向查询未返回 PTR 记录"]
                if label == "疑似移动接入" and ptr_state == "empty"
                else gaps
            )
            non_ping0 = sources - {"Ping0"}
            caution = label == "疑似宽带接入" and (
                pc_type == "business"
                or has_static_tag
                or has_lease_tag
                or bool(segment.get("detected_slicing"))
                or nb_type in ("hosting", "anon", "static")
            )
            conf = (
                "中"
                if len(sources) >= 2 and non_ping0 and not conflicts and not effective_gaps and not caution
                else "低"
            )
            out = _axis(label, conf, reasons)
            if label == "疑似机房或托管":
                if rr.get("rir_mismatch") or meta.get("peeringdb_spoof_suspected") or rr.get("country_mismatch"):
                    out["archetype_hint"] = "疑似精装壳子ASN/跨区洗白假双ISP"
                elif any(a in NON_RES_BACKBONE_ASNS for a in net_asns) or has_lease_tag or org_consistent is False:
                    out["archetype_hint"] = "疑似骨干/机房转租静态ISP"
                else:
                    out["archetype_hint"] = "数据中心/云基础设施"
            elif label == "疑似移动接入":
                out["archetype_hint"] = "原生移动/蜂窝运营商接入"
            else:
                if segment.get("detected_slicing") or pc_type == "business" or has_static_tag:
                    out["archetype_hint"] = "原生运营商企业固定线路/疑似切段VPS（待核实独享性）"
                elif nb_type == "dynamic" and org_consistent is not False and not conflicts:
                    out["archetype_hint"] = "疑似原生消费宽带（同段呈动态命名）"
                else:
                    out["archetype_hint"] = "运营商宽带接入（未区分家宽与商宽）"
            out["meta"] = meta
            return out

    reasons.append("现有信号不足以区分家庭接入、企业线路与托管用途")
    out = _axis("证据不足", "低", reasons)
    out["archetype_hint"] = "证据不足"
    out["meta"] = meta
    return out


def _evaluate_risk(r: dict, conflicts: List[str], gaps: List[str], signals: dict) -> Dict[str, Any]:
    if r.get("ip_version") == 6:
        return _axis("未评估", "不适用", ["IPv6 基础模式未采集 IPv4 信誉来源"])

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
    if isinstance(pc_risk, (int, float)) and pc_risk >= 66:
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

    # China-outbound shared-exit & risk telemetry (distinct from global abuse lists,
    # never echoing raw untrusted HTML text).
    cleanip = _record(r, "cleanip_cn_telemetry")
    airport_val = cleanip.get("airport_text") or cleanip.get("airport_flag")
    if isinstance(airport_val, str) and _POS_AIRPORT_RE.search(airport_val):
        flag("中文出海共享遥测", "CleanIP", True)
        reasons.append("CleanIP 标示机场/共享节点遥测（仅反映中文出海代理池观测，非全球黑名单）")
    elif cleanip.get("estimated_devices"):
        reasons.append("CleanIP 网页含设备数估计，无法据此确认精确人数或独享性")

    ping0 = _record(r, "ping0_cn_telemetry")
    p0_share = str(ping0.get("shared_users") or "")
    p0_risk = str(ping0.get("risk") or "")
    m_p0_pct = re.match(r"\s*(\d+)%", p0_risk)
    if re.search(r"极度风险|高风险|\b[1-9]\d{3,}\b", p0_share):
        flag("中文出海共享遥测", "Ping0", True)
        reasons.append("Ping0 网页遥测显示高共享等级（仅反映中文出海共享观测，无法据此确认精确人数）")
    elif p0_share:
        reasons.append("Ping0 网页含共享人数估计，无法据此确认精确人数或独享性")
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
        return _axis(label, "中" if supported else "低", reasons)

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
        return _axis("可用来源未见明确风险", conf, reasons)

    reasons.append("查询失败或未取得数据的来源均不能视作安全")
    return _axis("证据不足", "低", reasons)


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
