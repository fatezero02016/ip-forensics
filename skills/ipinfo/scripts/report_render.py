"""Offline allow-listed report renderers (Terminal table, Markdown, CSV, HTML).

Never serializes raw provider records, contacts, or credentials.
Python 3.8+, standard library only.
"""

import csv
import html
import io
import re
import unicodedata
from typing import Any, Dict, List, NamedTuple, Tuple

Results = List[Dict[str, Any]]
_TITLE = "IP Forensics · 网络血统与使用风险核查报告"
_NOTE = (
    "括号内为定性置信度。DNSBL 覆盖按有效响应数 / 总数显示；"
    "受限或未响应名单不能视作未命中，邮件策略与 Tor 记录不直接等同于恶意滥用。"
)
_COLUMNS = ("IP", "注册/定位", "起源 ASN", "网络归属 (置信度)", "使用风险 (置信度)", "DNSBL 有效", "命中/策略/Tor")
_CSV_COLUMNS = (
    "IP", "观测时间 (UTC)", "注册地", "定位地", "起源 ASN", "路由前缀",
    "PeeringDB类型", "FCrDNS", "血统评级", "归属", "归属置信度", "归类", "归属依据",
    "纯净度评级", "风险", "风险置信度", "风险依据",
    "DNSBL 有效覆盖", "DNSBL 有效数", "DNSBL 总数", "命中", "策略", "Tor",
    "未命中", "未知", "BGP 宣告区间", "登记转移记录", "证据冲突", "数据缺口", "错误",
)


class _Row(NamedTuple):
    summary: Tuple[str, ...]
    details: List[Tuple[str, str]]
    fields: Tuple[str, ...]
    lineage_label: str
    risk_label: str
    has_error: bool


def _text(value: Any) -> str:
    """Keep single-line sanitized text and scrub ANSI codes, URLs, emails, and credentials."""
    if not isinstance(value, str):
        return ""
    raw = re.sub(r"\x1b\[[0-9;?]*[ -/]*[@-~]", " ", value[:1024])
    clean = " ".join("".join(c if c.isprintable() else " " for c in raw).split())
    clean = re.sub(r"(?i)\b[a-z][a-z0-9+.-]*://\S+", "[链接已省略]", clean)
    clean = re.sub(r"\S+@\S+\.\S+", "[已省略]", clean)
    clean = re.sub(r"(\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}):\d+:\S+:\S+", r"\1 [凭据已省略]", clean)
    return re.sub(r"(?i)\b(token|password|api[_-]?key)\s*[:=]\s*\S+", r"\1=***", clean)


def _items(values: Any) -> str:
    return "。".join(filter(None, map(_text, values))) if isinstance(values, list) else ""


def _count(value: Any) -> str:
    return str(value) if type(value) is int and value >= 0 else ""


def _axis_str(label: str, confidence: str, grade: str = "") -> str:
    base = "{} ({})".format(label or "未知", confidence or "未知")
    return f"{grade} · {base}" if grade and grade != "—" else base


def history_summary(result: dict, key: str) -> str:
    status = (result.get("source_status") or {}).get(key) or {}
    state = status.get("state")
    values = result.get(key)
    if not isinstance(values, list) or state not in ("empty", "ok", "partial"):
        return "未查询" if state == "skipped" else "未知"
    if state == "partial":
        return "{} 条（不完整）".format(len(values))
    return "{} 条".format(len(values))


def _row(result: Dict[str, Any]) -> _Row:
    ip = _text(result.get("ip")) or "—"
    observed = _text(result.get("observed_at"))
    details: List[Tuple[str, str]] = []
    if observed:
        details.append(("观测时间 (UTC)", observed))
    if "error" in result:
        err = result["error"]
        err = _text(err.partition("\n")[0])[:240] if isinstance(err, str) else ""
        err = err or "未能完成查询"
        details.append(("错误", err))
        return _Row(
            (ip, "—", "—", "查询失败", "—", "—", "—"),
            details,
            (ip, observed) + ("",) * (len(_CSV_COLUMNS) - 3) + (err,),
            "查询失败",
            "—",
            True,
        )

    region = result.get("region_routing") or {}
    net = result.get("network_info") or {}
    verdict = result.get("verdict") or {}
    lineage = verdict.get("lineage") or {}
    risk = verdict.get("risk") or {}
    pdb = result.get("peeringdb") if isinstance(result.get("peeringdb"), dict) else {}
    fcrdns = result.get("fcrdns") if isinstance(result.get("fcrdns"), dict) else {}

    registered = _text(region.get("registry_country"))
    located = _text(region.get("geo_country"))
    asns = ", ".join(
        "AS" + str(n) for n in (net.get("asns") or [])
        if isinstance(n, (int, str)) and str(n).isdigit()
    )
    prefix = _text(net.get("prefix"))
    pdb_type = _text(pdb.get("info_type")) if "error" not in pdb else ""
    if fcrdns.get("status") == "ok":
        fcrdns_txt = "通过" if fcrdns.get("verified") else "未通过"
    elif fcrdns.get("status") == "skipped":
        fcrdns_txt = "无PTR"
    else:
        fcrdns_txt = ""

    origin = _text(lineage.get("label"))
    origin_conf = _text(lineage.get("confidence"))
    origin_grade = _text(lineage.get("grade"))
    archetype = _text(lineage.get("archetype_hint"))
    risk_label = _text(risk.get("label"))
    risk_conf = _text(risk.get("confidence"))
    risk_grade = _text(risk.get("grade"))
    origin_reasons = _items(lineage.get("reasons"))
    risk_reasons = _items(risk.get("reasons"))
    conflicts = _items(verdict.get("conflicts"))
    gaps = _items(verdict.get("gaps"))

    dns = result.get("dnsbl_summary") or {}
    checked, total, listed, policy, tor, negative, unknown = (
        _count(dns.get(k)) for k in ("checked", "total", "listed", "policy", "tor", "not_listed", "unknown")
    )
    coverage = checked + "/" + total if checked and total and total != "0" else ""
    hits = "/".join(n or "—" for n in (listed, policy, tor)) if coverage and checked != "0" else "—"

    if prefix:
        details.append(("路由前缀", prefix))
    if pdb_type:
        ix_fac = ""
        if isinstance(pdb.get("ix_count"), int) and isinstance(pdb.get("fac_count"), int):
            ix_fac = f"（IX {pdb['ix_count']} / 机房 {pdb['fac_count']}）"
        details.append(("PeeringDB", pdb_type + ix_fac))
    if fcrdns_txt:
        details.append(("FCrDNS", fcrdns_txt))
    if archetype:
        details.append(("核心归类", archetype))

    routes = history_summary(result, "routing_history")
    transfers = history_summary(result, "transfer_history")
    details.append(("历史", f"BGP 宣告区间 {routes}，登记转移记录 {transfers}（含上级资源）"))
    if coverage:
        details.append(("DNSBL", f"未命中 {negative or '—'}，未知 {unknown or '—'}"))
    elif result.get("ip_version") == 6:
        coverage = "不适用"
    else:
        gaps = "。".join(filter(None, (gaps, "缺少 DNSBL 覆盖统计")))
    if not origin or not risk_label:
        gaps = "。".join(filter(None, (gaps, "缺少归属或风险结论")))

    details.extend(
        (k, v) for k, v in (
            ("归属依据", origin_reasons),
            ("风险依据", risk_reasons),
            ("证据冲突", conflicts),
            ("数据缺口", gaps),
        ) if v
    )
    return _Row(
        (
            ip,
            (registered or "—") + "/" + (located or "—"),
            asns or "—",
            _axis_str(origin, origin_conf, origin_grade),
            _axis_str(risk_label, risk_conf, risk_grade),
            coverage or "—",
            hits,
        ),
        details,
        (
            ip, observed, registered, located, asns, prefix, pdb_type, fcrdns_txt,
            origin_grade, origin, origin_conf, archetype, origin_reasons,
            risk_grade, risk_label, risk_conf, risk_reasons,
            coverage, checked, total, listed, policy, tor, negative, unknown,
            routes, transfers, conflicts, gaps, "",
        ),
        origin,
        risk_label,
        False,
    )


def _width(text: str) -> int:
    return sum(
        2 if unicodedata.east_asian_width(c) in ("F", "W") else 1
        for c in text if not unicodedata.combining(c)
    )


def render_table(results: Results) -> str:
    rows = [_row(r) for r in results]
    if not rows:
        return "暂无结果"
    grid = [_COLUMNS] + [r.summary for r in rows]
    widths = [max(map(_width, col)) for col in zip(*grid)]
    lines: List[str] = []
    for idx, cells in enumerate(grid):
        lines.append("  ".join(s + " " * (w - _width(s)) for s, w in zip(cells, widths)).rstrip())
        if idx == 0:
            lines.append("  ".join("-" * w for w in widths))
    lines.extend(("", _NOTE))
    for row in rows:
        ctx = [row.summary[0]]
        ev = []
        for label, value in row.details:
            if label in ("观测时间 (UTC)", "路由前缀", "PeeringDB", "FCrDNS", "DNSBL", "错误"):
                ctx.append(f"{label} {value}")
            else:
                ev.append(f"  {label}  {value}")
        lines.extend(("", " · ".join(ctx), *ev))
    return "\n".join(lines)


def _md(value: str) -> str:
    return re.sub(r"([\\|`*_\[\]~])", r"\\\1", html.escape(value, quote=False))


def render_markdown(results: Results) -> str:
    rows = [_row(r) for r in results]
    lines = ["# " + _TITLE, ""]
    if not rows:
        return "\n".join(lines + ["暂无结果", ""])
    lines.extend((
        "| " + " | ".join(_COLUMNS) + " |",
        "| " + " | ".join(["---"] * len(_COLUMNS)) + " |",
    ))
    lines.extend("| " + " | ".join(map(_md, row.summary)) + " |" for row in rows)
    lines.extend(("", _NOTE))
    for i, row in enumerate(rows, 1):
        if row.details:
            lines.extend(("", f"## {i}. {_md(row.summary[0])}", ""))
            lines.extend(f"- **{k}** {_md(v)}" for k, v in row.details)
    return "\n".join(lines) + "\n"


def _csv_safe(value: str) -> str:
    if unicodedata.normalize("NFKC", value).lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def render_csv(results: Results) -> str:
    """Return CRLF-delimited CSV text (write with utf-8-sig and newline='')."""
    buf = io.StringIO(newline="")
    writer = csv.writer(buf, quoting=csv.QUOTE_ALL)
    writer.writerow(_CSV_COLUMNS)
    for result in results:
        writer.writerow(map(_csv_safe, _row(result).fields))
    return buf.getvalue()


def _badge_class(label: str) -> str:
    if any(k in label for k in ("存在风险", "查询失败", "冲突")):
        return "badge bad"
    if any(k in label for k in ("机房", "托管", "待核实", "Tor", "证据不足")):
        return "badge warn"
    if any(k in label for k in ("未见明确风险", "宽带接入", "移动接入")):
        return "badge ok"
    return "badge neutral"


_HTML_STYLE = """
*{box-sizing:border-box}
:root{--bg:#0f172a;--card:#1e293b;--line:#334155;--fg:#e2e8f0;--muted:#94a3b8;--accent:#38bdf8;--ok:#10b981;--warn:#f59e0b;--bad:#ef4444}
body{margin:0 auto;padding:2rem 4%;max-width:92rem;background:var(--bg);color:var(--fg);font:15px/1.6 system-ui,-apple-system,"Microsoft YaHei",sans-serif}
h1{margin:0 0 .4rem;font-size:1.6rem;letter-spacing:.01em}
h2{margin:0 0 .75rem;font-size:1.1rem;display:flex;flex-wrap:wrap;gap:.5rem;align-items:center}
p.note{color:var(--muted);font-size:.9rem}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(10rem,1fr));gap:.8rem;margin:1rem 0 1.4rem}
.stat{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:.8rem 1rem}
.stat b{display:block;font-size:1.4rem;color:var(--accent)}
.stat span{color:var(--muted);font-size:.85rem}
.scroll{overflow:auto;border:1px solid var(--line);border-radius:10px;background:var(--card)}
table{border-collapse:collapse;width:100%}
th,td{padding:.65rem .8rem;text-align:left;border-bottom:1px solid var(--line);white-space:nowrap}
thead{background:#0b1220;color:#cbd5e1;font-size:.88rem}
tbody tr:hover{background:#263449}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
.badge{display:inline-block;padding:.15rem .55rem;border-radius:999px;font-size:.82rem;font-weight:600}
.badge.ok{background:rgba(16,185,129,.18);color:#6ee7b7}
.badge.warn{background:rgba(245,158,11,.18);color:#fcd34d}
.badge.bad{background:rgba(239,68,68,.2);color:#fca5a5}
.badge.neutral{background:rgba(148,163,184,.18);color:#cbd5e1}
article{background:var(--card);border:1px solid var(--line);border-left:4px solid var(--accent);border-radius:10px;padding:1rem 1.2rem;margin:1rem 0;overflow-wrap:anywhere;break-inside:avoid}
article.error{border-left-color:var(--bad)}
dl{margin:0;display:grid;grid-template-columns:minmax(7.5rem,auto) 1fr;gap:.4rem 1rem}
dt{color:var(--muted);font-size:.9rem}
dd{margin:0}
@media print{:root{--bg:#fff;--card:#fff;--line:#cbd5e1;--fg:#0f172a;--muted:#475569;--accent:#0369a1}
body{padding:0;font-size:9.5pt}thead{background:#f1f5f9;color:#0f172a}th,td{white-space:normal}a{color:#0f172a}}
"""


def render_html(results: Results) -> str:
    """Return a self-contained static HTML report (dark UI + clean print stylesheet)."""
    rows = [_row(r) for r in results]
    esc = html.escape
    parts = [
        '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        f"<title>{_TITLE}</title><style>{_HTML_STYLE}</style></head><body>",
        f"<main><h1>{_TITLE}</h1>",
    ]
    if rows:
        errors = sum(1 for r in rows if r.has_error)
        risky = sum(1 for r in rows if "存在风险" in r.risk_label)
        hosting_n = sum(1 for r in rows if "托管" in r.lineage_label or "机房" in r.lineage_label)
        parts.append(
            '<section class="stats">'
            f'<div class="stat"><b>{len(rows)}</b><span>核查总数</span></div>'
            f'<div class="stat"><b>{hosting_n}</b><span>疑似托管/冲突</span></div>'
            f'<div class="stat"><b>{risky}</b><span>存在风险信号</span></div>'
            f'<div class="stat"><b>{errors}</b><span>查询失败</span></div>'
            "</section>"
        )
        parts.append('<div class="scroll"><table><thead><tr>')
        parts.extend(f'<th scope="col">{c}</th>' for c in _COLUMNS)
        parts.append("</tr></thead><tbody>")
        for i, row in enumerate(rows, 1):
            parts.append(f'<tr><th scope="row"><a href="#ip-{i}">{esc(row.summary[0])}</a></th>')
            parts.append(f"<td>{esc(row.summary[1])}</td><td>{esc(row.summary[2])}</td>")
            parts.append(f'<td><span class="{_badge_class(row.lineage_label)}">{esc(row.summary[3])}</span></td>')
            parts.append(f'<td><span class="{_badge_class(row.risk_label)}">{esc(row.summary[4])}</span></td>')
            parts.append(f"<td>{esc(row.summary[5])}</td><td>{esc(row.summary[6])}</td></tr>")
        parts.append(f'</tbody></table></div><p class="note">{_NOTE}</p>')
        for i, row in enumerate(rows, 1):
            css = ' class="error"' if row.has_error else ""
            parts.append(
                f'<article id="ip-{i}"{css}><h2>{i}. {esc(row.summary[0])} '
                f'<span class="{_badge_class(row.lineage_label)}">{esc(row.summary[3])}</span> '
                f'<span class="{_badge_class(row.risk_label)}">{esc(row.summary[4])}</span></h2><dl>'
            )
            parts.extend(f"<dt>{k}</dt><dd>{esc(v)}</dd>" for k, v in row.details)
            parts.append("</dl></article>")
    else:
        parts.append('<p class="note">暂无结果</p>')
    parts.append("</main></body></html>")
    return "\n".join(parts) + "\n"
