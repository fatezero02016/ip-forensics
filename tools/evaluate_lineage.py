"""Offline lineage accuracy evaluator using redacted ground-truth evidence."""

import argparse
import json
import sys
from pathlib import Path
from typing import Dict

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "skills" / "ipinfo" / "scripts"))

from verdict_engine import build_verdict

CLASSES = ("宽带接入", "移动接入", "托管")
OUTCOMES = CLASSES + ("证据冲突", "证据不足")
PREDICTIONS = {
    "疑似宽带接入": "宽带接入",
    "疑似移动接入": "移动接入",
    "疑似机房或托管": "托管",
    "接入与托管信号冲突": "证据冲突",
    "接入类型待核实": "证据冲突",
    "证据不足": "证据不足",
}

_RDAP_ENTITY_SCHEMA = {"roles": "str_list", "fn": "str_list", "handle": str}
_RDAP_OBJECT_SCHEMA = {
    "name": str,
    "type": str,
    "handle": str,
    "remarks": "str_list",
    "entities": ("dict_list", _RDAP_ENTITY_SCHEMA),
}
_VALID_STATES = frozenset({"ok", "empty", "unknown", "error", "partial", "skipped"})
SCHEMA = {
    "ptr": str,
    "fcrdns": {"status": str, "verified": bool},
    "claimed_country": str,
    "source_status": "source_status_map",
    "ip_rdap": _RDAP_OBJECT_SCHEMA,
    "ip_rdap_parents": ("dict_list", _RDAP_OBJECT_SCHEMA),
    "rwhois_output": str,
    "as_overview": {"holder": str},
    "network_info": {"asns": "asn_list"},
    "peeringdb": {"info_type": str, "ix_count": int, "fac_count": int},
    "region_routing": {
        "rir_mismatch": bool,
        "country_mismatch": bool,
        "registry_country": str,
        "geo_country": str,
    },
    "deep_slash24_ptr": {"detected_slicing": str, "neighborhood_type": str, "neighborhood_ratio": float},
    "proxycheck": {"type": str},
    "ip_api": {"hosting": bool, "mobile": bool},
    "ipapi_is": {"is_datacenter": bool, "company": {"type": str}, "asn": {"type": str}},
    "scamalytics": {"Datacenter": str},
    "ping0_cn_telemetry": {"ip_type": str},
}
Matrix = Dict[str, Dict[str, int]]


def _validate(data, schema, path):
    if not isinstance(data, dict) or data.keys() - schema.keys():
        raise ValueError(path + " 应为仅含允许字段的对象")
    for field, value in data.items():
        expected = schema[field]
        child = path + "." + field
        if isinstance(expected, dict):
            _validate(value, expected, child)
        elif expected == "source_status_map":
            if not isinstance(value, dict):
                raise ValueError(child + " 应为来源状态映射对象")
            for src_key, src_val in value.items():
                if not isinstance(src_key, str) or not src_key:
                    raise ValueError(child + " 来源键应为非空字符串")
                if not isinstance(src_val, dict) or set(src_val) != {"state"} or src_val["state"] not in _VALID_STATES:
                    raise ValueError(f"{child}.{src_key} 仅允许包含合法 state 字段")
        elif expected == "asn_list":
            if not isinstance(value, list) or not all(
                (type(item) is int and item > 0) or (isinstance(item, str) and item.isdigit())
                for item in value
            ):
                raise ValueError(child + " 应为正整数或数字字符串数组")
        elif expected == "str_list":
            if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
                raise ValueError(child + " 应为字符串数组")
        elif isinstance(expected, tuple) and expected[0] == "dict_list":
            if not isinstance(value, list):
                raise ValueError(child + " 应为对象数组")
            for idx, item in enumerate(value):
                _validate(item, expected[1], f"{child}[{idx}]")
        elif expected is int:
            if type(value) is not int or value < 0:
                raise ValueError(child + " 应为非负整数")
        elif expected is float:
            if not isinstance(value, (int, float)) or isinstance(value, bool):
                raise ValueError(child + " 应为数值")
        elif expected is bool:
            if type(value) is not bool:
                raise ValueError(child + " 应为布尔值")
        elif not isinstance(value, expected):
            raise ValueError(child + " 应为字符串")


def evaluate(samples) -> Matrix:
    if not isinstance(samples, list) or not samples:
        raise ValueError("输入应为非空 JSON 数组")
    matrix = {c: dict.fromkeys(OUTCOMES, 0) for c in CLASSES}
    for index, sample in enumerate(samples, 1):
        where = f"第 {index} 条"
        if not isinstance(sample, dict) or set(sample) != {"label", "evidence"}:
            raise ValueError(where + " 应仅包含 label 与 evidence")
        label = sample["label"]
        if label not in CLASSES:
            raise ValueError(where + " 的 label 应为宽带接入、移动接入或托管")
        evidence = sample["evidence"]
        _validate(evidence, SCHEMA, where + " evidence")
        verdict = build_verdict(evidence)["lineage"]["label"]
        if verdict not in PREDICTIONS:
            raise ValueError(where + " 得到未适配的归属标签，请核对判读规则版本")
        matrix[label][PREDICTIONS[verdict]] += 1
    return matrix


def _coverage(decided: int, total: int) -> str:
    return f"{decided / total:.1%}" if total else "—"


def render(matrix: Matrix) -> str:
    total = sum(sum(row.values()) for row in matrix.values())
    conflict = sum(row["证据冲突"] for row in matrix.values())
    insufficient = sum(row["证据不足"] for row in matrix.values())
    decided = total - conflict - insufficient
    correct = sum(matrix[c][c] for c in CLASSES)
    lines = [
        "归属判读离线评测",
        f"样本 {total}，已判 {decided}，覆盖率 {_coverage(decided, total)}，判对 {correct}，错分 {decided - correct}",
        f"未判定 {conflict + insufficient}，其中证据冲突 {conflict}，证据不足 {insufficient}",
        "",
        "混淆矩阵（行是真实类别，列是判读结果）",
        "真实类别  宽带接入  移动接入      托管  证据冲突  证据不足",
    ]
    for c in CLASSES:
        lines.append(c.ljust(8 - len(c)) + "".join(f"{matrix[c][k]:10d}" for k in OUTCOMES))
    lines.extend(("", "按真实类别统计"))
    for c in CLASSES:
        n = sum(matrix[c].values())
        classified = sum(matrix[c][k] for k in CLASSES)
        tp = matrix[c][c]
        fp = sum(matrix[k][c] for k in CLASSES if k != c)
        lines.append(
            f"{c}  样本 {n}，已判 {classified}，覆盖率 {_coverage(classified, n)}，"
            f"判对 {tp}，误报 {fp}，漏判 {n - tp}"
        )
    lines.append("误报是其他类被判入本类。漏判含错分到其他类和未判定。分母为零时覆盖率显示为 —。")
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="用已知线路标签与脱敏证据离线评测归属判读")
    parser.add_argument("samples", type=Path, help="UTF-8 JSON 样本数组，格式见 tools/README.md")
    args = parser.parse_args(argv)
    try:
        data = json.loads(args.samples.read_text(encoding="utf-8-sig"))
        matrix = evaluate(data)
    except json.JSONDecodeError as exc:
        parser.error(f"JSON 格式错误，第 {exc.lineno} 行第 {exc.colno} 列")
    except (OSError, UnicodeError):
        parser.error("无法读取样本文件，请检查路径、权限与 UTF-8 编码")
    except ValueError as exc:
        parser.error(str(exc))
    print(render(matrix))
    return 0


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
