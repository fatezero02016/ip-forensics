# 离线评测网络归属（`evaluate_lineage.py`）

`evaluate_lineage.py` 用当前版本的 `verdict_engine.build_verdict` 对一组已知真实线路类型的脱敏证据样本重跑归属判读，输出混淆矩阵、覆盖率、误报与漏判统计。纯离线运行，无需网络、IP 或第三方依赖（Python 3.8+）。

```bash
python tools/evaluate_lineage.py samples.json
```

## 样本格式

文件为 UTF-8 编码的非空 JSON 数组，每项仅允许包含 `label`（`宽带接入`、`移动接入` 或 `托管`）与 `evidence`（允许字段见下表，全部可选；不含 IP、联系人、凭据或历史判定）：

| 证据字段 | 类型 |
| --- | --- |
| `ptr`、`rwhois_output`、`claimed_country` | 脱敏字符串 |
| `fcrdns.{status,verified}` | 字符串 / 布尔值 |
| `source_status.<source>.state` | 状态枚举（`ok`/`empty`/`unknown`/`error`/`partial`/`skipped`，不含原始 reason） |
| `ip_rdap.{name,type,handle,remarks}`、`ip_rdap.entities[].{roles,fn,handle}` | 脱敏字符串/数组（不含联系方式） |
| `ip_rdap_parents[]` | 同 `ip_rdap` 结构数组 |
| `as_overview.holder`、`proxycheck.type` | 脱敏字符串 |
| `network_info.asns` | 正整数或数字字符串数组 |
| `peeringdb.{info_type,ix_count,fac_count}` | 字符串 / 非负整数 |
| `region_routing.{rir_mismatch,country_mismatch,registry_country,geo_country}` | JSON 布尔值 / 2 位国家码 |
| `deep_slash24_ptr.{detected_slicing,neighborhood_type,neighborhood_ratio}` | 字符串 / 数值 |
| `ip_api.{hosting,mobile}`、`ipapi_is.is_datacenter` | JSON 布尔值 |
| `ipapi_is.{company.type,asn.type}`、`scamalytics.Datacenter`、`ping0_cn_telemetry.ip_type` | 原始类型字符串 |

真实样本请存放在仓库之外，且真值应来自独立线路合同或运营商记录，不要用待测工具结论或检测站标签充当真值。
