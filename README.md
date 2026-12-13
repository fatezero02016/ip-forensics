# IP Forensics（`$ipinfo`） · v1.5.1

全球通用、零依赖（Python 3.8+ 标准库，免 API Key）的 **五层被动 OSINT 与双轴 IP 深度取证工具**。独立评估 **网络血统（Lineage）** 与 **使用风险（Risk）**，支持 IPv4 全量 5 大 RIR / 9 组 NIR 映射与深度 `/24` 网段画像、IPv6 基础注册/FCrDNS/路由转移核查、批量对比以及 Terminal / Markdown / CSV / HTML 多格式导出。

> **核心原则**：仅凭 IP 或检测站“双 ISP / 家庭宽带”标签，**无法**证实物理民宅拉线、独享租约、精确共享人数或某平台一定可用。本工具按 **L1 注册 → L2 BGP/PeeringDB → L3 全球信誉/DNSBL → L3+ FCrDNS & `/24` 邻域 → L4 中文出海遥测** 五层交叉取证，明确展示证据冲突与数据缺口。

---

## Agent 一键自动安装话术

将下方文字直接复制发送给任意具备本地文件/终端权限的 AI Agent（Antigravity、OpenAI Codex、DeepSeek Harness、Claude Code、Cursor 等）：

```text
请帮我安装 IP Forensics（ipinfo）技能/插件。
优先使用我指定的本地仓库；如果没有本地路径：
- 若当前客户端是 DeepSeek Harness，请优先运行 `dsh plugin add https://github.com/fatezero02016/ip-forensics` 安装原生组合包插件；
- 其他客户端请克隆 https://github.com/fatezero02016/ip-forensics（或下载源码 ZIP），按系统运行 install.ps1 -Target 或 install.sh --target（目标：antigravity / codex / dsh / universal），或将 skills/ipinfo 复制到对应技能目录。
安装完成后请用 Python 3 运行 `scripts/ip_forensics.py --version` 做离线验证，并告诉我安装路径与调用命令。
```

---

## 快速开始（独立 CLI）

无需安装第三方 Python 包或配置任何 API Key，直接从仓库根目录运行：

```bash
# 查看版本与参数
python skills/ipinfo/scripts/ip_forensics.py --version
python skills/ipinfo/scripts/ip_forensics.py --help

# 单个 IPv4 或 IPv6 详细取证
python skills/ipinfo/scripts/ip_forensics.py IP1

# 校验卖家宣称的国家/地区（例如卖家声称 US 或 JP）
python skills/ipinfo/scripts/ip_forensics.py IP1 --country US

# IPv4 深度取证（全 /24 PTR 边界切片 + 邻域主机类型占比 + /28 Shodan 与 Ping0 对照）
python skills/ipinfo/scripts/ip_forensics.py IP1 --deep

# 批量横向对比并导出全部 4 种报告格式（支持混合 IPv4 / IPv6）
python skills/ipinfo/scripts/ip_forensics.py IP1 IP2 --table --json report.json --markdown report.md --csv report.csv --html report.html
```

| 选项 | 说明 |
| :--- | :--- |
| `--deep` | 仅对 IPv4 启用深度邻域分析：256-IP `/24` PTR 扫描（带 32 点死区早停、`/29..25` 周期切片与主机类型多数占比）、自定义 PTR 邻居区域注册查询、`/28` Shodan InternetDB 与 Ping0 对照 |
| `--country CC` | 可选 2 位 ISO 国家/地区码（别名 `--claimed-country`），自动比对注册国与地理定位是否符合卖家宣称 |
| `--no-web-scrape` | 跳过 CleanIP、Ping0、Scamalytics、IPRisk 网页抓取（注册局/BGP/PeeringDB/DNSBL/API 仍正常查询） |
| `--table` | 以紧凑横向对比表替代逐条详单输出，不影响文件导出 |
| `--json / --markdown / --csv / --html PATH` | 分别导出完整 JSON 数组、Markdown 摘要、UTF-8 BOM 防公式注入 CSV、独立暗色可打印 HTML 报告（各格式需指定不同路径） |

> **隐私提示**：脚本仅做被动公开查询，不主动连接或扫描目标 IP。但公共查询会将目标地址发送给第三方注册局/信誉源，且 WHOIS 与免费 `ip-api` 为明文协议。切勿粘贴代理账号密码；详细终端输出与 JSON 可能含注册机构信息，分享前请脱敏（Table/MD/CSV/HTML 已做白名单裁剪与凭据脱敏）。

---

## v1.5.1 核心能力一览

1. **地区优先的全球注册路由与严格校验**：先识别 `IP_RIR`（`rdap.org` + `whois.iana.org`）与国家，再精准路由至 5 大 RIR 及 9 组 NIR 映射（JP/KR/TW/BR 执行独立追加查询，CN/ID/VN/IN 与 MX 透明复用 APNIC/LACNIC 不虚报独立源）。严格校验 RDAP 起止范围、上级地址块包含关系与 `registrant`-only 实体回退国家；WHOIS/RWHOIS 超时或字节截断独立标记 `partial`；`rwhois://:4321` 转介采用 **DoH 优先公网校验 + 字节/总耗时上限**，在 Clash/Mihomo TUN Fake-IP（`198.18.0.0/15`）下稳定直连且防 SSRF。
2. **国家 × ASN × 运营商角色知识库 & BGP / PeeringDB 交叉验证**：
   - 内置结构化 `carrier_kb.py` 区分各国消费宽带、消费移动、家宽+商宽混合电信、全球骨干批发（如 `AS2914` NTT Global vs `AS4713` 日本 NTT OCN）及云机房，消除裸品牌词误报并识别跨区挂靠运营商。
   - 分离 RIPEstat `routing-history`（2015 年起完整宣告区间）与 `transfer-history`（独立登记转移记录），进程内共享 8 并发信号量限流。
   - 新增 **ASN 持有机构 vs RDAP 地址段登记机构一致性比对** 与 **PeeringDB 双向冲突检测**（同时抓“商业库标 ISP 但 PeeringDB/PTR 为机房”与“PeeringDB 自称 `Cable/DSL/ISP` 但 `IX=0` + 托管/跨区矛盾”的壳子 ASN 伪装）。
3. **10 区严格 DoH DNSBL + DoH 优先 PTR / FCrDNS**：
   - 移除已停服的 SORBS，升级为 10 区 DoH（`dns.google`）校验（含 Question/Answer 校验与 `127.255.255.*` 拒查码识别），区分 **攻击/滥用**、**邮件/邻域连带**、**邮件策略**（`pbl`）与 **Tor**（`torexit`），并将受限公共 DoH 未知与真实查询错误分开统计；Shodan/GreyNoise 仅在 JSON 404 响应体明确确认无记录时记为 `empty`。
   - 单 IP 与 `--deep` 全 `/24` PTR 扫描均采用 **公共 DoH 优先**（`type=PTR`），彻底规避本地 DNS 漂移与 Windows 无 PTR 时的 NetBIOS 长超时，并对所有有 PTR 的 IPv4/IPv6 执行 DoH 正向回验（**FCrDNS**）。
4. **顺序无关双轴判读引擎与 `/24` 双维邻域画像**：
   - 采用两阶段顺序无关血统合成，输出独立 `verdict.lineage` 与 `verdict.risk`：兼顾直观的 **①–⑥ 现实原型归类 + `A+`–`D` 双轴评级**（血统评级 / 纯净度评级）与严谨定性置信度（`低`/`中`/`高`；`高` 置信度严格限定为多源一致验证的运营商网络归属，不代表物理独享），全 `/24` 100% 动态宽带实证自动修正单库 `Business` 误标。
   - `--deep` 同时运行 **`/29..25` 周期边界切片** 与 **`/24` 主机类型多数占比**，自动抓出“单 IP 看似家宽但整个 `/24` 多数为服务器/代理”的冲突。
   - `CleanIP` 升级为三态解析（排除否定句与 FAQ 误报），`Ping0` 严格边界提取风控值并隔离括号内年份与“非高风险”等否定描述，同时自动识别 `100-1000 (风险)` 百人级共享及 `--deep` 同 `/28` 邻居单点共享突变，避免原生移动 IP 误冲突。
5. **IPv6 深度模式 & 离线评测**：IPv6 支持 RDAP（含 `whois.iana.org` 回退与 `registrant` 实体国家提取）、权威 RIR WHOIS、RIPEstat `as-overview`/RPKI/路由与转移史、PeeringDB、`ip-api`/`ipinfo`/`proxycheck`、DoH PTR + FCrDNS 以及 64 位接口标识结构画像（区分 SLAAC 隐私地址 / EUI-64 / 低位静态服务器后缀）。附 [离线评测工具](tools/README.md)（`tools/evaluate_lineage.py`）支持用含 `region_routing` 与 `source_status` 的脱敏真值样本评估归属准确率。

---

## 安装到各 AI 客户端

### DeepSeek Harness 原生插件（推荐）
```bash
dsh plugin add https://github.com/fatezero02016/ip-forensics
```
也可在 DSH 插件页选择「添加插件 → Git 仓库」填入本仓库地址。

### 本地安装脚本（Windows / macOS / Linux）
```powershell
# Windows PowerShell（支持 antigravity / codex / dsh / deepseek / universal / all）
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Target all
```
```bash
# macOS / Linux
chmod +x ./install.sh
./install.sh --target all
```

| 平台 | 默认安装目录 | 调用方式 |
| :--- | :--- | :--- |
| Antigravity 插件 | `~/.gemini/config/plugins/ip-forensics/` | `/ipinfo <IP>` |
| OpenAI Codex | `~/.codex/skills/ipinfo/` | `$ipinfo <IP>` |
| DeepSeek Harness 本地 Skill | `~/.dsh/skills/ipinfo/` | `/ipinfo <IP>` |
| 通用 Agent Skills | `~/.agents/skills/ipinfo/` | 要求 Agent 使用 `ipinfo` 核查 IP |

---

## 离线自动化测试与许可

```bash
python -m unittest discover -s tests -v
```

全部单元测试纯离线运行（零实时网络请求），覆盖 10 区 DNSBL/FCrDNS、`/24` 切片与主机类型分类、PeeringDB 双向冲突、ASN-RDAP 机构一致性、Fake-IP RWHOIS、双轴判读、多格式导出安全与离线评测工具。

本项目采用 [GPL-3.0](./LICENSE) 开源许可。
