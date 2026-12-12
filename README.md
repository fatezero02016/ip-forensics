# IP Forensics (`$ipinfo`) — 深度 IPv4 真实性溯源插件 / Skill

一套开箱即用、零第三方依赖（仅需 Python 3）的被动 OSINT IP 溯源工具，同时支持 **Antigravity 插件**、**OpenAI Codex (`$ipinfo`)**、**DeepSeek Harness (`dsh` / `/ipinfo`)**、**Claude Code / Cursor 等通用 Agent Skills** 以及 **独立命令行**。

## 核心能力

1. **全球先识地区、再精准路由 5 大 RIR + 9 大 NIR**：先通过 IANA RDAP Bootstrap + `whois.iana.org` 权威源识别 IP 所属大区 RIR（ARIN / RIPE / APNIC / LACNIC / AFRINIC）与国家，自动检测 **GeoIP 与注册国不一致（跨国刷定位）** 及 **跨区壳子 ASN**，再只精准查询对应地区的注册库与全部 9 个官方 NIR（日本 JPNIC、韩国 KRNIC/KISA、台湾 TWNIC、中国大陆 CNNIC、印尼 IDNIC、越南 VNNIC、印度 IRINN、巴西 NIC.br/Registro.br、墨西哥 NIC.mx），支持 UTF-8/Latin-1/CP949/EUC-JP 多编码无乱码解析，并自动跟进任意 `rwhois://` 及跨 RIR 转移引用。
2. **BGP / RPKI 十年路由史**：实时宣告前缀、RPKI 有效性、2015 年至今的转手/跨国迁移历史、上游机房路径与宣告前缀数。
3. **防本机 Fake-IP 干扰的 DoH 黑名单核验**：绕开本地代理 TUN / Fake-IP DNS 干扰，走 `dns.google` DoH 查 Spamhaus ZEN/PBL 等 9 大 DNSBL + Tor 出口检测（共 10 项）。
4. **`--deep` 深度切片与同段画像**：
   - 并发扫描整个 `/24` 的 PTR，自动识别 `/28`、`/27`、`/26` 等企业固定 IP 切片与同段企业实名邻居；
   - 扫描同 `/28` 窗口的 Shodan InternetDB，暴露同母鸡 VPS 模板与关联域名；
   - 联合全球风控/威胁情报源（Scamalytics、proxycheck、ip-api、IPRisk、GreyNoise、OTX）与华语出海机场遥测源（CleanIP、Ping0）交叉比对。
5. **双轴评级**：把 **IP 血统（是否原生运营商）** 与 **实际使用环境纯净度（是否高密度共享出口/受污染网段）** 拆开评估，避免被单一检测站的表面低风险评分误导。

---

## 环境要求

* **Python 3.8+**（零第三方依赖，不需要 `pip install`）

---

## 一键安装

从 GitHub 克隆仓库，或前往 [Releases](https://github.com/fatezero02016/ip-forensics/releases) 下载 `ip-forensics-v1.3.0.zip` 并解压，然后进入 `ip-forensics` 目录运行对应平台的安装脚本：

```bash
git clone https://github.com/fatezero02016/ip-forensics.git
cd ip-forensics
```

### Windows（PowerShell）

```powershell
# 交互式选择安装目标（Antigravity / Codex / DeepSeek Harness / 通用 Agent / 全部）
powershell -ExecutionPolicy Bypass -File .\install.ps1

# 或直接指定安装目标
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Target all
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Target antigravity
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Target codex
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Target dsh          # 或 deepseek
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Target universal
```

### macOS / Linux

```bash
chmod +x ./install.sh
./install.sh                # 交互式选择
./install.sh --target all   # 可选: antigravity | codex | dsh | deepseek | universal | all
```

---

## 手动安装路径参考

| 平台 | 安装目标路径 | 调用方式 |
| :--- | :--- | :--- |
| **Antigravity（插件）** | `~/.gemini/config/plugins/ip-forensics/`（复制整个文件夹） | 在「自定义扩展 → 插件」中可见，对话中直接发 IP 或 `/ipinfo <IP>` |
| **OpenAI Codex** | `~/.codex/skills/ipinfo/`（复制 `skills/ipinfo/` 内容） | 重启/新开对话后输入 **`$ipinfo <IP>`** |
| **DeepSeek Harness (`dsh`)** | `~/.dsh/skills/ipinfo/`（或 `$DSH_HOME/skills/ipinfo/`，复制 `skills/ipinfo/` 内容） | 原生热加载（无需重启），对话中输入 **`/ipinfo <IP>`** 或直接发 IP 即可触发 |
| **Claude Code / Cursor / 通用** | `~/.agents/skills/ipinfo/`（复制 `skills/ipinfo/` 内容） | 对话中直接让 Agent 用 `ipinfo` 技能深扒 IP |

> **DeepSeek Harness 使用提示**：
> - 推荐使用专属路径 `~/.dsh/skills/ipinfo/`（由 `@deepseek-ai/dsh-skill-filesystem` 优先发现并热加载），避免在同时使用 Antigravity 插件时与 `~/.agents/skills/` 产生重复加载。
> - 脚本需要调用本机 Python 3 访问公开 RDAP / WHOIS / DoH / BGP 接口，请确保当前 DSH Profile 开启了终端命令工具且允许联网。
> - 若在 DSH 中使用纯文本模型且未安装视觉插件（如 ModLens），直接粘贴 IP 文本查询即可。

---

## 独立命令行用法（不依赖任何 AI 客户端）

```bash
# 快速排查单个或多个 IP
python skills/ipinfo/scripts/ip_forensics.py <IP1> <IP2>

# 深度模式（含全 /24 PTR 切片 + 同 /28 窗口 Shodan 与邻居对比）
python skills/ipinfo/scripts/ip_forensics.py <IP> --deep

# 导出完整 JSON 报告
python skills/ipinfo/scripts/ip_forensics.py <IP> --deep --json report.json
```

> 仅使用公开注册表、DNS、BGP 与被动威胁情报源，不进行任何主动端口扫描或侵入式探测。

---

## 开源协议

本项目基于 [GPL-3.0 License](./LICENSE) 开源。
