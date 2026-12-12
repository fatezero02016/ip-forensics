# IP Forensics (`$ipinfo`) — 深度 IPv4 真实性溯源插件 / Skill

一套开箱即用、零第三方依赖（仅需 Python 3）的被动 OSINT IP 溯源工具，同时支持 **DeepSeek Harness 原生插件（Git 仓库一键装）**、**Antigravity 插件**、**OpenAI Codex (`$ipinfo`)**、**Claude Code / Cursor 等通用 Agent Skills** 以及 **独立命令行**。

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

### 方式 1：复制给你的 AI Agent 自动安装（全平台通用，最省事）

直接复制下面这段话，发给你正在使用的任意 AI Agent（**Antigravity / OpenAI Codex / DeepSeek Harness / Claude Code / Cursor** 等），它会自动识别当前客户端与系统并完成安装与验证：

```text
请帮我从 GitHub 仓库 https://github.com/fatezero02016/ip-forensics 自动安装 IP Forensics（ipinfo）技能/插件：
1. 自动识别你当前运行的客户端类型和操作系统（Windows / macOS / Linux）；
2. 若当前是 DeepSeek Harness (dsh)，优先通过原生插件安装（dsh plugin add https://github.com/fatezero02016/ip-forensics），不可用时再退回安装脚本（-Target dsh / --target dsh）；
3. 若当前是 Antigravity、OpenAI Codex、Claude Code / Cursor 或其他 Agent，先将仓库克隆到临时目录（若无 git 则下载最新 Release 压缩包），然后运行对应平台的安装脚本：Windows 用 install.ps1（-Target antigravity | codex | dsh | universal），macOS/Linux 用 install.sh（--target antigravity | codex | dsh | universal），也可直接把 skills/ipinfo/ 复制到你自己的原生 skills 目录；
4. 安装完成后清理临时目录，检查本机 Python 3 是否可用，并对安装好的 scripts/ip_forensics.py 执行一次离线冒烟测试（参数传 192.168.1.1），最后告诉我安装路径与调用命令。
```

> 提示：如果你想一次性装到本机所有已装客户端（Antigravity + Codex + DeepSeek Harness），发给 Agent 时顺手加一句「请使用 `-Target all` / `--target all` 安装到全部支持的客户端」即可。

---

### 方式 2：DeepSeek Harness (`dsh`) 原生插件安装

本仓库已内置 DeepSeek Harness 原生组合包声明（`package.json` `dsh.bundle` + `cordis.patch.yml` + 零 npm 依赖 Cordis 技能提供器），支持直接从 GitHub 安装与启停管理：

- **桌面端 / Web UI**：打开 **插件 → 添加插件 → Git 仓库**，直接输入：
  ```text
  https://github.com/fatezero02016/ip-forensics
  ```
- **命令行 CLI**：
  ```bash
  dsh plugin add https://github.com/fatezero02016/ip-forensics
  ```

安装完成后即可在插件列表看到图标与中英文说明，并在对话中输入 **`/ipinfo <IP>`** 或直接发送 IP 触发。

---

### 方式 3：手动运行安装脚本（Antigravity / Codex / 本地 DSH Skill / 通用 Agent）

从 GitHub 克隆仓库，或前往 [Releases](https://github.com/fatezero02016/ip-forensics/releases) 下载 `ip-forensics-v1.4.0.zip` 并解压，然后进入 `ip-forensics` 目录运行对应平台的安装脚本：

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
| **DeepSeek Harness (`dsh`)** | **方式 A（推荐）**：插件页直接填 `https://github.com/fatezero02016/ip-forensics`<br>**方式 B（本地 Skill）**：`~/.dsh/skills/ipinfo/`（复制 `skills/ipinfo/` 内容） | 对话中输入 **`/ipinfo <IP>`** 或直接发 IP 即可触发；插件方式支持在 UI 一键启停与升级 |
| **Claude Code / Cursor / 通用** | `~/.agents/skills/ipinfo/`（复制 `skills/ipinfo/` 内容） | 对话中直接让 Agent 用 `ipinfo` 技能深扒 IP |

> **DeepSeek Harness 使用提示**：
> - 若通过 **插件页（Git 仓库）** 安装，建议不要同时在 `~/.dsh/skills/ipinfo/` 保留本地副本，以免你在插件页关闭插件时本地副本继续生效。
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
