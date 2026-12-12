param(
    [ValidateSet("ask", "antigravity", "codex", "universal", "all")]
    [string]$Target = "ask"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$HomeDir = $env:USERPROFILE

function Copy-Antigravity {
    $dest = Join-Path $HomeDir ".gemini\config\plugins\ip-forensics"
    if (Test-Path $dest) { Remove-Item -Recurse -Force $dest }
    New-Item -ItemType Directory -Force -Path $dest | Out-Null
    Copy-Item -Force (Join-Path $Root "plugin.json") $dest
    Copy-Item -Force (Join-Path $Root "README.md") $dest
    Copy-Item -Recurse -Force (Join-Path $Root "assets") (Join-Path $dest "assets")
    Copy-Item -Recurse -Force (Join-Path $Root "skills") (Join-Path $dest "skills")
    # Remove Codex-only openai.yaml inside Antigravity plugin if desired (harmless, keep clean)
    $oai = Join-Path $dest "skills\ipinfo\agents"
    if (Test-Path $oai) { Remove-Item -Recurse -Force $oai }
    Write-Host "[OK] Antigravity 插件已安装至: $dest" -ForegroundColor Green
    Write-Host "     打开 Antigravity -> 自定义扩展 -> 插件 即可看到 IP Forensics。"
}

function Copy-Codex {
    $dest = Join-Path $HomeDir ".codex\skills\ipinfo"
    if (Test-Path $dest) { Remove-Item -Recurse -Force $dest }
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $dest) | Out-Null
    Copy-Item -Recurse -Force (Join-Path $Root "skills\ipinfo") $dest
    Write-Host "[OK] Codex 技能已安装至: $dest" -ForegroundColor Green
    Write-Host "     新开 Codex 对话（或重启桌面端）后输入 `$ipinfo <IP> 即可使用。"
}

function Copy-Universal {
    $dest = Join-Path $HomeDir ".agents\skills\ipinfo"
    if (Test-Path $dest) { Remove-Item -Recurse -Force $dest }
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $dest) | Out-Null
    Copy-Item -Recurse -Force (Join-Path $Root "skills\ipinfo") $dest
    Write-Host "[OK] 通用 Agent Skill 已安装至: $dest" -ForegroundColor Green
}

if ($Target -eq "ask") {
    Write-Host "=== IP Forensics (`$ipinfo) 一键安装程序 ===" -ForegroundColor Cyan
    Write-Host "1) 安装到 Antigravity 插件 (~/.gemini/config/plugins/ip-forensics)"
    Write-Host "2) 安装到 Codex 技能 (~/.codex/skills/ipinfo，命令 `$ipinfo)"
    Write-Host "3) 同时安装到 Antigravity + Codex (推荐)"
    Write-Host "4) 安装到通用 Agent Skills (~/.agents/skills/ipinfo)"
    $choice = Read-Host "请选择 [1-4] (默认 3)"
    switch ($choice) {
        "1" { $Target = "antigravity" }
        "2" { $Target = "codex" }
        "4" { $Target = "universal" }
        default { $Target = "all" }
    }
}

switch ($Target) {
    "antigravity" { Copy-Antigravity }
    "codex"       { Copy-Codex }
    "universal"   { Copy-Universal }
    "all"         { Copy-Antigravity; Copy-Codex }
}

Write-Host "`n安装完成！需要 Python 3 环境即可运行深扒脚本。" -ForegroundColor Cyan
