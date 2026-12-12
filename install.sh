#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET="ask"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target|-t) TARGET="${2:-ask}"; shift 2 ;;
    *) shift ;;
  esac
done

install_antigravity() {
  local dest="$HOME/.gemini/config/plugins/ip-forensics"
  rm -rf "$dest"
  mkdir -p "$dest"
  cp "$ROOT/plugin.json" "$ROOT/README.md" "$dest/"
  cp -R "$ROOT/assets" "$dest/assets"
  cp -R "$ROOT/skills" "$dest/skills"
  rm -rf "$dest/skills/ipinfo/agents"
  echo "[OK] Antigravity 插件已安装至: $dest"
}

install_codex() {
  local dest="$HOME/.codex/skills/ipinfo"
  rm -rf "$dest"
  mkdir -p "$(dirname "$dest")"
  cp -R "$ROOT/skills/ipinfo" "$dest"
  echo "[OK] Codex 技能已安装至: $dest (使用 \$ipinfo <IP> 调用)"
}

install_dsh() {
  local dsh_home="${DSH_HOME:-$HOME/.dsh}"
  local dest="$dsh_home/skills/ipinfo"
  rm -rf "$dest"
  mkdir -p "$(dirname "$dest")"
  cp -R "$ROOT/skills/ipinfo" "$dest"
  rm -rf "$dest/agents"
  echo "[OK] DeepSeek Harness 技能已安装至: $dest (支持热加载，使用 /ipinfo <IP> 调用)"
}

install_universal() {
  local dest="$HOME/.agents/skills/ipinfo"
  rm -rf "$dest"
  mkdir -p "$(dirname "$dest")"
  cp -R "$ROOT/skills/ipinfo" "$dest"
  echo "[OK] 通用 Agent Skill 已安装至: $dest"
}

if [[ "$TARGET" == "ask" ]]; then
  echo "=== IP Forensics (\$ipinfo) 一键安装程序 ==="
  echo "1) 安装到 Antigravity 插件 (~/.gemini/config/plugins/ip-forensics)"
  echo "2) 安装到 Codex 技能 (~/.codex/skills/ipinfo，命令 \$ipinfo)"
  echo "3) 安装到 DeepSeek Harness 技能 (~/.dsh/skills/ipinfo，命令 /ipinfo)"
  echo "4) 同时安装到 Antigravity + Codex + DeepSeek Harness (推荐)"
  echo "5) 安装到通用 Agent Skills (~/.agents/skills/ipinfo)"
  read -r -p "请选择 [1-5] (默认 4): " choice
  case "${choice:-4}" in
    1) TARGET="antigravity" ;;
    2) TARGET="codex" ;;
    3) TARGET="dsh" ;;
    5) TARGET="universal" ;;
    *) TARGET="all" ;;
  esac
fi

case "$TARGET" in
  antigravity) install_antigravity ;;
  codex)       install_codex ;;
  dsh|deepseek) install_dsh ;;
  universal)   install_universal ;;
  all)         install_antigravity; install_codex; install_dsh ;;
  *) echo "Unknown target: $TARGET" >&2; exit 1 ;;
esac

echo "安装完成！需要 Python 3 环境即可运行深扒脚本。"
