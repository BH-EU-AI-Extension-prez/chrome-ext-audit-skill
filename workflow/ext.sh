#!/usr/bin/env bash
# Chrome 扩展一键审计脚本
# 用法: ./audit.sh <ext-id>
# 流程: ext-down.py 下载解压美化 → audit_extension.py 静态扫描

set -e

if [ -z "$1" ]; then
    echo "用法: $0 <extension-id>"
    echo "示例: $0 okngcalljddikhljpfhgmikklmmmdkkd"
    exit 1
fi

EXT_ID="$1"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

echo "══════════════════════════════════════════════════════════"
echo "  [1/2] 下载并解压扩展: ${EXT_ID}"
echo "══════════════════════════════════════════════════════════"

python3 "${SCRIPT_DIR}/ext-down.py" "${EXT_ID}"

echo ""
echo "══════════════════════════════════════════════════════════"
echo "  [2/2] 静态安全审计"
echo "══════════════════════════════════════════════════════════"

# 输出根目录（与 ext-down.py 的 EXT_BASE 一致）
EXT_BASE_DIR="${EXT_AUDIT_DIR:-./ext}"

python3 "${SCRIPT_DIR}/audit_extension.py" "${EXT_BASE_DIR}/${EXT_ID}_after"
