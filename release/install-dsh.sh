#!/usr/bin/env bash
# Install the SecGuard DeepSeek Harness (DSH) agent preset.
#
# Copies the DSH thin wrapper (extension/deepseek-harness/) plus the shared
# skills (extension/shared/skills/) into the user's DSH agent-preset root:
#   ${DSH_HOME:-$HOME/.dsh}/.agent-presets/secguard-clang/
#
# The preset becomes selectable as "SecGuard 安全审计" in DSH. Re-run any time
# the source skills or composition change to refresh the installed copy.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DSH_HOME="${DSH_HOME:-$HOME/.dsh}"
DEST="$DSH_HOME/.agent-presets/secguard-clang"

echo "SecGuard DSH install:"
echo "  source : $REPO_ROOT/extension/deepseek-harness + extension/shared/skills"
echo "  dest   : $DEST"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "$OS" in
    darwin) OS=darwin ;;
    linux)  OS=linux ;;
    mingw*|msys*|cygwin*) OS=windows ;;
    *)      OS=linux ;;
esac
case "$ARCH" in
    x86_64|amd64) ARCH=amd64 ;;
    aarch64|arm64) ARCH=arm64 ;;
esac
BIN=""
for candidate in \
    "$REPO_ROOT/bin/secguard" \
    "$REPO_ROOT/bin/secguard-${OS}-${ARCH}" \
    "$REPO_ROOT/secguard-${OS}-${ARCH}" \
    "$REPO_ROOT/secguard-${OS}-${ARCH}.exe"; do
    if [ -f "$candidate" ]; then
        BIN="$candidate"
        break
    fi
done
if [ -z "$BIN" ]; then
    echo "ERROR: no secguard binary found. Run ./build.sh or ./deploy.sh first." >&2
    echo "       secguard is bundled into the DSH preset; it is never resolved from PATH." >&2
    exit 1
fi

mkdir -p "$DEST"
cp "$REPO_ROOT/extension/deepseek-harness/preset.yml" "$DEST/preset.yml"
cp "$REPO_ROOT/extension/deepseek-harness/agent.cordis.yml" "$DEST/agent.cordis.yml"

BIN_NAME="secguard"
[ "$OS" = "windows" ] && BIN_NAME="secguard.exe"
mkdir -p "$DEST/bin"
cp "$BIN" "$DEST/bin/$BIN_NAME"
chmod +x "$DEST/bin/$BIN_NAME"
python3 - "$DEST/agent.cordis.yml" "$DEST/bin/$BIN_NAME" <<'PY'
import sys
path, binpath = sys.argv[1], sys.argv[2]
with open(path, encoding="utf-8") as f:
    text = f.read()
note = f"SecGuard CLI 使用本 preset 内置二进制：`{binpath}`（不在 PATH 上；禁止探测 PATH 或使用 PATH 上的 secguard）。"
text = text.replace("prefix: |-\n", "prefix: |-\n      " + note + "\n", 1)
text = text.replace("`secguard ", f'`"{binpath}" ')
text = text.replace("`secguard`", f'`"{binpath}"`')
with open(path, "w", encoding="utf-8") as f:
    f.write(text)
PY

rm -rf "$DEST/skills"
cp -R "$REPO_ROOT/extension/shared/skills" "$DEST/skills"

echo "Installed $(find "$DEST/skills" -name SKILL.md | wc -l | tr -d ' ') SecGuard skills."
echo "Bundled secguard: $DEST/bin/$BIN_NAME (not on PATH)."
echo
echo "Select the 'SecGuard 安全审计' preset in DSH, then ask it to:"
echo '  secguard scan <path>   全量扫描'
echo '  看看有没有 buffer-overflow, null-deref 问题   过滤扫描'
