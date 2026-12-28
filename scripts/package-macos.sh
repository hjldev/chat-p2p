#!/usr/bin/env bash
set -euo pipefail

# One-click macOS packager for 微连 ChatP2P (.app + .dmg)
# Usage:
#   ./scripts/package-macos.sh             # auto-detect version from Cargo.toml, build .app and .dmg
#   ./scripts/package-macos.sh 0.2.0       # custom bundle version
#   ./scripts/package-macos.sh --skip-dmg  # only build dist/ChatP2P.app

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "Error: 此脚本仅支持在 macOS 上运行。" >&2
  exit 1
fi

SKIP_DMG=false
VERSION=""

for arg in "$@"; do
  case "$arg" in
    --skip-dmg)
      SKIP_DMG=true
      ;;
    -h|--help)
      cat <<'HELP'
Usage: ./scripts/package-macos.sh [VERSION] [--skip-dmg]

Options:
  VERSION     可选，写入 Info.plist 的版本号（默认读取 Cargo.toml 中的 workspace version）
  --skip-dmg  仅生成 dist/ChatP2P.app，跳过 .dmg 封装
HELP
      exit 0
      ;;
    *)
      VERSION="$arg"
      ;;
  esac
done

if [[ -z "$VERSION" ]]; then
  VERSION="$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -n 1)"
  VERSION="${VERSION:-0.1.0}"
fi

ARCH="$(uname -m)"
if [[ "$ARCH" == "arm64" ]]; then
  TARGET="aarch64-apple-darwin"
  ARCH_TAG="arm64"
else
  TARGET="x86_64-apple-darwin"
  ARCH_TAG="x86_64"
fi

echo "==> [1/4] 编译 chat-client Release ($TARGET)..."
cargo build --release --locked --target "$TARGET" -p chat-client

BIN_PATH="target/${TARGET}/release/chat-client"
ICON_PATH="crates/chat-client/assets/AppIcon.icns"
DIST_DIR="dist"
DMG_STAGE="${DIST_DIR}/dmg-macos-${ARCH_TAG}"
APP_DIR="${DIST_DIR}/ChatP2P.app"
DMG_PATH="${DIST_DIR}/chat-client-macos-${ARCH_TAG}.dmg"

echo "==> [2/4] 组装 ChatP2P.app (v${VERSION})..."
rm -rf "$APP_DIR" "$DMG_STAGE" "$DMG_PATH"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources"

cp "$BIN_PATH" "$APP_DIR/Contents/MacOS/chat-client"
chmod +x "$APP_DIR/Contents/MacOS/chat-client"

if [[ -f "$ICON_PATH" ]]; then
  cp "$ICON_PATH" "$APP_DIR/Contents/Resources/AppIcon.icns"
else
  echo "Warning: 未找到图标文件 $ICON_PATH，将使用默认应用图标"
fi

cat > "$APP_DIR/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>zh_CN</string>
  <key>CFBundleExecutable</key>
  <string>chat-client</string>
  <key>CFBundleIconFile</key>
  <string>AppIcon</string>
  <key>CFBundleIdentifier</key>
  <string>com.chatp2p.desktop</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>微连 ChatP2P</string>
  <key>CFBundleDisplayName</key>
  <string>微连 ChatP2P</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>${VERSION}</string>
  <key>CFBundleVersion</key>
  <string>${VERSION}</string>
  <key>LSMinimumSystemVersion</key>
  <string>12.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
EOF

echo "==> [3/4] 执行本地 ad-hoc 签名..."
codesign --force --deep --sign - "$APP_DIR"

if [[ "$SKIP_DMG" == "true" ]]; then
  echo "==> [4/4] 已跳过 DMG 打包。"
  echo "完成！应用位于: ${ROOT_DIR}/${APP_DIR}"
  exit 0
fi

echo "==> [4/4] 生成 DMG 安装镜像..."
mkdir -p "$DMG_STAGE"
cp -R "$APP_DIR" "$DMG_STAGE/ChatP2P.app"
ln -s /Applications "$DMG_STAGE/Applications"

hdiutil create \
  -volname "ChatP2P" \
  -srcfolder "$DMG_STAGE" \
  -ov \
  -format UDZO \
  "$DMG_PATH"

rm -rf "$DMG_STAGE"

echo ""
echo "打包完成！"
echo "  App: ${ROOT_DIR}/${APP_DIR}"
echo "  DMG: ${ROOT_DIR}/${DMG_PATH}"
