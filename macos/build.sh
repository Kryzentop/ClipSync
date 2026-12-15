#!/usr/bin/env zsh
set -euo pipefail

SCRIPT_DIR="${0:A:h}"
BUILD_DIR="${SCRIPT_DIR}/build"
APP_BUNDLE="${BUILD_DIR}/ClipSync.app"
CONTENTS_DIR="${APP_BUNDLE}/Contents"
MACOS_DIR="${CONTENTS_DIR}/MacOS"
RESOURCES_DIR="${CONTENTS_DIR}/Resources"
BINARY_PATH="${MACOS_DIR}/ClipSync"

echo "Building ClipSync macOS menu-bar client (Swift 6)..."
rm -rf "${APP_BUNDLE}"
mkdir -p "${MACOS_DIR}" "${RESOURCES_DIR}"

swiftc \
  -swift-version 6 \
  -O \
  -parse-as-library \
  -framework AppKit \
  -framework SwiftUI \
  -framework CryptoKit \
  -framework Security \
  -framework Foundation \
  "${SCRIPT_DIR}/Sources/CryptoEngine.swift" \
  "${SCRIPT_DIR}/Sources/SyncClient.swift" \
  "${SCRIPT_DIR}/Sources/ClipSyncApp.swift" \
  -o "${BINARY_PATH}"

cp "${SCRIPT_DIR}/Resources/Info.plist" "${CONTENTS_DIR}/Info.plist"

if command -v codesign >/dev/null 2>&1; then
  codesign --force --deep --sign - "${APP_BUNDLE}" >/dev/null 2>&1 || true
fi

echo "Built bundle: ${APP_BUNDLE}"
echo "Binary      : ${BINARY_PATH}"
