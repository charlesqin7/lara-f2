#!/bin/bash
set -euo pipefail

# Builds the standalone arm64e StatusBarLive.dylib bundled in the lara IPA.
# It is NOT linked into lara; lara only carries it as a resource and stages it
# into SpringBoard when the user taps Install StatusBarLive.

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$ROOT/StatusBarLive/StatusBarLive.m"
OUT_DIR="${STATUSBARLIVE_OUT_DIR:-$ROOT/build}"
OUT="$OUT_DIR/StatusBarLive.dylib"

mkdir -p "$OUT_DIR"

if [ ! -f "$SRC" ]; then
  echo "ERROR: missing $SRC" >&2
  exit 1
fi
if ! command -v xcrun >/dev/null 2>&1; then
  echo "ERROR: xcrun not found. Build this on macOS with Xcode and the iOS SDK." >&2
  exit 1
fi

SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
echo "[StatusBarLive] building arm64e dylib with SDK $SDK"

xcrun --sdk iphoneos clang \
  -arch arm64e \
  -miphoneos-version-min=16.0 \
  -dynamiclib \
  -fobjc-arc \
  -fblocks \
  -O2 \
  -isysroot "$SDK" \
  -framework Foundation \
  -framework UIKit \
  -framework IOKit \
  -framework CoreFoundation \
  -framework CoreGraphics \
  -framework QuartzCore \
  -Wl,-install_name,@rpath/StatusBarLive.dylib \
  -Wno-deprecated-declarations \
  -o "$OUT" "$SRC"

if [ "${STATUSBARLIVE_SIGN:-1}" != "0" ]; then
  if command -v codesign >/dev/null 2>&1; then
    SIGN_ID="${STATUSBARLIVE_SIGN_IDENTITY:--}"
    echo "[StatusBarLive] codesign identity: $SIGN_ID"
    codesign --force --sign "$SIGN_ID" --timestamp=none "$OUT"
    codesign --verify --strict --verbose=2 "$OUT"
  elif command -v ldid >/dev/null 2>&1; then
    ldid -S "$OUT"
  else
    echo "WARNING: neither codesign nor ldid is available; dylib left unsigned" >&2
  fi
fi

file "$OUT" 2>/dev/null || true
shasum -a 256 "$OUT" 2>/dev/null || true
otool -L "$OUT" 2>/dev/null | head -20 || true
echo "[StatusBarLive] built $OUT"
