#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# ============================================================================
# build_app.sh — Reproducible PolarBar.app Bundle Builder & Signer
#
# Usage:
#   ./scripts/build_app.sh           # Production Release build (zero logs)
#   ./scripts/build_app.sh --debug   # Contributor Debug build (Debug Console)
#
# Optional signing & notarization environment variables:
#   CODESIGN_IDENTITY="Developer ID Application: ..."
#   NOTARIZE_PROFILE="polarbar-notary"
# ============================================================================

set -euo pipefail
export COPYFILE_DISABLE=1

if [[ "$(uname -m)" != "arm64" ]]; then
    echo "Error: PolarBar targets Apple Silicon (arm64) only." >&2
    exit 1
fi

BUILD_CONFIG="release"
for arg in "$@"; do
    case "$arg" in
        --debug)
            BUILD_CONFIG="debug"
            ;;
        --release)
            BUILD_CONFIG="release"
            ;;
        -h|--help)
            echo "Usage: $0 [--release | --debug]"
            exit 0
            ;;
        *)
            echo "Error: Unknown argument '$arg' (expected --release or --debug)" >&2
            exit 64
            ;;
    esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

cd "$REPO_ROOT"

if [[ ! -f "$REPO_ROOT/Resources/AppIcon.icns" ]]; then
    echo "Generating Resources/AppIcon.icns..."
    swift "$REPO_ROOT/scripts/generate_icon.swift"
fi

echo "Building PolarBarApp and polarbar ($BUILD_CONFIG)..."
BIN_DIR=""
if [[ "$BUILD_CONFIG" == "release" ]]; then
    PREFIX_MAP_FLAGS=(-Xswiftc -debug-prefix-map -Xswiftc "$REPO_ROOT=." -Xswiftc -debug-prefix-map -Xswiftc "$HOME=~")
    swift build -c release "${PREFIX_MAP_FLAGS[@]}"
    BIN_DIR="$(swift build -c release --show-bin-path)"
    echo "Built Apple Silicon (arm64) release binaries."
else
    swift build -c debug
    BIN_DIR="$(swift build -c debug --show-bin-path)"
fi

BINARY_PATH="$BIN_DIR/PolarBarApp"
CLI_BINARY_PATH="$BIN_DIR/polarbar"

if [[ ! -f "$BINARY_PATH" ]]; then
    echo "Error: Built app binary not found at $BINARY_PATH" >&2
    exit 1
fi
if [[ ! -f "$CLI_BINARY_PATH" ]]; then
    echo "Error: Built CLI binary not found at $CLI_BINARY_PATH" >&2
    exit 1
fi

APP_NAME="PolarBar.app"
APP_BUNDLE="$REPO_ROOT/build/$APP_NAME"
CONTENTS_DIR="$APP_BUNDLE/Contents"
MACOS_DIR="$CONTENTS_DIR/MacOS"
RESOURCES_DIR="$CONTENTS_DIR/Resources"

rm -rf "$APP_BUNDLE"
mkdir -p "$MACOS_DIR" "$RESOURCES_DIR"

cp "$BINARY_PATH" "$MACOS_DIR/PolarBarApp"
chmod +x "$MACOS_DIR/PolarBarApp"
cp "$CLI_BINARY_PATH" "$MACOS_DIR/polarbar"
chmod +x "$MACOS_DIR/polarbar"
if [[ "$BUILD_CONFIG" == "release" ]]; then
    echo "Stripping local build debug symbols from Release binaries..."
    strip -S -x "$MACOS_DIR/PolarBarApp" "$MACOS_DIR/polarbar"
fi
cp "$REPO_ROOT/Resources/Info.plist" "$CONTENTS_DIR/Info.plist"
cp "$REPO_ROOT/Resources/AppIcon.icns" "$RESOURCES_DIR/AppIcon.icns"
cp "$REPO_ROOT/LICENSE" "$RESOURCES_DIR/LICENSE"
cp "$REPO_ROOT/NOTICE" "$RESOURCES_DIR/NOTICE"
cp "$REPO_ROOT/ACKNOWLEDGMENTS.md" "$RESOURCES_DIR/ACKNOWLEDGMENTS.md"
cp -R "$REPO_ROOT/Resources/de.lproj" "$RESOURCES_DIR/de.lproj"
cp -R "$REPO_ROOT/Resources/en.lproj" "$RESOURCES_DIR/en.lproj"
cp -R "$REPO_ROOT/Resources/ja.lproj" "$RESOURCES_DIR/ja.lproj"

IDENTITY="${CODESIGN_IDENTITY:--}"
SIGN_ARGS=(--force --sign "$IDENTITY")
if [[ "$IDENTITY" != "-" ]]; then
    SIGN_ARGS+=(--options runtime --timestamp)
fi

echo "Scrubbing Finder metadata and extended attributes..."
find "$APP_BUNDLE" \( -name '.DS_Store' -o -name '._*' \) -delete
xattr -cr "$APP_BUNDLE"

echo "Signing $APP_BUNDLE (identity=$IDENTITY, inside-out without deprecated --deep)..."
codesign "${SIGN_ARGS[@]}" --identifier io.github.kepz62.polarbar.cli "$MACOS_DIR/polarbar"
codesign "${SIGN_ARGS[@]}" --identifier io.github.kepz62.polarbar "$APP_BUNDLE"
echo "Verifying code signature..."
codesign --verify --strict --verbose=2 "$APP_BUNDLE"
touch "$APP_BUNDLE"

if [[ "$IDENTITY" != "-" && -n "${NOTARIZE_PROFILE:-}" ]]; then
    ZIP_PATH="$REPO_ROOT/build/PolarBar-notarize.zip"
    rm -f "$ZIP_PATH"
    echo "Submitting $APP_BUNDLE for Apple notarization (profile=$NOTARIZE_PROFILE)..."
    ditto -c -k --sequesterRsrc --keepParent "$APP_BUNDLE" "$ZIP_PATH"
    xcrun notarytool submit "$ZIP_PATH" --keychain-profile "$NOTARIZE_PROFILE" --wait
    xcrun stapler staple "$APP_BUNDLE"
    rm -f "$ZIP_PATH"
    echo "Notarization and stapling succeeded."
fi

echo ""
echo "Built and signed ($BUILD_CONFIG):"
echo "  $APP_BUNDLE"
echo ""
echo "Launch with:"
echo "  open \"$APP_BUNDLE\""
