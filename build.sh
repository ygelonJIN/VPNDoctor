#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
APP="$ROOT/VPNDoctor.app"
BIN="$APP/Contents/MacOS/VPNDoctor"
MODULE_CACHE="/tmp/vpndoctor-modcache"

mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources" "$MODULE_CACHE"

if [ -f "$ROOT/assets/AppIcon.icns" ]; then
    cp "$ROOT/assets/AppIcon.icns" "$APP/Contents/Resources/AppIcon.icns"
fi

cat > "$APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key>
    <string>VPNDoctor</string>
    <key>CFBundleDisplayName</key>
    <string>VPNDoctor</string>
    <key>CFBundleIdentifier</key>
    <string>com.vpndoctor.app</string>
    <key>CFBundleExecutable</key>
    <string>VPNDoctor</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>LSMinimumSystemVersion</key>
    <string>14.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
PLIST

swiftc -O -swift-version 5 \
    -module-cache-path "$MODULE_CACHE" \
    -o "$BIN" \
    "$ROOT/Sources/DesignTokens.swift" \
    "$ROOT/Sources/Models.swift" \
    "$ROOT/Sources/DiagnosticEngine.swift" \
    "$ROOT/Sources/Views.swift" \
    "$ROOT/Sources/VPNDoctorApp.swift" \
    -framework Cocoa

codesign --force --sign - "$APP" >/dev/null 2>&1 || true

echo "构建完成：$APP"
