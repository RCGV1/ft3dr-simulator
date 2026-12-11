#!/bin/bash
set -euo pipefail

package="$(cd "$(dirname "$0")/.." && pwd)"
workspace="$(cd "$package/../.." && pwd)"
app="${1:-$package/dist/FT3DR Firmware Console.app}"
executable=FT3DRConsole

swift build --package-path "$package" --configuration release >&2
build="$(swift build --package-path "$package" --configuration release --show-bin-path)"
mkdir -p "$app/Contents/MacOS"
install -m 755 "$build/$executable" "$app/Contents/MacOS/$executable"

info="$app/Contents/Info.new"
/usr/bin/plutil -create xml1 "$info"
/usr/bin/plutil -insert CFBundleName -string 'FT3DR Firmware Console' "$info"
/usr/bin/plutil -insert CFBundleDisplayName -string 'FT3DR Firmware Console' "$info"
/usr/bin/plutil -insert CFBundleIdentifier -string 'local.ft3dr.firmware-console' "$info"
/usr/bin/plutil -insert CFBundleExecutable -string "$executable" "$info"
/usr/bin/plutil -insert CFBundlePackageType -string APPL "$info"
/usr/bin/plutil -insert CFBundleShortVersionString -string 0.1.0 "$info"
/usr/bin/plutil -insert CFBundleVersion -string 1 "$info"
/usr/bin/plutil -insert LSMinimumSystemVersion -string 14.0 "$info"
/usr/bin/plutil -insert FirmwareWorkspace -string "$workspace" "$info"
mv "$info" "$app/Contents/Info.plist"
/usr/bin/codesign --force --sign - "$app"
/usr/bin/codesign --verify --strict "$app"
printf '%s\n' "$app"
