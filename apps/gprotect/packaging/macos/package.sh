#!/bin/bash
# Make GProtect.app self-contained and put it in a disk image.
# Usage: package.sh OUTPUT_DIRECTORY (after building the app bundle)
set -euo pipefail
output=$1
root=$(cd "$(dirname "$0")/../../../.." && pwd)
app="$root/target/release/bundle/macos/GProtect.app"
contents="$app/Contents"
tunnel="$contents/Helpers/gprotect-tunnel"

openconnect=$(sh "$root/scripts/macos-openconnect-library.sh" "$root/target/release/gprotect-tunnel")
# The app and the sign-in helper use GnuTLS too, to read client certificates.
programs=()
for program in "$contents"/Helpers/* "$contents"/MacOS/*; do
  programs+=(-x "$program")
done
dylibbundler -od -b "${programs[@]}" -d "$contents/Frameworks" -p @executable_path/../Frameworks/ \
  -s "$(dirname "$openconnect")" </dev/null

# Nothing may still point at Homebrew or the build directory.
if otool -L "$tunnel" "$contents"/Helpers/gpauth "$contents"/MacOS/* "$contents"/Frameworks/*.dylib |
  grep -E '^[[:space:]]+(/opt/|/usr/local/|/Users/|@rpath/)'; then
  echo "The app still depends on libraries outside the bundle" >&2
  exit 1
fi

# Everything inside must run on the oldest macOS the app says it supports.
oldest=$(/usr/libexec/PlistBuddy -c 'Print LSMinimumSystemVersion' "$contents/Info.plist")
for binary in "$contents"/Helpers/* "$contents"/MacOS/* "$contents"/Frameworks/*.dylib; do
  needs=$(xcrun vtool -show-build "$binary" | awk '$1 == "minos" || $1 == "version" { print $2; exit }')
  if [ "$(printf '%s\n' "$oldest" "$needs" | sort -V | tail -1)" != "$oldest" ]; then
    echo "$binary needs macOS $needs, but the app supports $oldest" >&2
    exit 1
  fi
done

# Ad-hoc signatures: enough to run on Apple silicon, not to satisfy Gatekeeper.
codesign --force --sign - "$contents"/Frameworks/*.dylib "$contents"/Helpers/*
codesign --force --sign - "$app"
codesign --verify --deep --strict "$app"

version=$(/usr/libexec/PlistBuddy -c 'Print CFBundleShortVersionString' "$contents/Info.plist")
staging=$(mktemp -d)
trap 'rm -rf "$staging"' EXIT
cp -R "$app" "$staging/"
ln -s /Applications "$staging/Applications"
mkdir -p "$output"
hdiutil create -volname GProtect -srcfolder "$staging" -format UDZO -ov "$output/GProtect_${version}_$(uname -m).dmg"
