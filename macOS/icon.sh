#!/bin/zsh
set -eu
umask 077
here="${0:A:h}"
out="${1:?Укажите путь к DomSet.icns}"
temp=$(mktemp -d "${TMPDIR:-/tmp}/DomSetIcon.XXXXXXXX")
trap 'rm -rf "$temp"' EXIT
swift "$here/Icon.swift" "$temp/DomSet.iconset"
iconutil -c icns -o "$temp/DomSet.icns" "$temp/DomSet.iconset"
mkdir -p "${out:h}"
cp "$temp/DomSet.icns" "$out"
