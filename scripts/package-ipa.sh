#!/usr/bin/env bash
# Packages an unsigned build as IPA for re-signing by a sideloading tool
# (e.g. Sideloadly with your Apple ID). The app and extension are ad-hoc
# signed with their keychain-sharing entitlement so the re-signer can carry
# it over (the team prefix is replaced by the re-signer; the app discovers
# it at runtime). Usage: package-ipa.sh <ScreenBridge.app> <out.ipa>
set -euo pipefail
app="$1"; out="$2"
bundle=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$app/Info.plist")
group="AAAAAAAAAA.${bundle}.shared"
work=$(mktemp -d)
ents() {
  cat > "$work/$1.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>application-identifier</key><string>AAAAAAAAAA.$2</string>
  <key>keychain-access-groups</key><array><string>$group</string></array>
</dict></plist>
PLIST
}
ents ext "$bundle.BroadcastExtension"
ents app "$bundle"
mkdir -p "$work/Payload"
cp -R "$app" "$work/Payload/"
codesign -f -s - --entitlements "$work/ext.plist" "$work/Payload/$(basename "$app")/PlugIns/BroadcastExtension.appex"
codesign -f -s - --entitlements "$work/app.plist" "$work/Payload/$(basename "$app")"
(cd "$work" && zip -qry "$OLDPWD/$out" Payload)
echo "wrote $out"
