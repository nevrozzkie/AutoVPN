#!/bin/bash
set -euo pipefail

scheme=autovpn-amnezia
bundle_id=org.autovpn.amnezia-open
application="$HOME/Applications/AutoVPN Amnezia Launcher.app"
registrar=/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister

if [[ ! -x /usr/libexec/PlistBuddy || ! -x "$registrar" ]]; then
    printf '%s\n' 'This installer requires macOS.' >&2
    exit 1
fi

if [[ -e "$application" ]]; then
    if [[ -L "$application" ]] || [[ "$(/usr/libexec/PlistBuddy -c 'Print CFBundleIdentifier' "$application/Contents/Info.plist")" != "$bundle_id" ]]; then
        printf '%s\n' "Unexpected item at $application" >&2
        exit 1
    fi
else
    stage="$(mktemp -d)"
    trap 'rm -rf -- "$stage"' EXIT
    bundle="$stage/AutoVPN Amnezia Launcher.app"
    cat > "$stage/launcher.applescript" <<'APPLESCRIPT'
on open location requestedURL
    if requestedURL is "autovpn-amnezia://open" or requestedURL is "autovpn-amnezia://open/" then
        do shell script "/usr/bin/open -a AmneziaVPN"
    end if
end open location
APPLESCRIPT
    /usr/bin/osacompile -o "$bundle" "$stage/launcher.applescript"
    plist="$bundle/Contents/Info.plist"
    /usr/libexec/PlistBuddy -c "Set CFBundleIdentifier $bundle_id" "$plist" 2>/dev/null ||
        /usr/libexec/PlistBuddy -c "Add CFBundleIdentifier string $bundle_id" "$plist"
    /usr/libexec/PlistBuddy \
        -c 'Add LSUIElement bool true' \
        -c 'Add CFBundleURLTypes array' \
        -c 'Add CFBundleURLTypes:0 dict' \
        -c "Add CFBundleURLTypes:0:CFBundleURLName string $bundle_id" \
        -c 'Add CFBundleURLTypes:0:CFBundleTypeRole string Viewer' \
        -c 'Add CFBundleURLTypes:0:CFBundleURLSchemes array' \
        -c "Add CFBundleURLTypes:0:CFBundleURLSchemes:0 string $scheme" \
        "$plist"
    /usr/bin/codesign --force --sign - "$bundle"
    mkdir -p "$HOME/Applications"
    mv -n "$bundle" "$application"
fi

"$registrar" -f "$application"
printf '%s\n' 'AutoVPN links can now open AmneziaVPN on this Mac.'
