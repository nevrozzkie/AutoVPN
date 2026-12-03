#!/bin/sh
set -eu

amnezia=${1:-}
if [ -z "$amnezia" ]; then
    amnezia="$(command -v AmneziaVPN || command -v amneziavpn || true)"
fi
if [ -z "$amnezia" ]; then
    amnezia=/opt/AmneziaVPN/client/bin/AmneziaVPN
fi
case "$amnezia" in
    /*) ;;
    *) printf '%s\n' 'Specify the absolute path to AmneziaVPN.' >&2; exit 1 ;;
esac
if [ ! -f "$amnezia" ] || [ ! -x "$amnezia" ]; then
    printf '%s\n' 'AmneziaVPN was not found. Run again with the path to its executable.' >&2
    exit 1
fi

# Desktop Exec quoting has two layers of backslash escaping. Do not pass the URL.
if printf '%s' "$amnezia" | LC_ALL=C grep -q '[[:cntrl:]]'; then
    printf '%s\n' 'The application path contains control characters.' >&2
    exit 1
fi
escaped="$(printf '%s' "$amnezia" | sed 's/\\/\\\\\\\\/g; s/["`$]/\\\\&/g; s/%/%%/g')"
directory="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
desktop=org.autovpn.AmneziaOpen.desktop
mkdir -p "$directory"
file="$(mktemp "$directory/.autovpn-amnezia.XXXXXX")"
trap 'rm -f -- "$file"' EXIT
cat > "$file" <<EOF
[Desktop Entry]
Type=Application
Name=AutoVPN Amnezia Launcher
Exec="$escaped"
NoDisplay=true
Terminal=false
MimeType=x-scheme-handler/autovpn-amnezia;
EOF
mv -f -- "$file" "$directory/$desktop"
xdg-mime default "$desktop" x-scheme-handler/autovpn-amnezia
printf '%s\n' 'AutoVPN links can now open AmneziaVPN for this Linux user.'
