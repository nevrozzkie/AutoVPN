"""Pinned VPN release assets stored privately on the AutoVPN controller."""

from __future__ import annotations

import hashlib
import io
import os
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path
from urllib.request import Request, urlopen


XRAY_VERSION = "26.7.28"
HYSTERIA_VERSION = "2.14.0"

SSH_ARCHIVE_INSTALL = """set -eu
umask 077
workspace=$(mktemp -d)
trap 'rm -rf -- "$workspace"' EXIT
tar --no-same-owner --no-same-permissions -xzf - -C "$workspace"
AUTOVPN_ARTIFACT_STAGING="$workspace" bash "$workspace/install.sh"
"""


@dataclass(frozen=True)
class ReleaseAsset:
    url: str
    sha256: str
    size: int


def _xray(filename: str, digest: str, size: int) -> ReleaseAsset:
    return ReleaseAsset(f"https://github.com/XTLS/Xray-core/releases/download/v{XRAY_VERSION}/{filename}", digest, size)


def _hysteria(architecture: str, digest: str, size: int) -> ReleaseAsset:
    return ReleaseAsset(
        f"https://github.com/HyNetworks/hysteria/releases/download/app/v{HYSTERIA_VERSION}/hysteria-linux-{architecture}",
        digest, size,
    )


ASSETS = {
    "x86_64": {
        "xray": _xray("Xray-linux-64.zip", "8195d909f1109b8f3d99eefe401a3c451d7bf4af71f24d3815420f77e5dd2a40", 21164807),
        "hysteria": _hysteria("amd64", "fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2", 25149602),
    },
    "aarch64": {
        "xray": _xray("Xray-linux-arm64-v8a.zip", "f5698bb218ada3b4022db26fafc39601c5f53b46b19eb76c9616325985807501", 19699639),
        "hysteria": _hysteria("arm64", "e7c52241299fe85aba11e9d36e85d8d88ddbb5799ac0e33d272219d20e313bab", 23265442),
    },
}


def _matches(asset: ReleaseAsset, content: bytes) -> bool:
    return len(content) == asset.size and hashlib.sha256(content).hexdigest() == asset.sha256


def private_cache_dir(cache_dir: Path) -> Path:
    cache_dir = cache_dir.resolve()
    checkout_dir = Path(__file__).resolve().parent.parent
    if cache_dir.is_relative_to(checkout_dir):
        raise ValueError("VPN artifact cache must be outside the AutoVPN checkout")
    cache_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    if cache_dir.stat().st_mode & 0o077:
        raise ValueError("VPN artifact cache must be accessible only to the panel service account")
    return cache_dir


def read_asset(cache_dir: Path, asset: ReleaseAsset) -> bytes:
    cache_dir = private_cache_dir(cache_dir)
    cached = cache_dir / asset.sha256
    if cached.is_file() and not cached.is_symlink() and cached.stat().st_size == asset.size:
        content = cached.read_bytes()
        if _matches(asset, content):
            return content
    request = Request(asset.url, headers={"User-Agent": "AutoVPN-bootstrap"})
    with urlopen(request, timeout=30) as response:
        content = response.read(asset.size + 1)
    if not _matches(asset, content):
        raise RuntimeError("VPN release artifact did not match the pinned SHA-256")
    with tempfile.NamedTemporaryFile(dir=cache_dir, delete=False) as handle:
        temporary = Path(handle.name)
        try:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
            temporary.replace(cached)
        finally:
            temporary.unlink(missing_ok=True)
    return content


def bundle_install_script(script: str, artifacts: dict[str, bytes]) -> bytes:
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz", compresslevel=3) as archive:
        for name, data in {"install.sh": script.encode("utf-8"), **artifacts}.items():
            member = tarfile.TarInfo(name)
            member.mode = 0o600
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    return output.getvalue()


def render_cached_install(component: str, asset: ReleaseAsset) -> str:
    payload = f"""release="${{AUTOVPN_ARTIFACT_STAGING:?}}/{component}"
printf '%s  %s\n' '{asset.sha256}' "$release" | sha256sum --check --status
"""
    if component == "xray":
        name, user, command = "xray", "xray", "xray run -config /usr/local/etc/xray/config.json"
        environment = "Environment=XRAY_LOCATION_ASSET=/usr/local/share/xray\n"
        unpack = """unzip -p "$release" xray >"$workspace/xray"
install -d -m 0755 /usr/local/etc/xray /usr/local/share/xray
for asset_name in geoip.dat geosite.dat; do
  unzip -p "$release" "$asset_name" >"$workspace/$asset_name"
  install -m 0644 "$workspace/$asset_name" "/usr/local/share/xray/$asset_name"
done
install -m 0755 "$workspace/xray" /usr/local/bin/xray
"""
    elif component == "hysteria":
        name, user, command = "hysteria-server", "hysteria", "hysteria server --config /etc/hysteria/config.yaml"
        environment = ""
        unpack = """install -d -m 0755 /etc/hysteria
if [ ! -d /etc/autovpn ]; then install -d -m 0755 /etc/autovpn; fi
install -m 0755 "$release" /usr/local/bin/hysteria
"""
    else:
        raise ValueError("Unknown VPN artifact component")
    return f"""(
umask 077
workspace=$(mktemp -d)
trap 'rm -rf -- "$workspace"' EXIT
{payload}{unpack}
getent passwd {user} >/dev/null || useradd --system --no-create-home --user-group --shell /usr/sbin/nologin {user}
cat >"$workspace/service" <<'AUTOVPN_SERVICE'
[Unit]
Description=AutoVPN {name}
After=network-online.target
Wants=network-online.target

[Service]
User={user}
Group={user}
ExecStart=/usr/local/bin/{command}
{environment}AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN CAP_NET_RAW
NoNewPrivileges=true
Restart=on-failure

[Install]
WantedBy=multi-user.target
AUTOVPN_SERVICE
install -m 0644 "$workspace/service" /etc/systemd/system/{name}.service
systemctl daemon-reload
)
"""
