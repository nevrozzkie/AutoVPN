import asyncio
import hashlib
import io
from dataclasses import replace

import pytest

from app import eu_install, vpn_artifacts
from app.db import init_db
from app.vpn_config import capture_vpn_config


def test_cache_pins_digest_and_reuses_private_download(tmp_path, monkeypatch):
    data = b"pinned release"
    asset = vpn_artifacts.ReleaseAsset("https://example.test/release", hashlib.sha256(data).hexdigest(), len(data))
    cache = tmp_path / "cache"
    downloads = []

    def fetch(request, timeout):
        downloads.append(request.full_url)
        return io.BytesIO(data)

    monkeypatch.setattr(vpn_artifacts, "urlopen", fetch)
    assert vpn_artifacts.read_asset(cache, asset) == data
    assert vpn_artifacts.read_asset(cache, asset) == data
    assert downloads == [asset.url]
    saved = cache / asset.sha256
    assert cache.stat().st_mode & 0o777 == 0o700
    assert saved.stat().st_mode & 0o777 == 0o600

    saved.write_bytes(b"corrupted")
    monkeypatch.setattr(vpn_artifacts, "urlopen", lambda *args, **kwargs: io.BytesIO(b"wrong release"))
    with pytest.raises(RuntimeError, match="pinned SHA-256"):
        vpn_artifacts.read_asset(cache, asset)
    assert saved.read_bytes() == b"corrupted"
    assert list(cache.iterdir()) == [saved]


def test_private_deploy_inspects_ssh_and_never_uses_upstream_installers(tmp_path, monkeypatch):
    init_db()
    config = capture_vpn_config()
    monkeypatch.setattr(eu_install, "settings", replace(eu_install.settings, vpn_artifact_cache_dir=str(tmp_path)))

    async def inspect(host, command, **kwargs):
        assert host == "203.0.113.12"
        assert "uname -m" in command
        return 0, "arch=x86_64\r\nxray=installed\r\n"

    monkeypatch.setattr(eu_install, "run_remote_command", inspect)
    rendered = []

    def render(component, cache, asset):
        rendered.append((component, cache, asset))
        return "# private Hysteria asset"

    monkeypatch.setattr(vpn_artifacts, "render_cached_install", render)
    script = asyncio.run(eu_install.prepare_eu_deploy_script("203.0.113.12", config, transactional=True))
    assert rendered == [("hysteria", tmp_path, vpn_artifacts.ASSETS["x86_64"]["hysteria"])]
    assert "private Hysteria asset" in script
    assert "github.com" not in script
    assert "get.hy2.sh" not in script


def test_private_install_script_verifies_digest_without_fetching_on_vps(tmp_path, monkeypatch):
    asset = vpn_artifacts.ASSETS["x86_64"]["xray"]
    monkeypatch.setattr(vpn_artifacts, "read_asset", lambda cache, pin: b"mock VPN binary")
    script = vpn_artifacts.render_cached_install("xray", tmp_path, asset)
    assert asset.sha256 in script
    assert "sha256sum --check --status" in script
    assert "curl" not in script
    assert "User=xray" in script
