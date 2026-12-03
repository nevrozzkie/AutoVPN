import subprocess
from ipaddress import IPv4Address, IPv4Network

import pytest
from fastapi.testclient import TestClient

from app import cascade, cascade_networks, main
from app.db import init_db, set_setting
from app.security import hash_password


def test_ripe_feed_summarizes_non_cidr_ranges_and_ignores_other_allocations(monkeypatch):
    monkeypatch.setattr(cascade_networks, "_MIN_RU_ALLOCATIONS", 1)
    sample = b"""ripencc|RU|ipv4|192.0.2.0|3|20251201|assigned
ripencc|RU|ipv4|198.51.100.0|256|20251201|available
ripencc|DE|ipv4|203.0.113.0|256|20251201|allocated
"""
    assert cascade_networks.parse_ripe_feed(sample) == (
        IPv4Network("192.0.2.0/31"), IPv4Network("192.0.2.2/32"),
    )
    with pytest.raises(ValueError, match="неполный"):
        cascade_networks.parse_ripe_feed(b"Bad response")


def test_eu_override_removes_addresses_and_precedes_manual_ru():
    base = (IPv4Network("192.0.2.0/24"),)
    direct = cascade_networks.parse_overrides("203.0.113.2\n192.0.2.140 # already in RIPE")
    excluded = cascade_networks.parse_overrides("192.0.2.128/25\n203.0.113.2")
    assert cascade_networks.merge_routes(base, direct, excluded) == (IPv4Network("192.0.2.0/25"),)
    for bad in ("yandex.ru", "::1", "0.0.0.0/0", "192.0.2.7/24"):
        with pytest.raises(ValueError):
            cascade_networks.parse_overrides(bad)


def test_update_replaces_only_cascade_routing_and_syntax_is_valid():
    script = cascade_networks.render_route_update(
        IPv4Address("10.204.42.1"), (IPv4Network("192.0.2.0/24"),),
    )
    subprocess.run(["bash", "-n"], input=script, text=True, check=True)
    assert 'nft --check --file "$stage/new.nft"' in script
    assert 'ip -4 route flush table 42042 type throw' in script
    assert "install_policy old" in script
    assert "wg syncconf" not in script and "systemctl restart" not in script


def test_cascade_routes_persists_overrides_only_after_ru_confirms_application(monkeypatch):
    init_db()
    set_setting("config.admin_password", hash_password("test-password"))
    cascade.save_settings(cascade.CascadeSettings(True, "203.0.113.10", ssh_key="/tmp/test-key"), "")
    monkeypatch.setattr(cascade_networks, "_MIN_RU_ALLOCATIONS", 1)
    result = "AUTOVPN_ROUTES_APPLIED"

    async def fetch():
        return b"ripencc|RU|ipv4|192.0.2.0|256|20251201|assigned\n"

    async def command(host, command, **kwargs):
        assert host == "203.0.113.10"
        if command == "bash -s":
            assert "192.0.2.0/25" in kwargs["stdin_data"]
            return (0 if result == "AUTOVPN_ROUTES_APPLIED" else 1), result
        return 0, "10.204.42.1\n"

    monkeypatch.setattr(cascade_networks, "fetch_ripe_feed", fetch)
    monkeypatch.setattr(cascade_networks, "run_remote_command", command)
    auth = ("admin", "test-password")
    with TestClient(main.app, base_url="http://panel.local") as client:
        page = "/admin/cascade/routes"
        assert client.get(page).status_code == 401
        assert client.get(page, auth=auth).status_code == 200
        form = {"ru": "203.0.113.20", "eu": "192.0.2.128/25"}
        first = client.post(page, data=form, auth=auth, follow_redirects=False)
        assert first.status_code == 303
        saved = cascade_networks.current_network_settings()
        assert saved["ru"] == "203.0.113.20/32"
        assert saved["count"] == 2
        result = "AUTOVPN_ROUTES_ROLLED_BACK"
        failure = client.post(page, data={**form, "ru": "203.0.113.21"}, auth=auth)
        assert failure.status_code == 400
        assert "203.0.113.21" in failure.text
        assert cascade_networks.current_network_settings() == saved
