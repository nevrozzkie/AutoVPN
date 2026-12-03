import asyncio
from ipaddress import IPv4Address, IPv4Network
from unittest.mock import AsyncMock

import pytest

from app import cascade, cascade_replacement as replacement
from app.cascade_sync import load_link
from app.db import create_client, get_db, init_db, set_setting
from app.deep_protocol_checks import DeepCheckResult
from app.vpn_config import capture_vpn_config


def test_replacement_retains_old_ingress_until_the_candidate_passes(monkeypatch, tmp_path):
    init_db()
    set_setting("current_ip", "203.0.113.1")
    create_client("Test")
    cascade.save_settings(cascade.CascadeSettings(True, "203.0.113.2", 7, "/tmp/test-key"), "")
    with get_db() as db:
        db.execute("UPDATE vpn_state SET applied_revision=desired_revision WHERE singleton=1")
    config = capture_vpn_config()
    base = IPv4Network("192.0.2.0/24")
    monkeypatch.setattr("app.cascade_sync.link_key_file", lambda slot: tmp_path / str(slot))
    monkeypatch.setattr(replacement, "link_key_file", lambda slot: tmp_path / str(slot))
    replacement._prepare_keys(0)
    provider = AsyncMock()
    provider.moscow_tariffs.return_value = [{"id": 5, "name": "Test", "prices": [{"period": 7, "price": 49}]}]
    provider.create_moscow_vps.return_value = 31
    provider.servers.return_value = [{"id": 8, "order_id": 31, "credentials_ready": True}]
    provider.delete_info.return_value = {"vps_id": 7}

    async def credentials(identifier):
        return {"protocol": "ssh", "connection": {"host": f"203.0.113.{2 if identifier == 7 else 3}", "port": 22},
                "login": "root", "password": "test"}

    provider.credentials.side_effect = credentials
    monkeypatch.setattr(cascade, "_onedash", lambda _: provider)
    monkeypatch.setattr(replacement, "fetch_ripe_feed", AsyncMock(return_value=b"feed"))
    monkeypatch.setattr(replacement, "parse_ripe_feed", lambda _: (base,))
    monkeypatch.setattr(replacement, "prepare_eu_deploy_script", AsyncMock(return_value="apply"))
    commands = AsyncMock(return_value=(0, ""))
    monkeypatch.setattr(replacement, "run_remote_command", commands)
    deep = AsyncMock(return_value={})
    monkeypatch.setattr(replacement, "run_deep_protocol_checks", deep)
    monkeypatch.setattr(cascade, "run_remote_command", AsyncMock(return_value=(
        0, f"CASCADE_SSH=ok\nREVISION={config.revision}\nEGRESS=203.0.113.1\n",
    )))

    async def scenario():
        await cascade.diagnose(config, publish=True)
        await replacement.start_replacement(5, 7)
        assert "проверка протоколов" in await replacement.reconcile_replacement()
        assert cascade.use_client_endpoint(config, 1).current_ip == "203.0.113.2"
        provider.delete.assert_not_awaited()

        deep.return_value = {key: DeepCheckResult(True) for key in ("vless", "hysteria_salamander")}
        assert "Новый каскад готов" in await replacement.reconcile_replacement()
        assert cascade.use_client_endpoint(config, 1).current_ip == "203.0.113.3"
        assert cascade.get_cascade_settings().vps_id == 8
        assert load_link(config.current_ip, "203.0.113.3").ru_address == IPv4Address("10.204.42.5")
        assert any("autovpn-eu-b" in call.kwargs["stdin_data"] for call in commands.await_args_list)

        with pytest.raises(ValueError, match="Подтвердите"):
            await replacement.cleanup_retired(7, confirm=False)
        await replacement.cleanup_retired(7, confirm=True)
        await replacement.cleanup_retired(7, confirm=True)
        provider.delete.assert_awaited_once_with(7)

    asyncio.run(scenario())
