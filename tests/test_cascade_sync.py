import asyncio
from dataclasses import dataclass
from types import SimpleNamespace
from unittest.mock import AsyncMock

from app import cascade_sync
from app.cascade import CascadeSettings


def test_sync_applies_ru_revision_and_restores_existing_publication(tmp_path, monkeypatch):
    node = CascadeSettings(True, "192.0.2.10")
    @dataclass
    class Config:
        current_ip: str = "203.0.113.10"
        revision: int = 12

    config = Config()
    monkeypatch.setattr(cascade_sync, "active_slot", lambda: 0)
    monkeypatch.setattr(cascade_sync, "capture_vpn_config", lambda: config)
    monkeypatch.setattr(cascade_sync.cascade, "get_cascade_settings", lambda: node)
    monkeypatch.setattr(cascade_sync.cascade, "cascade_ssh_target", lambda: (node, ""))
    monkeypatch.setattr(cascade_sync.cascade, "cascade_ssh_credentials", AsyncMock())
    check = AsyncMock(return_value={"eu": "ok", "detail": ""})
    monkeypatch.setattr(cascade_sync.cascade, "diagnose", check)
    monkeypatch.setattr(cascade_sync, "settings", SimpleNamespace(database_path=str(tmp_path / "panel.db")))
    (tmp_path / "cascade").mkdir()
    (tmp_path / "cascade" / "link-keys.json").write_text("[]")
    monkeypatch.setattr(cascade_sync, "CascadeLink", lambda *args, **kwargs: SimpleNamespace(ru_address="10.204.42.1"))
    monkeypatch.setattr(cascade_sync, "render_cascade_node_install", lambda *args, **kwargs: "EU installer")
    monkeypatch.setattr(cascade_sync, "render_transactional_install_script", lambda config, **kw: str(config.revision))
    remote = AsyncMock(side_effect=[(0, ""), (0, ""), (0, ""), (1, "")])
    monkeypatch.setattr(cascade_sync, "run_remote_command", remote)

    assert asyncio.run(cascade_sync.sync_after_eu_change({"config": node, "publishing": True}, 12)) == ""
    check.assert_awaited_once_with(config, publish=True)
    assert [call.args[0] for call in remote.await_args_list] == [config.current_ip, node.address]
    assert remote.await_args.kwargs["stdin_data"] == "12"

    warning = asyncio.run(cascade_sync.sync_after_eu_change({"config": node, "publishing": True}, 12))
    assert "российском VPS" in warning
    assert check.await_count == 1
