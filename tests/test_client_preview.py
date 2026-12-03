import json
from unittest.mock import AsyncMock

from fastapi.testclient import TestClient

from app import cascade, main
from app.db import create_client, init_db, set_setting
from app.vpn_config import capture_vpn_config


def test_preview_is_separate_and_keeps_settings_out_of_guides(monkeypatch):
    init_db()
    client = create_client("Кабинет")
    set_setting("current_ip", "203.0.113.1")
    for protocol in ("vless", "hysteria", "amnezia"):
        set_setting(f"config.{protocol}_enabled", "1")
    cascade.save_settings(cascade.CascadeSettings(True, "203.0.113.2", ssh_key="/tmp/test-key"), "")
    binding = {"ru": "203.0.113.2", "eu": "203.0.113.1", "revision": capture_vpn_config().revision}
    set_setting("cascade.published", json.dumps(binding))
    set_setting("cascade.status", json.dumps({
        "ru": "ok", "eu": "error", "ru_ip": binding["ru"], "eu_ip": binding["eu"],
        "at": "2026-01-02T03:04:05+00:00", "detail": "admin-only diagnostics",
    }))

    base = f"/client/{client['token']}"
    classic = TestClient(main.app).get(base)
    assert 'class="client-preview"' not in classic.text
    assert f'href="{base}/preview" target="_blank"' in classic.text
    assert 'id="guide-pwa"' in classic.text.split("data-client-guides", 1)[1]

    with TestClient(main.app) as http:
        page = http.get(base + "/preview")
        assert page.status_code == 200 and page.headers["cache-control"] == "private, no-store"
        assert 'id="guide-pwa"' in page.text.split('id="client-preview-settings"', 1)[1].split("</dialog>", 1)[0]
        assert 'id="guide-notifications"' not in page.text.split("data-client-guides", 1)[1]
        headers = {"Accept": "application/json", "X-AutoVPN-View": "preview"}
        state = http.get(base + "/preview", headers=headers)
        assert state.json()["chain"] == {
            "cascade_ip": binding["ru"], "eu_ip": binding["eu"], "ru": "ok", "eu": "error",
            "checked_at_label": "02.01.2026 06:04:05 МСК",
        }
        assert "admin-only diagnostics" not in state.text
        assert "chain" not in http.get(base, headers={"Accept": "application/json"}).json()

        refresh = AsyncMock()
        chain = AsyncMock()
        monkeypatch.setattr(main, "refresh_transport_protocol_statuses", refresh)
        monkeypatch.setattr(cascade, "refresh_user_chain", chain)
        refreshed = http.post(base + "/protocols/refresh", headers=headers)
        assert refreshed.json()["preview"] is True
        assert refreshed.json()["chain"]["cascade_ip"] == binding["ru"]
        refresh.assert_awaited_once_with(binding["eu"])
        assert chain.await_args.args[1] == client["id"]

        cascade.save_client_route(client["id"], "eu")
        assert http.get(base + "/preview", headers=headers).json()["chain"] == {
            "eu_ip": binding["eu"], "cascade_ip": "",
        }

        assert http.get("/client/unknown/preview").status_code == 404
        for icon in ("clash", "nekobox", "v2rayng", "amnezia"):
            assert http.get(f"/static/client-icons/{icon}.png").content.startswith(b"\x89PNG")
