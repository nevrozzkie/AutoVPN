import asyncio

from fastapi.testclient import TestClient

from app import cascade, main
from app.db import create_client, get_db, init_db, set_setting
from app.security import hash_password
from app.vpn_config import capture_vpn_config


def test_cascade_ui_publishes_existing_links_and_respects_user_override(monkeypatch):
    init_db()
    set_setting("config.admin_password", hash_password("test-password"))
    set_setting("current_ip", "203.0.113.1")
    client = create_client("Игорь")
    revision = capture_vpn_config().revision
    with get_db() as db:
        db.execute("UPDATE vpn_state SET applied_revision=desired_revision WHERE singleton=1")

    async def probe(host, command, **kwargs):
        assert host == "203.0.113.2"
        assert "autovpn-cascade-routing" in kwargs["stdin_data"]
        return 0, f"CASCADE_SSH=ok\nREVISION={revision}\nEGRESS=203.0.113.1\n"

    monkeypatch.setattr(cascade, "run_remote_command", probe)
    auth = ("admin", "test-password")
    token = client["token"]
    with TestClient(main.app, base_url="http://panel.local") as http:
        result = http.post("/admin/setup/cascade", auth=auth, follow_redirects=False, data={
            "enabled": "true", "address": "203.0.113.2", "vps_id": "42", "token": "private-token",
            "ssh_key": "/tmp/test-key",
        })
        assert result.status_code == 303
        setup = http.get("/admin/setup", auth=auth)
        assert setup.status_code == 200 and "OneDash" in setup.text
        assert "private-token" not in setup.text
        dashboard = http.get("/admin", auth=auth)
        assert dashboard.status_code == 200
        assert "Сменить IP каскада" in dashboard.text and "Сменить IP европейского VPS" in dashboard.text
        assert http.get(f"/ip/{token}").text.strip() == "203.0.113.1"
        assert http.post("/admin/cascade/check", auth=auth, data={"publish": "true"}, follow_redirects=False).status_code == 303
        assert http.get(f"/ip/{token}").text.strip() == "203.0.113.2"
        assert "203.0.113.2" in http.get(f"/sub/{token}").text

        assert http.post(f"/admin/clients/{client['id']}/cascade", auth=auth, data={"route": "eu"}, follow_redirects=False).status_code == 303
        assert http.get(f"/ip/{token}").text.strip() == "203.0.113.1"
        assert http.post(f"/admin/clients/{client['id']}/cascade", auth=auth, data={"route": "default"}, follow_redirects=False).status_code == 303
        set_setting("current_ip", "203.0.113.3")
        assert http.get(f"/ip/{token}").text.strip() == "203.0.113.3"
        assert cascade.get_status()["status"]["eu"] == "unknown"



def test_diagnostics_leave_europe_unknown_when_ru_protocol_failed(monkeypatch):
    init_db()
    set_setting("current_ip", "203.0.113.1")
    cascade.save_settings(cascade.CascadeSettings(True, "203.0.113.2", ssh_key="/tmp/test-key"), "")
    config = capture_vpn_config()

    async def probe(*args, **kwargs):
        return 0, "CASCADE_SSH=ok\nFAILED=hysteria-server\nEGRESS=203.0.113.1\n"

    monkeypatch.setattr(cascade, "run_remote_command", probe)
    status = asyncio.run(cascade.diagnose(config, publish=True))
    assert status["ru"] == "error"
    assert status["eu"] == "unknown"
    assert "hysteria-server" in status["detail"]
    assert not cascade.get_status()["publishing"]
