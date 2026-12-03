import asyncio

from fastapi.testclient import TestClient

from app import cascade, main
from app.deep_protocol_checks import DeepCheckResult
from app.db import create_client, get_db, init_db, set_setting
from app.security import hash_password
from app.ssh_credentials import SshCredentials, current_ssh_credentials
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

        async def broken_tunnel(*args, **kwargs):
            return 0, f"CASCADE_SSH=ok\nREVISION={revision}\nTUNNEL=down\n"

        async def direct_probe(host, **kwargs):
            assert host == "203.0.113.1"
            return {"vless": DeepCheckResult(True)}

        monkeypatch.setattr(cascade, "run_remote_command", broken_tunnel)
        monkeypatch.setattr(cascade, "run_deep_protocol_checks", direct_probe)
        assert http.post("/admin/cascade/check", auth=auth, follow_redirects=False).status_code == 303
        assert http.post("/admin/cascade/check-eu", follow_redirects=False).status_code == 401
        assert http.post("/admin/cascade/check-eu", auth=auth, follow_redirects=False).status_code == 303
        dashboard = http.get("/admin", auth=auth)
        assert "Участок каскад → EU недоступен" in dashboard.text
        assert "Подключение работает" in dashboard.text
        assert http.get(f"/ip/{token}").text.strip() == "203.0.113.2"

        assert http.post(f"/admin/clients/{client['id']}/cascade", auth=auth, data={"route": "eu"}, follow_redirects=False).status_code == 303
        assert http.get(f"/ip/{token}").text.strip() == "203.0.113.1"
        assert http.post(f"/admin/clients/{client['id']}/cascade", auth=auth, data={"route": "default"}, follow_redirects=False).status_code == 303
        set_setting("current_ip", "203.0.113.3")
        assert http.get(f"/ip/{token}").text.strip() == "203.0.113.3"
        assert cascade.get_status()["status"]["eu"] == "unknown"
        assert cascade.get_status()["direct_eu"] == {}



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


def test_cascade_setup_accepts_root_password_without_exposing_it(monkeypatch):
    init_db()
    set_setting("config.admin_password", hash_password("test-password"))
    set_setting("current_ip", "203.0.113.1")
    auth = ("admin", "test-password")
    password = " sample-root-password "
    expected = SshCredentials("root", 22, "", password)
    observed = []

    async def probe(host, command, **kwargs):
        assert host == "203.0.113.2"
        observed.append(current_ssh_credentials())
        return 255, "root@203.0.113.2: Permission denied (publickey,password)."

    monkeypatch.setattr(cascade, "run_remote_command", probe)
    with TestClient(main.app, base_url="http://panel.local") as http:
        form = {"enabled": "true", "address": "203.0.113.2", "ssh_password": password}
        assert http.post("/admin/setup/cascade", data=form, auth=auth, follow_redirects=False).status_code == 303
        setup = http.get("/admin/setup", auth=auth).text
        assert password.strip() not in setup
        assert "Пароль сохранён" in setup

        assert http.post("/admin/cascade/check", auth=auth, follow_redirects=False).status_code == 303
        assert observed == [expected]
        assert "отклонил SSH-реквизиты" in cascade.get_status()["status"]["detail"]

        form.pop("ssh_password")
        http.post("/admin/setup/cascade", data=form, auth=auth, follow_redirects=False)
        assert cascade.get_status()["ssh_password_configured"]
        form["ssh_key"] = "/tmp/cascade-key"
        http.post("/admin/setup/cascade", data=form, auth=auth, follow_redirects=False)
        assert not cascade.get_status()["ssh_password_configured"]
        assert cascade.get_cascade_settings().ssh_key == "/tmp/cascade-key"


def test_rotation_keeps_old_ip_until_new_tunnel_passes(monkeypatch):
    from app import cascade_rotation

    init_db()
    set_setting("current_ip", "203.0.113.1")
    cascade.save_settings(cascade.CascadeSettings(True, "203.0.113.2", 42, "/tmp/test-key"), "")
    config = capture_vpn_config()
    with get_db() as db:
        db.execute("UPDATE vpn_state SET applied_revision=desired_revision WHERE singleton=1")
    provider_host = "203.0.113.2"
    healthy = True

    class Provider:
        async def replacement_ips(self, vps_id):
            return {"requires_recreate": False, "choices": [{"value": "203.0.113.3", "ip": "203.0.113.3"}]}

        async def credentials(self, vps_id):
            return {"protocol": "ssh", "connection": {"host": provider_host, "port": 22}}

        async def replace_dedicated_ip(self, vps_id, target, *, idempotency_key):
            assert idempotency_key
            return {"status": "accepted"}

    async def probe(host, command, **kwargs):
        if host == config.current_ip or command == "true":
            return 0, ""
        egress = "203.0.113.1" if healthy else ""
        return 0, f"CASCADE_SSH=ok\nREVISION={config.revision}\nEGRESS={egress}\n"

    monkeypatch.setattr(cascade, "_onedash", lambda _: Provider())
    monkeypatch.setattr(cascade, "run_remote_command", probe)
    monkeypatch.setattr(cascade_rotation, "run_remote_command", probe)
    monkeypatch.setattr(cascade_rotation, "pin_existing_host", lambda *args: None)
    monkeypatch.setattr(cascade_rotation, "load_link", lambda *args: None)
    monkeypatch.setattr("app.cascade_sync.load_link", lambda *args: None)
    monkeypatch.setattr(cascade_rotation, "render_cascade_node_install", lambda *args, **kwargs: "install")

    async def scenario():
        await cascade.diagnose(config, publish=True)
        assert await cascade.request_ip_change("203.0.113.3") == "accepted"
        assert "ещё не назначил" in await cascade_rotation.reconcile()

        nonlocal provider_host, healthy
        provider_host = "203.0.113.3"
        healthy = False
        assert await cascade_rotation.reconcile()
        assert cascade.use_client_endpoint(config, 1).current_ip == "203.0.113.2"
        healthy = True
        assert await cascade_rotation.reconcile() == "Новый IP каскада проверен и сохранён"
        assert not cascade.get_status()["pending"]
        assert cascade.use_client_endpoint(config, 1).current_ip == "203.0.113.3"

    asyncio.run(scenario())
