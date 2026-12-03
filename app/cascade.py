"""Configuration and publication of an existing Russian cascade ingress."""

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass, replace
from ipaddress import IPv4Address
from time import monotonic
from uuid import uuid4

from app.cascade_link import INTERFACE
from app.db import _bump_public_vpn_version, get_db, get_setting, now_iso, set_setting
from app.deep_protocol_checks import run_deep_protocol_checks
from app.eu_install import SshAuthenticationError, SshHostKeyMismatch, run_remote_command
from app.onedash import OneDashClient, OneDashRequestError
from app.ssh_credentials import SshCredentials, use_ssh_credentials
from app.vpn_config import CapturedVpnConfig, capture_vpn_config


_PREFIX = "cascade."
_logger = logging.getLogger(__name__)
_direct_check = asyncio.Lock()


@dataclass(frozen=True)
class CascadeSettings:
    enabled: bool = False
    address: str = ""
    vps_id: int = 0
    ssh_key: str = ""


def _read(db, key, default=""):
    row = db.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return row["value"] if row else default


def _write(db, key, value):
    db.execute(
        "INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, value),
    )


def _settings(db) -> CascadeSettings:
    return CascadeSettings(
        _read(db, _PREFIX + "enabled") == "1",
        _read(db, _PREFIX + "address"),
        int(_read(db, _PREFIX + "vps_id") or 0),
        _read(db, _PREFIX + "ssh_key"),
    )


def get_cascade_settings() -> CascadeSettings:
    with get_db() as db:
        return _settings(db)


def get_status() -> dict:
    with get_db() as db:
        config = _settings(db)
        status = json.loads(_read(db, _PREFIX + "status", "{}"))
        current = _read(db, "current_ip")
        revision = db.execute("SELECT desired_revision FROM vpn_state WHERE singleton=1").fetchone()
        if status and status.get("ru_ip") != config.address:
            status = {}
        elif status and status.get("eu_ip") != current:
            status = {**status, "eu": "unknown", "detail": "Европейский IP изменился. Проверьте привязку туннеля."}
        direct = json.loads(_read(db, _PREFIX + "direct_eu", "{}"))
        if direct.get("host") != current or not revision or direct.get("revision") != revision["desired_revision"]:
            direct = {}
        retired = json.loads(_read(db, _PREFIX + "retired", "{}"))
        published = json.loads(_read(db, _PREFIX + "published", "{}"))
        return {
            "config": config,
            "status": status,
            "direct_eu": direct,
            "publishing": bool(revision and _matches(published, config, current, revision["desired_revision"])),
            "api_configured": bool(_read(db, _PREFIX + "token")),
            "ssh_password_configured": bool(_read(db, _PREFIX + "ssh_password")),
            "retired": retired,
            "pending": json.loads(_read(db, _PREFIX + "rotation", "{}")),
        }


def save_settings(
    config: CascadeSettings, token: str, *, ssh_password: str = "", clear_password: bool = False,
) -> None:
    if config.address:
        IPv4Address(config.address)
    if config.enabled and not config.address:
        raise ValueError("Укажите IPv4 российского узла")
    if config.vps_id < 0:
        raise ValueError("Неверный ID VPS OneDash")
    if ssh_password and clear_password:
        raise ValueError("Введите новый SSH-пароль или выберите очистку сохранённого пароля")
    if any(len(value) > 1024 or any(ord(char) < 32 for char in value)
           for value in (token, config.ssh_key, ssh_password)):
        raise ValueError("Некорректные реквизиты каскада")
    if ssh_password:
        config = replace(config, ssh_key="")
    with get_db() as db:
        db.execute("BEGIN IMMEDIATE")
        if config.address and config.address == _read(db, "current_ip"):
            raise ValueError("Российский и европейский узлы должны иметь разные IP")
        existing = _settings(db)
        if ssh_password:
            _write(db, _PREFIX + "ssh_password", ssh_password)
        elif clear_password or config.ssh_key or config.address != existing.address:
            _write(db, _PREFIX + "ssh_password", "")
        if config != existing:
            for name in ("address", "vps_id", "ssh_key"):
                _write(db, _PREFIX + name, str(getattr(config, name)))
            _write(db, _PREFIX + "enabled", "1" if config.enabled else "0")
            for name in ("status", "published"):
                _write(db, _PREFIX + name, "{}")
            if config.address != existing.address or config.vps_id != existing.vps_id:
                _write(db, _PREFIX + "rotation", "{}")
            _bump_public_vpn_version(db, now_iso())
        if token:
            _write(db, _PREFIX + "token", token)


def _matches(binding: dict, config: CascadeSettings, eu_ip: str, revision: int) -> bool:
    return bool(config.enabled and config.address and binding == {
        "ru": config.address, "eu": eu_ip, "revision": revision,
    })


def use_client_endpoint(config: CapturedVpnConfig, client_id: int) -> CapturedVpnConfig:
    """Keep the original profile types and only select their published host."""
    with get_db() as db:
        cascade = _settings(db)
        if not cascade.enabled or _read(db, f"cascade.client.{client_id}") == "eu":
            return config
        binding = json.loads(_read(db, _PREFIX + "published", "{}"))
        if _matches(binding, cascade, config.current_ip, config.revision):
            return replace(config, current_ip=cascade.address)
    return config


def client_route(client_id: int) -> str:
    return get_setting(f"cascade.client.{client_id}", "default")


def save_client_route(client_id: int, route: str) -> None:
    if route not in {"default", "eu"}:
        raise ValueError("Неизвестный маршрут пользователя")
    with get_db() as db:
        db.execute("BEGIN IMMEDIATE")
        if not db.execute("SELECT 1 FROM clients WHERE id=? AND deleted_at IS NULL", (client_id,)).fetchone():
            raise LookupError("Пользователь не найден")
        key = f"cascade.client.{client_id}"
        if _read(db, key, "default") != route:
            _write(db, key, route)
            _bump_public_vpn_version(db, now_iso())


def _onedash(config: CascadeSettings) -> OneDashClient:
    token = get_setting(_PREFIX + "token", "")
    if not config.vps_id or not token:
        raise ValueError("Укажите API-ключ и ID VPS OneDash в Setup")
    return OneDashClient(token, timeout=12)


async def cascade_ssh_credentials(cascade: CascadeSettings, password: str) -> SshCredentials:
    if password:
        return SshCredentials("root", 22, "", password)
    if cascade.ssh_key:
        return SshCredentials("root", 22, cascade.ssh_key)
    data = await _onedash(cascade).credentials(cascade.vps_id)
    connection = data.get("connection", {})
    if connection.get("host") != cascade.address or data.get("protocol") != "ssh":
        raise ValueError("SSH-адрес OneDash отличается от адреса каскада в Setup")
    return SshCredentials(str(data["login"]), int(connection["port"]), "", str(data["password"]))


def cascade_ssh_target() -> tuple[CascadeSettings, str]:
    with get_db() as db:
        db.execute("BEGIN")
        return _settings(db), _read(db, _PREFIX + "ssh_password")


async def diagnose(
    config: CapturedVpnConfig, *, publish: bool = False, rotation: dict | None = None,
    rotation_credentials: SshCredentials | None = None,
) -> dict:
    original, ssh_password = cascade_ssh_target()
    cascade = replace(original, address=rotation["ip"]) if rotation else original
    if not cascade.enabled or not cascade.address or not config.current_ip:
        raise ValueError("Настройте российский и европейский узлы")
    result = {
        "ru": "error", "eu": "unknown", "detail": "", "at": now_iso(),
        "ru_ip": cascade.address, "eu_ip": config.current_ip,
    }
    try:
        credentials = rotation_credentials or await cascade_ssh_credentials(cascade, ssh_password)
    except Exception:
        result.update(detail="Нет подтверждённых SSH-реквизитов российского узла")
    else:
        services = [
            service for service, protocol in (
                ("xray", config.vless.protocol), ("hysteria-server", config.hysteria.protocol),
                ("awg-quick@awg0", config.amnezia.protocol),
            ) if protocol.enabled
        ]
        if not services:
            raise ValueError("Включите хотя бы один VPN-протокол")
        script = rf"""printf 'CASCADE_SSH=ok\n'
for service in {' '.join(services)}; do
    systemctl is-active --quiet "$service" || printf 'FAILED=%s\n' "$service"
done
if ! systemctl is-active --quiet wg-quick@{INTERFACE} || ! systemctl is-active --quiet autovpn-cascade-routing; then
    printf 'TUNNEL=down\n'
fi
applied=$(find /var/lib/autovpn/config-backups -maxdepth 2 -name APPLIED -printf '%T@ %p\n' 2>/dev/null | sort -nr | head -n 1 | cut -d ' ' -f 2-)
if [ -n "$applied" ]; then
    sed -n 's/^revision=/REVISION=/p' "$(dirname "$applied")/manifest.ready"
fi
address=$(ip -4 -o addr show dev {INTERFACE} | awk 'NR==1{{sub(/\/.*/, "", $4); print $4}}')
if [ -n "$address" ]; then
    exit_address=$(curl -4fsS --noproxy '*' --max-time 7 --interface "$address" https://api.ipify.org 2>/dev/null) || exit_address=
    printf 'EGRESS=%s\n' "$exit_address"
fi
"""
        try:
            with use_ssh_credentials(credentials):
                code, output = await run_remote_command(cascade.address, "bash -s", stdin_data=script, timeout=14)
            lines = output.splitlines()
            if "CASCADE_SSH=ok" not in lines:
                if code and "Permission denied" in output:
                    result.update(detail="Российский VPS отклонил SSH-реквизиты")
                elif code and (
                    "Host key verification failed" in output
                    or "REMOTE HOST IDENTIFICATION HAS CHANGED" in output
                ):
                    result.update(detail="SSH-ключ российского VPS отличается от сохранённого")
                else:
                    result.update(detail="Российский VPS не вернул результат проверки")
            else:
                failed = [name for name in services if f"FAILED={name}" in lines]
                if failed:
                    result.update(detail="На российском VPS не работают: " + ", ".join(failed))
                elif f"REVISION={config.revision}" not in lines:
                    result.update(detail="На российском VPS не применена текущая версия VPN-конфигурации")
                elif "TUNNEL=down" in lines:
                    result.update(ru="ok", eu="error", detail="На российском узле не запущен туннель WireGuard или его маршрутизация")
                else:
                    ok = f"EGRESS={config.current_ip}" in lines
                    result.update(ru="ok", eu="ok" if ok else "error",
                                  detail="" if ok else "Трафик с российского узла не выходит через текущий EU IP")
        except SshHostKeyMismatch:
            result.update(detail="SSH-ключ российского VPS отличается от сохранённого")
        except SshAuthenticationError:
            result.update(detail="Российский VPS отклонил SSH-реквизиты")
        except Exception:
            result.update(detail="Не удалось подключиться по SSH к российскому VPS")
    with get_db() as db:
        db.execute("BEGIN IMMEDIATE")
        if _settings(db) != original or _read(db, "current_ip") != config.current_ip:
            raise ValueError("Настройки изменились во время проверки")
        if rotation:
            if json.loads(_read(db, _PREFIX + "rotation", "{}")) != rotation:
                raise ValueError("Операция смены IP изменилась во время проверки")
            if result["eu"] != "ok":
                return result
            revision = db.execute("SELECT desired_revision,applied_revision FROM vpn_state WHERE singleton=1").fetchone()
            if not revision or any(revision[key] != config.revision for key in ("desired_revision", "applied_revision")):
                raise ValueError("Сначала примените текущую VPN-конфигурацию")
            if "new_vps_id" in rotation:
                _write(db, _PREFIX + "retired", json.dumps({
                    "id": original.vps_id, "ip": original.address, "replacement_id": rotation["new_vps_id"],
                    "replacement_ip": cascade.address,
                }))
                _write(db, _PREFIX + "vps_id", str(rotation["new_vps_id"]))
                _write(db, _PREFIX + "eu_slot", str(rotation["slot"]))
                _write(db, _PREFIX + "ssh_key", "")
                _write(db, _PREFIX + "ssh_password", "")
            _write(db, _PREFIX + "address", cascade.address)
            _write(db, _PREFIX + "rotation", "{}")
            _write(db, _PREFIX + "published", "{}")
            old_routes = json.loads(_read(db, _PREFIX + "networks", "{}"))
            if old_routes.get("host") == original.address:
                _write(db, _PREFIX + "networks", json.dumps({**old_routes, "host": cascade.address}))
        _write(db, _PREFIX + "status", json.dumps(result, ensure_ascii=False))
        if publish and result["eu"] == "ok":
            revision = db.execute("SELECT desired_revision,applied_revision FROM vpn_state WHERE singleton=1").fetchone()
            if not revision or revision["desired_revision"] != config.revision or revision["applied_revision"] != config.revision:
                return {**result, "detail": "Сначала примените текущую VPN-конфигурацию"}
            binding = {"ru": cascade.address, "eu": config.current_ip, "revision": config.revision}
            if json.loads(_read(db, _PREFIX + "published", "{}")) != binding:
                _write(db, _PREFIX + "published", json.dumps(binding))
                _bump_public_vpn_version(db, now_iso())
    return result


async def replacement_choices() -> dict:
    cascade = get_cascade_settings()
    if not cascade.enabled:
        raise ValueError("Включите каскад в Setup")
    try:
        return await _onedash(cascade).replacement_ips(cascade.vps_id)
    except OneDashRequestError as exc:
        if exc.http_status == 404:
            raise ValueError(f"OneDash не нашёл VPS {cascade.vps_id}. Проверьте ID и аккаунт API-ключа в Setup.") from None
        raise


async def request_ip_change(address: str) -> str:
    target = IPv4Address(address)
    cascade = get_cascade_settings()
    if str(target) == cascade.address:
        raise ValueError("Этот IP уже установлен на российском VPS")
    choices = await replacement_choices()
    addresses = choices.get("choices")
    if choices.get("requires_recreate") is not False or not isinstance(addresses, list) or not any(
        isinstance(item, dict) and item.get("value") == item.get("ip") == str(target) for item in addresses
    ):
        raise ValueError("Эта замена IP недоступна без пересоздания VPS")
    client = _onedash(cascade)
    from app.cascade_sync import load_link
    from app.cascade_rotation import pin_existing_host

    config = capture_vpn_config()
    try:
        load_link(config.current_ip, str(target))
    except (OSError, ValueError, TypeError):
        raise ValueError("На панели отсутствуют действующие ключи WireGuard каскада") from None
    data = await client.credentials(cascade.vps_id)
    connection = data.get("connection", {})
    if connection.get("host") != cascade.address or data.get("protocol") != "ssh":
        raise ValueError("SSH-адрес VPS OneDash отличается от адреса каскада в Setup")
    try:
        pin_existing_host(cascade.address, str(target), int(connection["port"]))
    except (OSError, ValueError):
        raise ValueError("Сначала выполните «Проверить цепочку», чтобы подтвердить SSH-ключ российского VPS") from None
    with get_db() as db:
        db.execute("BEGIN IMMEDIATE")
        if _settings(db) != cascade or json.loads(_read(db, _PREFIX + "rotation", "{}")):
            raise ValueError("Настройки изменились или предыдущая смена IP ещё не проверена")
        revision = db.execute("SELECT desired_revision,applied_revision FROM vpn_state WHERE singleton=1").fetchone()
        if (_read(db, "current_ip") != config.current_ip or not revision
                or any(revision[key] != config.revision for key in ("desired_revision", "applied_revision"))):
            raise ValueError("Сначала примените текущую VPN-конфигурацию")
        key = uuid4().hex
        pending = {"ip": str(target), "vps_id": cascade.vps_id, "status": "sending", "key": key}
        _write(db, _PREFIX + "rotation", json.dumps(pending))
    try:
        operation = await client.replace_dedicated_ip(cascade.vps_id, target, idempotency_key=key)
    except OneDashRequestError as exc:
        if exc.http_status in {400, 401, 403, 404, 422}:
            with get_db() as db:
                db.execute("BEGIN IMMEDIATE")
                current = json.loads(_read(db, _PREFIX + "rotation", "{}"))
                if current.get("key") == key:
                    _write(db, _PREFIX + "rotation", "{}")
        raise
    state = operation["status"]
    pending["status"] = state
    with get_db() as db:
        db.execute("BEGIN IMMEDIATE")
        current = json.loads(_read(db, _PREFIX + "rotation", "{}"))
        if current.get("key") == key:
            _write(db, _PREFIX + "rotation", json.dumps(pending))
    return state


async def diagnose_direct_eu(config: CapturedVpnConfig) -> None:
    if not config.current_ip:
        raise ValueError("Настройте европейский VPS")
    if _direct_check.locked():
        raise ValueError("Прямая проверка EU уже выполняется")
    async with _direct_check:
        checks = await run_deep_protocol_checks(
            config.current_ip, config=config, command_timeout=40,
        )
        protocols = {}
        for label, key, enabled in (
            ("VLESS", "vless", config.vless.protocol.enabled),
            ("Hysteria", "hysteria_salamander", config.hysteria.protocol.enabled),
            ("AmneziaWG", "amnezia", config.amnezia.protocol.enabled),
        ):
            if enabled:
                result = checks.get(key)
                protocols[label] = ("ok" if result.verified else "error") if result else "unknown"
        with get_db() as db:
            db.execute("BEGIN IMMEDIATE")
            revision = db.execute("SELECT desired_revision FROM vpn_state WHERE singleton=1").fetchone()
            if _read(db, "current_ip") != config.current_ip or not revision or revision["desired_revision"] != config.revision:
                raise ValueError("Европейский VPS или конфигурация изменились во время проверки")
            _write(db, _PREFIX + "direct_eu", json.dumps({
                "host": config.current_ip, "revision": config.revision,
                "at": now_iso(), "protocols": protocols,
            }))


_user_probe_lock = asyncio.Lock()
_last_user_probe: float | None = None


async def refresh_user_chain(config: CapturedVpnConfig, client_id: int) -> None:
    """Refresh shared chain health without publishing or queuing parallel SSH probes."""
    global _last_user_probe
    if use_client_endpoint(config, client_id).current_ip == config.current_ip:
        return
    if _user_probe_lock.locked():
        return
    async with _user_probe_lock:
        if _last_user_probe is not None and monotonic() - _last_user_probe < 30:
            return
        _last_user_probe = monotonic()
        try:
            await diagnose(config)
        except ValueError:
            # Settings may change while a rotation finishes. The next view uses the new binding.
            return


async def monitor_cascade() -> None:
    while True:
        await asyncio.sleep(120)
        try:
            status = get_status()
            if status["pending"]:
                if status["pending"].get("kind") == "replacement":
                    from app.cascade_replacement import reconcile_replacement
                    await reconcile_replacement()
                else:
                    from app.cascade_rotation import reconcile
                    await reconcile()
            elif status["config"].enabled:
                config = capture_vpn_config()
                if config.current_ip:
                    await diagnose(config)
        except ValueError:
            continue
        except Exception:
            _logger.exception("Cascade monitoring failed")
