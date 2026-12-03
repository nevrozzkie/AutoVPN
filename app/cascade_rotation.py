"""Finish an in-place OneDash address change after the provider assigns it."""

import asyncio
import json
from pathlib import Path

import paramiko

from app import cascade
from app.cascade_install import render_cascade_node_install
from app.cascade_sync import active_slot, load_link
from app.db import get_db
from app.eu_install import _known_hosts_path, resolve_eu_host, run_remote_command
from app.ssh_credentials import SshCredentials, use_ssh_credentials
from app.vpn_config import capture_vpn_config

_lock = asyncio.Lock()


def pin_existing_host(old: str, new: str, port: int) -> None:
    if port != 22:
        old, new = f"[{old}]:{port}", f"[{new}]:{port}"
    path = Path(_known_hosts_path())
    hosts = paramiko.HostKeys(str(path))
    old_keys = hosts.lookup(old)
    new_keys = hosts.lookup(new)
    if not old_keys or (new_keys and any(old_keys.get(name) != key for name, key in new_keys.items())):
        raise ValueError("Не удалось подтвердить SSH-ключ прежнего российского VPS")
    entries = [
        f"{new} {name} {key.get_base64()}\n"
        for name, key in old_keys.items() if not new_keys or name not in new_keys
    ]
    if entries:
        with path.open("a") as stream:
            stream.write("\n" + "".join(entries))


async def reconcile() -> str:
    if _lock.locked():
        return "Панель уже проверяет новый адрес"
    async with _lock:
        previous = cascade.get_status()
        pending, node = previous["pending"], previous["config"]
        if not pending or not node.enabled or pending["vps_id"] != node.vps_id:
            return ""
        config = capture_vpn_config()
        step = "ожидание нового IP в OneDash"
        try:
            data = await cascade._onedash(node).credentials(node.vps_id)
            connection = data.get("connection", {})
            if connection.get("host") != pending["ip"]:
                return "OneDash ещё не назначил новый IP"
            if data.get("protocol") != "ssh":
                raise ValueError("Недоступны SSH-реквизиты")
            step = "проверка SSH-ключа на новом IP"
            _, password = cascade.cascade_ssh_target()
            port = int(connection["port"])
            credentials = (
                SshCredentials("root", port, node.ssh_key, password)
                if password or node.ssh_key else SshCredentials(str(data["login"]), port, "", str(data["password"]))
            )
            pin_existing_host(node.address, pending["ip"], port)
            with use_ssh_credentials(credentials):
                code, _ = await run_remote_command(pending["ip"], "true", timeout=12)
            if code:
                raise ValueError("SSH недоступен")
            if cascade.get_cascade_settings() != node or capture_vpn_config() != config:
                raise ValueError("Настройки изменились во время операции")

            step = "привязка WireGuard на европейском VPS"
            link = load_link(config.current_ip, pending["ip"])
            code, _ = await run_remote_command(
                resolve_eu_host(), "bash -s", stdin_data=render_cascade_node_install(link, eu_slot=active_slot()), timeout=55,
            )
            if code:
                raise RuntimeError("WireGuard не применился")
            step = "проверка цепочки через новый IP"
            result = await cascade.diagnose(
                config, publish=previous["publishing"], rotation=pending, rotation_credentials=credentials,
            )
            if result["eu"] == "ok" and not result["detail"]:
                return "Новый IP каскада проверен и сохранён"
            message = result["detail"]
        except Exception:
            message = f"Смена IP каскада: {step} не завершена. Панель повторит проверку."
        with get_db() as db:
            db.execute("BEGIN IMMEDIATE")
            if json.loads(cascade._read(db, "cascade.rotation", "{}")) == pending:
                cascade._write(db, "cascade.rotation", json.dumps({**pending, "detail": message}))
        return message
