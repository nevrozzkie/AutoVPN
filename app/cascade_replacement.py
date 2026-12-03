"""Provision a new RU ingress while the currently published ingress stays live."""

import asyncio
import json
import os
import tempfile
from base64 import b64encode
from dataclasses import replace
from ipaddress import IPv4Address
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from app import cascade
from app.cascade_install import render_cascade_node_install
from app.cascade_networks import current_network_settings, fetch_ripe_feed, merge_routes, parse_overrides, parse_ripe_feed
from app.cascade_sync import active_slot, link_key_file, load_link
from app.db import get_db
from app.deep_protocol_checks import run_deep_protocol_checks
from app.eu_install import prepare_eu_deploy_script, resolve_eu_host, run_remote_command, ssh_deployment_command
from app.onedash import OneDashRequestError
from app.ssh_credentials import SshCredentials, use_ssh_credentials
from app.vpn_config import capture_vpn_config

_lock = asyncio.Lock()


def _write_pending(db, pending: dict) -> None:
    cascade._write(db, "cascade.rotation", json.dumps(pending))


def _update_pending(old: dict, new: dict) -> None:
    with get_db() as db:
        db.execute("BEGIN IMMEDIATE")
        if json.loads(cascade._read(db, "cascade.rotation", "{}")) != old:
            raise ValueError("Операция замены каскада изменилась")
        _write_pending(db, new)


async def replacement_form() -> list[dict]:
    node = cascade.get_cascade_settings()
    client = cascade._onedash(node)
    return [
        {"id": item["id"], "name": item["name"], "period": offer["period"], "price": offer["price"]}
        for item in await client.moscow_tariffs("intel")
        for offer in item.get("prices", [])
        if type(item.get("id")) is int and isinstance(item.get("name"), str)
        and type(offer.get("period")) is int and "price" in offer
    ]


async def start_replacement(tariff: int, period: int) -> None:
    previous = cascade.get_status()
    node = previous["config"]
    config = capture_vpn_config()
    if not node.enabled or not config.current_ip:
        raise ValueError("Настройте каскад и европейский VPS")
    if previous["pending"] or previous["retired"]:
        raise ValueError("Сначала завершите предыдущую замену")
    if not config.enabled_clients:
        raise ValueError("Для проверки нового VPS нужен активный клиент VPN")
    if not any(row["id"] == tariff and row["period"] == period for row in await replacement_form()):
        raise ValueError("OneDash больше не предлагает этот тариф")
    client = cascade._onedash(node)
    old = await client.credentials(node.vps_id)
    if old.get("connection", {}).get("host") != node.address:
        raise ValueError("Адрес старого VPS отличается от настроек каскада")
    slot = 1 - active_slot()
    load_link(config.current_ip, node.address)  # Verify the active slot before ordering.
    pending = {"kind": "replacement", "key": uuid4().hex, "vps_id": node.vps_id,
               "old_ip": node.address, "slot": slot, "status": "ordering"}
    with get_db() as db:
        db.execute("BEGIN IMMEDIATE")
        revision = db.execute("SELECT desired_revision,applied_revision FROM vpn_state WHERE singleton=1").fetchone()
        if (cascade._settings(db) != node or cascade._read(db, "current_ip") != config.current_ip
                or json.loads(cascade._read(db, "cascade.rotation", "{}"))
                or json.loads(cascade._read(db, "cascade.retired", "{}"))
                or not revision or any(revision[key] != config.revision for key in ("desired_revision", "applied_revision"))):
            raise ValueError("Настройки изменились или конфигурация VPN ещё не применена")
        _write_pending(db, pending)
    try:
        order_id = await client.create_moscow_vps(tariff, period, "intel")
    except OneDashRequestError as exc:
        if exc.http_status in {400, 401, 403, 404, 422}:
            _update_pending(pending, {})
        raise
    _update_pending(pending, {**pending, "order_id": order_id, "status": "waiting"})


def _prepare_keys(slot: int) -> None:
    path = link_key_file(slot)
    if path.exists():
        return
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    keys = []
    for _ in range(2):
        private = X25519PrivateKey.generate()
        keys.extend(b64encode(value).decode() for value in (private.private_bytes_raw(), private.public_key().public_bytes_raw()))
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as stream:
        temp = stream.name
        json.dump(keys, stream)
    try:
        os.link(temp, path)
    except FileExistsError:
        pass
    finally:
        os.unlink(temp)


async def reconcile_replacement() -> str:
    if _lock.locked():
        return "Панель уже готовит новый VPS"
    async with _lock:
        previous = cascade.get_status()
        pending, node = previous["pending"], previous["config"]
        if pending.get("kind") != "replacement":
            return ""
        if not pending.get("order_id"):
            return "Проверьте заказ в OneDash. Автоматический повтор покупки отключён."
        step = "ожидание VPS OneDash"
        try:
            client = cascade._onedash(node)
            rows = [
                row for row in await client.servers()
                if row.get("order_id") == pending["order_id"] and row.get("credentials_ready") is True
            ]
            if len(rows) != 1:
                return "OneDash ещё готовит новый VPS"
            server_id = rows[0]["id"]
            data = await client.credentials(server_id)
            address = str(IPv4Address(data["connection"]["host"]))
            config = capture_vpn_config()
            if server_id == node.vps_id or address in {node.address, config.current_ip} or data.get("protocol") != "ssh":
                raise ValueError("OneDash вернул неверную цель")
            if pending.get("new_vps_id", server_id) != server_id or pending.get("ip", address) != address:
                raise ValueError("Реквизиты нового VPS изменились")
            if node.address != pending["old_ip"] or node.vps_id != pending["vps_id"] or pending["slot"] == active_slot():
                raise ValueError("Прежний каскад изменился")
            prepared = {**pending, "new_vps_id": server_id, "ip": address, "status": "installing"}
            if prepared != pending:
                _update_pending(pending, prepared)
                pending = prepared
            credentials = SshCredentials(str(data["login"]), int(data["connection"]["port"]), "", str(data["password"]))

            step = "подготовка маршрутов и WireGuard"
            slot = pending["slot"]
            _prepare_keys(slot)
            link = load_link(config.current_ip, address, slot=slot)
            overrides = current_network_settings()
            base = await asyncio.to_thread(parse_ripe_feed, await fetch_ripe_feed())
            networks = await asyncio.to_thread(
                merge_routes, base, parse_overrides(overrides.get("ru", "")), parse_overrides(overrides.get("eu", "")),
            )
            eu_host = resolve_eu_host()
            await _run(eu_host, render_cascade_node_install(link, eu_slot=slot), timeout=230)

            step = "установка VPN на новом VPS"
            candidate = replace(config, current_ip=address)
            with use_ssh_credentials(credentials):
                await _run(address, render_cascade_node_install(link, russian_networks=networks), timeout=230)
                payload = await prepare_eu_deploy_script(address, candidate, transactional=True, cascade_source=link.ru_address)
                await _run(address, payload, timeout=900)

            step = "проверка протоколов нового VPS"
            checks = await run_deep_protocol_checks(address, config=candidate, target_host=eu_host)
            for key, protocol in (("vless", config.vless.protocol), ("hysteria_salamander", config.hysteria.protocol)):
                if protocol.enabled and (key not in checks or not checks[key].verified):
                    raise RuntimeError("VPN probe failed")
            step = "проверка цепочки и переключение каскада"
            result = await cascade.diagnose(
                config, publish=previous["publishing"], rotation=pending, rotation_credentials=credentials,
            )
            if result["eu"] == "ok" and not result["detail"]:
                return "Новый каскад готов. Старый VPS можно удалить после проверки."
        except Exception:
            pass
        message = f"Замена каскада: этап «{step}» не завершён"
        _update_pending(pending, {**pending, "detail": message})
        return message


async def _run(host: str, payload: str | bytes, *, timeout: float) -> None:
    status, _ = await run_remote_command(host, ssh_deployment_command(payload), stdin_data=payload, timeout=timeout)
    if status:
        raise RuntimeError("VPS configuration failed")


async def cleanup_info() -> dict:
    status = cascade.get_status()
    retired = status["retired"]
    if not retired:
        return {}
    client = cascade._onedash(status["config"])
    return await client.delete_info(retired["id"])


async def cleanup_retired(old_id: int, *, confirm: bool) -> str:
    async with _lock:
        status = cascade.get_status()
        node, retired = status["config"], status["retired"]
        if (not retired or retired["id"] != old_id or old_id == node.vps_id
                or node.vps_id != retired["replacement_id"] or node.address != retired["replacement_ip"]):
            raise ValueError("Старый VPS не совпадает с завершённой заменой")
        client = cascade._onedash(node)
        try:
            refund = await client.delete_info(old_id)
        except OneDashRequestError as exc:
            if exc.http_status != 404 or not retired.get("delete_sent"):
                raise
            refund = None
        if refund is not None:
            if retired.get("delete_sent"):
                return "OneDash ещё удаляет старый VPS. Повторный запрос не отправлен."
            if not confirm:
                raise ValueError("Подтвердите удаление старого VPS")
            old = await client.credentials(old_id)
            if old.get("connection", {}).get("host") != retired["ip"]:
                raise ValueError("IP старого VPS не совпадает с операцией")
            result = await cascade.diagnose(capture_vpn_config())
            if result["eu"] != "ok":
                raise ValueError("Текущий каскад не прошёл проверку")
            if refund.get("vps_id") != old_id:
                raise ValueError("OneDash не подтвердил данные удаления")
            with get_db() as db:
                db.execute("BEGIN IMMEDIATE")
                if cascade._settings(db) != node or json.loads(cascade._read(db, "cascade.retired", "{}")) != retired:
                    raise ValueError("Настройки изменились")
                cascade._write(db, "cascade.retired", json.dumps({**retired, "delete_sent": True}))
            await client.delete(old_id)
            return "OneDash принял удаление старого VPS"
        with get_db() as db:
            db.execute("BEGIN IMMEDIATE")
            if json.loads(cascade._read(db, "cascade.retired", "{}")) == retired:
                cascade._write(db, "cascade.retired", "{}")
        return "Старый VPS отсутствует в OneDash"
