"""Reconcile the Russian cascade with a newly published European endpoint."""

from dataclasses import replace
from ipaddress import IPv4Address, IPv4Network
import json
from pathlib import Path

from app import cascade
from app.cascade_install import render_cascade_node_install
from app.cascade_link import CascadeLink
from app.config import settings
from app.eu_install import run_remote_command
from app.remote_apply import render_transactional_install_script
from app.ssh_credentials import use_ssh_credentials
from app.vpn_config import capture_vpn_config


def load_link(eu_address: str, ru_address: str) -> CascadeLink:
    key_file = Path(settings.database_path).parent / "cascade" / "link-keys.json"
    return CascadeLink(
        IPv4Network("10.204.42.0/30"), IPv4Address(eu_address), 51891,
        *json.loads(key_file.read_text()), ru_endpoint=IPv4Address(ru_address), ru_listen_port=51890,
    )


async def sync_after_eu_change(previous: dict, revision: int) -> str:
    """Keep a successful EU rotation usable even if cascade recovery fails."""
    node = previous["config"]
    if not node.enabled:
        return ""

    step = "чтение ключей WireGuard"
    try:
        config = capture_vpn_config()
        if config.revision != revision or cascade.get_cascade_settings() != node:
            raise ValueError("VPN or cascade settings changed")

        link = load_link(config.current_ip, node.address)

        step = "настройка туннеля на европейском VPS"
        code, _ = await run_remote_command(
            config.current_ip, "bash -s", stdin_data=render_cascade_node_install(link), timeout=230,
        )
        if code:
            raise RuntimeError("EU tunnel installation failed")

        step = "применение VPN-конфигурации на российском VPS"
        target, password = cascade.cascade_ssh_target()
        if target != node or capture_vpn_config().revision != revision:
            raise ValueError("VPN or cascade settings changed")
        credentials = await cascade.cascade_ssh_credentials(node, password)
        script = render_transactional_install_script(
            replace(config, current_ip=node.address), cascade_source=link.ru_address,
        )
        with use_ssh_credentials(credentials):
            code, _ = await run_remote_command(node.address, "bash -s", stdin_data=script, timeout=330)
        if code:
            raise RuntimeError("RU configuration apply failed")

        step = "проверка выхода через новый европейский VPS"
        result = await cascade.diagnose(config, publish=previous["publishing"])
        if result["eu"] != "ok" or result["detail"]:
            return "Каскад: " + (result["detail"] or "выход через новый EU VPS не подтверждён")
        return ""
    except Exception:
        return f"Каскад: не удалось завершить этап «{step}»"
