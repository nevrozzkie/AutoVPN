from __future__ import annotations

import os
from dataclasses import dataclass


def _get_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or raw == "":
        return default
    return int(raw)


def _get_csv(name: str, default: str) -> list[str]:
    raw = os.getenv(name, default)
    return [item.strip() for item in raw.split(",") if item.strip()]


def _get_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    database_path: str = os.getenv("DATABASE_PATH", "./data/autovpn.sqlite3")
    vpn_artifact_cache_dir: str = os.getenv("VPN_ARTIFACT_CACHE_DIR", "").strip()
    vpn_apt_relay_enabled: bool = _get_bool("VPN_APT_RELAY_ENABLED", False)

    admin_username: str = os.getenv("ADMIN_USERNAME", "admin")
    admin_password: str = os.getenv("ADMIN_PASSWORD", "")

    aeza_api_base: str = os.getenv("AEZA_API_BASE", "https://my.aeza.net")
    vps_provider: str = os.getenv("VPS_PROVIDER", "aeza")
    sprintbox_login: str = os.getenv("SPRINTBOX_LOGIN", "")
    sprintbox_key: str = os.getenv("SPRINTBOX_KEY", "")
    sprintbox_box_name: str = os.getenv("SPRINTBOX_BOX_NAME", "")
    sprintbox_service: str = os.getenv("SPRINTBOX_SERVICE", "")
    sprintbox_distributive: str = os.getenv("SPRINTBOX_DISTRIBUTIVE", "")
    sprintbox_ssh_key_path: str = os.getenv("SPRINTBOX_SSH_KEY_PATH", "")
    aeza_token: str = os.getenv("AEZA_TOKEN", "")
    aeza_service_id: str = os.getenv("AEZA_SERVICE_ID", "")
    aeza_ipv4_payment_method: str = os.getenv("AEZA_IPV4_PAYMENT_METHOD", "balance")
    aeza_ipv4_domain: str = os.getenv("AEZA_IPV4_DOMAIN", "")
    aeza_ipv4_after_purchase_delay_seconds: int = _get_int(
        "AEZA_IPV4_AFTER_PURCHASE_DELAY_SECONDS",
        120,
    )

    eu_ssh_host: str = os.getenv("EU_SSH_HOST", "")
    eu_ssh_user: str = os.getenv("EU_SSH_USER", "root")
    eu_ssh_port: int = _get_int("EU_SSH_PORT", 22)
    eu_ssh_key_path: str = os.getenv("EU_SSH_KEY_PATH", "")
    eu_ssh_password: str = os.getenv("EU_SSH_PASSWORD", "")
    ssh_connect_timeout_seconds: int = _get_int("SSH_CONNECT_TIMEOUT_SECONDS", 15)
    server_status_timeout_seconds: int = _get_int("SERVER_STATUS_TIMEOUT_SECONDS", 15)
    server_reboot_timeout_seconds: int = _get_int("SERVER_REBOOT_TIMEOUT_SECONDS", 300)
    server_poll_interval_seconds: int = _get_int("SERVER_POLL_INTERVAL_SECONDS", 5)
    server_ssh_probe_timeout_seconds: int = _get_int(
        "SERVER_SSH_PROBE_TIMEOUT_SECONDS", 5
    )
    server_command_timeout_seconds: int = _get_int("SERVER_COMMAND_TIMEOUT_SECONDS", 30)
    vpn_deploy_timeout_seconds: int = _get_int("VPN_DEPLOY_TIMEOUT_SECONDS", 1800)
    vpn_lease_heartbeat_seconds: int = _get_int(
        "VPN_LEASE_HEARTBEAT_SECONDS", 30
    )
    enable_transactional_vpn_apply: bool = _get_bool(
        "ENABLE_TRANSACTIONAL_VPN_APPLY", True
    )
    enable_safe_aeza_ip_rotation: bool = _get_bool(
        "ENABLE_SAFE_AEZA_IP_ROTATION", True
    )
    enable_router_api: bool = _get_bool("ENABLE_ROUTER_API", True)

    vless_port: int = _get_int("VLESS_PORT", 443)
    vless_reality_target: str = os.getenv("VLESS_REALITY_TARGET", "ok.ru:443")
    vless_reality_server_names: list[str] = None  # type: ignore[assignment]
    vless_reality_server_name: str = os.getenv("VLESS_REALITY_SERVER_NAME", "ok.ru")
    vless_reality_fingerprint: str = os.getenv("VLESS_REALITY_FINGERPRINT", "firefox")
    vless_reality_spider_x: str = os.getenv("VLESS_REALITY_SPIDER_X", "/")
    hysteria_port: int = _get_int("HYSTERIA_PORT", 8443)
    amnezia_port: int = _get_int("AMNEZIA_PORT", 51820)
    amnezia_network_prefix: str = os.getenv("AMNEZIA_NETWORK_PREFIX", "10.66.66")
    amnezia_dns: str = os.getenv("AMNEZIA_DNS", "1.1.1.1, 8.8.8.8")
    ssh_port: int = _get_int("SSH_PORT", 22)

    ip_appear_timeout_seconds: int = _get_int("IP_APPEAR_TIMEOUT_SECONDS", 300)
    ip_appear_interval_seconds: int = _get_int("IP_APPEAR_INTERVAL_SECONDS", 5)
    reboot_wait_seconds: int = _get_int("REBOOT_WAIT_SECONDS", 30)
    healthcheck_timeout_seconds: int = _get_int("HEALTHCHECK_TIMEOUT_SECONDS", 300)
    healthcheck_interval_seconds: int = _get_int("HEALTHCHECK_INTERVAL_SECONDS", 10)

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "vless_reality_server_names",
            _get_csv("VLESS_REALITY_SERVER_NAMES", "ok.ru,www.ok.ru"),
        )


settings = Settings()
