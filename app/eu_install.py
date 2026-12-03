from __future__ import annotations

import asyncio
from ipaddress import IPv4Address
import errno
import json
import os
import re
import shlex
import socket
import subprocess
import tempfile
import time
from collections.abc import Awaitable, Callable
from contextlib import nullcontext
from pathlib import Path
from typing import Any

from app.amnezia import render_amnezia_server_config
from app.config import settings
from app.hysteria_auth import render_hysteria_server_auth
from app.db import (
    get_setting,
    heartbeat_install_operation,
    update_install_operation,
)
from app.runtime_config import (
    eu_ssh_host,
    eu_ssh_key_path,
    eu_ssh_password,
    eu_ssh_port,
    eu_ssh_user,
    ssh_connect_timeout_seconds,
    server_command_timeout_seconds,
    transactional_vpn_apply_enabled,
    vpn_deploy_timeout_seconds,
    vpn_lease_heartbeat_seconds,
)
from app.protocol_status import refresh_protocol_statuses
from app.remote_apply import (
    render_config_apply_script,
    render_transactional_install_script,
)
from app.secret_sanitization import sanitize_error
from app.vpn_config import CapturedVpnConfig, capture_vpn_config
from app.vpn_state import (
    complete_install_operation,
    fail_install_operation,
    load_install_snapshot,
    mark_install_operation_ambiguous,
)


class EuInstallError(RuntimeError):
    pass


class SshConnectError(EuInstallError):
    """Connection failed before any remote command was submitted."""
    def __init__(self, host: str, port: int, message: str):
        super().__init__(message)
        self.host = host
        self.port = port


class SshHostKeyMismatch(SshConnectError):
    pass


class SshAuthenticationError(SshConnectError):
    pass


class EuInstallStateUncertainError(EuInstallError):
    pass


def resolve_eu_host() -> str:
    return eu_ssh_host() or get_setting("current_ip")


def _safe_label(value: str) -> str:
    label = re.sub(r"[^A-Za-z0-9_.-]+", "-", value.strip())
    return label.strip("-") or "client"


def xray_client_email(client: dict[str, Any]) -> str:
    return f"{_safe_label(client['name'])}-{client['id']}"


def build_eu_install_script(config: CapturedVpnConfig | None = None) -> str:
    config = config or capture_vpn_config()
    clients = [client.as_dict() for client in config.enabled_clients]
    current_vless_port = config.vless.protocol.port if config.vless.protocol.enabled else None
    current_hysteria_port = (
        config.hysteria.protocol.port if config.hysteria.protocol.enabled else None
    )
    current_amnezia_port = (
        config.amnezia.protocol.port if config.amnezia.protocol.enabled else None
    )
    amnezia_config = ""
    if current_amnezia_port is not None:
        amnezia_config = render_amnezia_server_config(config)
    xray_clients = [
        {
            "id": client["vless_uuid"],
            "email": xray_client_email(client),
            "flow": "xtls-rprx-vision",
        }
        for client in clients
    ]
    hysteria_obfs_password = config.hysteria.obfs_password

    xray_config = {
        "log": {"loglevel": "warning"},
        "api": {
            "tag": "api",
            "services": ["StatsService"],
        },
        "stats": {},
        "policy": {
            "levels": {
                "0": {
                    "statsUserUplink": True,
                    "statsUserDownlink": True,
                }
            },
            "system": {
                "statsInboundUplink": True,
                "statsInboundDownlink": True,
                "statsOutboundUplink": True,
                "statsOutboundDownlink": True,
            },
        },
        "inbounds": [
            {
                "tag": "api",
                "listen": "127.0.0.1",
                "port": 10085,
                "protocol": "dokodemo-door",
                "settings": {"address": "127.0.0.1"},
            }
        ],
        "outbounds": [
            {"protocol": "freedom", "tag": "direct"},
            {"protocol": "blackhole", "tag": "blocked"},
        ],
        "routing": {
            "rules": [
                {
                    "type": "field",
                    "inboundTag": ["api"],
                    "outboundTag": "api",
                }
            ]
        },
    }
    if current_vless_port is not None:
        xray_config["inbounds"].append(
            {
                "tag": "vless-in",
                "listen": "0.0.0.0",
                "port": current_vless_port,
                "protocol": "vless",
                "settings": {
                    "clients": xray_clients,
                    "decryption": "none",
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {
                        "show": False,
                        "target": config.vless.target,
                        "serverNames": list(config.vless.server_names),
                        "minClientVer": "1.0.0",
                        "privateKey": config.vless.private_key,
                        "shortIds": [config.vless.short_id],
                    },
                },
                "sniffing": {
                    "enabled": True,
                    "destOverride": ["http", "tls", "quic"],
                },
            }
        )
        vless_firewall_script = f"""
if command -v ufw >/dev/null 2>&1; then
  ufw allow {current_vless_port}/tcp || true
fi
if command -v iptables >/dev/null 2>&1; then
  iptables -C INPUT -p tcp --dport {current_vless_port} -j ACCEPT 2>/dev/null || iptables -I INPUT -p tcp --dport {current_vless_port} -j ACCEPT || true
fi
if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd --permanent --add-port={current_vless_port}/tcp || true
  firewall-cmd --reload || true
fi
if command -v nft >/dev/null 2>&1; then
  nft list ruleset | grep -q "tcp dport {current_vless_port} accept" || nft add rule inet filter input tcp dport {current_vless_port} accept || true
fi
"""
    else:
        vless_firewall_script = ""
    if current_hysteria_port is not None:
        hysteria_config_script = f"""
HYSTERIA_SNI={shlex.quote(config.vless.server_name)}
if [ ! -f /etc/autovpn/hysteria.key ] || [ ! -f /etc/autovpn/hysteria.crt ] || ! openssl x509 -in /etc/autovpn/hysteria.crt -noout -subject | grep -Eq "CN ?= ?${{HYSTERIA_SNI}}"; then
  rm -f /etc/autovpn/hysteria.key /etc/autovpn/hysteria.crt
  openssl req -x509 -newkey rsa:2048 -nodes \\
    -keyout /etc/autovpn/hysteria.key \\
    -out /etc/autovpn/hysteria.crt \\
    -days 3650 \\
    -subj "/CN=${{HYSTERIA_SNI}}"
fi
chmod 644 /etc/autovpn/hysteria.crt
if id hysteria >/dev/null 2>&1; then
  chown root:hysteria /etc/autovpn/hysteria.key /etc/autovpn/hysteria.crt
  chmod 640 /etc/autovpn/hysteria.key
else
  chmod 644 /etc/autovpn/hysteria.key
fi

cat >/etc/hysteria/config.yaml <<'YAML'
listen: :{current_hysteria_port}

tls:
  cert: /etc/autovpn/hysteria.crt
  key: /etc/autovpn/hysteria.key

{render_hysteria_server_auth(config)}

obfs:
  type: salamander
  salamander:
    password: {json.dumps(hysteria_obfs_password)}

masquerade:
  type: proxy
  proxy:
    url: https://example.com/
    rewriteHost: true
YAML
"""
        hysteria_firewall_script = f"""
if command -v ufw >/dev/null 2>&1; then
  ufw allow {current_hysteria_port}/udp || true
fi
if command -v iptables >/dev/null 2>&1; then
  iptables -C INPUT -p udp --dport {current_hysteria_port} -j ACCEPT 2>/dev/null || iptables -I INPUT -p udp --dport {current_hysteria_port} -j ACCEPT || true
fi
if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd --permanent --add-port={current_hysteria_port}/udp || true
  firewall-cmd --reload || true
fi
if command -v nft >/dev/null 2>&1; then
  nft list ruleset | grep -q "udp dport {current_hysteria_port} accept" || nft add rule inet filter input udp dport {current_hysteria_port} accept || true
fi
"""
        hysteria_service_script = """
systemctl enable hysteria-server
systemctl restart hysteria-server
"""
        hysteria_check_script = """
systemctl is-active --quiet hysteria-server
"""
        hysteria_status_script = """
systemctl --no-pager --full status hysteria-server || true
"""
    else:
        hysteria_config_script = """
rm -f /etc/hysteria/config.yaml
systemctl disable --now hysteria-server >/dev/null 2>&1 || true
"""
        hysteria_firewall_script = ""
        hysteria_service_script = ""
        hysteria_check_script = ""
        hysteria_status_script = ""

    if current_amnezia_port is not None:
        amnezia_config_script = f"""
cat >/etc/amnezia/amneziawg/awg0.conf <<'AWG'
{amnezia_config}
AWG
chmod 600 /etc/amnezia/amneziawg/awg0.conf
"""
        amnezia_service_script = """
if command -v awg-quick >/dev/null 2>&1; then
  systemctl enable awg-quick@awg0
  systemctl restart awg-quick@awg0
else
  echo "[autovpn] WARNING: awg-quick is unavailable; AmneziaWG service was not started."
fi
"""
        amnezia_check_script = """
if command -v awg-quick >/dev/null 2>&1; then
  systemctl is-active --quiet awg-quick@awg0
fi
"""
        amnezia_status_script = """
if command -v awg-quick >/dev/null 2>&1; then
  systemctl --no-pager --full status awg-quick@awg0 || true
fi
"""
    else:
        amnezia_config_script = """
rm -f /etc/amnezia/amneziawg/awg0.conf
systemctl disable --now awg-quick@awg0 >/dev/null 2>&1 || true
"""
        amnezia_service_script = ""
        amnezia_check_script = ""
        amnezia_status_script = ""

    return f"""#!/usr/bin/env bash
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive

remove_amnezia_apt_sources() {{
  find /etc/apt/sources.list.d -maxdepth 1 -type f \\( -iname '*amnezia*' -o -iname '*ppa_amnezia_ppa*' \\) -delete 2>/dev/null || true
}}

install_amneziawg_best_effort() {{
  AMNEZIAWG_INSTALLED=0
  remove_amnezia_apt_sources
  if apt-get update && apt-cache show amneziawg >/dev/null 2>&1; then
    if apt-get install -y amneziawg; then
      AMNEZIAWG_INSTALLED=1
      return 0
    fi
  fi

  local codename=""
  if [ -r /etc/os-release ]; then
    codename="$(. /etc/os-release && printf "%s" "${{UBUNTU_CODENAME:-${{VERSION_CODENAME:-}}}}")"
  fi

  case "$codename" in
    focal|jammy|noble)
      add-apt-repository -y ppa:amnezia/ppa || true
      if apt-get update && apt-cache show amneziawg >/dev/null 2>&1; then
        if apt-get install -y amneziawg; then
          AMNEZIAWG_INSTALLED=1
          return 0
        fi
      fi
      ;;
    *)
      echo "[autovpn] WARNING: AmneziaWG PPA is not enabled for Ubuntu codename '$codename'. Skipping AmneziaWG install."
      ;;
  esac

  remove_amnezia_apt_sources
  apt-get update || true
  echo "[autovpn] WARNING: AmneziaWG was not installed. VLESS and Hysteria will still be configured."
  return 0
}}

echo "[autovpn] installing base packages"
remove_amnezia_apt_sources
apt-get update
apt-get install -y ca-certificates curl gnupg iptables openssl software-properties-common unzip

echo "[autovpn] installing xray"
bash -c "$(curl -fsSL https://github.com/XTLS/Xray-install/raw/main/install-release.sh)" -- install

echo "[autovpn] installing hysteria2"
bash -c "$(curl -fsSL https://get.hy2.sh/)"

echo "[autovpn] installing amneziawg"
install_amneziawg_best_effort

echo "[autovpn] writing configs"
install -d -m 0755 /etc/autovpn /usr/local/etc/xray /etc/hysteria /etc/amnezia/amneziawg

cat >/usr/local/etc/xray/config.json <<'JSON'
{json.dumps(xray_config, indent=2, ensure_ascii=False)}
JSON

{hysteria_config_script}
{amnezia_config_script}

echo "[autovpn] opening firewall ports"
{vless_firewall_script}
{hysteria_firewall_script}

echo "[autovpn] enabling services"
systemctl enable xray
systemctl restart xray
{hysteria_service_script}
{amnezia_service_script}
sleep 1

echo "[autovpn] checking services"
systemctl is-active --quiet xray
{hysteria_check_script}
{amnezia_check_script}

echo "[autovpn] status"
systemctl --no-pager --full status xray || true
{hysteria_status_script}
{amnezia_status_script}

echo "[autovpn] done"
"""


def build_eu_config_apply_script(config: CapturedVpnConfig) -> str:
    return render_config_apply_script(config, revision=config.revision)


def build_eu_deploy_script(
    config: CapturedVpnConfig | None = None,
    *,
    transactional: bool | None = None,
) -> str:
    config = config or capture_vpn_config()
    if transactional is None:
        transactional = transactional_vpn_apply_enabled()
    if transactional:
        return render_transactional_install_script(config)
    return build_eu_install_script(config)


async def prepare_eu_deploy_script(
    host: str, config: CapturedVpnConfig, *, transactional: bool, cascade_source: IPv4Address | None = None,
) -> str | bytes:
    """Prepare a private artifact payload only for a managed SSH deployment."""
    cache_dir = settings.vpn_artifact_cache_dir
    if not cache_dir:
        if settings.vpn_apt_relay_enabled:
            raise EuInstallError("VPN_APT_RELAY_ENABLED requires VPN_ARTIFACT_CACHE_DIR")
        if cascade_source is not None:
            return render_transactional_install_script(config, cascade_source=cascade_source)
        return build_eu_deploy_script(config, transactional=transactional)

    from app.vpn_artifacts import ASSETS, bundle_install_script, read_asset, render_cached_install

    enabled = {
        "xray": config.vless.protocol.enabled,
        "hysteria": config.hysteria.protocol.enabled,
    }
    cached_installs = {}
    artifacts = {}
    if any(enabled.values()):
        code, output = await run_remote_command(
            host,
            """printf 'arch=%s\n' "$(uname -m)"
if [ -x /usr/local/bin/xray ] && [ "$(systemctl show xray.service -p LoadState --value)" = loaded ]; then echo xray=installed; fi
if [ -x /usr/local/bin/hysteria ] && [ "$(systemctl show hysteria-server.service -p LoadState --value)" = loaded ]; then echo hysteria=installed; fi
""",
            timeout=float(ssh_connect_timeout_seconds()),
        )
        if code:
            raise EuInstallError("Could not inspect installer requirements on the VPN server")
        lines = output.splitlines()
        architecture = next((line[5:] for line in lines if line.startswith("arch=")), "")
        missing = [name for name, active in enabled.items() if active and f"{name}=installed" not in lines]
        if missing and architecture not in ASSETS:
            raise EuInstallError("No pinned VPN release artifacts for the server architecture")
        for component in missing:
            asset = ASSETS[architecture][component]
            artifacts[component] = await asyncio.to_thread(read_asset, Path(cache_dir), asset)
            cached_installs[component] = render_cached_install(component, asset)
    script = render_transactional_install_script(config, cached_installs=cached_installs, cascade_source=cascade_source)
    if artifacts or settings.vpn_apt_relay_enabled:
        return await asyncio.to_thread(bundle_install_script, script, artifacts)
    return script


def ssh_deployment_command(payload: str | bytes) -> str:
    if isinstance(payload, bytes):
        from app.vpn_artifacts import SSH_ARCHIVE_INSTALL

        return SSH_ARCHIVE_INSTALL
    return "bash -s"


def build_ssh_command(host: str, remote_command: str = "printf 'autovpn-ssh-ok\\n' && uname -a") -> list[str]:
    if not host:
        raise EuInstallError("EU SSH host is not configured and current_ip is empty")

    destination = f"{eu_ssh_user()}@{host}"
    command = [
        "ssh",
        "-p",
        str(eu_ssh_port()),
        "-o",
        f"ConnectTimeout={ssh_connect_timeout_seconds()}",
        "-o",
        "StrictHostKeyChecking=accept-new",
    ]
    if eu_ssh_password():
        command.extend(
            [
                "-o",
                "PreferredAuthentications=password",
                "-o",
                "PubkeyAuthentication=no",
                "-o",
                "NumberOfPasswordPrompts=1",
                "-o",
                "BatchMode=no",
            ]
        )
    elif eu_ssh_key_path():
        command.extend(["-i", eu_ssh_key_path()])
    command.extend([destination, remote_command])
    return command


def describe_ssh_command(host: str) -> str:
    command = " ".join(shlex.quote(part) for part in build_ssh_command(host))
    if eu_ssh_password():
        return f"{command}  # password auth via EU_SSH_PASSWORD"
    return command


def forget_ssh_known_host(host: str) -> str:
    if not host:
        raise EuInstallError("EU SSH host is not configured and current_ip is empty")

    targets = [host, f"[{host}]:{eu_ssh_port()}"]
    outputs: list[str] = []
    for target in dict.fromkeys(targets):
        try:
            result = subprocess.run(
                ["ssh-keygen", "-R", target],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                check=False,
            )
        except FileNotFoundError as exc:
            raise EuInstallError("ssh-keygen is not installed on this machine") from exc
        output = result.stdout.decode("utf-8", errors="replace").strip()
        if output:
            outputs.append(output)
    return "\n".join(outputs) or f"No known_hosts entries found for {host}"


def _probe_ssh_banner(host: str) -> str:
    timeout = max(1, min(5, ssh_connect_timeout_seconds()))
    with socket.create_connection((host, eu_ssh_port()), timeout=timeout) as sock:
        sock.settimeout(timeout)
        data = sock.recv(256)
    return data.decode("utf-8", errors="replace").strip()


def _format_ssh_error(host: str, exc: Exception) -> str:
    target = f"{eu_ssh_user()}@{host}:{eu_ssh_port()}"
    message = sanitize_error(
        str(exc) or exc.__class__.__name__,
        eu_ssh_password(),
    )
    if "Error reading SSH protocol banner" in message or "No existing session" in message:
        hint = f"SSH handshake failed for {target}: Paramiko could not complete the SSH handshake."
        try:
            banner = _probe_ssh_banner(host)
        except socket.timeout:
            return f"{hint} TCP probe timed out while waiting for SSH banner. Check firewall and SSH service status."
        except EOFError:
            return f"{hint} TCP probe connected, but the server closed the connection immediately."
        except OSError as probe_exc:
            return f"{hint} TCP probe failed: {probe_exc}."
        if banner.startswith("SSH-"):
            return (
                f"{hint} TCP probe saw SSH banner {banner!r}. "
                "The port is SSH, so this is likely a transient server-side drop/rate-limit or Paramiko compatibility issue. "
                "Retry in a minute; if it repeats, try SSH key auth or verify password login with ssh -vvv."
            )
        if banner:
            return f"{hint} TCP probe received non-SSH data: {banner[:120]!r}."
        return f"{hint} TCP probe received an empty response."
    return f"SSH connection failed for {target}: {message}"


def _redact_password(text: str, password: str) -> str:
    if not password:
        return text
    return text.replace(password, "***")


def _ssh_exec_system_password(
    host: str,
    command: str,
    stdin_data: str | bytes = "",
    command_timeout: float | None = None,
) -> tuple[int, str]:
    password = eu_ssh_password()
    if not password:
        raise EuInstallError("Configure EU_SSH_PASSWORD")

    askpass_path = ""
    try:
        with tempfile.NamedTemporaryFile("w", delete=False, prefix="autovpn-askpass-", dir=tempfile.gettempdir()) as file:
            askpass_path = file.name
            file.write("#!/bin/sh\n")
            file.write("printf '%s\\n' \"$AUTOVPN_SSH_PASSWORD\"\n")
        os.chmod(askpass_path, 0o700)

        env = os.environ.copy()
        env.update(
            {
                "AUTOVPN_SSH_PASSWORD": password,
                "SSH_ASKPASS": askpass_path,
                "SSH_ASKPASS_REQUIRE": "force",
                "DISPLAY": env.get("DISPLAY") or "autovpn:0",
            }
        )
        result = subprocess.run(
            build_ssh_command(host, command),
            input=stdin_data.encode("utf-8") if isinstance(stdin_data, str) else stdin_data,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=env,
            preexec_fn=os.setsid if hasattr(os, "setsid") else None,
            timeout=command_timeout,
            check=False,
        )
        output = result.stdout.decode("utf-8", errors="replace")
        return result.returncode, _redact_password(output, password)
    except (OSError, subprocess.SubprocessError) as exc:
        raise EuInstallError(f"OpenSSH password session failed for {eu_ssh_user()}@{host}:{eu_ssh_port()}: {exc}") from exc
    finally:
        if askpass_path:
            try:
                os.unlink(askpass_path)
            except OSError:
                pass


def _known_hosts_path() -> str:
    return os.path.join(os.path.expanduser("~"), ".ssh", "known_hosts")


def _build_verified_ssh_client(paramiko):  # type: ignore[no-untyped-def]
    """Build an SSHClient that pins host keys (TOFU / accept-new).

    The host key is recorded in ~/.ssh/known_hosts on first contact and the
    connection is REJECTED if a previously seen host presents a different key
    (paramiko raises BadHostKeyException once known_hosts is loaded). This is
    the same trust-on-first-use model the OpenSSH path uses with
    StrictHostKeyChecking=accept-new, and it shares the same known_hosts file,
    so the existing "forget SSH host key" action clears both paths.
    """

    class _AcceptNewHostKeyPolicy(paramiko.MissingHostKeyPolicy):
        def missing_host_key(self, client, hostname, key):  # type: ignore[no-untyped-def]
            client.get_host_keys().add(hostname, key.get_name(), key)
            filename = getattr(client, "_host_keys_filename", None)
            if filename:
                try:
                    client.save_host_keys(filename)
                except OSError:
                    pass

    ssh = paramiko.SSHClient()
    known_hosts = _known_hosts_path()
    try:
        os.makedirs(os.path.dirname(known_hosts), mode=0o700, exist_ok=True)
        if not os.path.exists(known_hosts):
            # Create an empty file so paramiko can persist newly pinned keys.
            with open(known_hosts, "a", encoding="utf-8"):
                pass
            os.chmod(known_hosts, 0o600)
        ssh.load_host_keys(known_hosts)
    except OSError:
        # If known_hosts cannot be prepared we still refuse to blindly trust:
        # without a persistent store, fall back to rejecting unknown hosts.
        ssh.set_missing_host_key_policy(paramiko.RejectPolicy())
        return ssh
    ssh.set_missing_host_key_policy(_AcceptNewHostKeyPolicy())
    return ssh


def _ssh_exec(
    host: str,
    command: str,
    stdin_data: str | bytes = "",
    command_timeout: float | None = None,
) -> tuple[int, str]:
    import paramiko

    if not host:
        raise EuInstallError("EU SSH host is not configured and current_ip is empty")
    password = eu_ssh_password()
    key_path = eu_ssh_key_path()
    if not password and not key_path:
        raise EuInstallError("Configure EU_SSH_PASSWORD or EU_SSH_KEY_PATH")

    apt_relay = False
    if settings.vpn_apt_relay_enabled and settings.vpn_artifact_cache_dir and isinstance(stdin_data, bytes):
        from app.vpn_artifacts import SSH_ARCHIVE_INSTALL

        apt_relay = command == SSH_ARCHIVE_INSTALL
    if password and os.name != "nt" and not apt_relay:
        return _ssh_exec_system_password(
            host, command, stdin_data, command_timeout=command_timeout
        )

    connect_kwargs: dict[str, Any] = {
        "hostname": host,
        "port": eu_ssh_port(),
        "username": eu_ssh_user(),
        "timeout": ssh_connect_timeout_seconds(),
        "banner_timeout": max(30, ssh_connect_timeout_seconds()),
        "auth_timeout": max(30, ssh_connect_timeout_seconds()),
        "look_for_keys": False,
        "allow_agent": False,
    }
    if password:
        connect_kwargs["password"] = password
    else:
        connect_kwargs["key_filename"] = key_path

    last_exc: Exception | None = None
    for attempt in range(1, 4):
        ssh = _build_verified_ssh_client(paramiko)
        connected = False
        try:
            ssh.connect(**connect_kwargs)
            connected = True
            repository = nullcontext()
            if apt_relay:
                from app.apt_relay import forwarded_repository
                from app.vpn_artifacts import private_cache_dir

                cache = private_cache_dir(Path(settings.vpn_artifact_cache_dir))
                repository = forwarded_repository(ssh, cache / "apt")
            with repository as url:
                remote_command = command
                if url:
                    remote_command = f"export AUTOVPN_APT_RELAY_URL={shlex.quote(url)}\n{command}"
                stdin, stdout, stderr = ssh.exec_command(
                    remote_command, get_pty=not bool(stdin_data), timeout=command_timeout
                )
                if stdin_data:
                    # A PTY can truncate a queued script and does not deliver pipe EOF.
                    # Merge output so a verbose installer cannot fill stderr while
                    # we are draining stdout.
                    stdout.channel.set_combine_stderr(True)
                    stdin.write(stdin_data)
                    stdin.flush()
                stdin.channel.shutdown_write()
                output = stdout.read().decode("utf-8", errors="replace")
                error_output = stderr.read().decode("utf-8", errors="replace")
                exit_code = stdout.channel.recv_exit_status()
                return exit_code, output + error_output
        except paramiko.BadHostKeyException as exc:
            error_type = EuInstallError if connected else SshHostKeyMismatch
            message = (
                f"Host key verification failed for {eu_ssh_user()}@{host}:{eu_ssh_port()}: "
                f"the server presented a different SSH host key than the one previously pinned "
                f"({exc}). This may be a server reinstall/replacement — or a man-in-the-middle. "
                "If you are sure the VPS was rebuilt, use 'forget SSH host key' and retry."
            )
            raise (error_type(message) if connected else error_type(host, eu_ssh_port(), message)) from exc
        except (paramiko.AuthenticationException, paramiko.BadAuthenticationType) as exc:
            message = (
                f"SSH authentication failed for {eu_ssh_user()}@{host}:{eu_ssh_port()}: {exc}. "
                "Check SSH username and password/key in /setup."
            )
            raise (EuInstallError(message) if connected else SshAuthenticationError(host, eu_ssh_port(), message)) from exc
        except (paramiko.SSHException, socket.error, TimeoutError, EOFError) as exc:
            last_exc = exc
            message = str(exc)
            transient_banner_error = (
                "Error reading SSH protocol banner" in message
                or "No existing session" in message
            )
            if not connected and transient_banner_error and attempt < 3:
                time.sleep(1.5 * attempt)
                continue
            network_failure = (
                isinstance(exc, (ConnectionError, TimeoutError, EOFError, paramiko.ssh_exception.NoValidConnectionsError))
                or (isinstance(exc, OSError) and exc.errno in {
                    errno.ECONNREFUSED, errno.ECONNRESET, errno.ETIMEDOUT,
                    errno.EHOSTUNREACH, errno.ENETUNREACH, errno.EPIPE,
                })
                or transient_banner_error
            )
            message = _format_ssh_error(host, exc)
            if not connected and network_failure:
                raise SshConnectError(host, eu_ssh_port(), message) from exc
            raise EuInstallError(message) from exc
        finally:
            ssh.close()

    raise EuInstallError(_format_ssh_error(host, last_exc or RuntimeError("unknown SSH error")))


def _run_script_over_ssh(
    host: str,
    script: str | bytes,
    timeout: float | None = None,
) -> tuple[int, str]:
    return _ssh_exec(host, ssh_deployment_command(script), script, command_timeout=timeout)


async def _run_script_over_ssh_async(
    host: str,
    script: str | bytes,
    timeout: float,
) -> tuple[int, str]:
    return await asyncio.to_thread(_run_script_over_ssh, host, script, timeout)


async def _run_deploy_with_heartbeat(
    operation_id: int,
    host: str,
    script: str | bytes | Callable[[], Awaitable[str | bytes]],
    *,
    timeout: float,
    heartbeat_interval: float,
) -> tuple[int, str]:
    timeout = max(0.01, float(timeout))
    heartbeat_interval = max(0.01, min(float(heartbeat_interval), timeout))
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    async def deploy() -> tuple[int, str]:
        payload = await script() if callable(script) else script
        return await _run_script_over_ssh_async(host, payload, timeout)

    task = asyncio.create_task(deploy())
    try:
        while True:
            remaining = deadline - loop.time()
            if remaining <= 0:
                raise EuInstallStateUncertainError(
                    f"Remote VPN deployment timed out after {timeout:g} seconds; "
                    "the VPS state requires manual verification"
                )
            done, _ = await asyncio.wait(
                {task}, timeout=min(heartbeat_interval, remaining)
            )
            if task in done:
                return task.result()
            if loop.time() >= deadline:
                raise EuInstallStateUncertainError(
                    f"Remote VPN deployment timed out after {timeout:g} seconds; "
                    "the VPS state requires manual verification"
                )
            if not heartbeat_install_operation(operation_id):
                raise EuInstallStateUncertainError(
                    "Remote VPN deployment lost its durable VPS lease; "
                    "the VPS state requires manual verification"
                )
    finally:
        if not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


async def run_remote_command(
    host: str,
    command: str,
    stdin_data: str | bytes = "",
    timeout: float | None = None,
) -> tuple[int, str]:
    if timeout is None:
        timeout = float(server_command_timeout_seconds())
    return await asyncio.to_thread(
        _ssh_exec,
        host,
        command,
        stdin_data,
        command_timeout=timeout,
    )


async def run_eu_install(operation_id: int) -> None:
    try:
        operation, config = load_install_snapshot(operation_id)
        host = str(operation["target_host"] or "")
        transactional = transactional_vpn_apply_enabled() or bool(settings.vpn_artifact_cache_dir)

        async def script() -> str | bytes:
            return await prepare_eu_deploy_script(host, config, transactional=transactional)
        update_install_operation(
            operation_id,
            status="RUNNING",
            target_host=host,
            current_step="ssh_connect",
        )
        update_install_operation(
            operation_id,
            current_step="remote_install_running",
            output=(
                "Transactional VPN deployment started. Package bootstrap runs only "
                "when required, then the staged config apply is validated and switched."
                if transactional
                else "Remote install started. It can take several minutes while apt, "
                "xray, hysteria and amneziawg are installed."
            ),
        )
        exit_code, output = await _run_deploy_with_heartbeat(
            operation_id,
            host,
            script,
            timeout=float(vpn_deploy_timeout_seconds()),
            heartbeat_interval=float(vpn_lease_heartbeat_seconds()),
        )
        output_tail = output[-12000:]
        if exit_code != 0:
            raise EuInstallError(
                f"SSH install failed with exit code {exit_code}\n{output_tail}"
            )
        from app.port_forwarding import reconcile, record_current_result
        record_current_result(await reconcile(host, config))
        await refresh_protocol_statuses(host)
        complete_install_operation(operation_id, output_tail)
    except EuInstallStateUncertainError as exc:
        mark_install_operation_ambiguous(
            operation_id,
            sanitize_error(exc, eu_ssh_password(), limit=12000),
        )
        raise
    except Exception as exc:
        fail_install_operation(
            operation_id,
            sanitize_error(exc, eu_ssh_password(), limit=12000),
        )
        raise
