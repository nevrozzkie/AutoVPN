"""Load RIPE allocations and update an existing cascade's IPv4 policy."""

from __future__ import annotations

import asyncio
import json
from ipaddress import IPv4Address, IPv4Network, collapse_addresses, summarize_address_range

import httpx

from app.cascade import cascade_ssh_credentials, cascade_ssh_target
from app.cascade_link import INTERFACE
from app.cascade_routing import TABLE, render_ru_direct_routes, render_ru_nftables_for_address
from app.db import get_setting, now_iso, set_setting
from app.eu_install import run_remote_command
from app.ssh_credentials import use_ssh_credentials

RIPE_SOURCE = "https://ftp.ripe.net/ripe/stats/delegated-ripencc-latest"
_MAX_FEED = 24 * 1024 * 1024
_MIN_RU_ALLOCATIONS = 1000
_KEY = "cascade.networks"
_apply_lock = asyncio.Lock()


def parse_overrides(text: str) -> tuple[IPv4Network, ...]:
    if len(text) > 16000:
        raise ValueError("Список исключений слишком длинный")
    values = []
    for line in text.splitlines():
        value = line.partition("#")[0].strip()
        if not value:
            continue
        try:
            prefix = IPv4Network(value)
        except ValueError:
            raise ValueError(f"Некорректный IPv4 или CIDR: {value[:80]}") from None
        if prefix.prefixlen == 0:
            raise ValueError("Укажите отдельные диапазоны вместо всего пространства IPv4")
        values.append(prefix)
    if len(values) > 256:
        raise ValueError("Допустимо не более 256 исключений на направление")
    return tuple(collapse_addresses(values))


def parse_ripe_feed(body: bytes) -> tuple[IPv4Network, ...]:
    networks = []
    allocations = 0
    for line in body.splitlines():
        if not line.startswith(b"ripencc|RU|ipv4|"):
            continue
        fields = line.split(b"|")
        if len(fields) < 7 or fields[6] not in {b"allocated", b"assigned"}:
            continue
        start = IPv4Address(fields[3].decode("ascii"))
        count = int(fields[4])
        if count <= 0 or count >= 2**32:
            raise ValueError("Некорректный диапазон IPv4 в списке RIPE")
        networks.extend(summarize_address_range(start, start + count - 1))
        allocations += 1
    if allocations < _MIN_RU_ALLOCATIONS:
        raise ValueError("RIPE вернул неполный список российских IPv4")
    return tuple(collapse_addresses(networks))


def merge_routes(
    base: tuple[IPv4Network, ...], force_ru: tuple[IPv4Network, ...], force_eu: tuple[IPv4Network, ...],
) -> tuple[IPv4Network, ...]:
    direct = list(collapse_addresses((*base, *force_ru)))
    # Subtract at most 256 sorted, nonoverlapping CIDRs. Explicit EU wins.
    for exclusion in force_eu:
        remaining = []
        for network in direct:
            if not network.overlaps(exclusion):
                remaining.append(network)
            elif exclusion.subnet_of(network) and exclusion != network:
                remaining.extend(network.address_exclude(exclusion))
        direct = remaining
    if not direct:
        raise ValueError("После применения исключений не осталось российских маршрутов")
    return tuple(direct)


async def fetch_ripe_feed() -> bytes:
    buffer = bytearray()
    try:
        async with asyncio.timeout(25), httpx.AsyncClient(follow_redirects=False, timeout=10) as client:
            async with client.stream("GET", RIPE_SOURCE) as response:
                response.raise_for_status()
                async for chunk in response.aiter_bytes():
                    if len(buffer) + len(chunk) > _MAX_FEED:
                        raise ValueError("Список RIPE превысил допустимый размер")
                    buffer.extend(chunk)
    except (httpx.HTTPError, TimeoutError):
        raise ValueError("Панель не смогла скачать список RIPE") from None
    return bytes(buffer)


def render_route_update(address: IPv4Address, networks: tuple[IPv4Network, ...]) -> str:
    nft = ("add table ip autovpn_cascade\ndelete table ip autovpn_cascade\n"
           "add table ip6 autovpn_cascade\ndelete table ip6 autovpn_cascade\n"
           + render_ru_nftables_for_address(address, networks))
    routes = render_ru_direct_routes(networks)
    return f"""#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
exec 9>/run/lock/autovpn-cascade-routes.lock
flock -w 10 9
systemctl is-active --quiet wg-quick@{INTERFACE}
systemctl is-active --quiet autovpn-cascade-routing
test "$(ip -4 -o addr show dev {INTERFACE} | awk '{{print $4}}' | cut -d/ -f1)" = '{address}'

nft_file=/etc/autovpn/cascade.nft
routes_file=/etc/autovpn/cascade-routes.batch
test -s "$nft_file"
test -s "$routes_file"
stage=$(mktemp -d)
update_started=0
install_policy() {{
    ip -4 route flush table {TABLE} type throw &&
    ip -4 -batch "$stage/$1.routes" &&
    nft --file "$stage/$1.nft" &&
    install -m 0600 "$stage/$1.nft" "$nft_file.autovpn-new" &&
    install -m 0600 "$stage/$1.routes" "$routes_file.autovpn-new" &&
    mv -f -- "$nft_file.autovpn-new" "$nft_file" &&
    mv -f -- "$routes_file.autovpn-new" "$routes_file"
}}
cleanup() {{
    local code=$?
    if [ "$update_started" = 1 ]; then
        if install_policy old && nft delete table ip autovpn_cascade_update; then
            echo 'AUTOVPN_ROUTES_ROLLED_BACK'
        else
            echo 'AUTOVPN_ROUTES_ROLLBACK_FAILED'
        fi
    fi
    rm -f -- "$nft_file.autovpn-new" "$routes_file.autovpn-new"
    rm -rf -- "$stage"
    exit "$code"
}}
trap cleanup EXIT
trap 'exit 143' TERM
cp -- "$nft_file" "$stage/old.nft"
cp -- "$routes_file" "$stage/old.routes"
cat >"$stage/new.nft" <<'AUTOVPN_NFT'
{nft}AUTOVPN_NFT
cat >"$stage/new.routes" <<'AUTOVPN_IP'
{routes}AUTOVPN_IP
nft --check --file "$stage/new.nft"
if cmp -s "$stage/old.nft" "$stage/new.nft" && cmp -s "$stage/old.routes" "$stage/new.routes" &&
   ! nft list table ip autovpn_cascade_update >/dev/null 2>&1; then
    echo 'AUTOVPN_ROUTES_UNCHANGED'
    exit 0
fi
# Avoid selecting a wrong exit while replacing the two kernel policies.
nft --file - <<'AUTOVPN_GUARD'
add table ip autovpn_cascade_update
delete table ip autovpn_cascade_update
table ip autovpn_cascade_update {{
    chain protect_proxy {{
        type filter hook output priority -5; policy accept;
        ip saddr {address} drop
    }}
    chain protect_client {{
        type filter hook forward priority -5; policy accept;
        iifname "awg0" drop
    }}
}}
AUTOVPN_GUARD
update_started=1
install_policy new
nft delete table ip autovpn_cascade_update
update_started=0
echo 'AUTOVPN_ROUTES_APPLIED'
"""


def current_network_settings() -> dict:
    return json.loads(get_setting(_KEY, "{}"))


async def apply_network_settings(ru_text: str, eu_text: str) -> dict:
    if _apply_lock.locked():
        raise ValueError("Обновление маршрутов уже выполняется")
    async with _apply_lock:
        force_ru, force_eu = parse_overrides(ru_text), parse_overrides(eu_text)
        cascade, password = cascade_ssh_target()
        if not cascade.enabled or not cascade.address:
            raise ValueError("Сначала настройте российский VPS в разделе «Каскад»")
        base = await asyncio.to_thread(parse_ripe_feed, await fetch_ripe_feed())
        networks = await asyncio.to_thread(merge_routes, base, force_ru, force_eu)
        try:
            credentials = await cascade_ssh_credentials(cascade, password)
            with use_ssh_credentials(credentials):
                code, output = await run_remote_command(
                    cascade.address,
                    f"ip -4 -o addr show dev {INTERFACE} | awk '{{print $4}}' | cut -d/ -f1",
                    timeout=12,
                )
                if code:
                    raise ValueError("Туннельный интерфейс российского VPS недоступен")
                address = IPv4Address(output.strip())
                if cascade_ssh_target()[0] != cascade:
                    raise ValueError("Адрес или настройки каскада изменились до применения")
                code, output = await run_remote_command(
                    cascade.address, "bash -s", stdin_data=render_route_update(address, networks), timeout=55,
                )
        except ValueError:
            raise
        except Exception:
            raise ValueError("Не удалось обновить маршруты по SSH. Проверьте цепочку каскада.") from None
        if code or not {"AUTOVPN_ROUTES_APPLIED", "AUTOVPN_ROUTES_UNCHANGED"}.intersection(output.splitlines()):
            if "AUTOVPN_ROUTES_ROLLBACK_FAILED" in output:
                raise ValueError("Проверьте правила на российском VPS. После ошибки отката трафик каскада заблокирован.")
            raise ValueError("Российский VPS не подтвердил обновление маршрутов")
        state = {
            "ru": "\n".join(map(str, force_ru)), "eu": "\n".join(map(str, force_eu)),
            "host": cascade.address, "count": len(networks), "updated_at": now_iso(),
        }
        set_setting(_KEY, json.dumps(state))
        return state
