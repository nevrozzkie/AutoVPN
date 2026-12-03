"""IPv4 policy for traffic accepted by the Russian VPN server."""

from __future__ import annotations

from collections.abc import Iterable
from ipaddress import IPv4Address, IPv4Network, collapse_addresses

from app.cascade_link import INTERFACE, CascadeLink


TABLE = 42042
RULE_PRIORITY = 10420
MARK = "0xa7000000"
MASK = "0xff000000"


def russian_ipv4_networks(russian_networks: Iterable[IPv4Network]) -> tuple[IPv4Network, ...]:
    networks = tuple(collapse_addresses(russian_networks))
    if not networks or any(network.version != 4 or network.prefixlen == 0 for network in networks):
        raise ValueError("Provide specific Russian IPv4 networks")
    return networks


def render_ru_nftables(link: CascadeLink, russian_networks: Iterable[IPv4Network]) -> str:
    return render_ru_nftables_for_address(link.ru_address, russian_networks)


def render_ru_nftables_for_address(ru_address: IPv4Address, russian_networks: Iterable[IPv4Network]) -> str:
    networks = russian_ipv4_networks(russian_networks)
    elements = ", ".join(str(network) for network in networks)
    return f"""table ip autovpn_cascade {{
    set russian {{
        type ipv4_addr
        flags interval
        elements = {{ {elements} }}
    }}
    chain select_exit {{
        ip daddr @russian return
        meta mark set meta mark & 0x00ffffff | {MARK}
    }}
    chain client_packets {{
        type filter hook prerouting priority mangle; policy accept;
        iifname "awg0" jump select_exit
    }}
    chain protect_proxy_egress {{
        type filter hook output priority filter; policy accept;
        ip saddr {ru_address} ip daddr != @russian oifname != "{INTERFACE}" drop
    }}
    chain protect_client_egress {{
        type filter hook forward priority filter; policy accept;
        iifname "awg0" ip daddr != @russian oifname != "{INTERFACE}" drop
    }}
    chain egress {{
        type nat hook postrouting priority srcnat - 5; policy accept;
        oifname "{INTERFACE}" meta mark & {MASK} == {MARK} snat to {ru_address}
        ip saddr {ru_address} oifname != "{INTERFACE}" ip daddr @russian masquerade
    }}
}}
table ip6 autovpn_cascade {{
    chain client_packets {{
        type filter hook forward priority filter; policy accept;
        iifname "awg0" drop
    }}
}}
"""


def render_eu_nftables(link: CascadeLink) -> str:
    return f"""table ip autovpn_cascade {{
    chain egress {{
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr {link.ru_address} oifname != "{INTERFACE}" masquerade
    }}
}}
"""


def ru_route_commands() -> tuple[tuple[str, ...], ...]:
    # Keep an unreachable default in the selected table if the tunnel route
    # disappears. Otherwise an unsuccessful lookup falls through to the uplink.
    return (
        ("ip", "-4", "route", "replace", "unreachable", "default", "metric", "32767", "table", str(TABLE)),
        ("ip", "-4", "route", "replace", "default", "dev", INTERFACE, "metric", "10", "table", str(TABLE)),
    )


def ru_policy_rule() -> tuple[str, ...]:
    return (
        "ip", "-4", "rule", "add", "priority", str(RULE_PRIORITY),
        "fwmark", f"{MARK}/{MASK}", "lookup", str(TABLE),
    )


def ru_proxy_policy_rule(link: CascadeLink) -> tuple[str, ...]:
    return (
        "ip", "-4", "rule", "add", "priority", str(RULE_PRIORITY - 1),
        "from", f"{link.ru_address}/32", "lookup", str(TABLE),
    )


def render_ru_direct_routes(russian_networks: Iterable[IPv4Network]) -> str:
    # A throw route defers Russian destinations to the normal routing table.
    # Proxy sockets select the tunnel at connect time, before sending a packet.
    return "".join(
        f"route replace throw {network} table {TABLE}\n"
        for network in russian_ipv4_networks(russian_networks)
    )
