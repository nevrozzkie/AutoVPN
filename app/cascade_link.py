"""Render the dedicated WireGuard link between the two AutoVPN servers."""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network


INTERFACE = "autovpn-eu"


def _wireguard_key(value: str) -> str:
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error):
        raise ValueError("Invalid WireGuard key") from None
    if len(decoded) != 32 or base64.b64encode(decoded).decode("ascii") != value:
        raise ValueError("Invalid WireGuard key")
    return value


@dataclass(frozen=True)
class CascadeLink:
    """The listening peer learns the other peer's endpoint from authenticated traffic."""

    network: IPv4Network
    eu_endpoint: IPv4Address
    port: int
    ru_private_key: str = field(repr=False)
    ru_public_key: str
    eu_private_key: str = field(repr=False)
    eu_public_key: str
    ru_endpoint: IPv4Address | None = None
    ru_listen_port: int = 51890

    def __post_init__(self) -> None:
        if self.network.prefixlen != 30 or not self.network.is_private:
            raise ValueError("The cascade link requires a private IPv4 /30")
        if not 1 <= self.port <= 65535:
            raise ValueError("Invalid cascade UDP port")
        if not 1 <= self.ru_listen_port <= 65535:
            raise ValueError("Invalid RU cascade UDP port")
        for key in (self.ru_private_key, self.ru_public_key, self.eu_private_key, self.eu_public_key):
            _wireguard_key(key)
        if self.ru_public_key == self.eu_public_key:
            raise ValueError("The cascade peers must use distinct keys")

    @property
    def ru_address(self) -> IPv4Address:
        return self.network.network_address + 1

    @property
    def eu_address(self) -> IPv4Address:
        return self.network.network_address + 2

    def render_ru(self) -> str:
        # Install only the connected subnet. Policy routing selects which flows
        # use the peer, while host management keeps using the main routing table.
        listen = f"ListenPort = {self.ru_listen_port}\n" if self.ru_endpoint is not None else ""
        peer_endpoint = ""
        if self.ru_endpoint is None:
            peer_endpoint = f"Endpoint = {self.eu_endpoint}:{self.port}\nPersistentKeepalive = 25\n"
        return (
            "[Interface]\n"
            f"Address = {self.ru_address}/30\n"
            f"PrivateKey = {self.ru_private_key}\n"
            f"{listen}"
            "Table = off\n"
            "\n[Peer]\n"
            f"PublicKey = {self.eu_public_key}\n"
            "AllowedIPs = 0.0.0.0/0\n"
            f"{peer_endpoint}"
        )

    def render_eu(self) -> str:
        # The RU node source-NATs traffic entering the tunnel to its link
        # address so the EU peer need not route the client VPN subnet.
        peer_endpoint = ""
        if self.ru_endpoint is not None:
            peer_endpoint = f"Endpoint = {self.ru_endpoint}:{self.ru_listen_port}\nPersistentKeepalive = 15\n"
        return (
            "[Interface]\n"
            f"Address = {self.eu_address}/30\n"
            f"PrivateKey = {self.eu_private_key}\n"
            f"ListenPort = {self.port}\n"
            "Table = off\n"
            "\n[Peer]\n"
            f"PublicKey = {self.ru_public_key}\n"
            f"AllowedIPs = {self.ru_address}/32\n"
            f"{peer_endpoint}"
        )
