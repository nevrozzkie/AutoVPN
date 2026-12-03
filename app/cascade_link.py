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
    """The RU peer initiates the tunnel. EU learns the RU endpoint."""

    network: IPv4Network
    eu_endpoint: IPv4Address
    port: int
    ru_private_key: str = field(repr=False)
    ru_public_key: str
    eu_private_key: str = field(repr=False)
    eu_public_key: str

    def __post_init__(self) -> None:
        if self.network.prefixlen != 30 or not self.network.is_private:
            raise ValueError("The cascade link requires a private IPv4 /30")
        if not 1 <= self.port <= 65535:
            raise ValueError("Invalid cascade UDP port")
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
        return (
            "[Interface]\n"
            f"Address = {self.ru_address}/30\n"
            f"PrivateKey = {self.ru_private_key}\n"
            "Table = off\n"
            "\n[Peer]\n"
            f"PublicKey = {self.eu_public_key}\n"
            f"Endpoint = {self.eu_endpoint}:{self.port}\n"
            "AllowedIPs = 0.0.0.0/0\n"
            "PersistentKeepalive = 25\n"
        )

    def render_eu(self) -> str:
        # The RU node source-NATs traffic entering the tunnel to its link
        # address so the EU peer need not route the client VPN subnet.
        return (
            "[Interface]\n"
            f"Address = {self.eu_address}/30\n"
            f"PrivateKey = {self.eu_private_key}\n"
            f"ListenPort = {self.port}\n"
            "Table = off\n"
            "\n[Peer]\n"
            f"PublicKey = {self.ru_public_key}\n"
            f"AllowedIPs = {self.ru_address}/32\n"
        )
