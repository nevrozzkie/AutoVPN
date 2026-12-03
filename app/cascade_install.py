"""Install the transport and routing policy on an existing cascade node."""

from __future__ import annotations

import shlex
from collections.abc import Iterable
from ipaddress import IPv4Network

from app.cascade_link import INTERFACE, CascadeLink
from app.cascade_routing import (
    render_eu_nftables,
    render_ru_direct_routes,
    render_ru_nftables,
    ru_policy_rule,
    ru_proxy_policy_rule,
    ru_route_commands,
)


def render_cascade_node_install(
    link: CascadeLink, *, russian_networks: Iterable[IPv4Network] | None = None, eu_slot: int = 0,
) -> str:
    """Render a root installer. Passing Russian networks selects the RU node."""
    ru_node = russian_networks is not None
    networks = tuple(russian_networks) if russian_networks is not None else ()
    wg_config = link.render_ru() if ru_node else link.render_eu()
    rules = (
        render_ru_nftables(link, networks)
        if ru_node else render_eu_nftables(link)
    )
    reset = "add table ip autovpn_cascade\ndelete table ip autovpn_cascade\n"
    route_setup = ""
    route_install = ""
    networkd_install = ""
    if ru_node:
        reset += "add table ip6 autovpn_cascade\ndelete table ip6 autovpn_cascade\n"
        routes = "\n".join(shlex.join(command) for command in ru_route_commands())
        route_install = f"""cat >"$stage/cascade-routes.batch" <<'AUTOVPN_IP'
{render_ru_direct_routes(networks)}AUTOVPN_IP
install -m 0600 "$stage/cascade-routes.batch" /etc/autovpn/cascade-routes.batch
"""
        route_setup = f"""{routes}
ip -4 -batch /etc/autovpn/cascade-routes.batch
"""
        for rule in (ru_policy_rule(), ru_proxy_policy_rule(link)):
            find_rule = (*rule[:3], "show", *rule[4:])
            route_setup += f"""\
if [ -z "$({shlex.join(find_rule)})" ]; then
  {shlex.join(rule)}
fi
"""
        networkd_install = """\
if systemctl is-active --quiet systemd-networkd.service; then
  install -d -m 0755 /etc/systemd/networkd.conf.d
  cat >"$stage/networkd.conf" <<'AUTOVPN_NETWORKD'
[Network]
ManageForeignRoutes=no
ManageForeignRoutingPolicyRules=no
AUTOVPN_NETWORKD
  install -m 0644 "$stage/networkd.conf" /etc/systemd/networkd.conf.d/80-autovpn-cascade.conf
fi
"""
    script = f"""#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

if ! command -v wg-quick >/dev/null || ! command -v nft >/dev/null; then
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y wireguard-tools nftables
fi

install -d -m 0700 /etc/wireguard
if [ ! -d /etc/autovpn ]; then install -d -m 0700 /etc/autovpn; fi
install -d -m 0755 /usr/local/libexec
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT

cat >"$stage/{INTERFACE}.conf" <<'AUTOVPN_WG'
{wg_config}AUTOVPN_WG
cat >"$stage/cascade.nft" <<'AUTOVPN_NFT'
{reset}{rules}AUTOVPN_NFT
wg-quick strip "$stage/{INTERFACE}.conf" >/dev/null
nft --check --file "$stage/cascade.nft"
install -m 0600 "$stage/{INTERFACE}.conf" /etc/wireguard/{INTERFACE}.conf
install -m 0600 "$stage/cascade.nft" /etc/autovpn/cascade.nft
{route_install}
{networkd_install}

cat >/usr/local/libexec/autovpn-cascade-routing <<'AUTOVPN_ROUTE'
#!/usr/bin/env bash
set -Eeuo pipefail
sysctl -qw net.ipv4.ip_forward=1
sysctl -qw net.ipv4.conf.{INTERFACE}.rp_filter=2
{route_setup}nft --file /etc/autovpn/cascade.nft
AUTOVPN_ROUTE
chmod 0755 /usr/local/libexec/autovpn-cascade-routing
cat >/etc/systemd/system/autovpn-cascade-routing.service <<'AUTOVPN_UNIT'
[Unit]
Description=AutoVPN cascade routing
Requires=wg-quick@{INTERFACE}.service
After=wg-quick@{INTERFACE}.service
PartOf=wg-quick@{INTERFACE}.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/libexec/autovpn-cascade-routing

[Install]
WantedBy=multi-user.target
AUTOVPN_UNIT
systemctl daemon-reload
systemctl enable wg-quick@{INTERFACE}.service autovpn-cascade-routing.service
if systemctl is-active --quiet wg-quick@{INTERFACE}.service; then
  wg syncconf {INTERFACE} <(wg-quick strip {INTERFACE})
else
  systemctl start wg-quick@{INTERFACE}.service
fi
systemctl restart autovpn-cascade-routing.service
"""
    if not ru_node and eu_slot == 1:
        script = script.replace(INTERFACE, "autovpn-eu-b")
        script = script.replace("autovpn-cascade-routing", "autovpn-cascade-routing-b")
        script = script.replace("/etc/autovpn/cascade.nft", "/etc/autovpn/cascade-b.nft")
        script = script.replace("ip autovpn_cascade", "ip autovpn_cascade_b")
    return script
