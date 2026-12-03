import base64
import subprocess
from ipaddress import IPv4Address, IPv4Network

import pytest

from app.cascade_install import render_cascade_node_install
from app.cascade_link import CascadeLink
from app.cascade_routing import render_ru_nftables, ru_policy_rule, ru_route_commands


@pytest.fixture
def cascade_link():
    keys = [base64.b64encode(bytes([index]) * 32).decode() for index in range(1, 5)]
    return CascadeLink(IPv4Network("10.204.42.0/30"), IPv4Address("203.0.113.10"), 51890, *keys)


def test_ru_endpoint_change_leaves_eu_peer_unchanged(cascade_link):
    from dataclasses import replace

    updated = replace(cascade_link, eu_endpoint=IPv4Address("203.0.113.11"))
    assert "Endpoint = 203.0.113.11:51890" in updated.render_ru()
    assert "Table = off" in updated.render_ru()
    assert "AllowedIPs = 10.204.42.1/32" in updated.render_eu()
    assert updated.render_eu() == cascade_link.render_eu()
    assert cascade_link.ru_private_key not in repr(cascade_link)
    assert cascade_link.eu_private_key not in repr(cascade_link)


def test_russian_egress_precedes_tunnel_mark_and_tunnel_has_no_fallback(cascade_link):
    rules = render_ru_nftables(cascade_link, [IPv4Network("192.0.2.0/24")])
    assert rules.index("ip daddr @russian return") < rules.index("meta mark set")
    assert 'iifname "awg0" jump select_exit' in rules
    assert "ip saddr 10.204.42.1 jump select_exit" in rules
    assert int(ru_policy_rule()[5]) < 32766
    assert ru_route_commands()[0][4:6] == ("unreachable", "default")
    with pytest.raises(ValueError):
        render_ru_nftables(cascade_link, [IPv4Network("0.0.0.0/0")])


def test_installers_validate_syntax_and_only_ru_gets_policy_routes(cascade_link):
    russian = render_cascade_node_install(cascade_link, russian_networks=[IPv4Network("192.0.2.0/24")])
    european = render_cascade_node_install(cascade_link)
    for script in (russian, european):
        subprocess.run(["bash", "-n"], input=script, text=True, check=True)
        assert 'nft --check --file "$stage/cascade.nft"' in script
        assert "wg syncconf autovpn-eu" in script
    assert "route replace unreachable default" in russian
    assert "route replace unreachable default" not in european
