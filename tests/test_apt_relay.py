import io
from urllib.error import HTTPError
from urllib.request import urlopen

import pytest

from app import apt_relay


@pytest.mark.parametrize("suffix", [
    "/ubuntu/../pool/bash.deb",
    "/ubuntu/pool/%2e%2e/bash.deb",
    "/ubuntu/pool/a?mirror=elsewhere",
    "/http:/metadata/pool/pkg.deb",
    "/ubuntu/other/pkg.deb",
])
def test_relay_does_not_forward_unapproved_paths(suffix):
    assert apt_relay.upstream_url("/secret" + suffix, "secret") is None


def test_relay_requires_token_and_reuses_packages_but_not_indexes(tmp_path, monkeypatch):
    calls = []

    class Response(io.BytesIO):
        headers = {"Content-Length": "3"}

    class Upstream:
        def open(self, url, timeout):
            calls.append(url)
            return Response(b"pkg")

    monkeypatch.setattr(apt_relay, "build_opener", lambda *_: Upstream())
    with apt_relay.repository_server(tmp_path / "apt") as (address, token):
        assert address[0] == "127.0.0.1"
        origin = f"http://127.0.0.1:{address[1]}"
        with pytest.raises(HTTPError, match="404"):
            urlopen(origin + "/bad/ubuntu/pool/test.deb", timeout=5)
        for path in ("/ubuntu/pool/test.deb", "/ubuntu/dists/jammy/InRelease") * 2:
            with urlopen(origin + "/" + token + path, timeout=5) as response:
                assert response.read() == b"pkg"
    assert calls.count("https://archive.ubuntu.com/ubuntu/pool/test.deb") == 1
    assert calls.count("https://archive.ubuntu.com/ubuntu/dists/jammy/InRelease") == 2


def test_ssh_forward_refuses_public_bind(tmp_path):
    class Output(io.BytesIO):
        class channel:
            @staticmethod
            def recv_exit_status():
                return 0

    class Transport:
        canceled = False

        def is_active(self):
            return True

        def request_port_forward(self, address, port, handler):
            assert address == "127.0.0.1"
            assert port == 0
            return 8888

        def cancel_port_forward(self, address, port):
            assert (address, port) == ("127.0.0.1", 8888)
            self.canceled = True

    transport = Transport()

    class Ssh:
        def get_transport(self):
            return transport

        def exec_command(self, command, timeout):
            assert "8888" in command
            return None, Output(b"LISTEN 0 128 0.0.0.0:8888 0.0.0.0:*\n"), None

    with pytest.raises(RuntimeError, match="exclusively to SSH loopback"):
        with apt_relay.forwarded_repository(Ssh(), tmp_path / "apt"):
            pytest.fail("The public port must never be enabled")
    assert transport.canceled
