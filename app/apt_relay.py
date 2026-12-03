"""Restricted Ubuntu repository relay for one authenticated VPS installation."""

from __future__ import annotations

import hashlib
import os
import re
import secrets
import select
import shutil
import socket
import tempfile
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, unquote
from urllib.request import HTTPRedirectHandler, build_opener

from app.vpn_artifacts import private_cache_dir


AMNEZIA_KEY = "75C9DD72C799870E310542E24166F2C257290828"
REPOSITORIES = {
    "ubuntu": "https://archive.ubuntu.com/ubuntu",
    "security": "https://security.ubuntu.com/ubuntu",
    "ports": "https://ports.ubuntu.com/ubuntu-ports",
    "amnezia": "https://ppa.launchpadcontent.net/amnezia/ppa/ubuntu",
}
KEY_URL = f"https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x{AMNEZIA_KEY}"
_CACHE_LIMIT = 2 * 1024**3
_PACKAGE_LIMIT = 512 * 1024**2
_cache_lock = threading.Lock()


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def upstream_url(path: str, secret: str) -> str | None:
    parts = path.split("/")
    if len(parts) < 3 or parts[:2] != ["", secret]:
        return None
    if parts[2:] == ["amnezia-key"]:
        return KEY_URL
    names = [unquote(part) for part in parts[3:]]
    if (len(parts) < 5 or parts[2] not in REPOSITORIES or parts[3] not in {"dists", "pool"}
            or any(not re.fullmatch(r"[a-zA-Z0-9._+~:-]+", part) or part in {".", ".."} for part in names)):
        return None
    return REPOSITORIES[parts[2]] + "/" + "/".join(quote(part, safe="+") for part in names)


def _cache_package(cache: Path, url: str, upstream, send_headers, client) -> None:
    length = int(upstream.headers["Content-Length"])
    if not 0 < length <= _PACKAGE_LIMIT:
        raise ValueError("Invalid APT package size")
    destination = cache / hashlib.sha256(url.encode()).hexdigest()
    with tempfile.NamedTemporaryFile(dir=cache, delete=False) as handle:
        temporary = Path(handle.name)
        try:
            send_headers(length)
            while chunk := upstream.read(128 * 1024):
                handle.write(chunk)
                client.write(chunk)
            if handle.tell() != length:
                raise ValueError("Incomplete APT package")
            handle.flush()
            with _cache_lock:
                files = sorted(
                    (file for file in cache.iterdir() if re.fullmatch(r"[0-9a-f]{64}", file.name)),
                    key=lambda file: file.stat().st_mtime,
                )
                total = sum(file.stat().st_size for file in files)
                for file in files:
                    if total + length <= _CACHE_LIMIT:
                        break
                    total -= file.stat().st_size
                    file.unlink()
                temporary.replace(destination)
        finally:
            temporary.unlink(missing_ok=True)


@contextmanager
def repository_server(cache: Path):
    cache = private_cache_dir(cache)
    secret = secrets.token_hex(24)
    opener = build_opener(NoRedirect())

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def _headers(self, length):
            self.send_response(200)
            if length:
                self.send_header("Content-Length", str(length))
            self.end_headers()
            self.started = True

        def _send(self, stream, length):
            self._headers(length)
            shutil.copyfileobj(stream, self.wfile)

        def do_GET(self):
            self.started = False
            url = upstream_url(self.path, secret)
            if url is None:
                self.send_error(404)
                return
            package = url.endswith(".deb")
            cached = cache / hashlib.sha256(url.encode()).hexdigest()
            try:
                if package:
                    with _cache_lock:
                        handle = cached.open("rb") if cached.is_file() else None
                    if handle is not None:
                        with handle:
                            self._send(handle, os.fstat(handle.fileno()).st_size)
                        return
                with opener.open(url, timeout=30) as upstream:
                    if package:
                        _cache_package(cache, url, upstream, self._headers, self.wfile)
                    else:
                        self._send(upstream, upstream.headers.get("Content-Length"))
            except HTTPError as exc:
                self.send_error(404 if exc.code == 404 else 502)
            except (OSError, URLError, ValueError, TypeError):
                if not self.started and not self.wfile.closed:
                    try:
                        self.send_error(502)
                    except OSError:
                        pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server.server_address, secret
        finally:
            server.shutdown()
            thread.join()


def _forward(channel, address):
    with channel:
        try:
            with socket.create_connection(address, timeout=8) as sock:
                sock.settimeout(45)
                channel.settimeout(45)
                while True:
                    ready, _, _ = select.select([sock, channel], [], [], 45)
                    if not ready:
                        break
                    for incoming in ready:
                        data = incoming.recv(64 * 1024)
                        if not data:
                            return
                        outgoing = channel if incoming is sock else sock
                        outgoing.sendall(data)
        except (OSError, EOFError):
            pass


@contextmanager
def forwarded_repository(ssh, cache: Path):
    transport = ssh.get_transport()
    if transport is None or not transport.is_active():
        raise RuntimeError("APT relay requires an active SSH connection")
    with repository_server(cache) as (address, secret):
        verified = threading.Event()

        def accept(channel, origin, _server):
            if not verified.is_set() or origin[0] != "127.0.0.1":
                channel.close()
                return
            threading.Thread(target=_forward, args=(channel, address), daemon=True).start()

        port = transport.request_port_forward("127.0.0.1", 0, handler=accept)
        try:
            _, output, _ = ssh.exec_command(f"ss -H -ltn 'sport = :{port}'", timeout=10)
            listeners = {line.split()[3] for line in output.read().decode().splitlines() if len(line.split()) >= 5}
            if output.channel.recv_exit_status() or listeners != {f"127.0.0.1:{port}"}:
                raise RuntimeError("The VPS did not bind the APT relay exclusively to SSH loopback")
            verified.set()
            yield f"http://127.0.0.1:{port}/{secret}"
        finally:
            verified.clear()
            if transport.is_active():
                transport.cancel_port_forward("127.0.0.1", port)
