"""Fetch-only worker for the installer's KVM lab guest image (Dev43 re-review 3).

The worker receives public IPv4 addresses from the installer and has no resolver access. It verifies the
HTTPS certificate for cloud-images.ubuntu.com and downloads the three fixed files of the pinned Ubuntu
release (signed checksum list, its signature, the image) over HTTPS without following redirects, and streams them
to stdout as a tar. The installer verifies the signature and the image digest itself before using anything.
Exit status: 0 ok, 4 egress not restricted, 5 fetch failed.
"""
from __future__ import annotations

import errno
import http.client
import ipaddress
import socket
import ssl
import sys
import tarfile
import urllib.request

BASE = "https://cloud-images.ubuntu.com/releases/resolute/release/"
IMAGE = "ubuntu-26.04-server-cloudimg-amd64.img"
FILES = (("SHA256SUMS", 1 << 20), ("SHA256SUMS.gpg", 64 << 10), (IMAGE, 2 << 30))
NETWORK_READY = b"STYNPILOT_FETCH_NETWORK_READY\n"


def public_ipv4(address):
    ip = ipaddress.IPv4Address(address)
    if not ip.is_global or ip.is_multicast or ip.is_reserved:
        raise ValueError("non-public download address")
    return ip


def ipv4_cell(port, *, packet_filters_verified=False):
    """The installer keeps a verified listening canary alive outside this service's IP policy."""
    for family in (socket.AF_UNIX, socket.AF_INET6):
        try:
            socket.socket(family, socket.SOCK_STREAM).close()
            return False
        except OSError as error:
            if error.errno not in (errno.EAFNOSUPPORT, errno.EACCES, errno.EPERM):
                return False
    if type(port) is not int or not 1024 <= port <= 65535:
        return False
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.settimeout(2)
        try:
            probe.connect(("127.0.0.1", port))
        except TimeoutError:
            return packet_filters_verified
        except OSError as error:
            return error.errno in (errno.EACCES, errno.EPERM)
    return False


def network_ready(port, stream):
    verified = stream.readline(len(NETWORK_READY) + 1) == NETWORK_READY
    return verified and ipv4_cell(port, packet_filters_verified=verified)


class PinnedHTTPS(urllib.request.HTTPSHandler):
    def __init__(self, addresses, host="cloud-images.ubuntu.com"):
        super().__init__(context=ssl.create_default_context())
        self.host = host
        self.addresses = tuple(public_ipv4(address) for address in addresses)
        if not 1 <= len(self.addresses) <= 32:
            raise ValueError("invalid download addresses")

    def https_open(self, request):
        if request.host != self.host:
            raise ValueError("invalid download authority")

        def open_connection(host, **kwargs):
            connection = http.client.HTTPSConnection(host, **kwargs)

            def connect(_address, timeout, _source):
                for address in self.addresses:
                    try:
                        return socket.create_connection((str(address), 443), timeout)
                    except OSError as error:
                        last = error
                raise last

            connection._create_connection = connect
            return connection

        return self.do_open(open_connection, request, context=self._context)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def pinned_opener(addresses, host):
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect, PinnedHTTPS(addresses, host))


class _Capped:
    def __init__(self, stream, size):
        self.stream, self.left = stream, size

    def read(self, n=-1):
        n = self.left if n is None or n < 0 else min(n, self.left)
        data = self.stream.read(n)
        self.left -= len(data)
        return data


def main(out=None, probe=None, opener=None, addresses=(), canary=None):
    if not (network_ready(canary, sys.stdin.buffer) if probe is None else probe()):
        return 4
    out = out or sys.stdout.buffer
    try:
        opener = opener or pinned_opener(addresses, "cloud-images.ubuntu.com")
        with tarfile.open(fileobj=out, mode="w|", format=tarfile.PAX_FORMAT) as archive:
            for name, limit in FILES:
                with opener.open(BASE + name, timeout=60) as response:
                    if getattr(response, "status", 200) != 200:
                        return 5
                    size = int(response.headers.get("Content-Length", "-1"))
                    if not 0 < size <= limit:
                        return 5
                    info = tarfile.TarInfo(name)
                    info.size, info.mode = size, 0o644
                    archive.addfile(info, _Capped(response, size))   # a short body fails the tar write
    except (OSError, ValueError, tarfile.TarError):
        return 5
    return 0


if __name__ == "__main__":
    raise SystemExit(main(canary=int(sys.argv[1]), addresses=sys.argv[2:]))
