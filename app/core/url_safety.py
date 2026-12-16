"""SSRF protection: target URL validation, DNS/IP policy checks, and pinned outbound connections.

Every outbound scanner connection is resolved with ``socket.getaddrinfo`` and each resolved
address is checked against a strict non-public IP policy *at connect time*. The socket is then
opened to the exact validated IP (TLS SNI and certificate verification still use the original
hostname), which closes DNS-rebinding TOCTOU gaps and validates every HTTP redirect hop.

Self-hosters who intentionally monitor homelab/LAN services can opt out with
``ALLOW_PRIVATE_TARGETS=true`` (default ``false``).
"""

from __future__ import annotations

import ipaddress
import logging
import os
import socket
from typing import Any
from urllib.parse import urlsplit

import requests
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.exceptions import (
    ConnectTimeoutError,
    NameResolutionError,
    NewConnectionError,
)
from urllib3.util import connection as urllib3_connection

logger = logging.getLogger(__name__)

ALLOWED_URL_SCHEMES: frozenset[str] = frozenset({"http", "https"})
MAX_TARGET_URL_LENGTH = 2048
MAX_SCANNER_REDIRECTS = 5
_TRUTHY_VALUES: frozenset[str] = frozenset({"true", "1", "yes"})

# Hostnames that must never be scanned even if local DNS is broken or unavailable.
BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.google.internal",
    }
)
BLOCKED_HOSTNAME_SUFFIXES: tuple[str, ...] = (".localhost",)

# Explicit deny-list (defense in depth on top of ipaddress' is_private/is_global flags).
BLOCKED_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "0.0.0.0/8",  # "this" network / unspecified
        "10.0.0.0/8",  # RFC 1918 private
        "100.64.0.0/10",  # carrier-grade NAT shared space
        "127.0.0.0/8",  # loopback
        "169.254.0.0/16",  # link-local + cloud metadata (169.254.169.254)
        "172.16.0.0/12",  # RFC 1918 private
        "192.0.0.0/24",  # IETF protocol assignments
        "192.0.2.0/24",  # TEST-NET-1
        "192.88.99.0/24",  # 6to4 relay anycast
        "192.168.0.0/16",  # RFC 1918 private
        "198.18.0.0/15",  # benchmarking
        "198.51.100.0/24",  # TEST-NET-2
        "203.0.113.0/24",  # TEST-NET-3
        "224.0.0.0/4",  # multicast
        "240.0.0.0/4",  # reserved + broadcast
        "::/128",  # unspecified
        "::1/128",  # loopback
        "100::/64",  # discard-only
        "2001::/23",  # IETF protocol assignments (incl. Teredo 2001::/32)
        "2001:db8::/32",  # documentation
        "2002::/16",  # 6to4 (can embed private IPv4)
        "fc00::/7",  # unique local addresses
        "fe80::/10",  # link-local
        "fec0::/10",  # deprecated site-local
        "ff00::/8",  # multicast
    )
)
_NAT64_PREFIX = ipaddress.ip_network("64:ff9b::/96")

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class UnsafeTargetError(ValueError):
    """Raised when a target URL or resolved destination violates the outbound SSRF policy."""


class BlockedDestinationError(requests.exceptions.InvalidURL):
    """Raised by guarded sessions when a request (or redirect hop) targets a forbidden URL."""


def private_targets_allowed() -> bool:
    """Return True only when ALLOW_PRIVATE_TARGETS is explicitly enabled (homelab opt-in)."""
    return os.getenv("ALLOW_PRIVATE_TARGETS", "false").strip().lower() in _TRUTHY_VALUES


def is_blocked_ip(ip: IPAddress) -> bool:
    """Return True for loopback, private, link-local, multicast, unspecified, reserved, or non-global IPs."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return is_blocked_ip(ip.ipv4_mapped)
        if ip in _NAT64_PREFIX:
            return is_blocked_ip(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))

    if any(ip.version == net.version and ip in net for net in BLOCKED_NETWORKS):
        return True

    return bool(
        ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
        or ip.is_reserved
        or not ip.is_global
    )


def _parse_ip_literal(hostname: str) -> IPAddress | None:
    try:
        return ipaddress.ip_address(hostname.strip("[]"))
    except ValueError:
        return None


def _is_blocked_hostname(hostname: str) -> bool:
    normalized = hostname.strip().rstrip(".").lower()
    return normalized in BLOCKED_HOSTNAMES or normalized.endswith(BLOCKED_HOSTNAME_SUFFIXES)


def resolve_host_addresses(hostname: str, port: int) -> list[str]:
    """Resolve a hostname with socket.getaddrinfo and return unique IP strings (order preserved).

    Raises ``socket.gaierror`` when resolution fails and ``UnsafeTargetError`` when *any*
    resolved address is non-public (unless ALLOW_PRIVATE_TARGETS=true).
    """
    host = hostname.strip("[]")
    enforce = not private_targets_allowed()

    if enforce and _is_blocked_hostname(host):
        raise UnsafeTargetError(f"Hostname '{host}' is not allowed (loopback/internal name).")

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except UnicodeError as exc:
        raise UnsafeTargetError(f"Hostname '{host}' is not a valid DNS name.") from exc

    addresses: list[str] = []
    for _family, _type, _proto, _canon, sockaddr in infos:
        ip_text = str(sockaddr[0])
        if ip_text not in addresses:
            addresses.append(ip_text)

    if not addresses:
        raise socket.gaierror(socket.EAI_NONAME, f"No addresses found for '{host}'.")

    if enforce:
        for ip_text in addresses:
            ip_obj = _parse_ip_literal(ip_text.split("%", 1)[0])
            if ip_obj is None or is_blocked_ip(ip_obj):
                logger.warning(
                    "SSRF guard blocked host '%s' resolving to non-public address %s.",
                    host,
                    ip_text,
                )
                raise UnsafeTargetError(
                    f"Hostname '{host}' resolves to a private, loopback, link-local, "
                    "or reserved IP address."
                )
    return addresses


def validate_target_url(raw_url: str, *, resolve: bool = True) -> str:
    """Validate a monitoring target URL against the scheme allowlist and SSRF IP policy.

    Returns the cleaned URL. Raises ``UnsafeTargetError`` (a ``ValueError``) on violation.
    Transient DNS failures are tolerated here because every scan connection is re-validated
    at connect time by the guarded transport.
    """
    cleaned = (raw_url or "").strip()
    if not cleaned:
        raise UnsafeTargetError("Target URL is required.")
    if len(cleaned) > MAX_TARGET_URL_LENGTH:
        raise UnsafeTargetError(f"Target URL must be at most {MAX_TARGET_URL_LENGTH} characters.")
    if "\\" in cleaned or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        raise UnsafeTargetError("Target URL contains whitespace, control, or backslash characters.")

    try:
        parsed = urlsplit(cleaned)
        port = parsed.port
    except ValueError as exc:
        raise UnsafeTargetError("Target URL is malformed or has an invalid port.") from exc

    if parsed.scheme.lower() not in ALLOWED_URL_SCHEMES:
        raise UnsafeTargetError("Target URL must explicitly use http:// or https://.")
    hostname = parsed.hostname
    if not hostname:
        raise UnsafeTargetError("Target URL must include a valid hostname.")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise UnsafeTargetError("Target URL must not embed credentials (user:pass@host).")

    if not private_targets_allowed():
        ip_literal = _parse_ip_literal(hostname)
        if ip_literal is not None:
            if is_blocked_ip(ip_literal):
                raise UnsafeTargetError(
                    "Target URL points to a private, loopback, link-local, or reserved IP address. "
                    "Set ALLOW_PRIVATE_TARGETS=true only if you intentionally monitor internal hosts."
                )
        elif _is_blocked_hostname(hostname):
            raise UnsafeTargetError(
                "Target URL points to a loopback/internal hostname. "
                "Set ALLOW_PRIVATE_TARGETS=true only if you intentionally monitor internal hosts."
            )
        elif resolve:
            effective_port = port or (443 if parsed.scheme.lower() == "https" else 80)
            try:
                resolve_host_addresses(hostname, effective_port)
            except UnsafeTargetError as exc:
                raise UnsafeTargetError(
                    f"{exc} Set ALLOW_PRIVATE_TARGETS=true only if you intentionally "
                    "monitor internal hosts."
                ) from exc
            except (socket.gaierror, OSError):
                logger.info("Target hostname '%s' did not resolve during validation.", hostname)

    if parsed.path == "/" and not parsed.query and not parsed.fragment:
        cleaned = cleaned.rstrip("/")
    return cleaned


_UNSET: Any = object()


def guarded_create_connection(
    address: tuple[str, int],
    timeout: Any = _UNSET,
    source_address: tuple[str, int] | None = None,
    **kwargs: Any,
) -> socket.socket:
    """Drop-in for socket.create_connection that pins the socket to a validated public IP."""
    host, port = address[0], int(address[1])
    if timeout is not _UNSET:
        kwargs["timeout"] = timeout
    last_exc: OSError | None = None
    for ip_text in resolve_host_addresses(str(host), port):
        try:
            return socket.create_connection(
                (ip_text, port),
                source_address=source_address,
                **kwargs,
            )
        except OSError as exc:
            last_exc = exc
    raise last_exc or OSError(f"Unable to connect to {host}:{port}.")


class _GuardedConnectionMixin:
    """Overrides urllib3's _new_conn to validate and pin every resolved destination IP."""

    host: str
    port: int
    timeout: Any
    source_address: Any
    socket_options: Any
    _dns_host: str

    def _new_conn(self) -> socket.socket:
        try:
            addresses = resolve_host_addresses(self._dns_host, self.port)
        except UnsafeTargetError as exc:
            raise NewConnectionError(self, f"Blocked by SSRF policy: {exc}") from exc  # type: ignore[arg-type]
        except socket.gaierror as exc:
            raise NameResolutionError(self.host, self, exc) from exc  # type: ignore[arg-type]

        last_exc: OSError | None = None
        for ip_text in addresses:
            try:
                return urllib3_connection.create_connection(
                    (ip_text, self.port),
                    self.timeout,
                    source_address=self.source_address,
                    socket_options=self.socket_options,
                )
            except TimeoutError as exc:
                raise ConnectTimeoutError(
                    self,
                    f"Connection to {self.host} timed out. (connect timeout={self.timeout})",
                ) from exc
            except OSError as exc:
                last_exc = exc
        raise NewConnectionError(  # type: ignore[arg-type]
            self, f"Failed to establish a new connection: {last_exc}"
        ) from last_exc


class _GuardedHTTPConnection(_GuardedConnectionMixin, HTTPConnection):
    pass


class _GuardedHTTPSConnection(_GuardedConnectionMixin, HTTPSConnection):
    pass


class _GuardedHTTPConnectionPool(HTTPConnectionPool):
    ConnectionCls = _GuardedHTTPConnection


class _GuardedHTTPSConnectionPool(HTTPSConnectionPool):
    ConnectionCls = _GuardedHTTPSConnection


class SSRFGuardAdapter(HTTPAdapter):
    """requests transport adapter enforcing the SSRF policy on every request and redirect hop."""

    def init_poolmanager(self, *args: Any, **kwargs: Any) -> None:
        super().init_poolmanager(*args, **kwargs)
        self.poolmanager.pool_classes_by_scheme = {
            "http": _GuardedHTTPConnectionPool,
            "https": _GuardedHTTPSConnectionPool,
        }

    def proxy_manager_for(self, proxy: str, **proxy_kwargs: Any) -> Any:
        raise BlockedDestinationError("Outbound proxies are disabled for SSRF-guarded scanner sessions.")

    def send(self, request: requests.PreparedRequest, *args: Any, **kwargs: Any) -> requests.Response:
        url = request.url or ""
        try:
            parsed = urlsplit(url)
        except ValueError as exc:
            raise BlockedDestinationError(f"Malformed outbound URL: {exc}") from exc
        if parsed.scheme.lower() not in ALLOWED_URL_SCHEMES or not parsed.hostname:
            raise BlockedDestinationError("Outbound request must use http:// or https:// with a hostname.")
        if not private_targets_allowed():
            ip_literal = _parse_ip_literal(parsed.hostname)
            if (ip_literal is not None and is_blocked_ip(ip_literal)) or _is_blocked_hostname(parsed.hostname):
                raise BlockedDestinationError(
                    f"Blocked by SSRF policy: '{parsed.hostname}' is a non-public destination."
                )
        if kwargs.get("proxies"):
            kwargs["proxies"] = {}
        return super().send(request, *args, **kwargs)


def harden_session(session: requests.Session) -> requests.Session:
    """Mount SSRF-guarded adapters on an existing requests.Session (e.g. aegis-audit scanners)."""
    session.trust_env = False  # ignore HTTP(S)_PROXY env vars that would bypass IP pinning
    session.proxies.clear()
    session.max_redirects = min(int(getattr(session, "max_redirects", MAX_SCANNER_REDIRECTS)), MAX_SCANNER_REDIRECTS)
    session.mount("http://", SSRFGuardAdapter())
    session.mount("https://", SSRFGuardAdapter())
    return session


def build_guarded_session(user_agent: str | None = None) -> requests.Session:
    """Create a fresh requests.Session with SSRF protections applied."""
    session = harden_session(requests.Session())
    if user_agent:
        session.headers.update({"User-Agent": user_agent})
    return session


class _GuardedSocketNamespace:
    """Proxy for the ``socket`` module whose create_connection pins to validated public IPs."""

    create_connection = staticmethod(guarded_create_connection)

    def __getattr__(self, name: str) -> Any:
        return getattr(socket, name)


def install_socket_guard(module: Any) -> bool:
    """Route a third-party module's direct ``socket.create_connection`` calls through the SSRF guard.

    Used for aegis-audit's raw TLS certificate probe, which bypasses requests sessions.
    Idempotent; returns True if the guard is (now) active for the module.
    """
    current = getattr(module, "socket", None)
    if isinstance(current, _GuardedSocketNamespace):
        return True
    if current is socket:
        module.socket = _GuardedSocketNamespace()
        return True
    return False
