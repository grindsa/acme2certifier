# -*- coding: utf-8 -*-
"""Network utilities for acme2certifier"""

import html
import http.client
import io
import ipaddress
import socket
import ssl
import logging
import json
import re
import threading
import time
from typing import Any, List, Dict, Tuple, Union, Optional
from urllib.parse import urljoin, urlparse, urlunparse, quote
from urllib3.util import connection
import socks
import dns.resolver
import requests
from requests.adapters import HTTPAdapter
from .config import csr_certificates_search, load_config
from .validation import ipv6_chk
from .encoding import convert_string_to_byte, b64_encode
from .global_variables import USER_AGENT

# Backward-compatible alias used by existing tests that patch this symbol.
urllib3_cn = connection

_HTTP01_REDIRECT_VALIDATE_ENDED = "Helper.http01_redirect_target_validate() ended: %s"
_HTTP01_BODY_CAPPED_ENDED = "Helper._http01_read_body_capped() ended: %s"
_HTTP01_VALIDATION_TIMED_OUT = "HTTP-01 validation timed out"
# HTTP-01 key authorization is ~80–100 bytes; keep a small hard cap against
# oversize / gzip-bomb responses (M9).
HTTP01_MAX_RESPONSE_BYTES = 10 * 1024
# the only X-Forwarded-Proto values get_url() takes over as url scheme
_FORWARDED_PROTO_ALLOWED = ("http", "https")
# Upper bound for one complete HTTP-01 reply as it arrives on the connection:
# status line, headers, chunk framing, body and trailers. The body cap above is
# checked only after http.client and requests have read and parsed the whole
# header section (and looked through it for cookies).
HTTP01_MAX_WIRE_BYTES = 64 * 1024


def _caaidentities_parse(logger: logging.Logger, value: str) -> List[str]:
    """Parse caaidentities from JSON list or comma-separated string."""
    if not value:
        return []
    try:
        parsed = json.loads(value)
        if isinstance(parsed, list):
            return [str(item).strip() for item in parsed if str(item).strip()]
    except Exception:
        logger.debug("Error parsing caaidentities as json: %s", value)
    return [item.strip() for item in value.split(",") if item.strip()]


def configured_server_name_get(config_dic) -> Optional[str]:
    """Return configured server_name from DEFAULT or Directory section."""
    server_name = config_dic.get("DEFAULT", "server_name", fallback=None)
    if server_name and str(server_name).strip():
        return str(server_name).strip()
    server_name = config_dic.get("Directory", "server_name", fallback=None)
    if server_name and str(server_name).strip():
        return str(server_name).strip()
    return None


def server_name_allowed_host(server_name: str) -> Optional[str]:
    """Return host[:port] from configured server_name for Django ALLOWED_HOSTS."""
    raw = str(server_name).strip()
    if not raw:
        return None
    if "://" in raw:
        host = urlparse(raw).netloc
    else:
        host = raw.split("/", 1)[0]
    host = host.strip()
    return host or None


def server_name_configuration_validate(logger: logging.Logger, config_dic) -> None:
    """Emit startup warnings for server_name fallback and CAA alignment."""
    server_name = configured_server_name_get(config_dic)
    if not server_name:
        logger.warning(
            "No [DEFAULT] server_name configured; deriving server URL from request "
            "headers. This is not recommended for production."
        )
        return

    caa_raw = config_dic.get("Directory", "caaidentities", fallback=None)
    caaidentities = _caaidentities_parse(logger, caa_raw) if caa_raw else []
    if caaidentities and server_name not in caaidentities:
        logger.warning(
            "Configured server_name '%s' is not listed in Directory.caaidentities %s",
            server_name,
            caaidentities,
        )


def _handle_dns_exception(
    logger: logging.Logger,
    host: str,
    rrtype: str,
    error: Exception,
    errors_encountered: List[str],
) -> None:
    """Handle DNS resolution exceptions and log them appropriately"""
    error_mappings = {
        dns.resolver.NXDOMAIN: f"NXDOMAIN: {host} does not exist",
        dns.resolver.NoAnswer: f"No {rrtype} record found for {host}",
        dns.resolver.Timeout: f"DNS query timeout for {host}",
    }

    # error_detail may be handed to the ACME client inside a challenge error, so
    # it carries the class name only; the full text (resolver addresses) is logged
    error_detail = error_mappings.get(
        type(error), f"DNS resolution error: {type(error).__name__}"
    )

    logger.debug(
        "Error resolving %s with type %s: %s (%s)", host, rrtype, error_detail, error
    )
    errors_encountered.append(f"{rrtype}: {error_detail}")


def _process_dns_answers(
    logger: logging.Logger,
    answers: dns.resolver.Answer,
    catch_all: bool,
    result: Union[List[str], None],
) -> Tuple[Union[str, List[str], None], bool]:
    """Process DNS resolution answers and return appropriate result"""
    logger.debug("Helper._fqdn_resolve() got answer: %s", list(answers))
    resolved = [str(rdata) for rdata in answers]

    if not resolved:
        return result, True  # No answers found, keep searching

    if catch_all:
        if isinstance(result, list):
            result.extend(resolved)
        return result, False  # Found answers, mark as valid
    else:
        return resolved[0], False  # Return first answer and mark as valid


def _fqdn_resolve(
    logger: logging.Logger,
    req: dns.resolver.Resolver,
    host: str,
    catch_all: bool = False,
) -> Tuple[Union[str, List[str], None], bool, Optional[str]]:
    """resolve hostname with detailed error reporting"""
    logger.debug("Helper._fqdn_resolve(%s:%s)", host, catch_all)

    result = [] if catch_all else None
    invalid = True
    errors_encountered = []

    for rrtype in ["A", "AAAA"]:
        try:
            answers = req.resolve(host, rrtype)
            temp_result, temp_invalid = _process_dns_answers(
                logger, answers, catch_all, result
            )

            if not temp_invalid:  # Only update if we got valid results
                result = temp_result
                invalid = False
                if not catch_all:
                    break  # Early exit for non-catch-all successful resolution
        except (
            dns.resolver.NXDOMAIN,
            dns.resolver.NoAnswer,
            dns.resolver.Timeout,
            Exception,
        ) as err:
            _handle_dns_exception(logger, host, rrtype, err, errors_encountered)

    # Combine errors if resolution failed
    error_msg = (
        "; ".join(errors_encountered) if invalid and errors_encountered else None
    )

    logger.debug(
        "Helper._fqdn_resolve(%s) ended with: %s, %s, error: %s",
        host,
        result,
        invalid,
        error_msg,
    )
    return (result, invalid, error_msg)


def fqdn_resolve(
    logger: logging.Logger, host: str, dnssrv: List[str] = None, catch_all: bool = False
) -> Tuple[Union[str, List[str], None], bool, Optional[str]]:
    """dns resolver with error reporting"""
    logger.debug("Helper.fqdn_resolve(%s catch_all: %s)", host, catch_all)
    req = dns.resolver.Resolver()

    if dnssrv:
        # add specific dns server
        req.nameservers = dnssrv
    # resolve hostname (including short/unqualified names)
    result, invalid, error_msg = _fqdn_resolve(logger, req, host, catch_all=catch_all)

    logger.debug(
        "Helper.fqdn_resolve(%s) ended with: %s, %s, error: %s",
        host,
        result,
        invalid,
        error_msg,
    )
    return (result, invalid, error_msg)


def ptr_resolve(
    logger: logging.Logger, ip_address: str, dnssrv: List[str] = None
) -> Tuple[str, bool]:
    """reverse dns resolver"""
    logger.debug("Helper.ptr_resolve(%s)", ip_address)
    req = dns.resolver.Resolver()
    invalid = True

    if dnssrv:
        # add specific dns server
        req.nameservers = dnssrv
    try:
        reversed_dns = dns.reversename.from_address(ip_address)
        answers = req.resolve(reversed_dns, "PTR")
        result = str(answers[0])[:-1]  # remove trailing dot
        invalid = False
    except Exception as err:
        logger.debug("Error while resolving %s: %s", ip_address, err)
        result = None

    logger.debug("Helper.ptr_resolve(%s) ended with: %s", ip_address, result)
    return result, invalid


def dns_server_list_load() -> List[str]:
    """load dns-server from config file"""
    config_dic = load_config()

    # define default dns servers
    default_dns_server_list = ["9.9.9.9", "8.8.8.8"]  # NOSONAR

    if "Challenge" in config_dic:
        if "dns_server_list" in config_dic["Challenge"]:
            try:
                dns_server_list = json.loads(config_dic["Challenge"]["dns_server_list"])
            except Exception:
                dns_server_list = default_dns_server_list
        else:
            dns_server_list = default_dns_server_list
    else:
        dns_server_list = default_dns_server_list

    return dns_server_list


# Thread-local flag for custom-DNS urllib3 connects (avoids process-global
# create_connection swap races). Wrapper is installed once; inactive when unset.
_dns_connect_tls = threading.local()
_dns_connect_install_lock = threading.Lock()
_dns_connect_wrapper_installed = False
# Per thread: the RequestDeadline of the HTTP request this thread is running.
_request_deadline_tls = threading.local()


def _first_resolved_address(
    resolved: Optional[Union[str, List[str]]], fallback: str
) -> str:
    """Pick a single connect address from fqdn_resolve output."""
    if isinstance(resolved, list):
        return resolved[0] if resolved else fallback
    if isinstance(resolved, str) and resolved:
        return resolved
    return fallback


class RequestDeadline:
    """Upper bound on the total duration of an outbound HTTP request.

    The timeout handed to requests is applied to each ``recv()`` on its own,
    so a peer that sends its response headers or body a byte at a time never
    exceeds it. While this guard is active, every socket that urllib3 connects
    in the calling thread is registered with it and shut down when *timeout*
    seconds are over, which ends the read that is blocked on it. Connections
    that were opened before the guard became active are not covered.
    """

    def __init__(self, timeout: float) -> None:
        self.expired = False
        self._outer: Optional["RequestDeadline"] = None
        self._socks: List[socket.socket] = []
        self._lock = threading.Lock()
        self._timer = threading.Timer(timeout, self._expire)
        self._timer.daemon = True

    def __enter__(self) -> "RequestDeadline":
        _ensure_custom_dns_connect_wrapper()
        self._outer = getattr(_request_deadline_tls, "active", None)
        _request_deadline_tls.active = self
        self._timer.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        _request_deadline_tls.active = self._outer
        self._timer.cancel()
        with self._lock:
            for sock in self._socks:
                sock.close()
            self._socks = []

    def watch(self, sock: socket.socket) -> None:
        """Register a connected socket of the request."""
        # Hold a duplicate of the descriptor: wrapping the socket in TLS
        # detaches the original object, and the duplicate is ours to close.
        sock = socket.fromfd(sock.fileno(), sock.family, sock.type, sock.proto)
        with self._lock:
            self._socks.append(sock)
            if self.expired:
                self._shutdown(sock)

    def _expire(self) -> None:
        with self._lock:
            self.expired = True
            for sock in self._socks:
                self._shutdown(sock)

    @staticmethod
    def _shutdown(sock: socket.socket) -> None:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            # the connection is gone already
            pass


def _request_deadline_watch(sock: socket.socket) -> socket.socket:
    """Hand a new socket to the RequestDeadline of this thread, if there is one."""
    deadline = getattr(_request_deadline_tls, "active", None)
    if deadline is not None:
        deadline.watch(sock)
    return sock


def _thread_local_create_connection(address, *args, **kwargs):  # pragma: no cover
    """urllib3 create_connection that optionally uses configured DNS servers."""
    host, port = address
    if getattr(_dns_connect_tls, "use_custom_dns", False):
        dns_server_list = dns_server_list_load()
        resolved, _invalid, _error = fqdn_resolve(host, dns_server_list)
        host = _first_resolved_address(resolved, host)
    # pylint: disable=W0212
    return _request_deadline_watch(
        connection._orig_create_connection((host, port), *args, **kwargs)
    )


def _thread_local_socks_create_connection(
    *args: Any, **kwargs: Any
) -> socket.socket:  # pragma: no cover
    """PySocks create_connection, which urllib3 calls for SOCKS proxies."""
    # pylint: disable=W0212
    return _request_deadline_watch(socks._orig_create_connection(*args, **kwargs))


def _ensure_custom_dns_connect_wrapper() -> None:
    """Install the thread-local urllib3/PySocks create_connection wrappers once."""
    global _dns_connect_wrapper_installed
    if _dns_connect_wrapper_installed:
        return
    with _dns_connect_install_lock:
        if _dns_connect_wrapper_installed:
            return
        # pylint: disable=W0212
        if getattr(connection, "_orig_create_connection", None) is None:
            connection._orig_create_connection = connection.create_connection
        connection.create_connection = _thread_local_create_connection
        if getattr(socks, "_orig_create_connection", None) is None:
            socks._orig_create_connection = socks.create_connection
        socks.create_connection = _thread_local_socks_create_connection
        _dns_connect_wrapper_installed = True


def patched_create_connection(address: List[str], *args, **kwargs):  # pragma: no cover
    """Resolve via configured DNS then connect (legacy entry point / tests)."""
    _ensure_custom_dns_connect_wrapper()
    host, port = address
    dns_server_list = dns_server_list_load()
    resolved, _invalid, _error = fqdn_resolve(host, dns_server_list)
    hostname = _first_resolved_address(resolved, host)
    # pylint: disable=W0212
    return connection._orig_create_connection((hostname, port), *args, **kwargs)


def proxy_url_for_log(proxy_server: Any) -> Any:
    """Return a proxy URL safe for debug logs, with userinfo removed."""
    if not isinstance(proxy_server, str) or "@" not in proxy_server:
        return proxy_server
    if "://" in proxy_server:
        proto, rest = proxy_server.split("://", 1)
        _userinfo, hostport = rest.rsplit("@", 1)
        return f"{proto}://***@{hostport}"
    _userinfo, hostport = proxy_server.rsplit("@", 1)
    return f"***@{hostport}"


def proxy_check(
    logger: logging.Logger, fqdn: str, proxy_server_list: Dict[str, str]
) -> str:
    """check proxy server"""
    logger.debug("Helper.proxy_check(%s)", fqdn)

    # remove leading *.
    proxy_server_list_new = {
        k.replace("*.", ""): v for k, v in proxy_server_list.items()
    }

    proxy = None
    for regex in sorted(proxy_server_list_new.keys(), reverse=True):
        if regex != "*":
            regex_compiled = re.compile(regex)
            if bool(regex_compiled.search(fqdn)):
                # parameter is in - set flag accordingly and stop loop
                proxy = proxy_server_list_new[regex]
                logger.debug(
                    "Helper.proxy_check() match found: fqdn: %s, regex: %s", fqdn, regex
                )
                break

    if "*" in proxy_server_list_new and not proxy:
        logger.debug("Helper.proxy_check() wildcard match found: fqdn: %s", fqdn)
        proxy = proxy_server_list_new["*"]

    logger.debug("Helper.proxy_check() ended with %s", proxy_url_for_log(proxy))
    return proxy


def url_get_with_own_dns(
    logger: logging.Logger, url: str, verify: bool = True
) -> Tuple[Optional[str], int, Optional[str]]:
    """request by using an own dns resolver"""
    logger.debug("Helper.url_get_with_own_dns(%s)", url)
    _ensure_custom_dns_connect_wrapper()
    _dns_connect_tls.use_custom_dns = True
    try:
        req = requests.get(
            url,
            verify=verify,
            headers={
                "Connection": "close",
                "Accept-Encoding": "gzip",
                "User-Agent": USER_AGENT,
            },
            timeout=20,
        )
        result = req.text
        status_code = req.status_code
        if status_code != 200:
            error_msg = f"{url} {req.reason}"
        else:
            error_msg = None
    except Exception as err_:
        result = None
        status_code = 500
        error_msg = (
            f"Could not get URL by using the configured DNS servers: {str(err_)}"
        )
        logger.error(error_msg)
    finally:
        _dns_connect_tls.use_custom_dns = False
    return result, status_code, error_msg


def allowed_gai_family():
    """set family"""
    family = socket.AF_INET  # force IPv4
    return family


# Thread-local flag for the IPv4-only retry (avoids process-global
# allowed_gai_family swap races). Wrapper is installed once; inactive when unset.
_gai_family_tls = threading.local()
_gai_family_install_lock = threading.Lock()
_gai_family_wrapper_installed = False


def _thread_local_allowed_gai_family() -> int:
    """urllib3 allowed_gai_family that optionally pins the calling thread to IPv4."""
    if getattr(_gai_family_tls, "force_ipv4", False):
        return allowed_gai_family()
    # pylint: disable=W0212
    return connection._orig_allowed_gai_family()


def _ensure_ipv4_fallback_wrapper() -> None:
    """Install the thread-local urllib3 allowed_gai_family wrapper once."""
    global _gai_family_wrapper_installed
    if _gai_family_wrapper_installed:
        return
    with _gai_family_install_lock:
        if _gai_family_wrapper_installed:
            return
        # pylint: disable=W0212
        if getattr(connection, "_orig_allowed_gai_family", None) is None:
            connection._orig_allowed_gai_family = connection.allowed_gai_family
        connection.allowed_gai_family = _thread_local_allowed_gai_family
        _gai_family_wrapper_installed = True


def url_get_with_default_dns(
    logger: logging.Logger,
    url: str,
    proxy_list: Dict[str, str],
    verify: bool,
    timeout: int,
) -> Tuple[Optional[str], int, Optional[str]]:
    """http get with default dns server"""
    logger.debug(
        "Helper.url_get_with_default_dns(%s) vrf=%s, timout:%s", url, verify, timeout
    )

    # we need to tweak headers and url for ipv6 addresse
    headers, url = v6_adjust(logger, url)
    try:
        req = requests.get(
            url, verify=verify, timeout=timeout, headers=headers, proxies=proxy_list
        )
        result = req.text
        status_code = req.status_code
        if status_code != 200:
            error_msg = f"{url} {req.reason}"
        else:
            error_msg = None

    except Exception as err_:
        logger.debug("Helper.url_get_with_default_dns(%s): error", err_)
        # force fallback to ipv4
        logger.debug("Helper.url_get_with_default_dns(%s): fallback to v4", url)
        _ensure_ipv4_fallback_wrapper()
        _gai_family_tls.force_ipv4 = True
        try:
            req = requests.get(
                url,
                verify=verify,
                timeout=timeout,
                headers={
                    "Connection": "close",
                    "Accept-Encoding": "gzip",
                    "User-Agent": USER_AGENT,
                },
                proxies=proxy_list,
            )
            result = req.text
            status_code = req.status_code
            if status_code != 200:
                error_msg = f"{url} {req.reason}"
            else:
                error_msg = None
        except requests.exceptions.ReadTimeout as _errex:
            logger.debug("Helper.url_get_with_default_dns(%s): read timeout", url)
            result = None
            status_code = 500
            error_msg = f"Could not fetch URL: {url} - Read timeout."
            logger.error(error_msg)
        except requests.exceptions.ConnectionError as _errex:
            logger.debug("Helper.url_get_with_default_dns(%s): connection error", url)
            result = None
            status_code = 500
            error_msg = f"Could not fetch URL: {url} - Connection error."
            logger.error(error_msg)
        except Exception as err:
            logger.debug("Helper.url_get_with_default_dns(%s): other error", url)
            result = None
            status_code = 500
            error_msg = f"Could not fetch URL: {url}"
            logger.error(err)  # NOSONAR
        finally:
            _gai_family_tls.force_ipv4 = False

    return result, status_code, error_msg


def url_get(
    logger: logging.Logger,
    url: str,
    dns_server_list: List[str] = None,
    proxy_server=None,
    verify=True,
    timeout=20,
    http01_restrict_redirects: bool = False,
    max_redirects: int = 5,
    allow_ip_redirect: bool = False,
    block_private: bool = False,
) -> Tuple[Optional[str], int, Optional[str]]:
    """http get with enhanced error reporting

    When ``http01_restrict_redirects`` is True (HTTP-01 challenge validation
    only), redirects are followed under ACME-safe constraints instead of the
    requests default.
    """
    logger.debug("Helper.url_get(%s) vrf=%s, timout:%s", url, verify, timeout)
    # pylint: disable=w0621
    if http01_restrict_redirects:
        logger.debug("Helper.url_get() http01_restrict_redirects is True")
        result, status_code, error_msg = _url_get_http01(
            logger,
            url,
            dns_server_list=dns_server_list,
            proxy_server=proxy_server,
            verify=verify,
            timeout=timeout,
            max_redirects=max_redirects,
            allow_ip_redirect=allow_ip_redirect,
            block_private=block_private,
            pinned_ips=None,
            initial_host=None,
        )
    elif dns_server_list and not proxy_server:
        logger.debug("Helper.url_get() dns_server_list and not proxy_server")
        result, status_code, error_msg = url_get_with_own_dns(logger, url, verify)
    else:
        logger.debug("Helper.url_get() else")
        # configure proxy servers if specified
        if proxy_server:
            proxy_list = {"http": proxy_server, "https": proxy_server}
        else:
            proxy_list = {}
        result, status_code, error_msg = url_get_with_default_dns(
            logger, url, proxy_list, verify, timeout
        )

    logger.debug(
        "Helper.url_get() ended with status: %s, error: %s", status_code, error_msg
    )
    return result, status_code, error_msg


def normalize_resolved_ips(
    resolved: Optional[Union[str, List[str]]],
) -> List[str]:
    """Normalize fqdn_resolve output to a list of IP strings."""
    if resolved is None:
        return []
    if isinstance(resolved, str):
        return [resolved] if resolved else []
    return [ip for ip in resolved if ip]


def filter_http01_target_ips(
    logger: logging.Logger,
    ips: List[str],
    block_private: bool = False,
) -> Tuple[List[str], Optional[str]]:
    """Filter candidate IPs for HTTP-01 fetches.

    Default (block_private=False): keep all parseable addresses (enterprise-friendly).
    Strict (block_private=True): keep only global (public) addresses.
    IPv4 addresses are preferred over IPv6 for connection attempts.
    """
    logger.debug(
        "Helper.filter_http01_target_ips(block_private=%s): %s", block_private, ips
    )
    allowed_v4: List[str] = []
    allowed_v6: List[str] = []
    for ip_str in ips:
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            logger.debug(
                "Helper.filter_http01_target_ips(): skipping invalid IP %s", ip_str
            )
            continue
        # ::ffff:a.b.c.d is dialled as plain IPv4 to a.b.c.d - rate that address,
        # as is_global of the IPv6 form differs between Python versions
        target = getattr(addr, "ipv4_mapped", None) or addr
        if block_private and not target.is_global:
            logger.debug(
                "Helper.filter_http01_target_ips(): rejecting non-global IP %s", ip_str
            )
            continue
        if isinstance(addr, ipaddress.IPv4Address):
            allowed_v4.append(str(addr))
        else:
            allowed_v6.append(str(addr))

    allowed = allowed_v4 + allowed_v6
    if not allowed:
        error_msg = "No allowed address for HTTP-01 validation"
        logger.debug("Helper.filter_http01_target_ips() ended with: %s", error_msg)
        return [], error_msg

    logger.debug("Helper.filter_http01_target_ips() ended with: %s", allowed)
    return allowed, None


def _http_url_host(host: str) -> str:
    """Bracket IPv6 literals for use in an HTTP URL authority."""
    try:
        addr = ipaddress.ip_address(host)
        return f"[{host}]" if isinstance(addr, ipaddress.IPv6Address) else host
    except ValueError:
        return host


def _http_host_header(host: str) -> str:
    """Host header value for the logical HTTP-01 identifier."""
    return _http_url_host(host)


def _http01_path_with_query(parsed) -> str:
    """Path (+ query) for a pinned HTTP-01 connect URL."""
    path = parsed.path or "/"
    if parsed.query:
        return f"{path}?{parsed.query}"
    return path


def _http01_redirect_structure_error(parsed) -> Optional[str]:
    """Return an error if scheme/userinfo/host/port are not ACME-safe."""
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return f"HTTP-01 redirect scheme not allowed: {scheme or '(none)'}"
    if parsed.username is not None or parsed.password is not None:
        return "HTTP-01 redirect must not include userinfo"
    if not parsed.hostname:
        return "HTTP-01 redirect is missing a hostname"
    port = parsed.port
    if scheme == "http" and port is not None and port != 80:
        return f"HTTP-01 redirect port not allowed for http: {port}"
    if scheme == "https" and port is not None and port != 443:
        return f"HTTP-01 redirect port not allowed for https: {port}"
    return None


def _http01_host_is_ip(host: str) -> bool:
    """True when host is a literal IP address."""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _http01_redirect_candidate_ips(
    logger: logging.Logger,
    host: str,
    *,
    allow_ip: bool,
    dns_server_list: Optional[List[str]],
) -> Tuple[List[str], Optional[str]]:
    """Resolve redirect host to candidate connect IPs."""
    logger.debug("Helper._http01_redirect_candidate_ips(%s)", host)
    if _http01_host_is_ip(host):
        if not allow_ip:
            return [], "HTTP-01 redirect to IP address is not allowed"
        return [host], None

    resolved, invalid, resolve_error = fqdn_resolve(
        logger, host, dns_server_list, catch_all=True
    )
    if invalid:
        return [], resolve_error or f"DNS resolution failed for {host}"
    logger.debug("Helper._http01_redirect_candidate_ips() ended with: %s", resolved)
    return normalize_resolved_ips(resolved), None


def http01_redirect_target_validate(
    logger: logging.Logger,
    target_url: str,
    *,
    allow_ip: bool = False,
    block_private: bool = False,
    dns_server_list: Optional[List[str]] = None,
) -> Tuple[Optional[str], List[str], Optional[str]]:
    """Validate an HTTP-01 redirect target URL.

    Returns ``(hostname, allowed_ips, error_msg)``. Hostname is suitable for
    the Host header / logical URL; allowed_ips are filtered connect peers.
    """
    logger.debug("Helper.http01_redirect_target_validate(%s)", target_url)
    parsed = urlparse(target_url)
    structure_error = _http01_redirect_structure_error(parsed)
    if structure_error:
        logger.debug(_HTTP01_REDIRECT_VALIDATE_ENDED, structure_error)
        return None, [], structure_error

    host = parsed.hostname or ""
    candidate_ips, resolve_error = _http01_redirect_candidate_ips(
        logger,
        host,
        allow_ip=allow_ip,
        dns_server_list=dns_server_list,
    )
    if resolve_error:
        logger.debug(_HTTP01_REDIRECT_VALIDATE_ENDED, resolve_error)
        return None, [], resolve_error

    allowed_ips, filter_error = filter_http01_target_ips(
        logger, candidate_ips, block_private=block_private
    )
    if filter_error or not allowed_ips:
        error_msg = filter_error or "No allowed address for HTTP-01 validation"
        logger.debug(_HTTP01_REDIRECT_VALIDATE_ENDED, error_msg)
        return None, [], error_msg

    logger.debug(
        "Helper.http01_redirect_target_validate() ended with host=%s ips=%s",
        host,
        allowed_ips,
    )
    return host, allowed_ips, None


def _http01_request_headers(host: str) -> Dict[str, str]:
    """Standard HTTP-01 request headers with logical Host.

    ``Accept-Encoding: identity`` avoids transparent gzip decompression so a
    compressed bomb cannot expand past ``HTTP01_MAX_RESPONSE_BYTES``.
    """
    return {
        "Connection": "close",
        "Accept-Encoding": "identity",
        "User-Agent": USER_AGENT,
        "Host": _http_host_header(host),
    }


def _http01_remaining_timeout(deadline: float) -> Optional[float]:
    """Seconds left until *deadline*, or None when the budget is exhausted."""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return None
    return remaining


def _http01_body_header_reject(
    logger: logging.Logger, req: Any, max_bytes: int
) -> Optional[str]:
    """Reject compressed or oversized HTTP-01 bodies from response headers."""
    content_encoding = (
        (req.headers.get("Content-Encoding") or "identity").strip().lower()
    )
    if content_encoding not in ("", "identity"):
        logger.debug(
            "Helper._http01_body_header_reject(): compressed responses are not allowed (Content-Encoding: %s)",
            content_encoding,
        )
        return (
            f"HTTP-01 compressed responses are not allowed "
            f"(Content-Encoding: {content_encoding})"
        )

    content_length = req.headers.get("Content-Length")
    if content_length is None:
        return None
    try:
        if int(content_length) > max_bytes:
            return f"HTTP-01 response exceeds {max_bytes} bytes"
    except ValueError:
        return None
    return None


def _http01_disable_auto_decompress(req: Any) -> None:
    """Never let urllib3 auto-decompress while streaming."""
    raw = getattr(req, "raw", None)
    if raw is None:
        return
    try:
        raw.decode_content = False
    except Exception:
        pass


def _http01_read_body_capped(
    logger: logging.Logger,
    req: Any,
    max_bytes: int = HTTP01_MAX_RESPONSE_BYTES,
) -> Tuple[Optional[str], Optional[str]]:
    """Read an HTTP-01 response body with a hard size cap. Returns (text, error)."""
    logger.debug("Helper._http01_read_body_capped(max_bytes=%s)", max_bytes)
    header_error = _http01_body_header_reject(logger, req, max_bytes)
    if header_error:
        logger.debug(_HTTP01_BODY_CAPPED_ENDED, header_error)
        req.close()
        return None, header_error

    _http01_disable_auto_decompress(req)

    chunks: List[bytes] = []
    total = 0
    try:
        for chunk in req.iter_content(chunk_size=1024):
            if not chunk:
                continue
            total += len(chunk)
            if total > max_bytes:
                error_msg = f"HTTP-01 response exceeds {max_bytes} bytes"
                logger.debug(_HTTP01_BODY_CAPPED_ENDED, error_msg)
                return None, error_msg
            chunks.append(chunk)
    except Exception as err:
        error_msg = f"HTTP-01 response read failed: {err}"
        logger.error(error_msg)
        return None, error_msg
    finally:
        req.close()

    encoding = req.encoding or "utf-8"
    try:
        text = b"".join(chunks).decode(encoding, errors="replace")
    except Exception:
        text = b"".join(chunks).decode("utf-8", errors="replace")
    logger.debug("Helper._http01_read_body_capped() ended with %s bytes", total)
    return text, None


def _http01_sni_hostname(host_header: str) -> Optional[str]:
    """Return SNI/cert hostname from Host header, or None for literal IPs."""
    if not host_header:
        return None
    host = host_header
    if host.startswith("[") and "]" in host:
        host = host[1 : host.index("]")]
    elif ":" in host:
        # host:port (IPv4/name); IPv6 without brackets is not a Host header form
        host = host.rsplit(":", 1)[0]
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        return host or None


class _Http01DeadlineReader(io.RawIOBase):
    """Raw socket reader that gives up at the HTTP-01 wall-clock deadline.

    requests/urllib3 apply ``timeout`` to each socket read on its own, so a
    peer trickling one byte per read never runs into it. Here every read is
    allowed only the time left until *deadline*, and none starts after it.
    """

    def __init__(self, sock: Any, raw: Any, deadline: float) -> None:
        super().__init__()
        self._sock = sock
        self._raw = raw
        self._deadline = deadline

    def readable(self) -> bool:
        return True

    def fileno(self) -> int:
        return self._raw.fileno()

    def readinto(self, buffer: Any) -> Optional[int]:
        remaining = _http01_remaining_timeout(self._deadline)
        if remaining is None:
            raise socket.timeout(_HTTP01_VALIDATION_TIMED_OUT)
        timeout = self._sock.gettimeout()
        if timeout is None or timeout > remaining:
            self._sock.settimeout(remaining)
        return self._raw.readinto(buffer)

    def close(self) -> None:
        self._raw.close()
        super().close()


class _Http01CappedReader(io.RawIOBase):
    """Raw reader of one HTTP-01 reply which raises beyond *limit* bytes."""

    def __init__(self, raw_fp: Any, limit: int) -> None:
        super().__init__()
        self._raw_fp = raw_fp
        self._limit = limit
        self._left = limit

    def readable(self) -> bool:
        """The stream can be read (io.BufferedReader requires it)."""
        return True

    def fileno(self) -> int:
        """File descriptor of the underlying connection."""
        return self._raw_fp.fileno()

    def readinto(self, buffer: Any) -> Optional[int]:
        """Do a single read on the connection and account for its bytes."""
        # readinto1: take what is there; do not wait until the buffer is full
        readinto1 = getattr(self._raw_fp, "readinto1", None)
        if readinto1 is not None:
            count = readinto1(buffer)
        else:
            count = self._raw_fp.readinto(buffer)
        self._left -= count or 0
        if self._left < 0:
            raise http.client.HTTPException(
                f"HTTP-01 reply exceeds {self._limit} bytes"
            )
        return count

    def close(self) -> None:
        """Close the file object of the connection together with the reader."""
        try:
            self._raw_fp.close()
        finally:
            super().close()


def _http01_deadline_connection_cls(base: Any, deadline: float) -> Any:
    """Derive a urllib3 connection class whose responses are read until *deadline*."""

    class _Http01DeadlineResponse(http.client.HTTPResponse):
        def __init__(self, sock: Any, *args: Any, **kwargs: Any) -> None:
            super().__init__(sock, *args, **kwargs)
            self.fp = io.BufferedReader(
                _Http01CappedReader(
                    _Http01DeadlineReader(sock, self.fp.detach(), deadline),
                    HTTP01_MAX_WIRE_BYTES,
                )
            )

    class _Http01DeadlineConnection(base):
        http01_deadline = deadline
        response_class = _Http01DeadlineResponse

    return _Http01DeadlineConnection


class _Http01DeadlineAdapter(HTTPAdapter):
    """Adapter limiting header and body reads to a monotonic *deadline*."""

    def __init__(self, deadline: Optional[float] = None, **kwargs: Any) -> None:
        self._http01_deadline = deadline
        super().__init__(**kwargs)

    def _http01_deadline_apply(self, pool: Any) -> Any:
        if self._http01_deadline is not None and not hasattr(
            pool.ConnectionCls, "http01_deadline"
        ):
            pool.ConnectionCls = _http01_deadline_connection_cls(
                pool.ConnectionCls, self._http01_deadline
            )
        return pool

    def get_connection_with_tls_context(self, *args: Any, **kwargs: Any) -> Any:
        return self._http01_deadline_apply(
            super().get_connection_with_tls_context(*args, **kwargs)
        )

    def get_connection(self, *args: Any, **kwargs: Any) -> Any:
        # older requests (before 2.32) selects the connection pool through this hook
        return self._http01_deadline_apply(super().get_connection(*args, **kwargs))


class _HostHeaderSSLAdapter(_Http01DeadlineAdapter):
    """HTTPS adapter: dial by IP but use Host header for SNI / cert hostname.

    Plain ``requests.get('https://<ip>', headers={'Host': name})`` sends SNI as
    the IP, which breaks HTTP-01 redirects to HTTPS virtual hosts.
    """

    def send(self, request, **kwargs):
        host_header = None
        for header, value in request.headers.items():
            if header.lower() == "host":
                host_header = value
                break
        pool_kw = self.poolmanager.connection_pool_kw
        sni = _http01_sni_hostname(host_header) if host_header else None
        if sni:
            pool_kw["server_hostname"] = sni
            pool_kw["assert_hostname"] = sni
        else:
            pool_kw.pop("server_hostname", None)
            pool_kw.pop("assert_hostname", None)
        return super().send(request, **kwargs)


class _Http01Session(requests.Session):
    """Session that leaves the body of a redirect response on the socket.

    ``allow_redirects=False`` and ``stream=True`` are not enough: to fill in
    ``Response.next`` requests still reads, and transparently decompresses, the
    whole body of a redirect response. Announcing no redirect target skips that
    step; ``Response.is_redirect`` and the ``Location`` header stay as they are.
    """

    def get_redirect_target(self, resp: Any) -> Optional[str]:
        """Always None: the caller validates and follows redirects on its own."""
        return None


def _http01_single_get(
    logger: logging.Logger,
    connect_url: str,
    headers: Dict[str, str],
    *,
    verify: bool,
    timeout: float,
    proxies: Dict[str, str],
    deadline: Optional[float] = None,
) -> Tuple[Optional[Any], int, Optional[str]]:
    """One HTTP GET with redirects disabled. Returns (response, status, error).

    Uses ``stream=True`` so the caller can enforce ``HTTP01_MAX_RESPONSE_BYTES``.
    The session takes no more than ``HTTP01_MAX_WIRE_BYTES`` of the reply.
    No read of the response (headers or streamed body) goes past *deadline*,
    a ``time.monotonic()`` value; without one it is *timeout* seconds from now.
    """
    logger.debug("Helper._http01_single_get(%s)", connect_url)
    if deadline is None:
        deadline = time.monotonic() + timeout
    is_https = connect_url.lower().startswith("https:")
    session = _Http01Session()
    try:
        if is_https and _http01_sni_hostname(headers.get("Host", "")):
            # Pin to IP in the URL while presenting the logical name via SNI.
            adapter = _HostHeaderSSLAdapter(deadline)
        else:
            adapter = _Http01DeadlineAdapter(deadline)
        session.mount("https://" if is_https else "http://", adapter)
        req = session.get(
            connect_url,
            verify=verify,
            timeout=timeout,
            headers=headers,
            proxies=proxies,
            allow_redirects=False,
            stream=True,
        )
        return req, req.status_code, None
    except requests.exceptions.ReadTimeout:
        error_msg = f"Could not fetch URL: {connect_url} - Read timeout."
        logger.error(error_msg)
        return None, 500, error_msg
    except requests.exceptions.ConnectionError:
        error_msg = f"Could not fetch URL: {connect_url} - Connection error."
        logger.error(error_msg)
        return None, 500, error_msg
    except Exception as err:
        error_msg = f"Could not fetch URL: {connect_url}: {err}"
        logger.error(error_msg)
        return None, 500, error_msg
    finally:
        session.close()


_HTTP01_GET_ENDED = "Helper._url_get_http01() ended: %s"


def _http01_status_error(url: str, req: Any, status_code: int) -> Optional[str]:
    """Non-200 responses keep a short URL + reason detail."""
    if status_code == 200:
        return None
    return f"{url} {req.reason}"


def _http01_fetch_via_pins(
    logger: logging.Logger,
    parsed,
    hop_ips: List[str],
    headers: Dict[str, str],
    *,
    verify: bool,
    timeout: float,
    deadline: float,
) -> Tuple[Optional[Any], int, Optional[str]]:
    """GET via each pinned peer IP until one connects."""
    logger.debug("Helper._http01_fetch_via_pins(%s)", hop_ips)
    last_error: Optional[str] = "No pinned IP addresses provided"
    last_status = 500
    for ip_str in hop_ips:
        remaining = _http01_remaining_timeout(deadline)
        if remaining is None:
            last_error = _HTTP01_VALIDATION_TIMED_OUT
            last_status = 500
            break
        try:
            ipaddress.ip_address(ip_str)
        except ValueError:
            last_error = f"Invalid pinned IP: {ip_str}"
            continue
        connect_url = (
            f"{parsed.scheme}://{_http_url_host(ip_str)}"
            f"{_http01_path_with_query(parsed)}"
        )
        req, status_code, error_msg = _http01_single_get(
            logger,
            connect_url,
            headers,
            verify=verify,
            timeout=min(timeout, remaining),
            proxies={},
            deadline=deadline,
        )
        if req is not None:
            logger.debug(
                "Helper._url_get_http01() connected via %s status=%s",
                ip_str,
                status_code,
            )
            return req, status_code, _http01_status_error(connect_url, req, status_code)
        last_status = status_code
        last_error = error_msg
    logger.debug("Helper._http01_fetch_via_pins() ended with: %s", last_error)
    return None, last_status, last_error


def _http01_fetch_via_hostname(
    logger: logging.Logger,
    logical_url: str,
    headers: Dict[str, str],
    *,
    dns_server_list: Optional[List[str]],
    proxy_server: Optional[str],
    proxies: Dict[str, str],
    verify: bool,
    timeout: float,
    deadline: float,
) -> Tuple[Optional[Any], int, Optional[str]]:
    """GET the logical URL (proxy and/or custom DNS resolver)."""
    logger.debug("Helper._http01_fetch_via_hostname(%s)", logical_url)
    remaining = _http01_remaining_timeout(deadline)
    if remaining is None:
        return None, 500, _HTTP01_VALIDATION_TIMED_OUT
    use_custom_dns = bool(dns_server_list) and not proxy_server
    if use_custom_dns:
        _ensure_custom_dns_connect_wrapper()
        _dns_connect_tls.use_custom_dns = True
    try:
        req, status_code, error_msg = _http01_single_get(
            logger,
            logical_url,
            headers,
            verify=verify,
            timeout=min(timeout, remaining),
            proxies=proxies,
            deadline=deadline,
        )
    finally:
        if use_custom_dns:
            _dns_connect_tls.use_custom_dns = False
    if req is None:
        return None, status_code, error_msg
    logger.debug("Helper._http01_fetch_via_hostname() ended with: %s", status_code)
    return req, status_code, _http01_status_error(logical_url, req, status_code)


def _http01_next_redirect_target(
    logger: logging.Logger,
    logical_url: str,
    req: Any,
    *,
    redirects_followed: int,
    max_redirects: int,
    allow_ip_redirect: bool,
    block_private: bool,
    dns_server_list: Optional[List[str]],
) -> Tuple[Optional[str], Optional[str], List[str], Optional[str]]:
    """Validate redirect hop. Returns (url, host, ips, error)."""
    logger.debug("Helper._http01_next_redirect_target(%s)", logical_url)
    if redirects_followed >= max_redirects:
        error_msg = f"HTTP-01 redirect limit exceeded ({max_redirects})"
        logger.debug(_HTTP01_GET_ENDED, error_msg)
        return None, None, [], error_msg

    location = req.headers.get("Location")
    if not location:
        error_msg = "HTTP-01 redirect missing Location header"
        logger.debug(_HTTP01_GET_ENDED, error_msg)
        return None, None, [], error_msg

    next_logical = urljoin(logical_url, location)
    next_host, next_ips, validate_error = http01_redirect_target_validate(
        logger,
        next_logical,
        allow_ip=allow_ip_redirect,
        block_private=block_private,
        dns_server_list=dns_server_list,
    )
    if validate_error or not next_host or not next_ips:
        error_msg = validate_error or "Invalid HTTP-01 redirect target"
        logger.debug(_HTTP01_GET_ENDED, error_msg)
        return None, None, [], error_msg
    logger.debug("Helper._http01_next_redirect_target() ended with: %s", next_logical)
    return next_logical, next_host, next_ips, None


def _http01_fetch_hop(
    logger: logging.Logger,
    *,
    use_pinning: bool,
    parsed,
    hop_ips: List[str],
    logical_url: str,
    host: str,
    dns_server_list: Optional[List[str]],
    proxy_server: Optional[str],
    proxies: Dict[str, str],
    verify: bool,
    timeout: float,
    deadline: float,
) -> Tuple[Optional[Any], int, Optional[str]]:
    """Fetch one HTTP-01 hop via pinned IPs or logical hostname."""
    logger.debug("Helper._http01_fetch_hop(%s)", use_pinning)
    headers = _http01_request_headers(host)
    if use_pinning:
        logger.debug("Helper._http01_fetch_hop() use_pinning is True")
        return _http01_fetch_via_pins(
            logger,
            parsed,
            hop_ips,
            headers,
            verify=verify,
            timeout=timeout,
            deadline=deadline,
        )
    logger.debug("Helper._http01_fetch_hop() use_pinning is False")
    return _http01_fetch_via_hostname(
        logger,
        logical_url,
        headers,
        dns_server_list=dns_server_list,
        proxy_server=proxy_server,
        proxies=proxies,
        verify=verify,
        timeout=timeout,
        deadline=deadline,
    )


def _http01_finalize_response(
    logger: logging.Logger, req: Any, last_status: int, last_error: Optional[str]
) -> Tuple[Optional[str], int, Optional[str]]:
    """Read the final non-redirect HTTP-01 response body."""
    body, body_error = _http01_read_body_capped(logger, req)
    if body_error:
        logger.debug(_HTTP01_GET_ENDED, body_error)
        return None, 500, body_error
    logger.debug(
        "Helper._url_get_http01() ended with status: %s, error: %s",
        last_status,
        last_error,
    )
    return body, last_status, last_error


def _url_get_http01(
    logger: logging.Logger,
    logical_url: str,
    *,
    dns_server_list: Optional[List[str]] = None,
    proxy_server: Optional[str] = None,
    verify: bool = False,
    timeout: int = 20,
    max_redirects: int = 5,
    allow_ip_redirect: bool = False,
    block_private: bool = False,
    pinned_ips: Optional[List[str]] = None,
    initial_host: Optional[str] = None,
) -> Tuple[Optional[str], int, Optional[str]]:
    """HTTP-01 GET with constrained redirect following and optional DNS pinning.

    Enforces a shared wall-clock budget of ``timeout`` seconds across all hops
    and caps the final response body at ``HTTP01_MAX_RESPONSE_BYTES``.
    """
    logger.debug(
        "Helper._url_get_http01(%s, max_redirects=%s, allow_ip=%s, block_private=%s)",
        logical_url,
        max_redirects,
        allow_ip_redirect,
        block_private,
    )
    max_redirects = max(0, max_redirects)
    hop_timeout = float(max(timeout, 0))
    deadline = time.monotonic() + hop_timeout
    proxies = {"http": proxy_server, "https": proxy_server} if proxy_server else {}

    parsed = urlparse(logical_url)
    host = initial_host or parsed.hostname or ""
    if not host:
        return None, 500, "HTTP-01 URL is missing a hostname"

    use_pinning = bool(pinned_ips) and not proxy_server
    hop_ips: List[str] = list(pinned_ips) if use_pinning else []
    redirects_followed = 0

    while True:
        if _http01_remaining_timeout(deadline) is None:
            return None, 500, _HTTP01_VALIDATION_TIMED_OUT

        req, last_status, last_error = _http01_fetch_hop(
            logger,
            use_pinning=use_pinning,
            parsed=parsed,
            hop_ips=hop_ips,
            logical_url=logical_url,
            host=host,
            dns_server_list=dns_server_list,
            proxy_server=proxy_server,
            proxies=proxies,
            verify=verify,
            timeout=hop_timeout,
            deadline=deadline,
        )
        if req is None:
            return None, last_status, last_error

        if not req.is_redirect:
            return _http01_finalize_response(logger, req, last_status, last_error)

        next_logical, next_host, next_ips, redirect_error = (
            _http01_next_redirect_target(
                logger,
                logical_url,
                req,
                redirects_followed=redirects_followed,
                max_redirects=max_redirects,
                allow_ip_redirect=allow_ip_redirect,
                block_private=block_private,
                dns_server_list=dns_server_list,
            )
        )
        req.close()
        if redirect_error or not next_logical or not next_host:
            return None, 500, redirect_error

        logical_url = next_logical
        parsed = urlparse(logical_url)
        host = next_host
        hop_ips = next_ips
        use_pinning = not proxy_server
        redirects_followed += 1
        logger.debug(
            "Helper._url_get_http01() following redirect #%s to %s",
            redirects_followed,
            logical_url,
        )


def url_get_dns_pinned(
    logger: logging.Logger,
    host: str,
    path: str,
    pinned_ips: List[str],
    verify: bool = True,
    timeout: int = 20,
    max_redirects: int = 5,
    allow_ip_redirect: bool = False,
    block_private: bool = False,
    dns_server_list: Optional[List[str]] = None,
) -> Tuple[Optional[str], int, Optional[str]]:
    """HTTP GET to a pinned peer IP while keeping the logical Host header.

    Uses ``http://<pinned-ip>/...`` with ``Host: <host>`` so the TCP peer is
    bound without a process-global urllib3 ``create_connection`` monkey-patch
    (avoids cross-request pin races). Proxy-based HTTP-01 skips this helper.

    Redirects are followed only under HTTP-01 constraints (http/https, ports
    80/443, per-hop IP filtering, optional IP Location policy).
    """
    logger.debug(
        "Helper.url_get_dns_pinned(host=%s, path=%s, ips=%s)", host, path, pinned_ips
    )
    if not path.startswith("/"):
        path = f"/{path}"

    # RFC 8555 §8.3: HTTP-01 starts on http:// (port 80), not https.
    logical_url = f"http://{_http_url_host(host)}{path}"  # NOSONAR
    return _url_get_http01(
        logger,
        logical_url,
        dns_server_list=dns_server_list,
        proxy_server=None,
        verify=verify,
        timeout=timeout,
        max_redirects=max_redirects,
        allow_ip_redirect=allow_ip_redirect,
        block_private=block_private,
        pinned_ips=pinned_ips,
        initial_host=host,
    )


def txt_get(logger: logging.Logger, fqdn: str, dns_srv: List[str] = None) -> List[str]:
    """dns query to get the TXt record"""
    logger.debug("Helper.txt_get(%s: %s)", fqdn, dns_srv)

    if dns_srv:
        # query the configured servers via a resolver of our own and leave
        # dns.resolver.default_resolver alone - the whole process shares that one
        logger.debug("Helper.txt_get(): use custom dns servers: %s", dns_srv)
        req = dns.resolver.Resolver(configure=False)
        req.nameservers = dns_srv
        resolve = req.resolve
    else:
        resolve = dns.resolver.resolve
    txt_record_list = []
    try:
        response = resolve(fqdn, "TXT")
        for rrecord in response:
            # TXT rdata holds one or more character-strings (RFC 1035 3.3.14);
            # the record value is all of them joined, not just the first
            txt_record_list.append(b"".join(rrecord.strings))
    except Exception as err_:
        logger.error("Could not get TXT record: %s", err_)  # NOSONAR
    logger.debug("Helper.txt_get() ended with: %s", txt_record_list)
    return txt_record_list


def proxystring_convert(
    logger: logging.Logger, proxy_server: str
) -> Tuple[str, str, str]:
    """convert proxy string"""
    logger.debug("Helper.proxystring_convert(%s)", proxy_url_for_log(proxy_server))

    proxy_proto_dic = {
        "http": socks.PROXY_TYPE_HTTP,
        "socks4": socks.PROXY_TYPE_SOCKS4,
        "socks5": socks.PROXY_TYPE_SOCKS5,
    }
    try:
        proxy_proto, proxy = proxy_server.split("://")
    except Exception:
        logger.error("Error while splitting proxy_server string")
        proxy = None
        proxy_proto = None

    if proxy:
        try:
            proxy_addr, proxy_port = proxy.split(":")
        except Exception:
            logger.error("Error while splitting proxy into host/port")
            proxy_addr = None
            proxy_port = None
    else:
        proxy_addr = None
        proxy_port = None

    if proxy_proto and proxy_addr and proxy_port:
        try:
            proto_string = proxy_proto_dic[proxy_proto]
        except Exception:
            logger.error("Unknown proxy protocol: %s", proxy_proto)
            proto_string = None
    else:
        logger.error("Proxy protocol, address, or port is missing")
        proto_string = None

    try:
        proxy_port = int(proxy_port)
    except Exception:
        logger.error("Unknown proxy port")
        proxy_port = None

    log_addr = proxy_addr
    if isinstance(proxy_server, str) and "@" in proxy_server and proxy_addr:
        log_addr = "***"
    logger.debug(
        "Helper.proxystring_convert() ended with %s, %s, %s",
        proto_string,
        log_addr,
        proxy_port,
    )
    return (proto_string, proxy_addr, proxy_port)


def _servercert_socket(logger: logging.Logger, connect_target: str) -> socket.socket:
    """Open a TCP socket matching the address family of *connect_target*."""
    if ipv6_chk(logger, connect_target):
        return socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    return socks.socksocket()


def servercert_get(
    logger: logging.Logger,
    hostname: str,
    port: int = 443,
    proxy_server: str = None,
    sni: str = None,
    connect_host: Optional[str] = None,
    timeout: int = 20,
) -> Tuple[Optional[str], Optional[str]]:
    """Fetch peer certificate over TLS with ALPN ``acme-tls/1``.

    Returns ``(pem_cert, selected_alpn)``. When *connect_host* is set, TCP
    connects to that address while SNI remains *sni* (or *hostname*) so DNS
    validation can pin the resolved IP (RFC 8737 / rebinding mitigation).

    *timeout* bounds connect and handshake (socket ``settimeout``).
    """
    logger.debug(
        "Helper.servercert_get(%s:%s connect_host=%s timeout=%s)",
        hostname,
        port,
        connect_host,
        timeout,
    )

    pem_cert = None
    selected_alpn = None
    connect_target = connect_host or hostname
    sock = _servercert_socket(logger, connect_target)

    # backup - set sni to hostname
    if not sni:
        sni = hostname

    context = ssl.create_default_context()  # NOSONAR
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # NOSONAR
    context.options |= ssl.PROTOCOL_TLS_CLIENT
    context.set_alpn_protocols(["acme-tls/1"])
    # reject insecure ssl version
    try:
        # this does not work on RH8
        context.minimum_version = ssl.TLSVersion.TLSv1_2
    except Exception:  # pragma: no cover
        logger.error(
            "Error while getting the peer certifiate: minimum tls version not supported"
        )

    context.options |= ssl.PROTOCOL_TLS_SERVER

    if proxy_server:
        proxy_proto, proxy_addr, proxy_port = proxystring_convert(logger, proxy_server)
        if proxy_proto and proxy_addr and proxy_port:
            logger.debug("servercert_get(): configure proxy")
            sock.setproxy(proxy_proto, proxy_addr, port=proxy_port)
        else:
            # a proxy was requested but is unusable - do not connect directly instead
            logger.error(
                "Could not get peer certificate. Error: proxy configuration for %s cannot be used",
                connect_target,
            )
            sock.close()
            return None, None
    try:
        sock.settimeout(float(max(timeout, 0)))
        sock.connect((connect_target, port))
        with context.wrap_socket(sock, server_hostname=sni) as sslsock:
            selected_alpn = sslsock.selected_alpn_protocol()
            logger.debug(
                "servercert_get(): %s:%s:%s version: %s alpn: %s",
                connect_target,
                sni,
                port,
                sslsock.version(),
                selected_alpn,
            )
            der_cert = sslsock.getpeercert(True)
            # from binary DER format to PEM
            if der_cert:
                pem_cert = ssl.DER_cert_to_PEM_cert(der_cert)
    except Exception as err_:
        logger.error("Could not get peer certificate. Error: %s", err_)  # NOSONAR
        pem_cert = None
        selected_alpn = None
        try:
            sock.close()
        except Exception:
            pass

    if pem_cert:
        logger.debug(
            "Helper.servercert_get() ended with: %s alpn=%s",
            b64_encode(logger, convert_string_to_byte(pem_cert)),
            selected_alpn,
        )
    else:
        logger.debug("Helper.servercert_get() ended with: None")
    return pem_cert, selected_alpn


def v6_adjust(logger: logging.Logger, url: str) -> Tuple[Dict[str, str], str]:
    """corner case for v6 addresses"""
    logger.debug("Helper.v6_adjust(%s)", url)

    headers = {
        "Connection": "close",
        "Accept-Encoding": "gzip",
        "User-Agent": USER_AGENT,
    }

    url_dic = parse_url(logger, url)

    # adjust headers and url in case we have an ipv6address
    if ipv6_chk(logger, url_dic["host"]):
        headers["Host"] = url_dic["host"]
        url = f"{url_dic['proto']}://[{url_dic['host']}]/{url_dic['path']}"

    logger.debug("Helper.v6_adjust() ended")
    return (headers, url)


def header_info_get(
    logger: logging.Logger,
    csr: str,
    vlist: List[str] = ("id", "name", "header_info"),
    field_name: str = "csr",
) -> List[str]:
    """lookup header information"""
    logger.debug("Helper.header_info_get()")

    try:
        from acme2certifier.acme_srv.db_handler import DBstore  # pylint: disable=c0415

        dbstore = DBstore(logger=logger)
        if field_name == "csr":
            result = csr_certificates_search(dbstore, csr, vlist)
        else:
            result = dbstore.certificates_search(field_name, csr, vlist)
    except Exception as err:
        result = []
        logger.error(
            "Error while getting header_info from database: %s", err
        )  # NOSONAR

    return list(result)


def get_url(environ: Dict[str, str], include_path: bool = False) -> str:
    """get url"""
    config_dic = load_config()
    configured_server_name = configured_server_name_get(config_dic)
    if configured_server_name:
        server_name = html.escape(configured_server_name)
    elif "HTTP_HOST" in environ:
        server_name = html.escape(environ["HTTP_HOST"])
    else:
        server_name = "localhost"

    if "SERVER_PORT" in environ:
        port = html.escape(environ["SERVER_PORT"])
    else:
        port = 80

    # client-supplied header which ends up in the URL the JWS protected url is
    # bound to (RFC 8555 §6.4): anything but a bare scheme counts as not sent
    forwarded_proto = str(environ.get("HTTP_X_FORWARDED_PROTO", "")).strip().lower()
    if forwarded_proto in _FORWARDED_PROTO_ALLOWED:
        proto = forwarded_proto
    elif "wsgi.url_scheme" in environ:
        proto = html.escape(environ["wsgi.url_scheme"])
    elif int(port) == 443:
        proto = "https"
    else:
        proto = "http"

    if include_path and "PATH_INFO" in environ:
        result = f'{proto}://{server_name}{html.escape(environ["PATH_INFO"])}'
    else:
        result = f"{proto}://{server_name}"
    return result


def normalize_request_url(url: str) -> str:
    """Normalize an absolute URL for RFC 8555 §6.4 comparison."""
    if not isinstance(url, str) or not url.strip():
        return ""
    try:
        parsed = urlparse(url.strip())
    except ValueError:
        return ""
    path = parsed.path.rstrip("/") or "/"
    return urlunparse(
        (
            (parsed.scheme or "").lower(),
            (parsed.netloc or "").lower(),
            path,
            "",
            parsed.query,
            "",
        )
    )


def protected_url_matches_request(protected_url: str, request_url: str) -> bool:
    """True when protected JWS url equals the HTTP request target (RFC 8555 §6.4)."""
    normalized = normalize_request_url(protected_url)
    return bool(normalized) and normalized == normalize_request_url(request_url)


def parse_url(logger: logging.Logger, url: str) -> Dict[str, str]:
    """split url into pieces"""
    logger.debug("Helper.parse_url()")

    url_dic = {
        "proto": urlparse(url).scheme,
        "host": urlparse(url).netloc,
        "path": urlparse(url).path,
    }
    return url_dic


def encode_url(logger: logging.Logger, input_string: str) -> str:
    """urlencoding"""
    logger.debug("Helper.encode_url(%s)", input_string)

    return quote(input_string)


RETRYABLE_STATUS_CODES = {500, 502, 503, 504}
# Redirect answers that must not be treated as a CA success if they are not followed.
REDIRECT_STATUS_CODES = {301, 302, 303, 307, 308}

# Credential headers stripped on cross-origin redirects (requests only strips Authorization).
_SENSITIVE_REDIRECT_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "x-vault-token",
        "x-dc-devkey",
        "x-api-key",
    }
)

# Unpatched requests.Session.rebuild_auth (captured once before our wrapper).
if not getattr(requests.Session, "_a2c_rebuild_auth_patched", False):
    _ORIGINAL_SESSION_REBUILD_AUTH = requests.Session.rebuild_auth
else:  # pragma: no cover - module reload
    _ORIGINAL_SESSION_REBUILD_AUTH = getattr(
        requests.Session,
        "_a2c_original_rebuild_auth",
        requests.Session.rebuild_auth,
    )

# Unpatched requests.Session.resolve_redirects (captured once before our wrapper).
if not getattr(requests.Session, "_a2c_resolve_redirects_patched", False):
    _ORIGINAL_SESSION_RESOLVE_REDIRECTS = requests.Session.resolve_redirects
else:  # pragma: no cover - module reload
    _ORIGINAL_SESSION_RESOLVE_REDIRECTS = getattr(
        requests.Session,
        "_a2c_original_resolve_redirects",
        requests.Session.resolve_redirects,
    )


class CrossOriginRedirectRefused(requests.exceptions.RequestException):
    """Raised when a request is redirected to another scheme, host, or port."""


def _is_credential_header(name: str) -> bool:
    """True when *name* is an auth/API-key header that must not cross origins."""
    lower = name.lower()
    if lower in _SENSITIVE_REDIRECT_HEADERS:
        return True
    if "api-key" in lower or "apikey" in lower:
        return True
    if lower.endswith(("-token", "_token")):
        return True
    return False


def _strip_credential_headers(prepared_request) -> None:
    """Remove credential headers from a prepared request."""
    for key in [
        header for header in prepared_request.headers if _is_credential_header(header)
    ]:
        del prepared_request.headers[key]


def _a2c_session_rebuild_auth(self, prepared_request, response):
    """Like requests' rebuild_auth, also drop custom CA API credential headers."""
    strip = self.should_strip_auth(response.request.url, prepared_request.url)
    _ORIGINAL_SESSION_REBUILD_AUTH(self, prepared_request, response)
    if strip:
        _strip_credential_headers(prepared_request)


def _a2c_session_resolve_redirects(
    self,
    resp,
    req,
    stream=False,
    timeout=None,
    verify=True,
    cert=None,
    proxies=None,
    yield_requests=False,
    **adapter_kwargs,
):
    """Follow redirects only while the next hop stays on the same origin.

    ``yield_requests=True`` is used by ``requests`` to fill ``response.next``
    when ``allow_redirects=False`` (HTTP-01). That path must not raise: the
    caller inspects ``Location`` and applies its own redirect policy.
    """
    if yield_requests:
        yield from _ORIGINAL_SESSION_RESOLVE_REDIRECTS(
            self,
            resp,
            req,
            stream=stream,
            timeout=timeout,
            verify=verify,
            cert=cert,
            proxies=proxies,
            yield_requests=True,
            **adapter_kwargs,
        )
        return

    had_instance_send = "send" in self.__dict__
    original_instance_send = self.__dict__.get("send")
    previous_url = resp.request.url if resp.request is not None else resp.url
    original_send = self.send

    def _guarded_send(request, **send_kwargs):
        nonlocal previous_url
        next_url = request.url
        if previous_url and next_url and self.should_strip_auth(previous_url, next_url):
            raise CrossOriginRedirectRefused(
                f"Redirect to another origin refused: {next_url}",
                response=resp,
            )
        response = original_send(request, **send_kwargs)
        previous_url = next_url
        return response

    self.send = _guarded_send
    try:
        yield from _ORIGINAL_SESSION_RESOLVE_REDIRECTS(
            self,
            resp,
            req,
            stream=stream,
            timeout=timeout,
            verify=verify,
            cert=cert,
            proxies=proxies,
            yield_requests=False,
            **adapter_kwargs,
        )
    finally:
        if had_instance_send:
            self.send = original_instance_send
        else:
            del self.send


def _install_session_rebuild_auth_patch() -> None:
    """Patch requests.Session so requests.get/post and custom Sessions all strip."""
    _install_session_resolve_redirects_patch()
    if getattr(requests.Session, "_a2c_rebuild_auth_patched", False):
        return
    requests.Session._a2c_original_rebuild_auth = _ORIGINAL_SESSION_REBUILD_AUTH
    requests.Session.rebuild_auth = _a2c_session_rebuild_auth
    requests.Session._a2c_rebuild_auth_patched = True


def _install_session_resolve_redirects_patch() -> None:
    """Patch requests.Session so CA redirects cannot leave the requested origin."""
    if getattr(requests.Session, "_a2c_resolve_redirects_patched", False):
        return
    requests.Session._a2c_original_resolve_redirects = (
        _ORIGINAL_SESSION_RESOLVE_REDIRECTS
    )
    requests.Session.resolve_redirects = _a2c_session_resolve_redirects
    requests.Session._a2c_resolve_redirects_patched = True


_install_session_rebuild_auth_patch()


class RedirectCredentialStripSession(requests.Session):
    """Session with credential-aware redirect auth (class patch also covers stock Session)."""


def resolve_request_session(session: Any) -> Any:
    """Normalize session for request_operation; keep ``requests`` module for API mocks."""
    if session is None:
        return requests
    return session


def _retry_wait_seconds(retry_backoff: float, attempt: int) -> float:
    """Calculate exponential backoff delay for a retry attempt."""
    return retry_backoff * (2 ** (attempt - 1))


def _request_send_by_method(
    logger: logging.Logger,
    session,
    method: str,
    url: str,
    headers: Dict[str, str],
    proxy: Dict[str, str],
    timeout: int,
    payload: Dict[str, str],
    verify: bool,
    auth: Any = None,
) -> Tuple[Optional[requests.Response], Optional[Tuple[int, str]]]:
    """Send request by HTTP method and return either response or error tuple."""
    request_args = {
        "url": url,
        "headers": headers,
        "proxies": proxy,
        "timeout": timeout,
        "verify": verify,
    }
    if auth is not None:
        request_args["auth"] = auth
    method_lower = method.lower()

    if method_lower == "get":
        return session.get(**request_args), None

    if method_lower in ("post", "put"):
        request_args["json"] = payload
        request_func = session.post if method_lower == "post" else session.put
        return request_func(**request_args), None

    logger.error("Unknown request method: %s", method)
    return None, (500, "Unknown request method")


def _request_parse_response(
    logger: logging.Logger, api_response: requests.Response, *, accept_pem: bool = False
) -> Tuple[int, Optional[Union[Dict, str]]]:
    """Parse HTTP response body as JSON when possible."""
    code = api_response.status_code
    if code in REDIRECT_STATUS_CODES:
        logger.error(
            "Request_operation refused to follow a redirect (%s) to %s",
            code,
            api_response.headers.get("Location"),
        )
        return code, "Redirect refused"
    if not api_response.text:
        return code, None

    if accept_pem and api_response.text.lstrip().startswith(
        "-----BEGIN CERTIFICATE-----"
    ):
        return code, api_response.text

    try:
        content = api_response.json()
    except Exception as err_:
        logger.error(
            "Request_operation returned error during json parsing: %s", err_
        )  # NOSONAR
        content = str(err_)

    return code, content


def _request_should_retry(code: int, attempt: int, attempts: int) -> bool:
    """Return True when request should be retried for this attempt."""
    return code in RETRYABLE_STATUS_CODES and attempt < attempts


def request_operation(
    logger: logging.Logger,
    headers: Dict[str, str] = None,
    proxy: Dict[str, str] = None,
    timeout: int = 20,
    url: str = None,
    session=requests,
    method: str = "GET",
    payload: Dict[str, str] = None,
    verify: bool = True,
    retries: int = 0,
    retry_backoff: float = 1.0,
    auth: Any = None,
    *,
    accept_pem: bool = False,
):
    """Parse JSON by default. Only certificate downloads opt into PEM text."""
    logger.debug("Helper.api_operation(): method: %s", method)

    session = resolve_request_session(session)
    attempts = 1 + max(retries, 0)

    for attempt in range(1, attempts + 1):
        try:
            api_response, method_error = _request_send_by_method(
                logger,
                session,
                method,
                url,
                headers,
                proxy,
                timeout,
                payload,
                verify,
                auth,
            )
            if method_error:
                return method_error

            code, content = _request_parse_response(
                logger, api_response, accept_pem=accept_pem
            )

            if _request_should_retry(code, attempt, attempts):
                wait = _retry_wait_seconds(retry_backoff, attempt)
                logger.warning(
                    "Request_operation got %s from %s, retry %s/%s in %.1fs",
                    code,
                    url,
                    attempt,
                    attempts - 1,
                    wait,
                )
                time.sleep(wait)
                continue

            logger.debug("Helper.request_operation() ended with: %s", code)
            return code, content

        except Exception as err_:
            if attempt < attempts:
                wait = _retry_wait_seconds(retry_backoff, attempt)
                logger.warning(
                    "Request_operation error: %s, retry %s/%s in %.1fs",
                    err_,
                    attempt,
                    attempts - 1,
                    wait,
                )
                time.sleep(wait)
            else:
                logger.error("Request_operation returned error: %s", err_)  # NOSONAR
                code = 500
                content = str(err_)
                logger.debug("Helper.request_operation() ended with: %s", code)
                return code, content

    return 500, "Unexpected retry loop exit"


def client_session_apply(
    session: requests.Session,
    *,
    pem_cert: Optional[str] = None,
    pem_key: Optional[str] = None,
    pkcs12_filename: Optional[str] = None,
    pkcs12_password: Optional[str] = None,
    mount_url: Optional[str] = None,
    pkcs12_adapter_cls: Optional[type] = None,
) -> requests.Session:
    """Apply PEM or PKCS12 client authentication to a requests session."""
    if pem_cert and pem_key:
        session.cert = (pem_cert, pem_key)
        return session
    if pkcs12_filename:
        adapter_cls = pkcs12_adapter_cls
        if adapter_cls is None:
            from requests_pkcs12 import Pkcs12Adapter  # pylint: disable=c0415

            adapter_cls = Pkcs12Adapter
        session.mount(
            mount_url,
            adapter_cls(
                pkcs12_filename=pkcs12_filename,
                pkcs12_password=pkcs12_password,
            ),
        )
    return session


def ca_api_request(
    logger: logging.Logger,
    method: str,
    url: str,
    **kwargs: Any,
) -> Tuple[int, Optional[Union[Dict, str]]]:
    """Thin CA-handler wrapper around request_operation."""
    logger.debug("CAhandler._api_%s()", method.lower())
    code, content = request_operation(logger, method=method, url=url, **kwargs)
    logger.debug("CAhandler._api_%s() ended with code: %s", method.lower(), code)
    return code, content
