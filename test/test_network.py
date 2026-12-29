# -*- coding: utf-8 -*-
"""Tests for acme_srv.helpers.network."""

from __future__ import annotations

import configparser
import logging
from collections.abc import Callable
from contextlib import AbstractContextManager
from typing import Any, Dict, Optional
from unittest.mock import MagicMock, Mock, patch

import dns.resolver
import requests

import pytest

from acme2certifier.acme_srv.helpers.network import (
    allowed_gai_family,
    dns_server_list_load,
    encode_url,
    fqdn_resolve,
    get_url,
    header_info_get,
    normalize_request_url,
    protected_url_matches_request,
    proxy_check,
    proxystring_convert,
    request_operation,
    server_name_configuration_validate,
    servercert_get,
    txt_get,
    url_get,
    url_get_with_own_dns,
    v6_adjust,
)

pytestmark = pytest.mark.usefixtures("clear_config_cache", "_silence_logging")


@patch(
    "acme2certifier.acme_srv.helpers.network.load_config",
    return_value=configparser.ConfigParser(),
)
def test_100_helper_get_url(_mock_load_config: MagicMock) -> None:
    """get_url https"""
    data_dic = {
        "HTTP_HOST": "http_host",
        "SERVER_PORT": "443",
        "PATH_INFO": "path_info",
    }
    assert "https://http_host" == get_url(data_dic, False)


@patch(
    "acme2certifier.acme_srv.helpers.network.load_config",
    return_value=configparser.ConfigParser(),
)
def test_101_helper_get_url(_mock_load_config: MagicMock) -> None:
    """get_url http"""
    data_dic = {"HTTP_HOST": "http_host", "SERVER_PORT": "80", "PATH_INFO": "path_info"}
    assert "http://http_host" == get_url(data_dic, False)


@patch(
    "acme2certifier.acme_srv.helpers.network.load_config",
    return_value=configparser.ConfigParser(),
)
def test_102_helper_get_url(_mock_load_config: MagicMock) -> None:
    """get_url http wsgi.scheme"""
    data_dic = {
        "HTTP_HOST": "http_host",
        "SERVER_PORT": "80",
        "PATH_INFO": "path_info",
        "wsgi.url_scheme": "wsgi.url_scheme",
    }
    assert "wsgi.url_scheme://http_host" == get_url(data_dic, False)


@patch(
    "acme2certifier.acme_srv.helpers.network.load_config",
    return_value=configparser.ConfigParser(),
)
def test_103_helper_get_url(_mock_load_config: MagicMock) -> None:
    """get_url https include_path true bot no pathinfo"""
    data_dic = {"HTTP_HOST": "http_host", "SERVER_PORT": "443"}
    assert "https://http_host" == get_url(data_dic, True)


@patch(
    "acme2certifier.acme_srv.helpers.network.load_config",
    return_value=configparser.ConfigParser(),
)
def test_104_helper_get_url(_mock_load_config: MagicMock) -> None:
    """get_url https and path info"""
    data_dic = {
        "HTTP_HOST": "http_host",
        "SERVER_PORT": "443",
        "PATH_INFO": "path_info",
    }
    assert "https://http_hostpath_info" == get_url(data_dic, True)


@patch(
    "acme2certifier.acme_srv.helpers.network.load_config",
    return_value=configparser.ConfigParser(),
)
def test_105_helper_get_url(_mock_load_config: MagicMock) -> None:
    """get_url wsgi.url and pathinfo"""
    data_dic = {
        "HTTP_HOST": "http_host",
        "SERVER_PORT": "80",
        "PATH_INFO": "path_info",
        "wsgi.url_scheme": "wsgi.url_scheme",
    }
    assert "wsgi.url_scheme://http_hostpath_info" == get_url(data_dic, True)


@patch(
    "acme2certifier.acme_srv.helpers.network.load_config",
    return_value=configparser.ConfigParser(),
)
def test_106_helper_get_url(_mock_load_config: MagicMock) -> None:
    """get_url http and pathinfo"""
    data_dic = {"HTTP_HOST": "http_host", "SERVER_PORT": "80", "PATH_INFO": "path_info"}
    assert "http://http_hostpath_info" == get_url(data_dic, True)


@patch(
    "acme2certifier.acme_srv.helpers.network.load_config",
    return_value=configparser.ConfigParser(),
)
def test_107_helper_get_url(_mock_load_config: MagicMock) -> None:
    """get_url without hostinfo"""
    data_dic = {"SERVER_PORT": "80", "PATH_INFO": "path_info"}
    assert "http://localhost" == get_url(data_dic, False)


@patch(
    "acme2certifier.acme_srv.helpers.network.load_config",
    return_value=configparser.ConfigParser(),
)
def test_108_helper_get_url(_mock_load_config: MagicMock) -> None:
    """get_url without SERVER_PORT"""
    data_dic = {"HTTP_HOST": "http_host"}
    assert "http://http_host" == get_url(data_dic, True)


@patch("acme2certifier.acme_srv.helpers.network.requests.get")
def test_109_helper_url_get(mock_request: MagicMock, logger: logging.Logger) -> None:
    """successful url get without dns servers"""
    mock_request.return_value.text = "foo"
    mock_request.return_value.status_code = 200
    result, status_code, error_msg = url_get(logger, "url")
    assert "foo" == result
    assert 200 == status_code
    assert None == error_msg


@patch("acme2certifier.acme_srv.helpers.network.requests.get")
def test_110_helper_url_get(mock_request: MagicMock, logger: logging.Logger) -> None:
    """successful url get without dns servers"""
    mock_request.return_value.text = "foo"
    mock_request.return_value.status_code = 200
    result, status_code, error_msg = url_get(logger, "url", "dns", "proxy")
    assert "foo" == result
    assert 200 == status_code
    assert None == error_msg


@patch("acme2certifier.acme_srv.helpers.network.requests.get")
def test_111_helper_url_get(mock_request: MagicMock, logger: logging.Logger) -> None:
    """unsuccessful url get without dns servers"""
    mock_request.return_value = {"foo": "foo"}
    result, status_code, error_msg = url_get(logger, "url")
    assert None == result
    assert 500 == status_code
    assert "Could not fetch URL" in error_msg


@patch("acme2certifier.acme_srv.helpers.network.url_get_with_own_dns")
def test_112_helper_url_get(mock_request: MagicMock, logger: logging.Logger) -> None:
    """successful url get with dns servers"""
    mock_request.return_value = ("foo", 200, None)
    result, status_code, error_msg = url_get(logger, "url", "dns")
    assert "foo" == result
    assert 200 == status_code
    assert None == error_msg


@patch(
    "acme2certifier.acme_srv.helpers.network.requests.get",
    side_effect=Mock(side_effect=Exception("foo")),
)
def test_113_helper_url_get(
    mock_request: MagicMock,
    logger: logging.Logger,
    capture_logs: Callable[..., AbstractContextManager[Any]],
) -> None:
    """unsuccessful url_get"""
    with capture_logs("test_a2c", level="INFO") as lcm:
        result, status_code, error_msg = url_get(logger, "url")
        assert None == result
        assert 500 == status_code
        assert "Could not fetch URL" in error_msg
    assert "ERROR:test_a2c:foo" in lcm.output


@patch("acme2certifier.acme_srv.helpers.network.requests.get")
def test_114_helper_url_get(mock_request: MagicMock, logger: logging.Logger) -> None:
    """unsuccessful url_get fallback to v4"""
    object = Mock()
    object.text = "foo"
    object.status_code = 200
    mock_request.side_effect = [Exception("foo"), object]
    result, status_code, error_msg = url_get(logger, "url")
    assert "foo" == result
    assert 200 == status_code
    assert None == error_msg


@patch("acme2certifier.acme_srv.helpers.network.requests.get")
def test_115_helper_url_get_with_own_dns(
    mock_request: MagicMock, logger: logging.Logger
) -> None:
    """successful url_get_with_own_dns get with dns servers"""
    mock_request.return_value.text = "foo"
    mock_request.return_value.status_code = 200
    result, status_code, error_msg = url_get_with_own_dns(logger, "url")
    assert "foo" == result
    assert 200 == status_code
    assert None == error_msg


@patch("acme2certifier.acme_srv.helpers.network.requests.get")
def test_116_helper_url_get_with_own_dns(
    mock_request: MagicMock, logger: logging.Logger
) -> None:
    """successful url_get_with_own_dns get with dns servers"""
    mock_request.return_value = {"foo": "foo"}
    result, status_code, error_msg = url_get_with_own_dns(logger, "url")
    assert None == result
    assert 500 == status_code
    assert "Could not get URL by using the configured DNS servers" in error_msg


@patch("acme2certifier.acme_srv.helpers.network.requests.get")
def test_117_helper_url_get_with_own_dns_non_200(
    mock_request: MagicMock, logger: logging.Logger
) -> None:
    """url_get_with_own_dns with non-200 status code"""
    mock_request.return_value.text = "Not Found"
    mock_request.return_value.status_code = 404
    mock_request.return_value.reason = "Not Found"
    result, status_code, error_msg = url_get_with_own_dns(
        logger, "http://example.com/test"
    )
    assert "Not Found" == result
    assert 404 == status_code
    assert "http://example.com/test Not Found" == error_msg


@patch("acme2certifier.acme_srv.helpers.network.requests.get")
def test_118_helper_url_get_with_own_dns_verify_false(
    mock_request: MagicMock, logger: logging.Logger
) -> None:
    """url_get_with_own_dns with verify=False parameter"""
    mock_request.return_value.text = "secure content"
    mock_request.return_value.status_code = 200
    result, status_code, error_msg = url_get_with_own_dns(
        logger, "https://secure.example.com", verify=False
    )
    assert "secure content" == result
    assert 200 == status_code
    assert None == error_msg
    mock_request.assert_called_once()
    call_args = mock_request.call_args
    assert call_args[1]["verify"] == False


@patch("acme2certifier.acme_srv.helpers.network.requests.get")
def test_119_helper_url_get_with_own_dns_connection_cleanup(
    mock_request: MagicMock, logger: logging.Logger
) -> None:
    """url_get_with_own_dns clears thread-local custom DNS after exception"""
    mock_request.side_effect = requests.exceptions.ConnectionError("Connection failed")
    from acme2certifier.acme_srv.helpers import network as network_mod

    result, status_code, error_msg = url_get_with_own_dns(logger, "http://example.com")
    assert None == result
    assert 500 == status_code
    assert "Could not get URL by using the configured DNS servers" in error_msg
    assert not getattr(network_mod._dns_connect_tls, "use_custom_dns", False)


@patch("acme2certifier.acme_srv.helpers.network.requests.get")
def test_120_helper_url_get_with_own_dns_server_error(
    mock_request: MagicMock, logger: logging.Logger
) -> None:
    """url_get_with_own_dns with server error status code"""
    mock_request.return_value.text = "Internal Server Error"
    mock_request.return_value.status_code = 500
    mock_request.return_value.reason = "Internal Server Error"
    result, status_code, error_msg = url_get_with_own_dns(
        logger, "http://api.example.com/endpoint"
    )
    assert "Internal Server Error" == result
    assert 500 == status_code
    assert "http://api.example.com/endpoint Internal Server Error" == error_msg


@patch("acme2certifier.acme_srv.helpers.network.load_config")
def test_121_helper_dns_server_list_load(mock_load_config: MagicMock) -> None:
    """successful dns_server_list_load with empty config file"""
    mock_load_config.return_value = {}
    assert ["9.9.9.9", "8.8.8.8"] == dns_server_list_load()


@patch("acme2certifier.acme_srv.helpers.network.load_config")
def test_122_helper_dns_server_list_load(mock_load_config: MagicMock) -> None:
    """successful dns_server_list_load with empty Challenge section"""
    mock_load_config.return_value = {"Challenge": {}}
    assert ["9.9.9.9", "8.8.8.8"] == dns_server_list_load()


@patch("acme2certifier.acme_srv.helpers.network.load_config")
def test_123_helper_dns_server_list_load(mock_load_config: MagicMock) -> None:
    """successful dns_server_list_load with wrong Challenge section"""
    mock_load_config.return_value = {"Challenge": {"foo": "bar"}}
    assert ["9.9.9.9", "8.8.8.8"] == dns_server_list_load()


@patch("acme2certifier.acme_srv.helpers.network.load_config")
def test_124_helper_dns_server_list_load(mock_load_config: MagicMock) -> None:
    """successful dns_server_list_load with wrong json format"""
    mock_load_config.return_value = {"Challenge": {"dns_server_list": "bar"}}
    assert ["9.9.9.9", "8.8.8.8"] == dns_server_list_load()


@patch("acme2certifier.acme_srv.helpers.network.load_config")
def test_125_helper_dns_server_list_load(mock_load_config: MagicMock) -> None:
    """successful dns_server_list_load with wrong json format"""
    mock_load_config.return_value = {"Challenge": {"dns_server_list": '["foo", "bar"]'}}
    assert ["foo", "bar"] == dns_server_list_load()


@patch(
    "acme2certifier.acme_srv.helpers.network.load_config",
    return_value=configparser.ConfigParser(),
)
def test_126_helper_get_url(_mock_load_config: MagicMock) -> None:
    """get_url with xforwarded https"""
    data_dic = {
        "HTTP_X_FORWARDED_PROTO": "https",
        "HTTP_HOST": "http_host",
        "SERVER_PORT": "443",
        "PATH_INFO": "path_info",
    }
    assert "https://http_host" == get_url(data_dic, False)


@patch(
    "acme2certifier.acme_srv.helpers.network.load_config",
    return_value=configparser.ConfigParser(),
)
def test_127_helper_get_url(_mock_load_config: MagicMock) -> None:
    """get_url with xforwarded http"""
    data_dic = {
        "HTTP_X_FORWARDED_PROTO": "http",
        "HTTP_HOST": "http_host",
        "SERVER_PORT": "443",
        "PATH_INFO": "path_info",
    }
    assert "http://http_host" == get_url(data_dic, False)


@patch("acme2certifier.acme_srv.helpers.network.load_config")
def test_128_helper_get_url_server_name_override(mock_load_cfg: MagicMock) -> None:
    """get_url uses configured DEFAULT.server_name instead of Host header"""
    cfg = configparser.ConfigParser()
    cfg["DEFAULT"] = {"server_name": "acme.example.com"}
    mock_load_cfg.return_value = cfg
    data_dic = {
        "HTTP_HOST": "attacker.example.net",
        "HTTP_X_FORWARDED_PROTO": "https",
        "SERVER_PORT": "443",
        "PATH_INFO": "/acme/directory",
    }
    assert "https://acme.example.com" == get_url(data_dic, False)
    assert "https://acme.example.com/acme/directory" == get_url(data_dic, True)


def test_129_server_name_configuration_fallback_warning(
    logger: logging.Logger, capture_logs: Callable[..., AbstractContextManager[Any]]
) -> None:
    """startup warning when DEFAULT.server_name is not configured"""
    cfg = configparser.ConfigParser()
    cfg["Directory"] = {"caaidentities": '["acme.example.com"]'}
    with capture_logs("test_a2c", level="WARNING") as lcm:
        server_name_configuration_validate(logger, cfg)
    assert any(("No [DEFAULT] server_name configured" in line for line in lcm.output))


def test_130_server_name_caa_mismatch_warning(
    logger: logging.Logger, capture_logs: Callable[..., AbstractContextManager[Any]]
) -> None:
    """startup warning when server_name is not part of caaidentities"""
    cfg = configparser.ConfigParser()
    cfg["DEFAULT"] = {"server_name": "acme.example.com"}
    cfg["Directory"] = {"caaidentities": '["issuer.example.com"]'}
    with capture_logs("test_a2c", level="WARNING") as lcm:
        server_name_configuration_validate(logger, cfg)
    assert any(
        ("is not listed in Directory.caaidentities" in line for line in lcm.output)
    )


def test_131_server_name_caa_match_no_warning(
    logger: logging.Logger, capture_no_logs: Callable[..., AbstractContextManager[Any]]
) -> None:
    """no warning when server_name matches caaidentities"""
    cfg = configparser.ConfigParser()
    cfg["DEFAULT"] = {"server_name": "acme.example.com"}
    cfg["Directory"] = {"caaidentities": '["acme.example.com"]'}
    with capture_no_logs("test_a2c", level="WARNING"):
        server_name_configuration_validate(logger, cfg)


@patch("dns.resolver.Resolver")
def test_132_helper_fqdn_resolve(
    mock_resolve: MagicMock, logger: logging.Logger
) -> None:
    """successful dns-query for short hostname with custom nameserver"""
    mock_resolve.return_value.resolve.return_value = ["10.0.0.2"]
    assert ("10.0.0.2", False, None) == fqdn_resolve(logger, "foo", dnssrv="10.0.0.1")


@patch("dns.resolver.Resolver")
def test_133_helper_fqdn_resolve(
    mock_resolve: MagicMock, logger: logging.Logger
) -> None:
    """successful dns-query returning covering github"""
    mock_resolve.return_value.resolve.return_value = ["foo"]
    assert ("foo", False, None) == fqdn_resolve(
        logger, "foo.bar.local", dnssrv="10.0.0.1"
    )


@patch("dns.resolver.Resolver")
def test_134_helper_fqdn_resolve(
    mock_resolve: MagicMock, logger: logging.Logger
) -> None:
    """successful dns-query for short hostname returning a single entry"""
    mock_resolve.return_value.resolve.return_value = ["10.0.0.2"]
    assert ("10.0.0.2", False, None) == fqdn_resolve(logger, "foo")


@patch("dns.resolver.Resolver")
def test_135_helper_fqdn_resolve(
    mock_resolve: MagicMock, logger: logging.Logger
) -> None:
    """successful dns-query returning two entries but catch singles"""
    mock_resolve.return_value.resolve.side_effect = [["v41", "v42"], ["v61", "v62"]]
    assert ("v41", False, None) == fqdn_resolve(
        logger, "foo.bar.local", dnssrv="10.0.0.1"
    )


@patch("dns.resolver.Resolver")
def test_136_helper_fqdn_resolve(
    mock_resolve: MagicMock, logger: logging.Logger
) -> None:
    """successful dns-query returning only ipv6 and catchsingle"""
    mock_resolve.return_value.resolve.side_effect = [[], ["v61", "v62"]]
    assert ("v61", False, None) == fqdn_resolve(
        logger, "foo.bar.local", dnssrv="10.0.0.1"
    )


@patch("dns.resolver.Resolver")
def test_137_helper_fqdn_resolve(
    mock_resolve: MagicMock, logger: logging.Logger
) -> None:
    """successful dns-query returning list and catch_all"""
    mock_resolve.return_value.resolve.side_effect = [["v41", "v42"], ["v61", "v62"]]
    assert (["v41", "v42", "v61", "v62"], False, None) == fqdn_resolve(
        logger, "foo.bar.local", dnssrv="10.0.0.1", catch_all=True
    )


@patch("dns.resolver.Resolver")
def test_138_helper_fqdn_resolve(
    mock_resolve: MagicMock, logger: logging.Logger
) -> None:
    """successful dns-query returning covering list but no v4 and catch_all"""
    mock_resolve.return_value.resolve.side_effect = [[], ["v61", "v62"]]
    assert (["v61", "v62"], False, None) == fqdn_resolve(
        logger, "foo.bar.local", dnssrv="10.0.0.1", catch_all=True
    )


@patch("dns.resolver.Resolver")
def test_139_helper_fqdn_resolve(
    mock_resolve: MagicMock, logger: logging.Logger
) -> None:
    """successful dns-query returning list v6 only and catch_all"""
    mock_resolve.return_value.resolve.side_effect = [["v41", "v42"], []]
    assert (["v41", "v42"], False, None) == fqdn_resolve(
        logger, "foo.bar.local", dnssrv="10.0.0.1", catch_all=True
    )


@patch("dns.resolver.Resolver")
def test_140_helper_fqdn_resolve(
    mock_resolve: MagicMock, logger: logging.Logger
) -> None:
    """successful dns-query returning covering list but no v4 and catch_all"""
    mock_resolve.return_value.resolve.side_effect = [Exception("foo"), ["v61", "v62"]]
    assert (["v61", "v62"], False, None) == fqdn_resolve(
        logger, "foo.bar.local", dnssrv="10.0.0.1", catch_all=True
    )


@patch("dns.resolver.Resolver")
def test_141_helper_fqdn_resolve(
    mock_resolve: MagicMock, logger: logging.Logger
) -> None:
    """successful dns-query returning list v6 only and catch_all"""
    mock_resolve.return_value.resolve.side_effect = [["v41", "v42"], Exception("foo")]
    assert (["v41", "v42"], False, None) == fqdn_resolve(
        logger, "foo.bar.local", dnssrv="10.0.0.1", catch_all=True
    )


@patch("dns.resolver.Resolver")
def test_142_helper_fqdn_resolve(
    mock_resolve: MagicMock, logger: logging.Logger
) -> None:
    """successful dns-query returning covering list but no v4 and catch_all"""
    mock_resolve.return_value.resolve.side_effect = Mock(
        side_effect=[dns.resolver.NXDOMAIN, ["v61", "v62"]]
    )
    assert (["v61", "v62"], False, None) == fqdn_resolve(
        logger, "foo.bar.local", dnssrv=["10.0.0.1"], catch_all=True
    )


@patch("dns.resolver.Resolver")
def test_143_helper_fqdn_resolve(
    mock_resolve: MagicMock, logger: logging.Logger
) -> None:
    """successful dns-query returning list v6 only and catch_all"""
    mock_resolve.return_value.resolve.side_effect = Mock(
        side_effect=[["v41", "v42"], dns.resolver.NXDOMAIN]
    )
    assert (["v41", "v42"], False, None) == fqdn_resolve(
        logger, "foo.bar.local", dnssrv=["10.0.0.1"], catch_all=True
    )


@patch("dns.resolver.Resolver")
def test_144_helper_fqdn_resolve(
    mock_resolve: MagicMock, logger: logging.Logger
) -> None:
    """successful dns-query returning covering list but no v4 and catch_all"""
    mock_resolve.return_value.resolve.side_effect = Mock(
        side_effect=dns.resolver.NXDOMAIN
    )
    err_msg = "A: NXDOMAIN: foo.bar.local does not exist; AAAA: NXDOMAIN: foo.bar.local does not exist"
    assert ([], True, err_msg) == fqdn_resolve(
        logger, "foo.bar.local", dnssrv=["10.0.0.1"], catch_all=True
    )


@patch("dns.resolver.Resolver")
def test_145_helper_fqdn_resolve(
    mock_resolve: MagicMock, logger: logging.Logger
) -> None:
    """successful dns-query returning one value"""
    mock_resolve.return_value.resolve.return_value = ["foo"]
    assert ("foo", False, None) == fqdn_resolve(logger, "foo.bar.local")


@patch("dns.resolver.Resolver")
def test_146_helper_fqdn_resolve(
    mock_resolve: MagicMock, logger: logging.Logger
) -> None:
    """successful dns-query returning two values"""
    mock_resolve.return_value.resolve.return_value = ["bar", "foo"]
    assert ("bar", False, None) == fqdn_resolve(logger, "foo.bar.local")


@patch("dns.resolver.Resolver")
def test_147_helper_fqdn_resolve(
    mock_resolve: MagicMock, logger: logging.Logger
) -> None:
    """catch NXDOMAIN"""
    mock_resolve.return_value.resolve.side_effect = Mock(
        side_effect=dns.resolver.NXDOMAIN
    )
    assert (
        None,
        True,
        "A: NXDOMAIN: foo.bar.local does not exist; AAAA: NXDOMAIN: foo.bar.local does not exist",
    ) == fqdn_resolve(logger, "foo.bar.local")


@patch("dns.resolver.Resolver")
def test_148_helper_fqdn_resolve(
    mock_resolve: MagicMock, logger: logging.Logger
) -> None:
    """catch NoAnswer"""
    mock_resolve.return_value.resolve.side_effect = Mock(
        side_effect=dns.resolver.NoAnswer
    )
    err_msg = "A: No A record found for foo.bar.local; AAAA: No AAAA record found for foo.bar.local"
    assert (None, True, err_msg) == fqdn_resolve(logger, "foo.bar.local")


@patch("dns.resolver.Resolver")
def test_149_helper_fqdn_resolve(
    mock_resolve: MagicMock, logger: logging.Logger
) -> None:
    """catch other dns related execption"""
    mock_resolve.return_value.resolve.side_effect = Mock(
        side_effect=dns.resolver.NoNameservers
    )
    err_msg = "A: DNS resolution error: NoNameservers; AAAA: DNS resolution error: NoNameservers"
    assert (None, True, err_msg) == fqdn_resolve(logger, "foo.bar.local")


@patch("dns.resolver.Resolver")
def test_150_helper_fqdn_resolve(
    mock_resolve: MagicMock, logger: logging.Logger
) -> None:
    """catch other execption"""
    mock_resolve.return_value.resolve.side_effect = Mock(side_effect=Exception("foo"))
    assert (
        None,
        True,
        "A: DNS resolution error: Exception; AAAA: DNS resolution error: Exception",
    ) == fqdn_resolve(logger, "foo.bar.local")


@patch("dns.resolver.Resolver")
def test_151_helper_fqdn_resolve(
    mock_resolve: MagicMock, logger: logging.Logger
) -> None:
    """catch NXDOMAIN on v4 and fine in v6"""
    mock_resolve.return_value.resolve.side_effect = (
        Mock(side_effect=dns.resolver.NXDOMAIN),
        ["foo"],
    )
    assert ("foo", False, None) == fqdn_resolve(logger, "foo.bar.local")


@patch("dns.resolver.Resolver")
def test_152_helper_fqdn_resolve(
    mock_resolve: MagicMock, logger: logging.Logger
) -> None:
    """catch NoAnswer on v4 and fine in v6"""
    mock_resolve.return_value.resolve.side_effect = (
        Mock(side_effect=dns.resolver.NoAnswer),
        ["foo"],
    )
    assert ("foo", False, None) == fqdn_resolve(logger, "foo.bar.local")


@patch("dns.resolver.Resolver")
def test_153_helper_fqdn_resolve(
    mock_resolve: MagicMock, logger: logging.Logger
) -> None:
    """catch other dns related execption on v4 and fine in v6"""
    mock_resolve.return_value.resolve.side_effect = ([Exception("foo"), ["foo"]],)
    assert ("foo", False, None) == fqdn_resolve(logger, "foo.bar.local")


@patch("dns.resolver.Resolver")
def test_154_helper_fqdn_resolve(
    mock_resolve: MagicMock, logger: logging.Logger
) -> None:
    """catch other execption when resolving v4 but fine in v6"""
    mock_resolve.return_value.resolve.side_effect = ([Exception("foo"), ["foo"]],)
    assert ("foo", False, None) == fqdn_resolve(logger, "foo.bar.local")


@patch("socket.AF_INET")
def test_155_allowed_gai_family(mock_sock: MagicMock) -> None:
    """test allowed_gai_family"""
    assert allowed_gai_family()


@patch("acme2certifier.acme_srv.helpers.network.proxystring_convert")
@patch("ssl.DER_cert_to_PEM_cert")
@patch("ssl.SSLContext.wrap_socket")
@patch("socks.socksocket")
def test_156_servercert_get(
    mock_sock: MagicMock,
    mock_context: MagicMock,
    mock_cert: MagicMock,
    mock_convert: MagicMock,
    logger: logging.Logger,
) -> None:
    """test servercert get"""
    mock_convert.return_value = ("proxy_proto", "proxy_addr", "proxy_port")
    mock_sock = Mock()
    mock_context = Mock()
    mock_cert.return_value = "foo"
    pem, _alpn = servercert_get(logger, "hostname")
    assert "foo" == pem
    assert not mock_convert.called


@patch("acme2certifier.acme_srv.helpers.network.ipv6_chk")
@patch("acme2certifier.acme_srv.helpers.network.proxystring_convert")
@patch("ssl.DER_cert_to_PEM_cert")
@patch("ssl.SSLContext.wrap_socket")
@patch("socket.socket")
@patch("socks.socksocket")
def test_157_servercert_get(
    mock_sock: MagicMock,
    mock_ssock: MagicMock,
    mock_context: MagicMock,
    mock_cert: MagicMock,
    mock_convert: MagicMock,
    mock_ipchk: MagicMock,
    logger: logging.Logger,
) -> None:
    """test servercert get ippv6"""
    mock_convert.return_value = ("proxy_proto", "proxy_addr", "proxy_port")
    mock_ipchk.return_value = True
    mock_context = Mock()
    mock_cert.return_value = "foo"
    pem, _alpn = servercert_get(logger, "hostname")
    assert "foo" == pem
    assert mock_ssock.called
    assert not mock_sock.called


@patch("acme2certifier.acme_srv.helpers.network.proxystring_convert")
@patch("ssl.DER_cert_to_PEM_cert")
@patch("ssl.SSLContext.wrap_socket")
@patch("socket.socket")
@patch("socks.socksocket")
def test_158_servercert_get(
    mock_sock: MagicMock,
    mock_ssock: MagicMock,
    mock_context: MagicMock,
    mock_cert: MagicMock,
    mock_convert: MagicMock,
    logger: logging.Logger,
) -> None:
    """test servercert get with proxy"""
    mock_convert.return_value = ("proxy_proto", "proxy_addr", "proxy_port")
    mock_context = Mock()
    mock_cert.return_value = "foo"
    pem, _alpn = servercert_get(logger, "hostname", 443, "proxy")
    assert "foo" == pem
    assert mock_convert.called
    assert not mock_ssock.called


@patch("ssl.DER_cert_to_PEM_cert")
@patch("ssl.SSLContext.wrap_socket")
@patch("socks.socksocket")
def test_159_servercert_get(
    mock_sock: MagicMock,
    mock_context: MagicMock,
    mock_cert: MagicMock,
    logger: logging.Logger,
    capture_logs: Callable[..., AbstractContextManager[Any]],
) -> None:
    """test servercert exception"""
    mock_sock = Mock()
    mock_context.side_effect = Exception("exc_warp_sock")
    mock_cert.return_value = "foo"
    with capture_logs("test_a2c", level="INFO") as lcm:
        assert (None, None) == servercert_get(logger, "hostname", 443)
    assert not mock_cert.called
    assert (
        "ERROR:test_a2c:Could not get peer certificate. Error: exc_warp_sock"
        in lcm.output
    )


@patch("ssl.TLSVersion")
@patch("acme2certifier.acme_srv.helpers.network.proxystring_convert")
@patch("ssl.DER_cert_to_PEM_cert")
@patch("ssl.SSLContext.wrap_socket")
@patch("socks.socksocket")
def test_160_servercert_get(
    mock_sock: MagicMock,
    mock_context: MagicMock,
    mock_cert: MagicMock,
    mock_convert: MagicMock,
    map_min_version: MagicMock,
    logger: logging.Logger,
    capture_logs: Callable[..., AbstractContextManager[Any]],
) -> None:
    """test servercert get"""
    mock_convert.return_value = ("proxy_proto", "proxy_addr", "proxy_port")
    mock_sock = Mock()
    mock_context = Mock()
    mock_cert.return_value = "foo"
    with capture_logs("test_a2c", level="INFO") as lcm:
        pem, _alpn = servercert_get(logger, "hostname")
        assert "foo" == pem
    assert (
        "ERROR:test_a2c:Error while getting the peer certifiate: minimum tls version not supported"
        in lcm.output
    )
    assert not mock_convert.called


@patch("dns.resolver.Resolver")
@patch("dns.resolver.resolve")
def test_161_txt_get(
    mock_resolve: MagicMock, mock_res: MagicMock, logger: logging.Logger
) -> None:
    """successful dns-query returning one txt record from a custom dns server"""
    resp_obj = Mock()
    resp_obj.strings = (b"foo", b"bar")
    mock_res.return_value.resolve.return_value = [resp_obj]
    default_resolver = dns.resolver.default_resolver
    assert [b"foobar"] == txt_get(logger, "foo", ["10.0.0.1"])
    mock_res.assert_called_once_with(configure=False)
    assert ["10.0.0.1"] == mock_res.return_value.nameservers
    mock_res.return_value.resolve.assert_called_once_with("foo", "TXT")
    # neither query through nor swap the resolver shared by the process
    assert not mock_resolve.called
    assert dns.resolver.default_resolver is default_resolver


@patch("dns.resolver.resolve")
def test_162_txt_get(mock_resolve: MagicMock, logger: logging.Logger) -> None:
    """successful dns-query returning one txt record"""
    resp_obj = Mock()
    resp_obj.strings = (b"foo", b"bar")
    mock_resolve.return_value = [resp_obj]
    assert [b"foobar"] == txt_get(logger, "foo")


@patch("dns.resolver.resolve")
def test_163_txt_get(mock_resolve: MagicMock, logger: logging.Logger) -> None:
    """successful dns-query returning one txt record"""
    resp_obj1 = Mock()
    resp_obj1.strings = (b"foo1", b"bar1")
    resp_obj2 = Mock()
    resp_obj2.strings = (b"foo2", b"bar2")
    mock_resolve.return_value = [resp_obj1, resp_obj2]
    assert [b"foo1bar1", b"foo2bar2"] == txt_get(logger, "foo")


@patch("dns.resolver.resolve")
def test_164_txt_get(
    mock_resolve: MagicMock,
    logger: logging.Logger,
    capture_logs: Callable[..., AbstractContextManager[Any]],
) -> None:
    """successful dns-query returning one txt record"""
    mock_resolve.side_effect = Exception("mock_resolve")
    with capture_logs("test_a2c", level="INFO") as lcm:
        assert not txt_get(logger, "foo")
    assert "ERROR:test_a2c:Could not get TXT record: mock_resolve" in lcm.output


def test_165_proxystring_convert(logger: logging.Logger) -> None:
    """convert proxy_string http"""
    assert (3, "proxy", 8080) == proxystring_convert(logger, "http://proxy:8080")


def test_166_proxystring_convert(logger: logging.Logger) -> None:
    """convert proxy_string socks4"""
    assert (1, "proxy", 8080) == proxystring_convert(logger, "socks4://proxy:8080")


def test_167_proxystring_convert(logger: logging.Logger) -> None:
    """convert proxy_string socks5"""
    assert (2, "proxy", 8080) == proxystring_convert(logger, "socks5://proxy:8080")


def test_168_proxystring_convert(
    logger: logging.Logger, capture_logs: Callable[..., AbstractContextManager[Any]]
) -> None:
    """convert proxy_string unknown protocol"""
    with capture_logs("test_a2c", level="INFO") as lcm:
        assert (None, "proxy", 8080) == proxystring_convert(logger, "unk://proxy:8080")
    assert "ERROR:test_a2c:Unknown proxy protocol: unk" in lcm.output


def test_169_proxystring_convert(
    logger: logging.Logger, capture_logs: Callable[..., AbstractContextManager[Any]]
) -> None:
    """convert proxy_string unknown protocol"""
    with capture_logs("test_a2c", level="INFO") as lcm:
        assert (3, "proxy", None) == proxystring_convert(logger, "http://proxy:ftp")
    assert "ERROR:test_a2c:Unknown proxy port" in lcm.output
    assert "ftp" not in "\n".join(lcm.output)


def test_170_proxystring_convert(
    logger: logging.Logger, capture_logs: Callable[..., AbstractContextManager[Any]]
) -> None:
    """convert proxy_string porxy sting without protocol"""
    with capture_logs("test_a2c", level="INFO") as lcm:
        assert (None, None, None) == proxystring_convert(logger, "proxy")
    assert "ERROR:test_a2c:Error while splitting proxy_server string" in lcm.output
    assert "ERROR:test_a2c:Proxy protocol, address, or port is missing" in lcm.output


def test_171_proxystring_convert(
    logger: logging.Logger, capture_logs: Callable[..., AbstractContextManager[Any]]
) -> None:
    """convert proxy_string porxy sting without port"""
    with capture_logs("test_a2c", level="INFO") as lcm:
        assert (None, None, None) == proxystring_convert(logger, "http://proxy")
    assert "ERROR:test_a2c:Error while splitting proxy into host/port" in lcm.output
    assert "ERROR:test_a2c:Proxy protocol, address, or port is missing" in lcm.output
    assert "http://proxy" not in "\n".join(lcm.output)


def test_172_proxystring_convert_redacts_userinfo(
    logger: logging.Logger, capture_logs: Callable[..., AbstractContextManager[Any]]
) -> None:
    """proxy userinfo must not appear in debug or error logs"""
    secret = "s3cret-pass"
    proxy = f"http://alice:{secret}@proxy.example"
    with capture_logs("test_a2c", level="DEBUG") as lcm:
        proxystring_convert(logger, proxy)
    joined = "\n".join(lcm.output)
    assert secret not in joined
    assert "alice" not in joined
    assert "http://***@proxy.example" in joined


def test_173_proxy_check(logger: logging.Logger) -> None:
    """check proxy for empty list"""
    fqdn = "foo.bar.local"
    proxy_list = {}
    assert not proxy_check(logger, fqdn, proxy_list)


def test_174_proxy_check(logger: logging.Logger) -> None:
    """check proxy - no match"""
    fqdn = "foo.bar.local"
    proxy_list = {"foo1.bar.local": "proxy_match"}
    assert not proxy_check(logger, fqdn, proxy_list)


def test_175_proxy_check(logger: logging.Logger) -> None:
    """check proxy - single entry"""
    fqdn = "foo.bar.local"
    proxy_list = {"foo.bar.local": "proxy_match"}
    assert "proxy_match" == proxy_check(logger, fqdn, proxy_list)


def test_176_proxy_check(logger: logging.Logger) -> None:
    """check proxy  - multiple entry"""
    fqdn = "foo.bar.local"
    proxy_list = {"bar.bar.local": "proxy_nomatch", "foo.bar.local": "proxy_match"}
    assert "proxy_match" == proxy_check(logger, fqdn, proxy_list)


def test_177_proxy_check(logger: logging.Logger) -> None:
    """check proxy  -  multiple entrie domain match"""
    fqdn = "foo.bar.local"
    proxy_list = {"bar.bar.local": "proxy_nomatch", "bar.local$": "proxy_match"}
    assert "proxy_match" == proxy_check(logger, fqdn, proxy_list)


def test_178_proxy_check(logger: logging.Logger) -> None:
    """check proxy for empty list  multiple entrie domain match"""
    fqdn = "foo.bar.local"
    proxy_list = {"bar.local$": "proxy_nomatch", "foo.bar.local$": "proxy_match"}
    assert "proxy_match" == proxy_check(logger, fqdn, proxy_list)


def test_179_proxy_check(logger: logging.Logger) -> None:
    """check proxy - multiple entrie domain match"""
    fqdn = "foo.bar.local"
    proxy_list = {"bar.local$": "proxy_match", "foo1.bar.local$": "proxy_nomatch"}
    assert "proxy_match" == proxy_check(logger, fqdn, proxy_list)


def test_180_proxy_check(logger: logging.Logger) -> None:
    """check proxy - wildcard"""
    fqdn = "foo.bar.local"
    proxy_list = {"foo1.bar.local$": "proxy_nomatch", "*.bar.local$": "proxy_match"}
    assert "proxy_match" == proxy_check(logger, fqdn, proxy_list)


def test_181_proxy_check(logger: logging.Logger) -> None:
    """check proxy - wildcard"""
    fqdn = "foo.bar.local"
    proxy_list = {".local$": "proxy_nomatch", "*.bar.local$": "proxy_match"}
    assert "proxy_match" == proxy_check(logger, fqdn, proxy_list)


def test_182_proxy_check(logger: logging.Logger) -> None:
    """check proxy - wildcard"""
    fqdn = "local"
    proxy_list = {"local$": "proxy_match", "*.bar.local$": "proxy_no_match"}
    assert "proxy_match" == proxy_check(logger, fqdn, proxy_list)


def test_183_proxy_check(logger: logging.Logger) -> None:
    """check proxy - wildcard"""
    fqdn = "foo.bar.local"
    proxy_list = {
        "*": "wildcard",
        "notlocal$": "proxy_no_match",
        "*.notbar.local$": "proxy_no_match",
    }
    assert "wildcard" == proxy_check(logger, fqdn, proxy_list)


def test_184_proxy_check(logger: logging.Logger) -> None:
    """check proxy - wildcard"""
    fqdn = "foo.bar.local"
    proxy_list = {"*.bar.local$": "proxy_match"}
    assert "proxy_match" == proxy_check(logger, fqdn, proxy_list)


@patch("acme2certifier.acme_srv.helpers.network.USER_AGENT", "FOOBAR")
def test_185_v6_adjust(logger: logging.Logger) -> None:
    """test v6_adjust()"""
    url = "http://www.foo.bar"
    assert (
        {"Connection": "close", "Accept-Encoding": "gzip", "User-Agent": "FOOBAR"},
        "http://www.foo.bar",
    ) == v6_adjust(logger, url)


@patch("acme2certifier.acme_srv.helpers.network.USER_AGENT", "FOOBAR")
def test_186_v6_adjust(logger: logging.Logger) -> None:
    """test v6_adjust()"""
    url = "http://192.168.123.10"
    assert (
        {"Connection": "close", "Accept-Encoding": "gzip", "User-Agent": "FOOBAR"},
        "http://192.168.123.10",
    ) == v6_adjust(logger, url)


@patch("acme2certifier.acme_srv.helpers.network.USER_AGENT", "FOOBAR")
def test_187_v6_adjust(logger: logging.Logger) -> None:
    """test v6_adjust()"""
    url = "http://fe80::215:5dff:fec0:102"
    assert (
        {
            "Connection": "close",
            "Accept-Encoding": "gzip",
            "User-Agent": "FOOBAR",
            "Host": "fe80::215:5dff:fec0:102",
        },
        "http://[fe80::215:5dff:fec0:102]/",
    ) == v6_adjust(logger, url)


def test_188_header_info_get(logger: logging.Logger) -> None:
    """header_info_get ()"""
    models_mock = MagicMock()
    models_mock.DBstore().certificates_search.return_value = ("foo", "bar")
    modules = {"acme2certifier.acme_srv.db_handler": models_mock}
    patch.dict("sys.modules", modules).start()
    assert ["foo", "bar"] == header_info_get(logger, "csr")


def test_189_header_info_get(
    logger: logging.Logger, capture_logs: Callable[..., AbstractContextManager[Any]]
) -> None:
    """header_info_get ()"""
    models_mock = MagicMock()
    models_mock.DBstore().certificates_search.side_effect = Exception("mock_search")
    modules = {"acme2certifier.acme_srv.db_handler": models_mock}
    patch.dict("sys.modules", modules).start()
    with capture_logs("test_a2c", level="INFO") as lcm:
        assert not header_info_get(logger, "csr")
    assert (
        "ERROR:test_a2c:Error while getting header_info from database: mock_search"
        in lcm.output
    )


def test_190_encode_url(logger: logging.Logger) -> None:
    url = "www.example.com"
    assert url == encode_url(logger, url)


def test_191_encode_url(logger: logging.Logger) -> None:
    url = "www.example.com/hello world"
    assert "www.example.com/hello%20world" == encode_url(logger, url)


def test_192_encode_url(logger: logging.Logger) -> None:
    url = "www.example.com/hello@world?foo=bar&bar=foo"
    assert "www.example.com/hello%40world%3Ffoo%3Dbar%26bar%3Dfoo" == encode_url(
        logger, url
    )


@patch("acme2certifier.acme_srv.helpers.network.requests.put")
@patch("acme2certifier.acme_srv.helpers.network.requests.post")
@patch("acme2certifier.acme_srv.helpers.network.requests.get")
def test_193_request_operation(
    mock_get: MagicMock,
    mock_post: MagicMock,
    mock_put: MagicMock,
    logger: logging.Logger,
) -> None:
    """test request_operation()"""
    mockresponse_get = Mock()
    mockresponse_get.status_code = "status_code"
    mockresponse_get.json = lambda: {"get": "get"}
    mock_get.return_value = mockresponse_get
    mockresponse_post = Mock()
    mockresponse_post.status_code = "status_code"
    mockresponse_post.json = lambda: {"post": "post"}
    mock_post.return_value = mockresponse_post
    mockresponse_put = Mock()
    mockresponse_put.status_code = "status_code"
    mockresponse_put.json = lambda: {"put": "put"}
    mock_put.return_value = mockresponse_put
    assert ("status_code", {"get": "get"}) == request_operation(
        logger=logger, url="foo", method="get"
    )
    assert mock_get.called
    assert not mock_post.called
    assert not mock_put.called


@patch("acme2certifier.acme_srv.helpers.network.requests.put")
@patch("acme2certifier.acme_srv.helpers.network.requests.post")
@patch("acme2certifier.acme_srv.helpers.network.requests.get")
def test_194_request_operation(
    mock_get: MagicMock,
    mock_post: MagicMock,
    mock_put: MagicMock,
    logger: logging.Logger,
) -> None:
    """test request_operation()"""
    mockresponse_get = Mock()
    mockresponse_get.status_code = "status_code"
    mockresponse_get.json = lambda: {"get": "get"}
    mock_get.return_value = mockresponse_get
    mockresponse_post = Mock()
    mockresponse_post.status_code = "status_code"
    mockresponse_post.json = lambda: {"post": "post"}
    mock_post.return_value = mockresponse_post
    mockresponse_put = Mock()
    mockresponse_put.status_code = "status_code"
    mockresponse_put.json = lambda: {"put": "put"}
    mock_put.return_value = mockresponse_put
    assert ("status_code", {"post": "post"}) == request_operation(
        logger=logger, url="foo", method="post"
    )
    assert not mock_get.called
    assert mock_post.called
    assert not mock_put.called


@patch("acme2certifier.acme_srv.helpers.network.requests.put")
@patch("acme2certifier.acme_srv.helpers.network.requests.post")
@patch("acme2certifier.acme_srv.helpers.network.requests.get")
def test_195_request_operation(
    mock_get: MagicMock,
    mock_post: MagicMock,
    mock_put: MagicMock,
    logger: logging.Logger,
) -> None:
    """test request_operation()"""
    mockresponse_get = Mock()
    mockresponse_get.status_code = "status_code"
    mockresponse_get.json = lambda: {"get": "get"}
    mock_get.return_value = mockresponse_get
    mockresponse_post = Mock()
    mockresponse_post.status_code = "status_code"
    mockresponse_post.json = lambda: {"post": "post"}
    mock_post.return_value = mockresponse_post
    mockresponse_put = Mock()
    mockresponse_put.status_code = "status_code"
    mockresponse_put.json = lambda: {"put": "put"}
    mock_put.return_value = mockresponse_put
    assert ("status_code", {"put": "put"}) == request_operation(
        logger=logger, url="foo", method="put"
    )
    assert not mock_get.called
    assert not mock_post.called
    assert mock_put.called


@patch("acme2certifier.acme_srv.helpers.network.requests.put")
@patch("acme2certifier.acme_srv.helpers.network.requests.post")
@patch("acme2certifier.acme_srv.helpers.network.requests.get")
def test_196_request_operation(
    mock_get: MagicMock,
    mock_post: MagicMock,
    mock_put: MagicMock,
    logger: logging.Logger,
) -> None:
    """test request_operation()"""
    mockresponse_get = Mock()
    mockresponse_get.status_code = "status_code"
    mockresponse_get.json = "string"
    mock_get.return_value = mockresponse_get
    assert ("status_code", "'str' object is not callable") == request_operation(
        logger=logger, url="foo", method="get"
    )
    assert mock_get.called
    assert not mock_post.called
    assert not mock_put.called


@patch("acme2certifier.acme_srv.helpers.network.requests.put")
@patch("acme2certifier.acme_srv.helpers.network.requests.post")
@patch("acme2certifier.acme_srv.helpers.network.requests.get")
def test_197_request_operation(
    mock_get: MagicMock,
    mock_post: MagicMock,
    mock_put: MagicMock,
    logger: logging.Logger,
) -> None:
    """test request_operation()"""
    mockresponse_get = Mock()
    mockresponse_get.status_code = "status_code"
    mockresponse_get.json = "string"
    mockresponse_get.text = None
    mock_get.return_value = mockresponse_get
    assert ("status_code", None) == request_operation(
        logger=logger, url="foo", method="get"
    )
    assert mock_get.called
    assert not mock_post.called
    assert not mock_put.called


@patch("acme2certifier.acme_srv.helpers.network.requests.put")
@patch("acme2certifier.acme_srv.helpers.network.requests.post")
@patch("acme2certifier.acme_srv.helpers.network.requests.get")
def test_198_request_operation(
    mock_get: MagicMock,
    mock_post: MagicMock,
    mock_put: MagicMock,
    logger: logging.Logger,
    capture_logs: Callable[..., AbstractContextManager[Any]],
) -> None:
    """test request_operation()"""
    mockresponse_get = Mock()
    mockresponse_get.status_code = "status_code"
    mockresponse_get.json = "string"
    mockresponse_get.text = None
    mock_get.return_value = mockresponse_get
    with capture_logs("test_a2c", level="INFO") as lcm:
        assert (500, "Unknown request method") == request_operation(
            logger=logger, url="foo", method="unknown"
        )
    assert "ERROR:test_a2c:Unknown request method: unknown" in lcm.output
    assert not mock_get.called
    assert not mock_post.called
    assert not mock_put.called


def test_199_fqdn_resolve_successful_a_record_no_catch_all(
    logger: logging.Logger,
) -> None:
    """Test successful A record resolution without catch_all"""
    from acme2certifier.acme_srv.helpers.network import _fqdn_resolve

    mock_resolver = Mock()
    mock_answer = [Mock(__str__=Mock(return_value="192.168.1.1"))]
    mock_resolver.resolve.return_value = mock_answer
    result, invalid, error_msg = _fqdn_resolve(
        logger, mock_resolver, "example.com", catch_all=False
    )
    assert result == "192.168.1.1"
    assert not invalid
    assert error_msg is None
    mock_resolver.resolve.assert_called_once_with("example.com", "A")


def test_200_fqdn_resolve_successful_aaaa_record_no_catch_all(
    logger: logging.Logger,
) -> None:
    """Test successful AAAA record resolution when A record fails"""
    from acme2certifier.acme_srv.helpers.network import _fqdn_resolve

    mock_resolver = Mock()
    mock_aaaa_answer = [Mock(__str__=Mock(return_value="2001:db8::1"))]
    mock_resolver.resolve.side_effect = [dns.resolver.NXDOMAIN(), mock_aaaa_answer]
    result, invalid, error_msg = _fqdn_resolve(
        logger, mock_resolver, "example.com", catch_all=False
    )
    assert result == "2001:db8::1"
    assert not invalid
    assert error_msg is None


def test_201_fqdn_resolve_successful_catch_all_both_records(
    logger: logging.Logger,
) -> None:
    """Test successful resolution with catch_all returning both A and AAAA"""
    from acme2certifier.acme_srv.helpers.network import _fqdn_resolve

    mock_resolver = Mock()
    mock_a_answer = [
        Mock(__str__=Mock(return_value="192.168.1.1")),
        Mock(__str__=Mock(return_value="192.168.1.2")),
    ]
    mock_aaaa_answer = [Mock(__str__=Mock(return_value="2001:db8::1"))]
    mock_resolver.resolve.side_effect = [mock_a_answer, mock_aaaa_answer]
    result, invalid, error_msg = _fqdn_resolve(
        logger, mock_resolver, "example.com", catch_all=True
    )
    assert result == ["192.168.1.1", "192.168.1.2", "2001:db8::1"]
    assert not invalid
    assert error_msg is None


def test_202_fqdn_resolve_nxdomain_error(logger: logging.Logger) -> None:
    """Test NXDOMAIN error handling"""
    from acme2certifier.acme_srv.helpers.network import _fqdn_resolve

    mock_resolver = Mock()
    mock_resolver.resolve.side_effect = dns.resolver.NXDOMAIN()
    result, invalid, error_msg = _fqdn_resolve(
        logger, mock_resolver, "nonexistent.com", catch_all=False
    )
    expected_result = None
    assert result == expected_result
    assert invalid
    assert "NXDOMAIN: nonexistent.com does not exist" in error_msg


def test_203_fqdn_resolve_no_answer_error(logger: logging.Logger) -> None:
    """Test NoAnswer error handling"""
    from acme2certifier.acme_srv.helpers.network import _fqdn_resolve

    mock_resolver = Mock()
    mock_resolver.resolve.side_effect = dns.resolver.NoAnswer()
    result, invalid, error_msg = _fqdn_resolve(
        logger, mock_resolver, "example.com", catch_all=False
    )
    expected_result = None
    assert result == expected_result
    assert invalid
    assert "No A record found for example.com" in error_msg


def test_204_fqdn_resolve_timeout_error(logger: logging.Logger) -> None:
    """Test timeout error handling"""
    from acme2certifier.acme_srv.helpers.network import _fqdn_resolve

    mock_resolver = Mock()
    mock_resolver.resolve.side_effect = dns.resolver.Timeout()
    result, invalid, error_msg = _fqdn_resolve(
        logger, mock_resolver, "example.com", catch_all=False
    )
    expected_result = None
    assert result == expected_result
    assert invalid
    assert "DNS query timeout for example.com" in error_msg


def test_205_fqdn_resolve_generic_error(logger: logging.Logger) -> None:
    """Test generic exception handling"""
    from acme2certifier.acme_srv.helpers.network import _fqdn_resolve

    mock_resolver = Mock()
    mock_resolver.resolve.side_effect = Exception("Connection refused")
    result, invalid, error_msg = _fqdn_resolve(
        logger, mock_resolver, "example.com", catch_all=False
    )
    expected_result = None
    assert result == expected_result
    assert invalid
    assert "DNS resolution error: Exception" in error_msg
    assert "Connection refused" not in error_msg


def test_206_fqdn_resolve_mixed_errors_catch_all(logger: logging.Logger) -> None:
    """Test mixed errors across record types with catch_all"""
    from acme2certifier.acme_srv.helpers.network import _fqdn_resolve

    mock_resolver = Mock()
    mock_resolver.resolve.side_effect = [
        dns.resolver.NXDOMAIN(),
        dns.resolver.Timeout(),
    ]
    result, invalid, error_msg = _fqdn_resolve(
        logger, mock_resolver, "example.com", catch_all=True
    )
    expected_result = []
    assert result == expected_result
    assert invalid
    assert "A: NXDOMAIN: example.com does not exist" in error_msg
    assert "AAAA: DNS query timeout for example.com" in error_msg


def test_207_fqdn_resolve_empty_answers_no_catch_all(logger: logging.Logger) -> None:
    """Test empty answers without catch_all"""
    from acme2certifier.acme_srv.helpers.network import _fqdn_resolve

    mock_resolver = Mock()
    mock_answer = []
    mock_resolver.resolve.return_value = mock_answer
    result, invalid, error_msg = _fqdn_resolve(
        logger, mock_resolver, "example.com", catch_all=False
    )
    expected_result = None
    assert result == expected_result
    assert invalid
    assert error_msg is None


def test_208_fqdn_resolve_empty_answers_catch_all(logger: logging.Logger) -> None:
    """Test empty answers with catch_all"""
    from acme2certifier.acme_srv.helpers.network import _fqdn_resolve

    mock_resolver = Mock()
    mock_answer = []
    mock_resolver.resolve.return_value = mock_answer
    result, invalid, error_msg = _fqdn_resolve(
        logger, mock_resolver, "example.com", catch_all=True
    )
    expected_result = []
    assert result == expected_result
    assert invalid
    assert error_msg is None


def test_209_fqdn_resolve_partial_success_catch_all(logger: logging.Logger) -> None:
    """Test partial success with catch_all (A succeeds, AAAA fails)"""
    from acme2certifier.acme_srv.helpers.network import _fqdn_resolve

    mock_resolver = Mock()
    mock_a_answer = [Mock(__str__=Mock(return_value="192.168.1.1"))]
    mock_resolver.resolve.side_effect = [mock_a_answer, dns.resolver.NoAnswer()]
    result, invalid, error_msg = _fqdn_resolve(
        logger, mock_resolver, "example.com", catch_all=True
    )
    assert result == ["192.168.1.1"]
    assert not invalid
    assert error_msg is None


def test_210_fqdn_resolve_multiple_a_records_no_catch_all(
    logger: logging.Logger,
) -> None:
    """Test multiple A records without catch_all (should return first)"""
    from acme2certifier.acme_srv.helpers.network import _fqdn_resolve

    mock_resolver = Mock()
    mock_answer = [
        Mock(__str__=Mock(return_value="192.168.1.1")),
        Mock(__str__=Mock(return_value="192.168.1.2")),
        Mock(__str__=Mock(return_value="192.168.1.3")),
    ]
    mock_resolver.resolve.return_value = mock_answer
    result, invalid, error_msg = _fqdn_resolve(
        logger, mock_resolver, "example.com", catch_all=False
    )
    assert result == "192.168.1.1"
    assert not invalid
    assert error_msg is None
    mock_resolver.resolve.assert_called_once_with("example.com", "A")


def test_211_fqdn_resolve_a_fails_aaaa_succeeds_no_catch_all(
    logger: logging.Logger,
) -> None:
    """Test A record failure but AAAA success without catch_all"""
    from acme2certifier.acme_srv.helpers.network import _fqdn_resolve

    mock_resolver = Mock()
    mock_aaaa_answer = [Mock(__str__=Mock(return_value="2001:db8::1"))]
    mock_resolver.resolve.side_effect = [dns.resolver.NoAnswer(), mock_aaaa_answer]
    result, invalid, error_msg = _fqdn_resolve(
        logger, mock_resolver, "example.com", catch_all=False
    )
    assert result == "2001:db8::1"
    assert not invalid
    assert error_msg is None


def test_212_fqdn_resolve_logging_verification(
    logger: logging.Logger, capture_logs: Callable[..., AbstractContextManager[Any]]
) -> None:
    """Test that appropriate logging occurs"""
    from acme2certifier.acme_srv.helpers.network import _fqdn_resolve

    mock_resolver = Mock()
    mock_answer = [Mock(__str__=Mock(return_value="192.168.1.1"))]
    mock_resolver.resolve.return_value = mock_answer
    with capture_logs(logger, level="DEBUG") as log_context:
        result, invalid, error_msg = _fqdn_resolve(
            logger, mock_resolver, "example.com", catch_all=False
        )
    assert result == "192.168.1.1"
    assert not invalid
    assert error_msg is None
    assert any(
        (
            "Helper._fqdn_resolve(example.com:False)" in record.message
            for record in log_context.records
        )
    )
    assert any(
        (
            "Helper._fqdn_resolve() got answer:" in record.message
            for record in log_context.records
        )
    )
    assert any(
        (
            "Helper._fqdn_resolve(example.com) ended with:" in record.message
            for record in log_context.records
        )
    )


def test_213_ptr_resolve_successful_resolution(logger: logging.Logger) -> None:
    """Test successful PTR record resolution"""
    from acme2certifier.acme_srv.helpers.network import ptr_resolve

    with patch("dns.resolver.Resolver") as mock_resolver_class:
        mock_resolver = Mock()
        mock_resolver_class.return_value = mock_resolver
        mock_ptr_answer = [Mock(__str__=Mock(return_value="example.com."))]
        mock_resolver.resolve.return_value = mock_ptr_answer
        with patch("dns.reversename.from_address") as mock_reverse:
            mock_reverse.return_value = "reversed_ip"
            result, invalid = ptr_resolve(logger, "192.168.1.1")
            assert result == "example.com"
            assert not invalid
            mock_reverse.assert_called_once_with("192.168.1.1")
            mock_resolver.resolve.assert_called_once_with("reversed_ip", "PTR")


def test_214_ptr_resolve_successful_with_dns_servers(logger: logging.Logger) -> None:
    """Test successful PTR resolution with custom DNS servers"""
    from acme2certifier.acme_srv.helpers.network import ptr_resolve

    with patch("dns.resolver.Resolver") as mock_resolver_class:
        mock_resolver = Mock()
        mock_resolver_class.return_value = mock_resolver
        mock_ptr_answer = [Mock(__str__=Mock(return_value="mail.example.com."))]
        mock_resolver.resolve.return_value = mock_ptr_answer
        with patch("dns.reversename.from_address") as mock_reverse:
            mock_reverse.return_value = "reversed_ip"
            dns_servers = ["8.8.8.8", "1.1.1.1"]
            result, invalid = ptr_resolve(logger, "203.0.113.5", dns_servers)
            assert result == "mail.example.com"
            assert not invalid
            assert mock_resolver.nameservers == dns_servers


def test_215_ptr_resolve_exception_handling(logger: logging.Logger) -> None:
    """Test PTR resolution exception handling"""
    from acme2certifier.acme_srv.helpers.network import ptr_resolve

    with patch("dns.resolver.Resolver") as mock_resolver_class:
        mock_resolver = Mock()
        mock_resolver_class.return_value = mock_resolver
        mock_resolver.resolve.side_effect = Exception("DNS resolution failed")
        with patch("dns.reversename.from_address") as mock_reverse:
            mock_reverse.return_value = "reversed_ip"
            result, invalid = ptr_resolve(logger, "invalid.ip")
            assert result is None
            assert invalid


def test_216_ptr_resolve_nxdomain_error(logger: logging.Logger) -> None:
    """Test PTR resolution with NXDOMAIN error"""
    from acme2certifier.acme_srv.helpers.network import ptr_resolve

    with patch("dns.resolver.Resolver") as mock_resolver_class:
        mock_resolver = Mock()
        mock_resolver_class.return_value = mock_resolver
        mock_resolver.resolve.side_effect = dns.resolver.NXDOMAIN()
        with patch("dns.reversename.from_address") as mock_reverse:
            mock_reverse.return_value = "reversed_ip"
            result, invalid = ptr_resolve(logger, "10.0.0.1")
            assert result is None
            assert invalid


def test_217_ptr_resolve_timeout_error(logger: logging.Logger) -> None:
    """Test PTR resolution with timeout error"""
    from acme2certifier.acme_srv.helpers.network import ptr_resolve

    with patch("dns.resolver.Resolver") as mock_resolver_class:
        mock_resolver = Mock()
        mock_resolver_class.return_value = mock_resolver
        mock_resolver.resolve.side_effect = dns.resolver.Timeout()
        with patch("dns.reversename.from_address") as mock_reverse:
            mock_reverse.return_value = "reversed_ip"
            result, invalid = ptr_resolve(logger, "172.16.0.1")
            assert result is None
            assert invalid


def test_218_ptr_resolve_invalid_address_format(logger: logging.Logger) -> None:
    """Test PTR resolution with invalid IP address format"""
    from acme2certifier.acme_srv.helpers.network import ptr_resolve

    with patch("dns.resolver.Resolver") as mock_resolver_class:
        mock_resolver = Mock()
        mock_resolver_class.return_value = mock_resolver
        with patch("dns.reversename.from_address") as mock_reverse:
            mock_reverse.side_effect = Exception("Invalid IP address format")
            result, invalid = ptr_resolve(logger, "not.an.ip.address")
            assert result is None
            assert invalid


def test_219_ptr_resolve_empty_response(logger: logging.Logger) -> None:
    """Test PTR resolution with empty response"""
    from acme2certifier.acme_srv.helpers.network import ptr_resolve

    with patch("dns.resolver.Resolver") as mock_resolver_class:
        mock_resolver = Mock()
        mock_resolver_class.return_value = mock_resolver
        mock_resolver.resolve.side_effect = IndexError("list index out of range")
        with patch("dns.reversename.from_address") as mock_reverse:
            mock_reverse.return_value = "reversed_ip"
            result, invalid = ptr_resolve(logger, "198.51.100.1")
            assert result is None
            assert invalid


def test_220_ptr_resolve_logging_verification(
    logger: logging.Logger, capture_logs: Callable[..., AbstractContextManager[Any]]
) -> None:
    """Test PTR resolution logging behavior"""
    from acme2certifier.acme_srv.helpers.network import ptr_resolve

    with patch("dns.resolver.Resolver") as mock_resolver_class:
        mock_resolver = Mock()
        mock_resolver_class.return_value = mock_resolver
        mock_ptr_answer = [Mock(__str__=Mock(return_value="test.example.org."))]
        mock_resolver.resolve.return_value = mock_ptr_answer
        with patch("dns.reversename.from_address") as mock_reverse:
            mock_reverse.return_value = "reversed_ip"
            with capture_logs(logger, level="DEBUG") as log_context:
                result, invalid = ptr_resolve(logger, "93.184.216.34")
            assert result == "test.example.org"
            assert not invalid
            assert any(
                (
                    "Helper.ptr_resolve(93.184.216.34)" in record.message
                    for record in log_context.records
                )
            )
            assert any(
                (
                    "Helper.ptr_resolve(93.184.216.34) ended with:" in record.message
                    for record in log_context.records
                )
            )


def test_221_ptr_resolve_error_logging_verification(
    logger: logging.Logger, capture_logs: Callable[..., AbstractContextManager[Any]]
) -> None:
    """Test PTR resolution error logging behavior"""
    from acme2certifier.acme_srv.helpers.network import ptr_resolve

    with patch("dns.resolver.Resolver") as mock_resolver_class:
        mock_resolver = Mock()
        mock_resolver_class.return_value = mock_resolver
        mock_resolver.resolve.side_effect = Exception("Connection timeout")
        with patch("dns.reversename.from_address") as mock_reverse:
            mock_reverse.return_value = "reversed_ip"
            with capture_logs(logger, level="DEBUG") as log_context:
                result, invalid = ptr_resolve(logger, "127.0.0.1")
            assert result is None
            assert invalid
            assert any(
                (
                    "Error while resolving 127.0.0.1: Connection timeout"
                    in record.message
                    for record in log_context.records
                )
            )


def test_222_ptr_resolve_ipv6_address(logger: logging.Logger) -> None:
    """Test PTR resolution with IPv6 address"""
    from acme2certifier.acme_srv.helpers.network import ptr_resolve

    with patch("dns.resolver.Resolver") as mock_resolver_class:
        mock_resolver = Mock()
        mock_resolver_class.return_value = mock_resolver
        mock_ptr_answer = [Mock(__str__=Mock(return_value="ipv6.example.com."))]
        mock_resolver.resolve.return_value = mock_ptr_answer
        with patch("dns.reversename.from_address") as mock_reverse:
            mock_reverse.return_value = "ipv6_reversed"
            result, invalid = ptr_resolve(logger, "2001:db8::1")
            assert result == "ipv6.example.com"
            assert not invalid
            mock_reverse.assert_called_once_with("2001:db8::1")
            mock_resolver.resolve.assert_called_once_with("ipv6_reversed", "PTR")


def test_223_url_get_with_default_dns_successful_200(logger: logging.Logger) -> None:
    """Test successful HTTP request with 200 status code"""
    from acme2certifier.acme_srv.helpers.network import url_get_with_default_dns

    with patch("acme2certifier.acme_srv.helpers.network.v6_adjust") as mock_v6_adjust:
        mock_v6_adjust.return_value = ({"User-Agent": "test"}, "http://example.com")
        with patch("requests.get") as mock_get:
            mock_response = Mock()
            mock_response.text = "Success response"
            mock_response.status_code = 200
            mock_get.return_value = mock_response
            result, status_code, error_msg = url_get_with_default_dns(
                logger, "http://example.com", {}, True, 30
            )
            assert result == "Success response"
            assert status_code == 200
            assert error_msg is None
            mock_get.assert_called_once_with(
                "http://example.com",
                verify=True,
                timeout=30,
                headers={"User-Agent": "test"},
                proxies={},
            )


def test_224_url_get_with_default_dns_successful_non_200(
    logger: logging.Logger,
) -> None:
    """Test successful HTTP request with non-200 status code"""
    from acme2certifier.acme_srv.helpers.network import url_get_with_default_dns

    with patch("acme2certifier.acme_srv.helpers.network.v6_adjust") as mock_v6_adjust:
        mock_v6_adjust.return_value = ({"User-Agent": "test"}, "http://example.com")
        with patch("requests.get") as mock_get:
            mock_response = Mock()
            mock_response.text = "Not found"
            mock_response.status_code = 404
            mock_response.reason = "Not Found"
            mock_get.return_value = mock_response
            result, status_code, error_msg = url_get_with_default_dns(
                logger, "http://example.com", {}, True, 30
            )
            assert result == "Not found"
            assert status_code == 404
            assert error_msg == "http://example.com Not Found"


def test_225_url_get_with_default_dns_exception_fallback_success(
    logger: logging.Logger,
) -> None:
    """Test exception in first request triggers IPv4 fallback - success"""
    from acme2certifier.acme_srv.helpers.network import url_get_with_default_dns

    with patch("acme2certifier.acme_srv.helpers.network.v6_adjust") as mock_v6_adjust:
        mock_v6_adjust.return_value = ({"User-Agent": "test"}, "http://example.com")
        with patch("requests.get") as mock_get:
            mock_response = Mock()
            mock_response.text = "Fallback success"
            mock_response.status_code = 200
            mock_get.side_effect = [Exception("Initial request failed"), mock_response]
            with patch(
                "acme2certifier.acme_srv.helpers.network.urllib3_cn"
            ) as mock_urllib3:
                old_gai_family = Mock()
                mock_urllib3.allowed_gai_family = old_gai_family
                result, status_code, error_msg = url_get_with_default_dns(
                    logger, "http://example.com", {"http": "proxy:8080"}, True, 30
                )
                assert result == "Fallback success"
                assert status_code == 200
                assert error_msg is None
                assert mock_get.call_count == 2
                assert mock_urllib3.allowed_gai_family == old_gai_family


def test_226_url_get_with_default_dns_fallback_read_timeout(
    logger: logging.Logger,
) -> None:
    """Test ReadTimeout exception in IPv4 fallback"""
    from acme2certifier.acme_srv.helpers.network import url_get_with_default_dns

    with patch("acme2certifier.acme_srv.helpers.network.v6_adjust") as mock_v6_adjust:
        mock_v6_adjust.return_value = ({"User-Agent": "test"}, "http://example.com")
        with patch("requests.get") as mock_get:
            mock_get.side_effect = [
                Exception("Initial request failed"),
                requests.exceptions.ReadTimeout("Read timeout"),
            ]
            with patch(
                "acme2certifier.acme_srv.helpers.network.urllib3_cn"
            ) as mock_urllib3:
                old_gai_family = Mock()
                mock_urllib3.allowed_gai_family = old_gai_family
                result, status_code, error_msg = url_get_with_default_dns(
                    logger, "http://example.com", {}, False, 10
                )
                assert result is None
                assert status_code == 500
                assert (
                    error_msg
                    == "Could not fetch URL: http://example.com - Read timeout."
                )
                assert mock_urllib3.allowed_gai_family == old_gai_family


def test_227_url_get_with_default_dns_fallback_connection_error(
    logger: logging.Logger,
) -> None:
    """Test ConnectionError exception in IPv4 fallback"""
    from acme2certifier.acme_srv.helpers.network import url_get_with_default_dns

    with patch("acme2certifier.acme_srv.helpers.network.v6_adjust") as mock_v6_adjust:
        mock_v6_adjust.return_value = ({"User-Agent": "test"}, "http://example.com")
        with patch("requests.get") as mock_get:
            mock_get.side_effect = [
                Exception("Initial request failed"),
                requests.exceptions.ConnectionError("Connection failed"),
            ]
            with patch(
                "acme2certifier.acme_srv.helpers.network.urllib3_cn"
            ) as mock_urllib3:
                old_gai_family = Mock()
                mock_urllib3.allowed_gai_family = old_gai_family
                result, status_code, error_msg = url_get_with_default_dns(
                    logger, "http://example.com", {}, True, 20
                )
                assert result is None
                assert status_code == 500
                assert (
                    error_msg
                    == "Could not fetch URL: http://example.com - Connection error."
                )
                assert mock_urllib3.allowed_gai_family == old_gai_family


def test_228_url_get_with_default_dns_fallback_generic_exception(
    logger: logging.Logger,
) -> None:
    """Test generic exception in IPv4 fallback"""
    from acme2certifier.acme_srv.helpers.network import url_get_with_default_dns

    with patch("acme2certifier.acme_srv.helpers.network.v6_adjust") as mock_v6_adjust:
        mock_v6_adjust.return_value = ({"User-Agent": "test"}, "http://example.com")
        with patch("requests.get") as mock_get:
            mock_get.side_effect = [
                Exception("Initial request failed"),
                RuntimeError("Unexpected error"),
            ]
            with patch(
                "acme2certifier.acme_srv.helpers.network.urllib3_cn"
            ) as mock_urllib3:
                old_gai_family = Mock()
                mock_urllib3.allowed_gai_family = old_gai_family
                result, status_code, error_msg = url_get_with_default_dns(
                    logger, "http://example.com", {}, True, 15
                )
                assert result is None
                assert status_code == 500
                assert error_msg == "Could not fetch URL: http://example.com"
                assert mock_urllib3.allowed_gai_family == old_gai_family


def test_229_url_get_with_default_dns_fallback_non_200(logger: logging.Logger) -> None:
    """Test non-200 status in IPv4 fallback"""
    from acme2certifier.acme_srv.helpers.network import url_get_with_default_dns

    with patch("acme2certifier.acme_srv.helpers.network.v6_adjust") as mock_v6_adjust:
        mock_v6_adjust.return_value = ({"User-Agent": "test"}, "http://example.com")
        with patch("requests.get") as mock_get:
            mock_response = Mock()
            mock_response.text = "Server Error"
            mock_response.status_code = 500
            mock_response.reason = "Internal Server Error"
            mock_get.side_effect = [Exception("Initial request failed"), mock_response]
            with patch(
                "acme2certifier.acme_srv.helpers.network.urllib3_cn"
            ) as mock_urllib3:
                old_gai_family = Mock()
                mock_urllib3.allowed_gai_family = old_gai_family
                result, status_code, error_msg = url_get_with_default_dns(
                    logger, "http://example.com", {}, True, 25
                )
                assert result == "Server Error"
                assert status_code == 500
                assert error_msg == "http://example.com Internal Server Error"
                assert mock_urllib3.allowed_gai_family == old_gai_family


def test_230_url_get_with_default_dns_with_proxy_config(logger: logging.Logger) -> None:
    """Test request with proxy configuration"""
    from acme2certifier.acme_srv.helpers.network import url_get_with_default_dns

    with patch("acme2certifier.acme_srv.helpers.network.v6_adjust") as mock_v6_adjust:
        mock_v6_adjust.return_value = ({"User-Agent": "test"}, "http://example.com")
        with patch("requests.get") as mock_get:
            mock_response = Mock()
            mock_response.text = "Proxy response"
            mock_response.status_code = 200
            mock_get.return_value = mock_response
            proxy_config = {
                "http": "proxy.example.com:8080",
                "https": "proxy.example.com:8080",
            }
            result, status_code, error_msg = url_get_with_default_dns(
                logger, "http://example.com", proxy_config, False, 30
            )
            assert result == "Proxy response"
            assert status_code == 200
            assert error_msg is None
            mock_get.assert_called_once_with(
                "http://example.com",
                verify=False,
                timeout=30,
                headers={"User-Agent": "test"},
                proxies=proxy_config,
            )


def test_231_url_get_with_default_dns_logging_verification(
    logger: logging.Logger, capture_logs: Callable[..., AbstractContextManager[Any]]
) -> None:
    """Test logging behavior in url_get_with_default_dns"""
    from acme2certifier.acme_srv.helpers.network import url_get_with_default_dns

    with patch("acme2certifier.acme_srv.helpers.network.v6_adjust") as mock_v6_adjust:
        mock_v6_adjust.return_value = ({"User-Agent": "test"}, "http://example.com")
        with patch("requests.get") as mock_get:
            mock_get.side_effect = [
                Exception("Initial request failed"),
                requests.exceptions.ReadTimeout("Read timeout"),
            ]
            with patch("acme2certifier.acme_srv.helpers.network.urllib3_cn"):
                with capture_logs(logger, level="DEBUG") as log_context:
                    result, status_code, error_msg = url_get_with_default_dns(
                        logger, "http://example.com", {}, True, 20
                    )
                assert result is None
                assert status_code == 500
                assert any(
                    (
                        "Helper.url_get_with_default_dns(http://example.com) vrf=True, timout:20"
                        in record.message
                        for record in log_context.records
                    )
                )
                assert any(
                    (
                        "Helper.url_get_with_default_dns(Initial request failed): error"
                        in record.message
                        for record in log_context.records
                    )
                )
                assert any(
                    (
                        "Helper.url_get_with_default_dns(http://example.com): fallback to v4"
                        in record.message
                        for record in log_context.records
                    )
                )
                assert any(
                    (
                        "Helper.url_get_with_default_dns(http://example.com): read timeout"
                        in record.message
                        for record in log_context.records
                    )
                )


def test_232_allowed_gai_family() -> None:
    """Test allowed_gai_family function returns IPv4"""
    from acme2certifier.acme_srv.helpers.network import allowed_gai_family
    import socket

    result = allowed_gai_family()
    assert result == socket.AF_INET


def test_233_normalize_resolved_ips() -> None:
    """normalize_resolved_ips handles str/list/None"""
    from acme2certifier.acme_srv.helpers.network import normalize_resolved_ips

    assert [] == normalize_resolved_ips(None)
    assert [] == normalize_resolved_ips("")
    assert ["1.2.3.4"] == normalize_resolved_ips("1.2.3.4")
    assert ["1.2.3.4", "2001:db8::1"] == normalize_resolved_ips(
        ["1.2.3.4", "2001:db8::1", ""]
    )


def test_234_filter_http01_target_ips_permissive(logger: logging.Logger) -> None:
    """Default filter keeps private and public addresses"""
    from acme2certifier.acme_srv.helpers.network import filter_http01_target_ips

    allowed, err = filter_http01_target_ips(
        logger, ["10.0.0.1", "127.0.0.1", "8.8.8.8", "not-an-ip"], block_private=False
    )
    assert err is None
    assert ["10.0.0.1", "127.0.0.1", "8.8.8.8"] == allowed


def test_235_filter_http01_target_ips_strict(logger: logging.Logger) -> None:
    """Strict filter keeps only global addresses and prefers IPv4"""
    from acme2certifier.acme_srv.helpers.network import filter_http01_target_ips

    allowed, err = filter_http01_target_ips(
        logger,
        [
            "10.0.0.1",
            "169.254.169.254",
            "127.0.0.1",
            "2001:db8::1",
            "2606:4700:4700::1111",
            "8.8.8.8",
        ],
        block_private=True,
    )
    assert err is None
    assert ["8.8.8.8", "2606:4700:4700::1111"] == allowed
    allowed, err = filter_http01_target_ips(
        logger, ["10.0.0.1", "127.0.0.1"], block_private=True
    )
    assert [] == allowed
    assert "No allowed address for HTTP-01 validation" == err


def _http01_mock_response(
    *,
    body: bytes = b"token.thumb",
    status_code: int = 200,
    reason: str = "OK",
    is_redirect: bool = False,
    headers: Optional[Dict[str, str]] = None,
) -> Mock:
    """Build a streamed HTTP-01 response mock for HTTP-01 Session.get."""
    resp = Mock()
    resp.status_code = status_code
    resp.reason = reason
    resp.is_redirect = is_redirect
    resp.headers = headers if headers is not None else {}
    resp.encoding = "utf-8"
    resp.iter_content = Mock(return_value=[body] if body else [])
    resp.close = Mock()
    resp.raw = Mock()
    resp.text = body.decode("utf-8", errors="replace") if body else ""
    return resp


@patch("acme2certifier.acme_srv.helpers.network.requests.Session.get")
def test_236_url_get_dns_pinned_success(
    mock_get: MagicMock, logger: logging.Logger
) -> None:
    """url_get_dns_pinned dials pinned IP URL with logical Host header"""
    from acme2certifier.acme_srv.helpers.network import url_get_dns_pinned

    mock_get.return_value = _http01_mock_response(body=b"token.thumb")
    result, status, err = url_get_dns_pinned(
        logger,
        host="example.com",
        path="/.well-known/acme-challenge/tok",
        pinned_ips=["8.8.8.8"],
        verify=False,
        timeout=5,
    )
    assert "token.thumb" == result
    assert 200 == status
    assert err is None
    args, kwargs = mock_get.call_args
    assert "http://8.8.8.8/.well-known/acme-challenge/tok" == args[0]
    assert "example.com" == kwargs["headers"]["Host"]
    assert "identity" == kwargs["headers"]["Accept-Encoding"]
    assert {} == kwargs["proxies"]
    assert kwargs["allow_redirects"] is False
    assert kwargs["stream"] is True


@patch("acme2certifier.acme_srv.helpers.network.requests.Session.get")
def test_237_url_get_dns_pinned_ipv6_host_and_peer(
    mock_get: MagicMock, logger: logging.Logger
) -> None:
    """IPv6 pin and identifier are bracketed in URL and Host"""
    from acme2certifier.acme_srv.helpers.network import url_get_dns_pinned

    mock_get.return_value = _http01_mock_response(body=b"ok")
    url_get_dns_pinned(
        logger, host="example.com", path="/path", pinned_ips=["2606:4700:4700::1111"]
    )
    args, kwargs = mock_get.call_args
    assert "http://[2606:4700:4700::1111]/path" == args[0]
    assert "example.com" == kwargs["headers"]["Host"]
    url_get_dns_pinned(
        logger,
        host="2606:4700:4700::1111",
        path="/path",
        pinned_ips=["2606:4700:4700::1111"],
    )
    args, kwargs = mock_get.call_args
    assert "http://[2606:4700:4700::1111]/path" == args[0]
    assert "[2606:4700:4700::1111]" == kwargs["headers"]["Host"]


def test_238_http01_redirect_target_validate_rejects_ip_by_default(
    logger: logging.Logger,
) -> None:
    """HTTP-01 redirect to IP Location is rejected unless allow_ip"""
    from acme2certifier.acme_srv.helpers.network import http01_redirect_target_validate

    host, ips, err = http01_redirect_target_validate(
        logger, "http://169.254.169.254/latest/meta-data/"
    )
    assert host is None
    assert [] == ips
    assert "IP address is not allowed" in err


def test_239_http01_redirect_target_validate_rejects_bad_port(
    logger: logging.Logger,
) -> None:
    """HTTP-01 redirect ports other than 80/443 are rejected"""
    from acme2certifier.acme_srv.helpers.network import http01_redirect_target_validate

    _host, _ips, err = http01_redirect_target_validate(
        logger, "http://example.com:8080/path", allow_ip=False
    )
    assert "port not allowed" in err
    _host, _ips, err = http01_redirect_target_validate(
        logger, "https://example.com:8443/path"
    )
    assert "port not allowed" in err


def test_240_http01_redirect_target_validate_allows_ip_when_enabled(
    logger: logging.Logger,
) -> None:
    """http01_redirect_allow_ip still applies private-IP filter"""
    from acme2certifier.acme_srv.helpers.network import http01_redirect_target_validate

    host, ips, err = http01_redirect_target_validate(
        logger,
        "http://8.8.8.8/.well-known/acme-challenge/t",
        allow_ip=True,
        block_private=True,
    )
    assert "8.8.8.8" == host
    assert ["8.8.8.8"] == ips
    assert err is None
    host, ips, err = http01_redirect_target_validate(
        logger,
        "http://169.254.169.254/latest/",
        allow_ip=True,
        block_private=True,
    )
    assert host is None
    assert "No allowed address" in err


@patch("acme2certifier.acme_srv.helpers.network.fqdn_resolve")
@patch("acme2certifier.acme_srv.helpers.network._Http01Session")
def test_241_url_get_dns_pinned_follows_https_redirect(
    mock_session_cls: MagicMock,
    mock_resolve: MagicMock,
    logger: logging.Logger,
) -> None:
    """Pinned HTTP-01 follows http→https redirect with re-resolve and pin"""
    from acme2certifier.acme_srv.helpers.network import (
        url_get_dns_pinned,
        _HostHeaderSSLAdapter,
        _Http01DeadlineAdapter,
    )

    mock_resolve.return_value = (["1.1.1.1"], False, None)
    redirect = _http01_mock_response(
        body=b"",
        status_code=302,
        reason="Found",
        is_redirect=True,
        headers={"Location": "https://challenge.example.com/tok"},
    )
    final = _http01_mock_response(body=b"token.thumb")
    session = Mock()
    session.get.side_effect = [redirect, final]
    mock_session_cls.return_value = session

    result, status, err = url_get_dns_pinned(
        logger,
        host="example.com",
        path="/tok",
        pinned_ips=["8.8.8.8"],
        verify=False,
        timeout=5,
        max_redirects=5,
        block_private=True,
    )
    assert "token.thumb" == result
    assert 200 == status
    assert err is None
    assert 2 == session.get.call_count
    first_get = session.get.call_args_list[0]
    assert first_get.args[0] == "http://8.8.8.8/tok"
    assert first_get.kwargs["allow_redirects"] is False
    assert first_get.kwargs["stream"] is True
    redirect.close.assert_called()
    assert 2 == session.mount.call_count
    first_mount = session.mount.call_args_list[0]
    assert first_mount.args[0] == "http://"
    assert isinstance(first_mount.args[1], _Http01DeadlineAdapter)
    assert not isinstance(first_mount.args[1], _HostHeaderSSLAdapter)
    assert session.mount.call_args.args[0] == "https://"
    assert isinstance(session.mount.call_args.args[1], _HostHeaderSSLAdapter)
    assert 2 == session.close.call_count
    assert session.get.call_args.args[0] == "https://1.1.1.1/tok"
    assert session.get.call_args.kwargs["headers"]["Host"] == "challenge.example.com"
    assert session.get.call_args.kwargs["allow_redirects"] is False
    assert session.get.call_args.kwargs["stream"] is True


@patch("acme2certifier.acme_srv.helpers.network.requests.Session.get")
def test_242_url_get_dns_pinned_rejects_metadata_redirect(
    mock_get: MagicMock, logger: logging.Logger
) -> None:
    """Redirect to link-local metadata IP is rejected by default"""
    from acme2certifier.acme_srv.helpers.network import url_get_dns_pinned

    redirect = _http01_mock_response(
        body=b"",
        status_code=302,
        reason="Found",
        is_redirect=True,
        headers={"Location": "http://169.254.169.254/latest/meta-data/"},
    )
    mock_get.return_value = redirect

    result, status, err = url_get_dns_pinned(
        logger,
        host="example.com",
        path="/tok",
        pinned_ips=["8.8.8.8"],
        verify=False,
        max_redirects=5,
        allow_ip_redirect=False,
        block_private=True,
    )
    assert result is None
    assert 500 == status
    assert "IP address is not allowed" in err
    assert 1 == mock_get.call_count
    redirect.close.assert_called()


@patch("acme2certifier.acme_srv.helpers.network.fqdn_resolve")
@patch("acme2certifier.acme_srv.helpers.network._Http01Session")
def test_243_url_get_dns_pinned_enforces_max_redirects(
    mock_session_cls: MagicMock,
    mock_resolve: MagicMock,
    logger: logging.Logger,
) -> None:
    """HTTP-01 stops after http01_max_redirects hops"""
    from acme2certifier.acme_srv.helpers.network import url_get_dns_pinned

    mock_resolve.return_value = (["1.1.1.1"], False, None)

    def _redirect_resp(location: str) -> Mock:
        return _http01_mock_response(
            body=b"",
            status_code=302,
            reason="Found",
            is_redirect=True,
            headers={"Location": location},
        )

    session = Mock()
    session.get.side_effect = [
        _redirect_resp("https://a.example.com/1"),
        _redirect_resp("https://b.example.com/2"),
        _redirect_resp("https://c.example.com/3"),
    ]
    mock_session_cls.return_value = session
    result, status, err = url_get_dns_pinned(
        logger,
        host="example.com",
        path="/tok",
        pinned_ips=["8.8.8.8"],
        verify=False,
        max_redirects=2,
        block_private=True,
    )
    assert result is None
    assert 500 == status
    assert "redirect limit exceeded" in err
    assert 3 == session.get.call_count


def test_244_http01_sni_hostname_from_host_header() -> None:
    """SNI helper keeps names and drops literal IP Host values"""
    from acme2certifier.acme_srv.helpers.network import _http01_sni_hostname

    assert _http01_sni_hostname("challenge.example.com") == "challenge.example.com"
    assert _http01_sni_hostname("challenge.example.com:443") == "challenge.example.com"
    assert _http01_sni_hostname("8.8.8.8") is None
    assert _http01_sni_hostname("[2001:db8::1]") is None
    assert _http01_sni_hostname("") is None


def test_245_host_header_ssl_adapter_sets_server_hostname() -> None:
    """Adapter copies Host name into urllib3 server_hostname / assert_hostname"""
    from requests.adapters import HTTPAdapter

    from acme2certifier.acme_srv.helpers.network import _HostHeaderSSLAdapter

    adapter = _HostHeaderSSLAdapter()
    adapter.poolmanager = Mock()
    adapter.poolmanager.connection_pool_kw = {}
    request = Mock()
    request.headers = {"Host": "www.example.com", "User-Agent": "test"}
    with patch.object(HTTPAdapter, "send", return_value=Mock()) as mock_super:
        adapter.send(request, timeout=5)
    assert (
        adapter.poolmanager.connection_pool_kw["server_hostname"] == "www.example.com"
    )
    assert (
        adapter.poolmanager.connection_pool_kw["assert_hostname"] == "www.example.com"
    )
    mock_super.assert_called_once()


def test_246_http01_redirect_structure_errors(logger: logging.Logger) -> None:
    """Redirect Location scheme/userinfo/host checks"""
    from acme2certifier.acme_srv.helpers.network import http01_redirect_target_validate

    _h, _i, err = http01_redirect_target_validate(logger, "ftp://example.com/x")
    assert "scheme not allowed" in err
    _h, _i, err = http01_redirect_target_validate(
        logger, "http://user:pass@example.com/x"
    )
    assert "userinfo" in err
    _h, _i, err = http01_redirect_target_validate(logger, "http:///nohost")
    assert "hostname" in err


@patch("acme2certifier.acme_srv.helpers.network.fqdn_resolve")
def test_247_http01_redirect_dns_failure(
    mock_resolve: MagicMock, logger: logging.Logger
) -> None:
    """Hostname redirect fails closed when DNS resolution is invalid"""
    from acme2certifier.acme_srv.helpers.network import http01_redirect_target_validate

    mock_resolve.return_value = (None, True, "NXDOMAIN")
    _h, _i, err = http01_redirect_target_validate(
        logger, "https://missing.example.com/tok"
    )
    assert "NXDOMAIN" in err


@patch("acme2certifier.acme_srv.helpers.network.requests.Session.get")
def test_248_url_get_http01_restrict_redirects_proxy_and_query(
    mock_get: MagicMock, logger: logging.Logger
) -> None:
    """url_get(http01_restrict_redirects) uses hostname path; query kept on pins"""
    from acme2certifier.acme_srv.helpers.network import url_get, url_get_dns_pinned

    mock_get.return_value = _http01_mock_response(body=b"ok")

    body, code, err = url_get(
        logger,
        "http://example.com/.well-known/acme-challenge/t",
        proxy_server="http://proxy.example:8080",
        verify=False,
        http01_restrict_redirects=True,
        max_redirects=2,
    )
    assert body == "ok"
    assert code == 200
    assert err is None
    assert mock_get.call_args.kwargs["proxies"] == {
        "http": "http://proxy.example:8080",
        "https": "http://proxy.example:8080",
    }
    assert mock_get.call_args.kwargs["allow_redirects"] is False
    assert mock_get.call_args.kwargs["stream"] is True
    assert mock_get.call_args.kwargs["headers"]["Accept-Encoding"] == "identity"

    mock_get.reset_mock()
    mock_get.return_value = _http01_mock_response(body=b"ok")
    url_get_dns_pinned(
        logger,
        host="example.com",
        path="/tok?x=1",
        pinned_ips=["8.8.8.8"],
        verify=False,
    )
    assert mock_get.call_args.args[0] == "http://8.8.8.8/tok?x=1"


@patch("acme2certifier.acme_srv.helpers.network.requests.Session.get")
def test_249_url_get_dns_pinned_missing_location_and_hostname(
    mock_get: MagicMock, logger: logging.Logger
) -> None:
    """Redirect without Location and URL without host both fail"""
    from acme2certifier.acme_srv.helpers.network import (
        url_get_dns_pinned,
        _url_get_http01,
    )

    redirect = _http01_mock_response(
        body=b"",
        status_code=302,
        reason="Found",
        is_redirect=True,
        headers={},
    )
    mock_get.return_value = redirect
    body, code, err = url_get_dns_pinned(
        logger, host="example.com", path="/tok", pinned_ips=["8.8.8.8"], verify=False
    )
    assert body is None
    assert code == 500
    assert "Location" in err
    redirect.close.assert_called()

    body, code, err = _url_get_http01(logger, "http:///tok", pinned_ips=["8.8.8.8"])
    assert body is None
    assert code == 500
    assert "hostname" in err


@patch("acme2certifier.acme_srv.helpers.network._http01_single_get")
def test_250_http01_fetch_via_hostname_custom_dns_and_failure(
    mock_single: MagicMock, logger: logging.Logger
) -> None:
    """Custom DNS flag is set around hostname fetch; connection failure returns error"""
    from acme2certifier.acme_srv.helpers.network import (
        _http01_fetch_via_hostname,
        _dns_connect_tls,
    )

    mock_single.return_value = (None, 500, "down")
    _dns_connect_tls.use_custom_dns = False
    deadline = __import__("time").monotonic() + 5
    body_req, status, err = _http01_fetch_via_hostname(
        logger,
        "http://example.com/tok",
        {"Host": "example.com"},
        dns_server_list=["1.1.1.1"],
        proxy_server=None,
        proxies={},
        verify=False,
        timeout=5,
        deadline=deadline,
    )
    assert body_req is None
    assert status == 500
    assert err == "down"
    assert _dns_connect_tls.use_custom_dns is False

    ok = Mock()
    ok.reason = "OK"
    mock_single.return_value = (ok, 200, None)
    body_req, status, err = _http01_fetch_via_hostname(
        logger,
        "http://example.com/tok",
        {"Host": "example.com"},
        dns_server_list=["1.1.1.1"],
        proxy_server=None,
        proxies={},
        verify=False,
        timeout=5,
        deadline=deadline,
    )
    assert body_req is ok
    assert status == 200
    assert err is None
    assert _dns_connect_tls.use_custom_dns is False
    assert mock_single.call_args.kwargs["deadline"] == deadline


@patch("acme2certifier.acme_srv.helpers.network.requests.Session.get")
def test_251_http01_rejects_oversized_body(
    mock_get: MagicMock, logger: logging.Logger
) -> None:
    """HTTP-01 fails closed when the response exceeds HTTP01_MAX_RESPONSE_BYTES"""
    from acme2certifier.acme_srv.helpers.network import (
        HTTP01_MAX_RESPONSE_BYTES,
        url_get_dns_pinned,
    )

    oversized = b"x" * (HTTP01_MAX_RESPONSE_BYTES + 1)
    mock_get.return_value = _http01_mock_response(body=oversized)
    result, status, err = url_get_dns_pinned(
        logger,
        host="example.com",
        path="/tok",
        pinned_ips=["8.8.8.8"],
        verify=False,
    )
    assert result is None
    assert 500 == status
    assert f"exceeds {HTTP01_MAX_RESPONSE_BYTES} bytes" in err


@patch("acme2certifier.acme_srv.helpers.network.requests.Session.get")
def test_252_http01_rejects_content_length_over_cap(
    mock_get: MagicMock, logger: logging.Logger
) -> None:
    """HTTP-01 rejects Content-Length above the cap without reading the body"""
    from acme2certifier.acme_srv.helpers.network import (
        HTTP01_MAX_RESPONSE_BYTES,
        url_get_dns_pinned,
    )

    resp = _http01_mock_response(
        body=b"",
        headers={"Content-Length": str(HTTP01_MAX_RESPONSE_BYTES + 100)},
    )
    mock_get.return_value = resp
    result, status, err = url_get_dns_pinned(
        logger,
        host="example.com",
        path="/tok",
        pinned_ips=["8.8.8.8"],
        verify=False,
    )
    assert result is None
    assert 500 == status
    assert f"exceeds {HTTP01_MAX_RESPONSE_BYTES} bytes" in err
    resp.iter_content.assert_not_called()


@patch("acme2certifier.acme_srv.helpers.network.requests.Session.get")
def test_253_http01_rejects_compressed_encoding(
    mock_get: MagicMock, logger: logging.Logger
) -> None:
    """HTTP-01 rejects Content-Encoding other than identity"""
    from acme2certifier.acme_srv.helpers.network import url_get_dns_pinned

    mock_get.return_value = _http01_mock_response(
        body=b"token.thumb",
        headers={"Content-Encoding": "gzip"},
    )
    result, status, err = url_get_dns_pinned(
        logger,
        host="example.com",
        path="/tok",
        pinned_ips=["8.8.8.8"],
        verify=False,
    )
    assert result is None
    assert 500 == status
    assert "compressed responses are not allowed" in err


@patch("acme2certifier.acme_srv.helpers.network.time.monotonic")
@patch("acme2certifier.acme_srv.helpers.network.requests.Session.get")
def test_254_http01_shared_wall_clock_timeout(
    mock_get: MagicMock, mock_mono: MagicMock, logger: logging.Logger
) -> None:
    """Shared wall-clock budget aborts before a hop when the deadline is spent"""
    from acme2certifier.acme_srv.helpers.network import url_get_dns_pinned

    # deadline = 100 + 1; loop remaining check sees 101.1 → timed out, no GET
    mock_mono.side_effect = [100.0, 101.1]
    result, status, err = url_get_dns_pinned(
        logger,
        host="example.com",
        path="/tok",
        pinned_ips=["8.8.8.8"],
        verify=False,
        timeout=1,
    )
    assert result is None
    assert 500 == status
    assert "timed out" in err
    assert 0 == mock_get.call_count


@patch("acme2certifier.acme_srv.helpers.network.socks.socksocket")
def test_255_servercert_get_sets_socket_timeout(
    mock_sock_cls: MagicMock, logger: logging.Logger
) -> None:
    """TLS-ALPN socket uses settimeout before connect"""
    sock = Mock()
    mock_sock_cls.return_value = sock
    with patch("ssl.SSLContext.wrap_socket", side_effect=Exception("stop")):
        pem, alpn = servercert_get(logger, "hostname", timeout=7)
    assert pem is None
    assert alpn is None
    sock.settimeout.assert_called_once_with(7.0)


def test_256_http01_decodes_body_without_charset(logger: logging.Logger) -> None:
    """HTTP-01 decode must not touch apparent_encoding after stream consume"""
    from acme2certifier.acme_srv.helpers.network import _http01_read_body_capped

    class _StreamedResp:
        encoding = None
        headers: Dict[str, str] = {}
        raw = None

        @property
        def apparent_encoding(self) -> str:
            raise RuntimeError("The content for this response was already consumed")

        def iter_content(self, chunk_size: int = 1024):
            return [b"token.thumb"]

        def close(self) -> None:
            return None

    text, err = _http01_read_body_capped(logger, _StreamedResp())
    assert "token.thumb" == text
    assert err is None


def test_257_proxy_url_for_log_userinfo_without_scheme() -> None:
    """userinfo is stripped when a proxy string has no scheme"""
    from acme2certifier.acme_srv.helpers.network import proxy_url_for_log

    assert (
        proxy_url_for_log("alice:s3cret@proxy.example:8080") == "***@proxy.example:8080"
    )
    assert proxy_url_for_log(None) is None


def test_258_http01_read_body_invalid_content_length(
    logger: logging.Logger,
) -> None:
    """Invalid Content-Length is ignored and the body is still read"""
    from acme2certifier.acme_srv.helpers.network import _http01_read_body_capped

    class _Resp:
        encoding = "utf-8"
        headers = {"Content-Length": "not-an-int"}
        raw = None

        def iter_content(self, chunk_size: int = 1024):
            return [b"token.thumb"]

        def close(self) -> None:
            return None

    text, err = _http01_read_body_capped(logger, _Resp())
    assert text == "token.thumb"
    assert err is None


def test_259_http01_read_body_decode_content_and_empty_chunks(
    logger: logging.Logger,
) -> None:
    """decode_content failures are ignored; empty chunks are skipped"""
    from acme2certifier.acme_srv.helpers.network import _http01_read_body_capped

    class _Raw:
        def __setattr__(self, name, value):
            if name == "decode_content":
                raise RuntimeError("locked")
            super().__setattr__(name, value)

    class _Resp:
        encoding = "utf-8"
        headers: Dict[str, str] = {}
        raw = _Raw()

        def iter_content(self, chunk_size: int = 1024):
            return [b"", b"token.thumb"]

        def close(self) -> None:
            return None

    text, err = _http01_read_body_capped(logger, _Resp())
    assert text == "token.thumb"
    assert err is None


def test_260_http01_read_body_iter_exception(
    logger: logging.Logger, capture_logs
) -> None:
    """iter_content failures become HTTP-01 read errors"""
    from acme2certifier.acme_srv.helpers.network import _http01_read_body_capped

    class _Resp:
        encoding = "utf-8"
        headers: Dict[str, str] = {}
        raw = None

        def iter_content(self, chunk_size: int = 1024):
            raise RuntimeError("stream broken")

        def close(self) -> None:
            return None

    with capture_logs("test_a2c", level="INFO") as lcm:
        text, err = _http01_read_body_capped(logger, _Resp())
    assert text is None
    assert "HTTP-01 response read failed: stream broken" in err
    assert any("HTTP-01 response read failed" in line for line in lcm.output)


def test_261_http01_read_body_decode_fallback(logger: logging.Logger) -> None:
    """Decode failure falls back to utf-8 replace"""
    from acme2certifier.acme_srv.helpers.network import _http01_read_body_capped

    class _BadEncoding(str):
        def decode(self, *args, **kwargs):  # type: ignore[override]
            raise RuntimeError("bad encoding object")

    class _Resp:
        encoding = _BadEncoding("latin-1")
        headers: Dict[str, str] = {}
        raw = None

        def iter_content(self, chunk_size: int = 1024):
            return [b"\xff\xfe token"]

        def close(self) -> None:
            return None

    # Force join().decode(encoding) to fail by making encoding non-string
    class _Resp2:
        encoding = object()
        headers: Dict[str, str] = {}
        raw = None

        def iter_content(self, chunk_size: int = 1024):
            return [b"ok-bytes"]

        def close(self) -> None:
            return None

    text, err = _http01_read_body_capped(logger, _Resp2())
    assert text == "ok-bytes"
    assert err is None


def test_262_host_header_ssl_adapter_clears_sni_for_ip() -> None:
    """Literal IP Host clears server_hostname / assert_hostname"""
    from requests.adapters import HTTPAdapter

    from acme2certifier.acme_srv.helpers.network import _HostHeaderSSLAdapter

    adapter = _HostHeaderSSLAdapter()
    adapter.poolmanager = Mock()
    adapter.poolmanager.connection_pool_kw = {
        "server_hostname": "old.example",
        "assert_hostname": "old.example",
    }
    request = Mock()
    request.headers = {"Host": "8.8.8.8"}
    with patch.object(HTTPAdapter, "send", return_value=Mock()) as mock_super:
        adapter.send(request, timeout=5)
    assert "server_hostname" not in adapter.poolmanager.connection_pool_kw
    assert "assert_hostname" not in adapter.poolmanager.connection_pool_kw
    mock_super.assert_called_once()


def test_263_http01_fetch_via_pins_deadline_expired(
    logger: logging.Logger,
) -> None:
    """Pinned hop aborts when shared deadline is already spent"""
    from urllib.parse import urlparse

    from acme2certifier.acme_srv.helpers.network import _http01_fetch_via_pins

    parsed = urlparse("http://example.com/.well-known/acme-challenge/tok")
    req, status, err = _http01_fetch_via_pins(
        logger,
        parsed,
        ["8.8.8.8"],
        {"Host": "example.com"},
        verify=False,
        timeout=1.0,
        deadline=0.0,
    )
    assert req is None
    assert status == 500
    assert "timed out" in err


def test_264_http01_fetch_via_hostname_deadline_expired(
    logger: logging.Logger,
) -> None:
    """Hostname hop aborts when shared deadline is already spent"""
    from acme2certifier.acme_srv.helpers.network import _http01_fetch_via_hostname

    req, status, err = _http01_fetch_via_hostname(
        logger,
        "http://example.com/.well-known/acme-challenge/tok",
        {"Host": "example.com"},
        dns_server_list=None,
        proxy_server=None,
        proxies={},
        verify=False,
        timeout=1.0,
        deadline=0.0,
    )
    assert req is None
    assert status == 500
    assert "timed out" in err


@patch("socks.socksocket")
def test_265_servercert_get_close_exception_ignored(
    mock_sock_cls: MagicMock, logger: logging.Logger, capture_logs
) -> None:
    """sock.close failures during error cleanup are swallowed"""
    sock = Mock()
    sock.close.side_effect = RuntimeError("close fail")
    mock_sock_cls.return_value = sock
    with (
        patch("ssl.SSLContext.wrap_socket", side_effect=Exception("tls fail")),
        capture_logs("test_a2c", level="INFO") as lcm,
    ):
        pem, alpn = servercert_get(logger, "hostname", 443)
    assert pem is None
    assert alpn is None
    sock.close.assert_called()
    assert any("Could not get peer certificate" in line for line in lcm.output)


def test_266_http01_body_header_reject_valid_content_length_under_cap(
    logger: logging.Logger,
) -> None:
    """Valid Content-Length at or under the cap is accepted"""
    from acme2certifier.acme_srv.helpers.network import (
        HTTP01_MAX_RESPONSE_BYTES,
        _http01_body_header_reject,
    )

    class _Resp:
        headers = {"Content-Length": str(HTTP01_MAX_RESPONSE_BYTES)}

    assert (
        _http01_body_header_reject(logger, _Resp(), HTTP01_MAX_RESPONSE_BYTES) is None
    )


def test_267_http01_deadline_reader_uses_remaining_budget() -> None:
    """Each socket read is capped by the time left and refused past the deadline"""
    import socket
    import time

    from acme2certifier.acme_srv.helpers.network import _Http01DeadlineReader

    sock = Mock()
    sock.gettimeout.return_value = 300
    raw = Mock()
    raw.readinto.return_value = 1
    raw.fileno.return_value = 7
    reader = _Http01DeadlineReader(sock, raw, time.monotonic() + 60)
    assert reader.readable()
    assert 7 == reader.fileno()
    assert 1 == reader.readinto(bytearray(1))
    assert 0 < sock.settimeout.call_args.args[0] <= 60

    # a socket timeout already below the remaining budget is left alone
    sock.reset_mock()
    sock.gettimeout.return_value = 0.5
    assert 1 == reader.readinto(bytearray(1))
    sock.settimeout.assert_not_called()

    expired = _Http01DeadlineReader(sock, raw, time.monotonic() - 1)
    with pytest.raises(socket.timeout):
        expired.readinto(bytearray(1))
    assert 2 == raw.readinto.call_count
    expired.close()
    raw.close.assert_called_once()


def test_268_http01_deadline_adapter_derives_connection_class() -> None:
    """Pool connection class is replaced exactly once and only if a deadline is set"""
    from urllib3.connection import HTTPConnection

    from acme2certifier.acme_srv.helpers.network import (
        _HostHeaderSSLAdapter,
        _Http01DeadlineAdapter,
    )

    pool = Mock(ConnectionCls=HTTPConnection)
    assert _Http01DeadlineAdapter()._http01_deadline_apply(pool) is pool
    assert pool.ConnectionCls is HTTPConnection

    adapter = _HostHeaderSSLAdapter(123.0)
    assert adapter._http01_deadline_apply(pool) is pool
    derived = pool.ConnectionCls
    assert issubclass(derived, HTTPConnection) and derived is not HTTPConnection
    assert 123.0 == derived.http01_deadline
    assert derived.response_class is not HTTPConnection.response_class
    adapter._http01_deadline_apply(pool)
    assert pool.ConnectionCls is derived

    # the pool hook of current requests and the one of older releases both apply it
    for hook in ("get_connection_with_tls_context", "get_connection"):
        pool = Mock(ConnectionCls=HTTPConnection)
        with patch(f"requests.adapters.HTTPAdapter.{hook}", return_value=pool):
            assert getattr(adapter, hook)("http://example.com/tok") is pool
        assert 123.0 == pool.ConnectionCls.http01_deadline


def _http01_dripping_server(head: bytes) -> Any:
    """Loopback peer that sends *head* and then a byte each 0.1 s, 3 s in all."""
    import socket
    import threading
    import time

    listener = socket.create_server(("127.0.0.1", 0))

    def _serve() -> None:
        try:
            conn, _addr = listener.accept()
            with conn:
                conn.recv(4096)
                conn.sendall(head)
                for _ in range(30):
                    time.sleep(0.1)
                    conn.sendall(b"a")
        except OSError:
            pass

    threading.Thread(target=_serve, daemon=True).start()
    return listener


@pytest.mark.parametrize(
    "head, in_header",
    [
        (b"HTTP/1.1 200 OK\r\nX-Drip: a", True),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n", False),
    ],
    ids=["header", "body"],
)
def test_269_http01_single_get_deadline_bounds_dripping_peer(
    head: bytes, in_header: bool, logger: logging.Logger
) -> None:
    """A peer trickling header or body bytes is cut off when the deadline passes"""
    import time

    from acme2certifier.acme_srv.helpers.network import (
        _http01_read_body_capped,
        _http01_single_get,
    )

    listener = _http01_dripping_server(head)
    started = time.monotonic()
    try:
        with patch.dict("os.environ", {"no_proxy": "127.0.0.1"}):
            req, status, err = _http01_single_get(
                logger,
                f"http://127.0.0.1:{listener.getsockname()[1]}/tok",
                {"Connection": "close", "Host": "example.com"},
                verify=False,
                timeout=0.5,
                proxies={},
            )
            if in_header:
                assert req is None
                assert 500 == status
                assert "Read timeout" in err
            else:
                assert 200 == status
                body, err = _http01_read_body_capped(logger, req)
                assert body is None
                assert "read failed" in err
    finally:
        listener.close()
    assert time.monotonic() - started < 2


@patch("acme2certifier.acme_srv.helpers.network._http01_single_get")
def test_270_http01_fetch_via_pins_passes_shared_deadline(
    mock_single: MagicMock, logger: logging.Logger
) -> None:
    """Fetch via pinned IPs forwards the shared deadline to the single GET"""
    import time
    from urllib.parse import urlparse

    from acme2certifier.acme_srv.helpers.network import _http01_fetch_via_pins

    ok = Mock()
    ok.reason = "OK"
    mock_single.return_value = (ok, 200, None)
    deadline = time.monotonic() + 5
    req, status, err = _http01_fetch_via_pins(
        logger,
        urlparse("http://example.com/tok"),
        ["8.8.8.8"],
        {"Host": "example.com"},
        verify=False,
        timeout=5,
        deadline=deadline,
    )
    assert req is ok
    assert 200 == status
    assert err is None
    assert mock_single.call_args.kwargs["deadline"] == deadline
    assert 0 < mock_single.call_args.kwargs["timeout"] <= 5


def test_271_http01_single_get_leaves_redirect_body_unread(
    logger: logging.Logger,
) -> None:
    """A redirect response comes back with its body still unread by requests"""
    import io

    from requests.adapters import HTTPAdapter
    from urllib3 import HTTPResponse

    from acme2certifier.acme_srv.helpers.network import _http01_single_get

    body = io.BytesIO(b"x" * 4096)
    raw = HTTPResponse(
        body=body,
        status=302,
        headers={
            "Location": "http://example.com/next",
            "Content-Encoding": "gzip",
            "Content-Length": "4096",
        },
        preload_content=False,
    )

    def _send(adapter: Any, request: Any, **_kwargs: Any) -> Any:
        return adapter.build_response(request, raw)

    with patch.object(HTTPAdapter, "send", autospec=True, side_effect=_send):
        req, status, err = _http01_single_get(
            logger,
            "http://192.0.2.1/tok",
            {"Host": "example.com"},
            verify=False,
            timeout=5,
            proxies={},
        )

    assert err is None
    assert 302 == status
    assert req.is_redirect
    assert "http://example.com/next" == req.headers["Location"]
    assert 0 == body.tell()
    assert req.next is None
    req.close()


def test_272_http01_capped_reader_limits_wire_bytes() -> None:
    """No more than HTTP01_MAX_WIRE_BYTES are taken from the peer of one reply"""
    import http.client
    import io

    from acme2certifier.acme_srv.helpers.network import (
        HTTP01_MAX_RESPONSE_BYTES,
        HTTP01_MAX_WIRE_BYTES,
        _Http01CappedReader,
    )

    # the largest permitted body must fit together with ordinary headers
    assert HTTP01_MAX_WIRE_BYTES >= HTTP01_MAX_RESPONSE_BYTES + 32 * 1024

    data = b"x" * (HTTP01_MAX_WIRE_BYTES + 1)
    # exactly the limit passes through unchanged
    raw = io.BytesIO(data[:-1])
    reader = io.BufferedReader(_Http01CappedReader(raw, HTTP01_MAX_WIRE_BYTES))
    assert data[:-1] == reader.read()
    assert b"" == reader.read()
    reader.close()
    assert raw.closed

    # a single byte beyond the limit fails, whichever read call is used
    for read in (
        lambda fp: fp.read(),
        lambda fp: fp.read(len(data)),
        lambda fp: fp.readline(),
        lambda fp: [fp.read1(4096) for _ in range(len(data) // 4096 + 1)],
    ):
        reader = io.BufferedReader(
            _Http01CappedReader(io.BytesIO(data), HTTP01_MAX_WIRE_BYTES)
        )
        with pytest.raises(http.client.HTTPException) as err:
            read(reader)
        assert f"exceeds {HTTP01_MAX_WIRE_BYTES} bytes" in str(err.value)

    with open(__file__, "rb") as this_file:
        assert this_file.fileno() == _Http01CappedReader(this_file, 1).fileno()


def test_273_http01_deadline_response_caps_wire_bytes() -> None:
    """Deadline adapters install a response class that enforces the wire cap"""
    import socket
    import threading
    import time
    import warnings

    from urllib3.connection import HTTPConnection

    from acme2certifier.acme_srv.helpers.network import (
        HTTP01_MAX_WIRE_BYTES,
        _HostHeaderSSLAdapter,
        _Http01DeadlineAdapter,
        _Http01Session,
    )

    deadline = time.monotonic() + 5
    adapters = (
        _Http01DeadlineAdapter(deadline),
        _HostHeaderSSLAdapter(deadline),
    )
    request = requests.Request("GET", "http://192.0.2.1/tok").prepare()
    for adapter in adapters:
        pool = adapter.get_connection_with_tls_context(request, False)
        response_cls = pool.ConnectionCls.response_class
        assert issubclass(pool.ConnectionCls, HTTPConnection)
        assert response_cls is not HTTPConnection.response_class
        cached = adapter.get_connection_with_tls_context(request, False)
        assert cached.ConnectionCls is pool.ConnectionCls

        def _serve(payload: bytes) -> Any:
            left, right = socket.socketpair()

            def _send() -> None:
                try:
                    right.sendall(payload)
                finally:
                    right.close()

            thread = threading.Thread(target=_send, daemon=True)
            thread.start()
            return left, thread

        left, thread = _serve(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        try:
            resp = response_cls(left, method="GET")
            resp.begin()
            assert b"ok" == resp.read()
            resp.close()
        finally:
            left.close()
            thread.join(5)

        left, thread = _serve(
            b"HTTP/1.1 200 OK\r\nX: " + b"a" * (HTTP01_MAX_WIRE_BYTES + 1) + b"\r\n\r\n"
        )
        try:
            resp = response_cls(left, method="GET")
            with pytest.raises(Exception) as err:
                resp.begin()
            assert f"exceeds {HTTP01_MAX_WIRE_BYTES} bytes" in str(err.value)
            resp.close()
        finally:
            left.close()
            thread.join(5)

        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            old_pool = adapter.get_connection("http://192.0.2.1/tok", {})
        assert (
            old_pool.ConnectionCls.response_class is not HTTPConnection.response_class
        )
        assert hasattr(old_pool.ConnectionCls, "http01_deadline")

    with _Http01Session() as session:
        assert session.get_redirect_target(Mock(is_redirect=True)) is None

    with requests.Session() as session:
        pool = session.get_adapter(request.url).get_connection_with_tls_context(
            request, False
        )
        assert pool.ConnectionCls.response_class is HTTPConnection.response_class


def _http01_serve_once(reply: bytes) -> Any:
    """Answer one HTTP request on a loopback port with *reply*."""
    import socket
    import threading

    listener = socket.create_server(("127.0.0.1", 0))

    def _answer() -> None:
        conn, _addr = listener.accept()
        with listener, conn:
            conn.recv(65536)
            try:
                conn.sendall(reply)
            except OSError:
                # the client hung up before it had read everything
                pass

    thread = threading.Thread(target=_answer, daemon=True)
    thread.start()
    return listener.getsockname()[1], thread


def test_274_http01_single_get_caps_header_section(logger: logging.Logger) -> None:
    """A reply with an oversized header section is not parsed at all"""
    from http.cookiejar import CookieJar

    from acme2certifier.acme_srv.helpers.network import (
        HTTP01_MAX_WIRE_BYTES,
        _http01_read_body_capped,
        _http01_single_get,
    )

    def _get(reply: bytes) -> Any:
        port, thread = _http01_serve_once(reply)
        result = _http01_single_get(
            logger,
            f"http://127.0.0.1:{port}/tok",
            {"Host": "example.com", "Connection": "close"},
            verify=False,
            timeout=5,
            proxies={},
        )
        thread.join(5)
        return result

    # well-formed replies of ordinary size still validate
    for reply in (
        b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\ntoken.thumb",
        b"HTTP/1.1 200 OK\r\n\r\ntoken.thumb",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        b"5\r\ntoken\r\n6\r\n.thumb\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nX: " + b"a" * 32768 + b"\r\n\r\ntoken.thumb",
    ):
        req, status, err = _get(reply)
        assert err is None
        assert 200 == status
        assert ("token.thumb", None) == _http01_read_body_capped(logger, req)

    # 6.4 MB of headers in 98 lines, which http.client lets through; the bare
    # CRs make the header parser turn each line into 3400 cookies
    cookies = b"\r".join(b"Set-Cookie:%06d=" % number for number in range(3400))
    header_lines = (cookies + b"\r\n") * 98
    assert len(header_lines) > 90 * HTTP01_MAX_WIRE_BYTES
    with patch.object(CookieJar, "extract_cookies") as mock_extract:
        req, status, err = _get(
            b"HTTP/1.1 200 OK\r\n" + header_lines + b"\r\ntoken.thumb"
        )
    assert req is None
    assert 500 == status
    assert err is not None
    mock_extract.assert_not_called()

    # chunk framing and trailers are counted like the body itself
    req, status, err = _get(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        b"5\r\ntoken\r\n0\r\n" + b"Trailer: x\r\n" * 8192 + b"\r\n"
    )
    if req is None:
        assert 500 == status
        assert err is not None
        assert f"exceeds {HTTP01_MAX_WIRE_BYTES} bytes" in err or "Connection" in err
    else:
        assert err is None
        body, err = _http01_read_body_capped(logger, req)
        assert body is None
        assert "HTTP-01 response read failed" in err
        assert f"exceeds {HTTP01_MAX_WIRE_BYTES} bytes" in err

    # chunk size -1 must not read the rest of the connection in one piece.
    # urllib3 < 2.8.1 accepts -1 and the wire cap stops the read; 2.8.1 rejects
    # the size as InvalidChunkLength before any payload is taken.
    req, status, err = _get(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        b"-1\r\n" + b"A" * (HTTP01_MAX_WIRE_BYTES + 1024)
    )
    if req is None:
        assert 500 == status
        assert err is not None
        assert f"exceeds {HTTP01_MAX_WIRE_BYTES} bytes" in err or "Connection" in err
    else:
        body, err = _http01_read_body_capped(logger, req)
        assert body is None
        assert err is not None
        assert (
            f"exceeds {HTTP01_MAX_WIRE_BYTES} bytes" in err
            or "InvalidChunkLength" in err
            or "Connection broken" in err
        )


def test_275_header_info_get_bound_to_enrollment_certificate(
    logger: logging.Logger,
) -> None:
    """header_info_get() uses the certificate in enrollment, not its CSR"""
    from acme2certifier.acme_srv.helpers.config import (
        enrollment_certificate_reset,
        enrollment_certificate_set,
    )

    models_mock = MagicMock()
    dbstore = models_mock.DBstore.return_value
    dbstore.certificates_search.return_value = [{"header_info": "foreign"}]
    dbstore.certificate_lookup.return_value = {"header_info": "own"}
    with patch.dict("sys.modules", {"acme2certifier.acme_srv.db_handler": models_mock}):
        token = enrollment_certificate_set("certname", logger)
        try:
            assert [{"header_info": "own"}] == header_info_get(logger, "csr")
            dbstore.certificate_lookup.assert_called_with(
                "name", "certname", ("id", "name", "header_info")
            )
            dbstore.certificates_search.assert_not_called()
            # any other search field goes to the database unchanged
            assert [{"header_info": "foreign"}] == header_info_get(
                logger, "cert_raw", field_name="cert_raw"
            )
        finally:
            enrollment_certificate_reset(token, logger)
        assert [{"header_info": "foreign"}] == header_info_get(logger, "csr")


def _serve(handler_cls):
    """Start a loopback HTTP server and return it with its base URL."""
    import threading
    from http.server import HTTPServer

    server = HTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_port}"


def test_276_request_operation_refuses_cross_origin_redirect(
    logger: logging.Logger,
) -> None:
    """A CA 302 to another origin must not be followed."""
    from http.server import BaseHTTPRequestHandler

    internal_hits = []

    class Internal(BaseHTTPRequestHandler):
        def do_GET(self):
            internal_hits.append(self.path)
            body = b'{"db_password": "secret"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            return

    internal, internal_url = _serve(Internal)

    class CA(BaseHTTPRequestHandler):
        def do_PUT(self):
            self.send_response(302)
            self.send_header("Location", f"{internal_url}/config.json")
            self.end_headers()

        def log_message(self, *_args):
            return

    ca, ca_url = _serve(CA)
    try:
        code, content = request_operation(
            logger, url=f"{ca_url}/revoke", method="put", payload={}, verify=False
        )
        assert internal_hits == []
        assert code == 500
        assert "Redirect to another origin refused" in str(content)
    finally:
        ca.shutdown()
        internal.shutdown()


def test_277_request_operation_follows_same_origin_redirect(
    logger: logging.Logger,
) -> None:
    """A same-origin CA redirect is still followed."""
    from http.server import BaseHTTPRequestHandler

    class CA(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/start":
                self.send_response(302)
                self.send_header("Location", "/final")
                self.end_headers()
                return
            body = b'{"ok": true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            return

    ca, ca_url = _serve(CA)
    try:
        assert (200, {"ok": True}) == request_operation(
            logger, url=f"{ca_url}/start", method="get", verify=False
        )
    finally:
        ca.shutdown()


def test_278_request_operation_unfollowed_redirect_is_error(
    logger: logging.Logger,
    capture_logs: Callable[..., AbstractContextManager[Any]],
) -> None:
    """A 3xx that is not followed is reported as an error, not parsed as JSON."""
    from http.server import BaseHTTPRequestHandler

    class CA(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302)
            self.end_headers()

        def log_message(self, *_args):
            return

    ca, ca_url = _serve(CA)
    try:
        with capture_logs("test_a2c", level="INFO") as lcm:
            assert (302, "Redirect refused") == request_operation(
                logger, url=f"{ca_url}/gone", method="get", verify=False
            )
        assert (
            "ERROR:test_a2c:Request_operation refused to follow a redirect (302) to None"
            in lcm.output
        )
    finally:
        ca.shutdown()


def test_279_session_redirect_restores_instance_send() -> None:
    """A Session with an instance send keeps that send after a same-origin redirect."""
    from http.server import BaseHTTPRequestHandler

    class CA(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/start":
                self.send_response(302)
                self.send_header("Location", "/final")
                self.end_headers()
                return
            body = b"ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            return

    ca, ca_url = _serve(CA)
    session = requests.Session()
    original_send = session.send
    session.send = original_send
    try:
        response = session.get(f"{ca_url}/start", verify=False, timeout=5)
        assert response.status_code == 200
        assert session.send is original_send
    finally:
        session.close()
        ca.shutdown()


def test_280_url_get_with_default_dns_fallback_is_thread_local(
    logger: logging.Logger,
) -> None:
    """Two overlapping IPv4 fallbacks do not leave urllib3 stuck on IPv4"""
    import socket
    import threading
    from urllib3.util import connection
    from acme2certifier.acme_srv.helpers import network

    network._ensure_ipv4_fallback_wrapper()
    family_default = connection._orig_allowed_gai_family()
    first_in_fallback = threading.Event()
    second_in_fallback = threading.Event()
    first_done = threading.Event()
    other_checked = threading.Event()
    attempts = {}
    seen = {}

    def _get(_url, **_kwargs):
        name = threading.current_thread().name
        attempts[name] = attempts.get(name, 0) + 1
        if attempts[name] == 1:
            raise requests.exceptions.ConnectTimeout("first attempt")
        seen[name] = connection.allowed_gai_family()
        if name == "first":
            first_in_fallback.set()
            second_in_fallback.wait(5)
        else:
            second_in_fallback.set()
            first_done.wait(5)
            other_checked.wait(5)
        raise requests.exceptions.ReadTimeout("fallback")

    def _first():
        network.url_get_with_default_dns(logger, "http://example.com", {}, True, 1)
        first_done.set()

    def _second():
        first_in_fallback.wait(5)
        network.url_get_with_default_dns(logger, "http://example.com", {}, True, 1)

    with patch("requests.get", side_effect=_get):
        threads = [
            threading.Thread(target=_first, name="first"),
            threading.Thread(target=_second, name="second"),
        ]
        for thread in threads:
            thread.start()
        second_in_fallback.wait(5)
        family_other_thread = connection.allowed_gai_family()
        other_checked.set()
        for thread in threads:
            thread.join(10)

    assert seen == {"first": socket.AF_INET, "second": socket.AF_INET}
    assert family_other_thread == family_default
    assert connection.allowed_gai_family is network._thread_local_allowed_gai_family
    assert connection.allowed_gai_family() == family_default


def test_281_url_get_with_default_dns_fallback_flag_cleared(
    logger: logging.Logger,
) -> None:
    """IPv4 is forced for the fallback request only, whichever way it ends"""
    import socket
    from urllib3.util import connection
    from acme2certifier.acme_srv.helpers import network

    response = Mock(text="ok", status_code=200)
    for outcome in (
        response,
        requests.exceptions.ReadTimeout("read timeout"),
        requests.exceptions.ConnectionError("connection error"),
        RuntimeError("other error"),
    ):
        seen = []

        def _get(_url, outcome=outcome, seen=seen, **_kwargs):
            seen.append(connection.allowed_gai_family())
            if len(seen) == 1:
                raise requests.exceptions.ConnectTimeout("first attempt")
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

        with patch("requests.get", side_effect=_get):
            network.url_get_with_default_dns(logger, "http://example.com", {}, True, 1)
        assert seen[1] == socket.AF_INET
        assert not getattr(network._gai_family_tls, "force_ipv4", False)
        assert connection.allowed_gai_family() == connection._orig_allowed_gai_family()


def test_282_ensure_ipv4_fallback_wrapper_races_and_idempotent() -> None:
    """Inner check under the lock returns early; installing twice is harmless"""
    from urllib3.util import connection
    from acme2certifier.acme_srv.helpers import network

    network._ensure_ipv4_fallback_wrapper()
    orig_allowed_gai_family = connection._orig_allowed_gai_family

    network._gai_family_wrapper_installed = False
    network._ensure_ipv4_fallback_wrapper()
    assert network._gai_family_wrapper_installed
    assert connection._orig_allowed_gai_family is orig_allowed_gai_family
    assert connection.allowed_gai_family is network._thread_local_allowed_gai_family

    network._gai_family_wrapper_installed = False

    class _RaceLock:
        def __enter__(self):
            network._gai_family_wrapper_installed = True
            return self

        def __exit__(self, *args):
            return False

    with patch.object(network, "_gai_family_install_lock", _RaceLock()):
        network._ensure_ipv4_fallback_wrapper()
    assert network._gai_family_wrapper_installed


def _txt_rdata(*strings: bytes):
    """Return a dnspython TXT rdata holding the given character-strings."""
    import dns.rdataclass
    import dns.rdatatype
    from dns.rdtypes.ANY.TXT import TXT

    return TXT(dns.rdataclass.IN, dns.rdatatype.TXT, strings)


@patch("dns.resolver.resolve")
def test_283_txt_get_joins_character_strings(
    mock_resolve: MagicMock, logger: logging.Logger
) -> None:
    """txt_get() concatenates every character-string of each TXT record."""
    mock_resolve.return_value = [_txt_rdata(b"foo", b"bar"), _txt_rdata(b"baz")]
    assert [b"foobar", b"baz"] == txt_get(logger, "_acme-challenge.example.com")


@patch("acme2certifier.acme_srv.helpers.network.proxystring_convert")
@patch("ssl.SSLContext.wrap_socket")
@patch("socks.socksocket")
def test_284_servercert_get_unusable_proxy_no_direct_connect(
    mock_sock_cls: MagicMock,
    mock_wrap: MagicMock,
    mock_convert: MagicMock,
    logger: logging.Logger,
    capture_logs: Callable[..., AbstractContextManager[Any]],
) -> None:
    """an unusable proxy string fails the lookup instead of connecting directly"""
    sock = Mock()
    mock_sock_cls.return_value = sock
    mock_convert.return_value = (None, None, None)
    with capture_logs("test_a2c", level="INFO") as lcm:
        pem, alpn = servercert_get(
            logger, "hostname", 443, "socks5://user:pw@proxy.dmn:1080"
        )
    assert pem is None
    assert alpn is None
    assert mock_convert.called
    sock.setproxy.assert_not_called()
    sock.connect.assert_not_called()
    assert not mock_wrap.called
    sock.close.assert_called_once()
    assert (
        "ERROR:test_a2c:Could not get peer certificate. Error: proxy configuration for hostname cannot be used"
        in lcm.output
    )


def test_285_filter_http01_target_ips_strict_ipv4_mapped(
    logger: logging.Logger,
) -> None:
    """Strict filter rates an IPv4-mapped IPv6 address by its embedded IPv4 address"""
    import ipaddress
    from acme2certifier.acme_srv.helpers.network import filter_http01_target_ips

    blocked = [
        "::ffff:100.100.100.200",  # 100.64.0.0/10, neither private nor global
        "::ffff:10.0.0.1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
    ]
    for ip_str in blocked:
        allowed, err = filter_http01_target_ips(logger, [ip_str], block_private=True)
        assert [] == allowed, ip_str
        assert "No allowed address for HTTP-01 validation" == err

    # a mapped public address survives, still in its IPv6 form (text is per Python)
    allowed, err = filter_http01_target_ips(
        logger, blocked + ["::ffff:8.8.8.8"], block_private=True
    )
    assert err is None
    assert [str(ipaddress.ip_address("::ffff:8.8.8.8"))] == allowed

    # without the option every parseable address is kept
    allowed, err = filter_http01_target_ips(logger, blocked, block_private=False)
    assert err is None
    assert len(blocked) == len(allowed)

    # CPython 3.11.2-3.11.9: IPv6Address.is_global is `not is_private`, so
    # ::ffff:100.64.0.0/10 looks global. The filter must still refuse it.
    with patch.object(
        ipaddress.IPv6Address,
        "is_global",
        property(lambda self: not self.is_private),
    ):
        allowed, err = filter_http01_target_ips(
            logger, ["::ffff:100.100.100.200"], block_private=True
        )
    assert [] == allowed
    assert "No allowed address for HTTP-01 validation" == err


def test_286_request_deadline_shuts_down_watched_socket() -> None:
    """The deadline ends a read that no socket timeout would end"""
    import socket

    from acme2certifier.acme_srv.helpers import network

    peer, sock = socket.socketpair()
    late_peer, late_sock = socket.socketpair()
    try:
        sock.settimeout(5)
        late_sock.settimeout(5)
        with network.RequestDeadline(0.05) as guard:
            assert network._request_deadline_watch(sock) is sock
            # nothing is ever sent: the read can only end through the deadline
            assert b"" == sock.recv(1)
            assert guard.expired
            # a socket registered once the deadline is over is shut down right
            # away, and a peer that has closed already raises nothing
            late_peer.close()
            guard.watch(late_sock)
            assert b"" == late_sock.recv(1)
    finally:
        for ele in (peer, sock, late_peer, late_sock):
            ele.close()


def test_287_request_deadline_released_after_request() -> None:
    """Leaving the request stops the timer and releases the watched sockets"""
    import socket

    from acme2certifier.acme_srv.helpers import network

    peer, sock = socket.socketpair()
    try:
        with network.RequestDeadline(60) as outer:
            with network.RequestDeadline(60) as guard:
                assert network._request_deadline_tls.active is guard
                network._request_deadline_watch(sock)
                watched = list(guard._socks)
            assert network._request_deadline_tls.active is outer
        assert network._request_deadline_tls.active is None
        assert guard._timer.finished.is_set()
        assert [-1] == [dup.fileno() for dup in watched]
        assert not guard.expired
        # without a request in progress a socket passes through untouched
        with patch.object(network.RequestDeadline, "watch") as mock_watch:
            assert network._request_deadline_watch(peer) is peer
        mock_watch.assert_not_called()
        sock.send(b"a")
        assert b"a" == peer.recv(1)
    finally:
        peer.close()
        sock.close()


@patch("acme2certifier.acme_srv.helpers.network.load_config")
@pytest.mark.parametrize(
    "forwarded_proto",
    [
        "http://other-ca.example.net/?u=",
        "https://other-ca.example.net/acme/acct/foo#",
        "https, http",
        "ftp",
        "",
    ],
)
def test_288_helper_get_url_xforwarded_no_scheme(
    mock_load_cfg: MagicMock, forwarded_proto: str
) -> None:
    """get_url drops a X-Forwarded-Proto value other than http or https"""
    cfg = configparser.ConfigParser()
    cfg["DEFAULT"] = {"server_name": "acme.example.com"}
    mock_load_cfg.return_value = cfg
    data_dic = {
        "HTTP_X_FORWARDED_PROTO": forwarded_proto,
        "wsgi.url_scheme": "http",
        "SERVER_PORT": "80",
        "PATH_INFO": "/acme/acct/foo",
    }
    assert "http://acme.example.com" == get_url(data_dic, False)
    assert "http://acme.example.com/acme/acct/foo" == get_url(data_dic, True)


@patch(
    "acme2certifier.acme_srv.helpers.network.load_config",
    return_value=configparser.ConfigParser(),
)
def test_289_helper_get_url_xforwarded_no_scheme_port(
    _mock_load_config: MagicMock,
) -> None:
    """get_url derives the scheme from the port if X-Forwarded-Proto is dropped"""
    data_dic = {
        "HTTP_X_FORWARDED_PROTO": "http://other-ca.example.net/?u=",
        "HTTP_HOST": "http_host",
        "SERVER_PORT": "443",
        "PATH_INFO": "path_info",
    }
    assert "https://http_hostpath_info" == get_url(data_dic, True)


@patch(
    "acme2certifier.acme_srv.helpers.network.load_config",
    return_value=configparser.ConfigParser(),
)
def test_290_helper_get_url_xforwarded_normalized(
    _mock_load_config: MagicMock,
) -> None:
    """get_url takes X-Forwarded-Proto in any case and with surrounding blanks"""
    data_dic = {
        "HTTP_X_FORWARDED_PROTO": " HTTPS ",
        "HTTP_HOST": "http_host",
        "SERVER_PORT": "80",
        "wsgi.url_scheme": "http",
    }
    assert "https://http_host" == get_url(data_dic, False)


def test_291_invalid_urls_never_match() -> None:
    """Two parsing failures must not compare equal."""
    invalid = "https://["
    assert normalize_request_url(invalid) == ""
    assert not protected_url_matches_request(invalid, invalid)
    assert not protected_url_matches_request("https://example.test", invalid)


@patch.object(requests, "get")
def test_292_pem_is_opt_in_per_request(mock_get: MagicMock, logger: logging.Logger) -> None:
    """A PEM download must not change parsing for subsequent callers."""
    pem = "-----BEGIN CERTIFICATE-----\nexample\n-----END CERTIFICATE-----"
    response = mock_get.return_value
    response.status_code = 200
    response.text = pem
    response.json.side_effect = ValueError("invalid JSON")
    assert request_operation(logger, url="foo") == (200, "invalid JSON")
    assert request_operation(logger, url="foo", accept_pem=True) == (200, pem)
    assert request_operation(logger, url="foo") == (200, "invalid JSON")
    assert response.json.call_count == 2


@pytest.mark.parametrize("accept_pem", [False, True])
@patch.object(requests, "get")
def test_293_pem_preserves_response_handling(
    mock_get: MagicMock, logger: logging.Logger, accept_pem: bool
) -> None:
    """JSON, empty bodies and refused redirects retain their original semantics."""
    response = mock_get.return_value
    response.status_code = 404
    response.text = '{"error": "missing"}'
    response.json.return_value = {"error": "missing"}
    assert request_operation(logger, url="foo", accept_pem=accept_pem) == (
        404, {"error": "missing"}
    )
    response.status_code = 204
    response.text = ""
    assert request_operation(logger, url="foo", accept_pem=accept_pem) == (204, None)
    response.status_code = 302
    response.text = "-----BEGIN CERTIFICATE-----"
    assert request_operation(logger, url="foo", accept_pem=accept_pem) == (
        302, "Redirect refused"
    )
    response.json.assert_called_once()
