# -*- coding: utf-8 -*-
"""Logging utilities for acme2certifier"""

import logging
import logging.handlers
import os
import re
import sys
import copy
from typing import Any, Dict, Match, Optional, Union
import datetime
from .config import load_config

_LOG_MODIFIED = "- modified -"


def _logger_nonce_modify(data_dic: Dict[str, str]) -> Dict[str, str]:
    """remove nonce from log entry"""
    if "header" in data_dic and "Replay-Nonce" in data_dic["header"]:
        data_dic["header"]["Replay-Nonce"] = _LOG_MODIFIED
    return data_dic


def _logger_certificate_modify(
    data_dic: Dict[str, Any], locator: str
) -> Dict[str, Any]:
    """Redact certificate / chain from log entry.

    Cert downloads put a PEM string (often a full chain) in ``data``.
    Match on ``/acme/cert`` path, or on PEM content for custom cert paths.
    """
    if "/acme/cert" in locator:
        data_dic["data"] = " - certificate - "
        return data_dic
    data = data_dic.get("data")
    if isinstance(data, str) and "BEGIN CERTIFICATE" in data:
        data_dic["data"] = " - certificate - "
    return data_dic


def _log_cert_content_enabled() -> bool:
    """Return True when Helper.log_cert_content allows PEM bodies in logs."""
    config_dic = load_config()
    if "Helper" not in config_dic:
        return False
    try:
        return config_dic.getboolean("Helper", "log_cert_content", fallback=False)
    except ValueError:
        return False


def _logger_token_modify(data_dic: Dict[str, str]) -> Dict[str, str]:
    """remove token from challenge"""
    if "token" in data_dic["data"]:
        data_dic["data"]["token"] = _LOG_MODIFIED
    return data_dic


def _logger_challenges_modify(data_dic: Dict[str, str]) -> Dict[str, str]:
    """remove token from challenge"""
    if "challenges" in data_dic["data"]:
        for challenge in data_dic["data"]["challenges"]:
            if "token" in challenge:
                challenge.update(
                    (k, f"{_LOG_MODIFIED} ")
                    for k, v in challenge.items()
                    if k == "token"
                )
    return data_dic


def logger_keyauthorization_modify(
    data_dic: Optional[Dict[str, str]],
) -> Optional[Dict[str, str]]:
    """Mask keyauthorization in a challenge dictionary which gets logged.

    The field holds token1 of an email-reply-00 challenge. Masking is done
    on a copy so callers keep working with the original.
    """
    if isinstance(data_dic, dict) and "keyauthorization" in data_dic:
        data_dic = dict(data_dic)
        data_dic["keyauthorization"] = _LOG_MODIFIED
    return data_dic


def _response_http_code(data_dic: Any) -> Optional[int]:
    """Extract HTTP status code from an ACME response dict."""
    if not isinstance(data_dic, dict):
        return None
    code = data_dic.get("code")
    try:
        if code is not None:
            return int(code)
    except (TypeError, ValueError):
        pass
    return None


def _response_log_level(code: Optional[int]) -> int:
    """Return WARNING for 4xx, ERROR for 5xx, INFO otherwise."""
    if code is None:
        return logging.INFO
    if code >= 500:
        return logging.ERROR
    if code >= 400:
        return logging.WARNING
    return logging.INFO


def _sanitize_response_for_log(dat_dic: Any, locator: str) -> Any:
    """Deep-copy response and redact secrets for logging."""
    data_dic = copy.deepcopy(dat_dic)
    if isinstance(data_dic, dict):
        data_dic = _logger_nonce_modify(data_dic)
        if "data" in data_dic:
            if not _log_cert_content_enabled():
                # PEM string bodies (cert download) must be redacted too — not only dicts
                data_dic = _logger_certificate_modify(data_dic, locator)
            if isinstance(data_dic.get("data"), dict):
                data_dic = _logger_token_modify(data_dic)
                data_dic = _logger_challenges_modify(data_dic)
    return data_dic


def log_response(
    logger: logging.Logger, addr: str, locator: str, dat_dic: Dict[str, str]
) -> None:
    """Log ACME HTTP responses at the edge.

    Success: INFO with redacted response dump.
    Failures (4xx/5xx): DEBUG dump only — concise ACME problem lines are
    emitted by Message.prepare_response to avoid duplicate operator noise.
    """
    code = _response_http_code(dat_dic)
    level = _response_log_level(code)
    data_dic = _sanitize_response_for_log(dat_dic, locator)

    if level >= logging.WARNING:
        logger.debug("%s %s %s", addr, locator, str(data_dic))
    else:
        logger.info("%s %s %s", addr, locator, str(data_dic))


_SYSLOG_FACILITY_MAP = {
    name[4:].lower(): getattr(logging.handlers.SysLogHandler, name)
    for name in dir(logging.handlers.SysLogHandler)
    if name.startswith("LOG_")
}


def _syslog_facility(facility_name: str) -> int:
    """Map facility name to SysLogHandler constant."""
    return _SYSLOG_FACILITY_MAP.get(
        facility_name.lower(), logging.handlers.SysLogHandler.LOG_USER
    )


def _syslog_address(address: str) -> Union[str, tuple]:
    """Parse syslog address as Unix socket path or host:port."""
    if address.startswith("/"):
        return address
    if ":" in address:
        host, port_str = address.rsplit(":", 1)
        try:
            return (host, int(port_str))
        except ValueError:
            return address
    return address


def _attach_syslog_handler(
    logger: logging.Logger, config_dic, formatter: logging.Formatter
) -> None:
    """Attach SysLogHandler when Helper.syslog_address is set."""
    if "Helper" not in config_dic or "syslog_address" not in config_dic["Helper"]:
        return

    address_cfg = config_dic["Helper"]["syslog_address"].strip()
    if not address_cfg:
        return

    for handler in logger.handlers:
        if isinstance(handler, logging.handlers.SysLogHandler):
            return

    facility_name = "user"
    if "syslog_facility" in config_dic["Helper"]:
        facility_name = config_dic["Helper"]["syslog_facility"]

    try:
        handler = logging.handlers.SysLogHandler(
            address=_syslog_address(address_cfg),
            facility=_syslog_facility(facility_name),
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)
        logger.debug(
            "SysLogHandler attached (address=%s, facility=%s)",
            address_cfg,
            facility_name,
        )
    except OSError as err:
        logger.error("Failed to attach SysLogHandler: %s", err)


def _attach_file_handler(
    logger: logging.Logger, config_dic, formatter: logging.Formatter
) -> None:
    """Attach FileHandler when Helper.log_file is set."""
    if "Helper" not in config_dic or "log_file" not in config_dic["Helper"]:
        return

    log_file = config_dic["Helper"]["log_file"].strip()
    if not log_file:
        return

    for handler in logger.handlers:
        if isinstance(handler, logging.FileHandler) and getattr(
            handler, "baseFilename", None
        ) == os.path.abspath(log_file):
            return

    try:
        handler = logging.FileHandler(log_file)
        handler.setFormatter(formatter)
        logger.addHandler(handler)
        logger.debug("FileHandler attached (log_file=%s)", log_file)
    except OSError as err:
        logger.error("Failed to attach FileHandler for %s: %s", log_file, err)


def env_debug_get() -> bool:
    """True when ACME2CERTIFIER_DEBUG is 1/true/True."""
    return os.environ.get("ACME2CERTIFIER_DEBUG", "0") in ("1", "true", "True")


_DEBUG_TRUE = ("1", "true", "yes", "on")
_DEBUG_FALSE = ("0", "false", "no", "off")


def _debug_value_as_bool(value: Any) -> Optional[bool]:
    """Parse a DEFAULT.debug value; None if unset-style or invalid."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in _DEBUG_TRUE:
            return True
        if lowered in _DEBUG_FALSE:
            return False
    return None


def _configparser_default_debug(config_dic: Any) -> Optional[bool]:
    """Read DEFAULT.debug from a ConfigParser-like object."""
    try:
        if not config_dic.has_option("DEFAULT", "debug"):
            return None
        return config_dic.getboolean("DEFAULT", "debug")
    except (ValueError, TypeError):
        return None


def _mapping_default_debug(config_dic: Any) -> Optional[bool]:
    """Read DEFAULT.debug from a mapping-like object."""
    try:
        default_sec = config_dic.get("DEFAULT")
    except (AttributeError, TypeError, KeyError):
        return None
    if not isinstance(default_sec, dict) or "debug" not in default_sec:
        return None
    return _debug_value_as_bool(default_sec["debug"])


def _explicit_default_debug(config_dic: Any) -> Optional[bool]:
    """Return DEFAULT.debug when the key is set; None if unset or invalid."""
    if config_dic is None:
        return None
    if hasattr(config_dic, "has_option") and hasattr(config_dic, "getboolean"):
        return _configparser_default_debug(config_dic)
    return _mapping_default_debug(config_dic)


def config_debug_get(config_dic: Any = None) -> bool:
    """ACME debug: explicit DEFAULT.debug overrides ACME2CERTIFIER_DEBUG."""
    if config_dic is None:
        config_dic = load_config()
    cfg_debug = _explicit_default_debug(config_dic)
    if cfg_debug is not None:
        return cfg_debug
    return env_debug_get()


def apply_log_levels(debug: bool) -> None:
    """Set acme2certifier/HTTP logger levels from the ACME debug flag.

    The root logger is pinned to INFO whatever the flag says: all imported
    libraries inherit its level, and some write credentials at DEBUG (pyspnego
    and requests_gssapi log whole NTLM/Negotiate tokens).
    """
    log_mode = logging.DEBUG if debug else logging.INFO
    logging.getLogger().setLevel(logging.INFO)
    logging.getLogger("acme2certifier").setLevel(log_mode)
    http_level = logging.DEBUG if debug else logging.WARNING
    logging.getLogger("urllib3").setLevel(http_level)
    logging.getLogger("requests").setLevel(http_level)


# C0 and C1 control characters without the tab, plus U+2028 / U+2029
_LOG_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f\u2028\u2029]")


def _log_control_char_escape(match: Match[str]) -> str:
    """Return the visible escape (``\\n``, ``\\x1b``) of one control character."""
    return match.group().encode("unicode_escape").decode("ascii")


class ControlCharFilter(logging.Filter):
    """Keep a log message on one line by escaping control characters (CWE-117).

    Values sent by a client (JWS ``url``, ``nonce``, ``kid``, ...) reach the log
    before the request is authenticated, so a line break in one of them must
    not open a new log line. The formatter adds tracebacks after the filters
    have run; those keep their line breaks.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:  # noqa: BLE001 — wrong format args: the handler reports it
            message = None
        if message is not None and _LOG_CONTROL_CHARS.search(message):
            record.msg = _LOG_CONTROL_CHARS.sub(_log_control_char_escape, message)
            record.args = None
        return True


def _attach_control_char_filter(logger: logging.Logger) -> None:
    """Add :class:`ControlCharFilter` to the ACME and root loggers and their handlers.

    The handlers need it too: a child logger (e.g. ``acme2certifier.db_handler``)
    passes records to its parents' handlers, not through the parents' logger filters.
    """
    for target in (logger, logging.getLogger()):
        for filterer in [target] + list(target.handlers):
            if not any(isinstance(f, ControlCharFilter) for f in filterer.filters):
                filterer.addFilter(ControlCharFilter())


def logger_setup(debug: bool) -> logging.Logger:
    """setup logger; optional syslog/file handlers via Helper config"""
    # Apply levels before load_config() so Helper.load_config DEBUG cannot leak
    # when ACME debug is off.
    apply_log_levels(debug)

    config_dic = load_config()

    # define standard log format
    log_format = "%(message)s"
    if "Helper" in config_dic and "log_format" in config_dic["Helper"]:
        log_format = config_dic["Helper"]["log_format"]

    # installs the root handler; debug is switched on per logger, never on root
    logging.basicConfig(
        format=log_format, datefmt="%Y-%m-%d %H:%M:%S", level=logging.INFO
    )
    # basicConfig is a no-op when handlers already exist; still apply the
    # requested level so urllib3/requests do not keep DEBUG from an earlier setup.
    apply_log_levels(debug)
    logger = logging.getLogger("acme2certifier")

    formatter = logging.Formatter(fmt=log_format, datefmt="%Y-%m-%d %H:%M:%S")
    _attach_syslog_handler(logger, config_dic, formatter)
    _attach_file_handler(logger, config_dic, formatter)
    # All handlers exist now (stderr/syslog/file): no client value may add a log line.
    _attach_control_char_filter(logger)
    # Safe when OTEL is off (zeros); real IDs once init_otel enables tracing.
    from .otel import install_log_correlation  # pylint: disable=c0415

    install_log_correlation(logger)
    return logger


def print_debug(debug: bool, text: str):
    """little helper to print debug messages"""
    if debug:
        print(f"{datetime.datetime.now()}: {text}")


def handle_exception(exc_type, exc_value, exc_traceback):  # pragma: no cover
    """exception handler"""
    if issubclass(exc_type, KeyboardInterrupt):
        sys.__excepthook__(exc_type, exc_value, exc_traceback)
        return

    logging.exception(
        "Uncaught exception", exc_info=(exc_type, exc_value, exc_traceback)
    )
