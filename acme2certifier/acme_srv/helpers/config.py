# -*- coding: utf-8 -*-
"""Configuration utilities for acme2certifier"""

import configparser
import json
import logging
import os
import threading
import warnings
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, TypeVar

import yaml

from .certificates import cert_load, pembundle_to_list
from .encoding import b64_url_recode
from .global_variables import CONFIGURATION_ERROR_DETAIL, PARSING_ERR_MSG
from .plugin_loader import eab_handler_load
from .security_gate import SECURITY_DISABLE_ACK_ENV, security_disable_acknowledged

# Emit acme_srv.cfg path deprecation warnings at most once per path per process.
_ACME_SRV_CFG_PATH_WARNED: Set[str] = set()
# Emit successful load INFO at most once per absolute path per process.
_ACME_SRV_CFG_LOADED: Set[str] = set()
# Last successful load (path, source, format); used after logger_setup.
_LAST_LOADED_CFG: Optional[Tuple[str, str, str]] = None
# Unmerged ConfigParser per absolute path (process lifetime). Merged
# thread-local views are never stored here.
_CONFIG_CACHE: Dict[str, Tuple[configparser.ConfigParser, str]] = {}
_CONFIG_CACHE_LOCK = threading.Lock()
ACME_SRV_CFG_FILENAME = "acme_srv.cfg"
LOADED_ACME_SRV_CFG_MSG = f"Loaded {ACME_SRV_CFG_FILENAME} %s (%s, %s)"
ACME_SRV_YAML_FILENAMES = ("acme_srv.yaml", "acme_srv.yml")
_YAML_CONFIG_EXTENSIONS = {".yaml", ".yml"}
DEB_DEPLOY_BASE_DIR = "/var/www/acme2certifier"
RPM_DEPLOY_BASE_DIR = "/opt/acme2certifier"


class CahandlerSectionToken:
    """Opaque restore token for ``cahandler_config_section_set()``."""

    __slots__ = ("_old",)

    def __init__(self, old: Optional[str]) -> None:
        self._old = old

    def restore_value(self) -> Optional[str]:
        """Value to restore on ``cahandler_config_section_reset()``."""
        return self._old


class _ThreadLocalValue:
    """Per-thread bind with ContextVar-style set/get/reset (Python 3.6)."""

    def __init__(self) -> None:
        self._local = threading.local()

    def get(self) -> Optional[str]:
        return getattr(self._local, "value", None)

    def set(self, value: Optional[str]) -> CahandlerSectionToken:
        token = CahandlerSectionToken(self.get())
        self._local.value = value
        return token

    def reset(self, token: CahandlerSectionToken) -> None:
        self._local.value = token.restore_value()


_CAHANDLER_CONFIG_SECTION = _ThreadLocalValue()


class _UniqueKeyLoader(yaml.SafeLoader):
    """SafeLoader that rejects duplicate mapping keys."""

    def construct_mapping(
        self, node: yaml.nodes.MappingNode, deep: bool = False
    ) -> Dict[Any, Any]:
        if not isinstance(node, yaml.nodes.MappingNode):
            return super().construct_mapping(node, deep=deep)
        self.flatten_mapping(node)
        mapping: Dict[Any, Any] = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if key in mapping:
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    f"found duplicate key {key!r}",
                    key_node.start_mark,
                )
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping


def _log_cfg_loaded_once(
    logger: logging.Logger, cfg_path: str, source: str, cfg_format: str
) -> None:
    """Log successful acme_srv.cfg load once per absolute path (then DEBUG)."""
    abs_path = os.path.abspath(cfg_path)
    if abs_path not in _ACME_SRV_CFG_LOADED:
        _ACME_SRV_CFG_LOADED.add(abs_path)
        logger.info(LOADED_ACME_SRV_CFG_MSG, abs_path, source, cfg_format)
    else:
        logger.debug(LOADED_ACME_SRV_CFG_MSG, abs_path, source, cfg_format)


def log_loaded_acme_srv_cfg(logger: logging.Logger) -> None:
    """Emit Loaded acme_srv.cfg once. Call after ``logger_setup``.

    Early ``load_config()`` calls (no logger) happen before logging is
    configured; this flushes the pending path/source to the app logger.
    """
    if _LAST_LOADED_CFG:
        path, source, cfg_format = _LAST_LOADED_CFG
        _log_cfg_loaded_once(logger, path, source, cfg_format)


def config_check(logger: logging.Logger, config_dic: Any):
    """check configuration"""
    logger.debug("Helper.config_check()")

    for section, section_dic in config_dic.items():
        for key, value in section_dic.items():
            if value.startswith('"') or value.endswith('"'):
                logger.warning(
                    'Section %s option: %s contains " characters. Please check if this is required!',
                    section,
                    key,
                )


def config_profile_load(logger: logging.Logger, config_dic: Any):
    """load parameters"""
    logger.debug("Helper.config_profile_load()")

    # load profiles
    profiles = {}
    if "Order" in config_dic and "profiles" in config_dic["Order"]:
        try:
            profiles = json.loads(config_dic["Order"]["profiles"])
        except Exception as err_:
            logger.warning("Failed to load profiles from configuration: %s", err_)

    logger.debug("Helper.config_profile_load() ended")
    return profiles


def config_eab_profile_load(logger: logging.Logger, config_dic: Any):
    """load parameters"""
    logger.debug("Helper.config_eab_profile_load()")

    eab_profiling = False
    eab_handler = None

    try:
        # load eab_profiling from eabhandler section
        eab_profiling = config_dic.getboolean(
            "EABhandler", "eab_profiling", fallback=False
        )
    except Exception as err:
        logger.error("Failed to load eabprofile from configuration: %s", err)
        eab_profiling = False

    if (
        not eab_profiling
        and "CAhandler" in config_dic
        and "eab_profiling" in config_dic["CAhandler"]
    ):
        # load eab_profiling from CAHandler section - deprecated
        logger.warning(
            "eab_profiling found in CAhandler section - this is deprecated, please use EABhandler section"
        )
        try:
            eab_profiling = config_dic.getboolean(
                "CAhandler", "eab_profiling", fallback=False
            )
        except Exception as err:
            logger.error("Failed to load eabprofile from configuration: %s", err)
            eab_profiling = False

    if eab_profiling:
        if "EABhandler" in config_dic and (
            "eab_handler_file" in config_dic["EABhandler"]
            or "eab_handler_module" in config_dic["EABhandler"]
        ):
            # load eab_handler according to configuration
            eab_handler_module = eab_handler_load(logger, config_dic)
            if not eab_handler_module:
                logger.critical("EABHandler could not get loaded")
            else:
                eab_handler = eab_handler_module.EABhandler
        else:
            logger.critical("%s: EABHandler incomplete", CONFIGURATION_ERROR_DETAIL)

    logger.debug("_config_profile_load() ended")
    return eab_profiling, eab_handler


def config_headerinfo_load(logger: logging.Logger, config_dic: Any):
    """load parameters"""
    logger.debug("Helper.config_headerinfo_load()")

    header_info_field = None
    if (
        "Order" in config_dic
        and "header_info_list" in config_dic["Order"]
        and config_dic["Order"]["header_info_list"]
    ):
        try:
            header_info_field = json.loads(config_dic["Order"]["header_info_list"])[0]
        except Exception as err_:
            logger.warning(
                "Failed to parse header_info_list from configuration: %s", err_
            )
    #
    logger.debug("Helper.config_headerinfo_load() ended")
    return header_info_field


def config_allowed_header_values_load(logger: logging.Logger, config_dic) -> List[str]:
    """Load [Order] allowed_header_values JSON list from config."""
    logger.debug("Helper.config_allowed_header_values_load()")
    result: List[str] = []
    if (
        "Order" not in config_dic
        or "allowed_header_values" not in config_dic["Order"]
        or not config_dic["Order"]["allowed_header_values"]
    ):
        logger.debug("Helper.config_allowed_header_values_load() ended with 0 entries")
        return result

    try:
        loaded = json.loads(config_dic.get("Order", "allowed_header_values"))
        if not isinstance(loaded, list):
            raise ValueError("allowed_header_values must be a JSON list")
        result = [str(item) for item in loaded]
    except Exception as err_:
        logger.warning(
            "Failed to parse allowed_header_values from configuration: %s. "
            "Treating as empty allowlist.",
            err_,
        )
        result = []

    logger.debug(
        "Helper.config_allowed_header_values_load() ended with %s entries",
        len(result),
    )
    return result


def config_allowed_templates_load(logger: logging.Logger, config_dic: Any) -> List[str]:
    """Load enrollment template allowlist for MS CA handlers.

    Prefer ``[Order] allowed_header_values``. Fall back to deprecated
    ``[CAhandler] allowed_templates``. Emits the same warnings as the former
    handler-local loaders.
    """
    logger.debug("Helper.config_allowed_templates_load()")
    order_values = config_allowed_header_values_load(logger, config_dic)
    if order_values:
        logger.debug(
            "Helper.config_allowed_templates_load() ended with %s entries "
            "from Order.allowed_header_values",
            len(order_values),
        )
        return order_values

    if (
        "CAhandler" not in config_dic
        or "allowed_templates" not in config_dic["CAhandler"]
    ):
        logger.warning(
            "No [Order] allowed_header_values configured; client-selected "
            "templates are ignored unless %s is set. Configure "
            "allowed_header_values to restrict enrollment templates without "
            "the break-glass env.",
            "ACME2CERTIFIER_I_KNOW_THE_RISK",
        )
        logger.debug("Helper.config_allowed_templates_load() ended")
        return []

    logger.warning(
        "CAhandler allowed_templates is deprecated for header allowlisting; "
        "move the list to [Order] allowed_header_values"
    )

    result: List[str] = []
    try:
        loaded = json.loads(config_dic.get("CAhandler", "allowed_templates"))
        if not isinstance(loaded, list):
            raise ValueError("allowed_templates must be a JSON list")
        result = [str(item) for item in loaded]
    except Exception as err_:
        logger.warning(
            "Failed to parse allowed_templates from configuration: %s. "
            "Treating as empty allowlist.",
            err_,
        )
        result = []

    if not result:
        logger.warning(
            "allowed_templates is empty; client-selected templates are ignored "
            "unless %s is set. Configure [Order] allowed_header_values to "
            "restrict enrollment templates without the break-glass env.",
            "ACME2CERTIFIER_I_KNOW_THE_RISK",
        )
    logger.debug(
        "Helper.config_allowed_templates_load() ended with %s entries",
        len(result),
    )
    return result


def header_value_allowlist_resolve(logger: logging.Logger, cahandler) -> List[str]:
    """Resolve header-value allowlist for client-selected enrollment parameters.

    Prefer ``[Order] allowed_header_values``. Fall back to handler
    ``allowed_templates`` (MS compatibility alias).
    """
    logger.debug("Helper.header_value_allowlist_resolve()")
    config_dic = load_config(logger)
    order_values = config_allowed_header_values_load(logger, config_dic)
    if order_values:
        logger.debug(
            "Helper.header_value_allowlist_resolve() ended with Order list (%s)",
            len(order_values),
        )
        return order_values

    templates = getattr(cahandler, "allowed_templates", None) or []
    if templates:
        result = [str(item) for item in templates]
        logger.debug(
            "Helper.header_value_allowlist_resolve() ended with allowed_templates "
            "fallback (%s)",
            len(result),
        )
        return result

    logger.debug("Helper.header_value_allowlist_resolve() ended with empty list")
    return []


def config_enroll_config_log_load(logger: logging.Logger, config_dic: Any):
    """load parameters"""
    logger.debug("Helper.config_enroll_config_log_load()")

    enrollment_cfg_log = False
    enrollment_cfg_log_skip_list = []

    if "CAhandler" in config_dic:
        try:
            enrollment_cfg_log = config_dic.getboolean(
                "CAhandler", "enrollment_config_log", fallback=False
            )
        except Exception as err_:
            logger.warning(
                "Failed to load enrollment_config_log from configuration: %s", err_
            )

        if "enrollment_config_log_skip_list" in config_dic["CAhandler"]:
            try:
                enrollment_cfg_log_skip_list = json.loads(
                    config_dic["CAhandler"]["enrollment_config_log_skip_list"]
                )
            except Exception as err_:
                logger.warning(
                    "Failed to parse enrollment_config_log_skip_list from configuration: %s",
                    err_,
                )
                enrollment_cfg_log_skip_list = PARSING_ERR_MSG

    logger.debug(
        "Helper.config_enroll_config_log_load() ended with: %s", enrollment_cfg_log
    )
    return enrollment_cfg_log, enrollment_cfg_log_skip_list


def _cert_chain_fingerprint_normalize(value: str) -> str:
    """Normalize a SHA-256 fingerprint to lowercase hex without separators."""
    return value.replace(":", "").replace(" ", "").lower()


def _config_path_resolve(path: str) -> str:
    """Resolve *path* against ``ACME2CERTIFIER_BASE_DIR`` when it is relative."""
    if os.path.isabs(path):
        return path
    base_dir = os.environ.get("ACME2CERTIFIER_BASE_DIR")
    if not base_dir:
        return path
    return os.path.normpath(os.path.join(base_dir, path))


def _config_str_list_load(
    logger: logging.Logger,
    config_dic: Any,
    section: str,
    option: str,
) -> Tuple[Optional[str], Optional[List[str]]]:
    """Load a JSON list of strings from *section*/*option*.
    Returns ``(error, values)``. Unset yields ``(None, [])``. Invalid JSON
    or a non-list / non-string payload yields an error and ``None``.
    """
    logger.debug("Helper._config_str_list_load(%s, %s)", section, option)
    if not config_dic or section not in config_dic:
        logger.debug("Helper._config_str_list_load() ended (no %s section)", section)
        return None, []
    if option not in config_dic[section]:
        logger.debug("Helper._config_str_list_load() ended (unset %s)", option)
        return None, []

    try:
        raw = config_dic[section][option]
        loaded = raw if isinstance(raw, list) else json.loads(raw)
    except Exception as err_:
        logger.error("Failed to parse %s from configuration: %s", option, err_)
        return (
            f"{CONFIGURATION_ERROR_DETAIL}: Failed to parse {option}",
            None,
        )

    if not isinstance(loaded, list):
        logger.error("%s must be a JSON list", option)
        return (
            f"{CONFIGURATION_ERROR_DETAIL}: {option} must be a JSON list",
            None,
        )

    values: List[str] = []
    for entry in loaded:
        if not isinstance(entry, str):
            logger.error("%s entries must be strings", option)
            return (
                f"{CONFIGURATION_ERROR_DETAIL}: {option} entries must be strings",
                None,
            )
        values.append(entry)
    logger.debug(
        "Helper._config_str_list_load() ended with %d %s entries", len(values), option
    )
    return None, values


def config_cert_chain_skip_list_load(
    logger: logging.Logger,
    config_dic: Any,
    section: str = "CAhandler",
) -> Tuple[Optional[str], Optional[List[str]]]:
    """Load ``cert_chain_skip_list`` from *section*.
    Returns ``(error, skip_list)``. Unset yields ``(None, [])``. Invalid JSON
    or a non-list / non-string payload yields an error and ``None``.
    """
    logger.debug("Helper.config_cert_chain_skip_list_load(%s)", section)
    error, loaded = _config_str_list_load(
        logger, config_dic, section, "cert_chain_skip_list"
    )
    if error or not loaded:
        logger.debug(
            "Helper.config_cert_chain_skip_list_load() ended with %s",
            "error" if error else "empty",
        )
        return error, loaded

    skip_list = [_cert_chain_fingerprint_normalize(entry) for entry in loaded]
    logger.debug(
        "Helper.config_cert_chain_skip_list_load() ended with %d fingerprints",
        len(skip_list),
    )
    return None, skip_list


def _cert_chain_append_pems_parse(
    logger: logging.Logger, path: str, content: str
) -> Tuple[Optional[str], List[str]]:
    """Split file content into PEMs and parse-check each certificate."""
    file_pems = pembundle_to_list(logger, content)
    if not file_pems:
        logger.error("cert_chain_append file %s contains no certificates", path)
        return (
            f"{CONFIGURATION_ERROR_DETAIL}: "
            f"cert_chain_append file {path} contains no certificates",
            [],
        )
    for pem_cert in file_pems:
        try:
            cert_load(logger, pem_cert, recode=False)
        except Exception as err_:
            logger.error(
                "Failed to parse certificate in cert_chain_append file %s: %s",
                path,
                err_,
            )
            return (
                f"{CONFIGURATION_ERROR_DETAIL}: "
                f"Failed to parse cert_chain_append file {path}",
                [],
            )
    return None, file_pems


def _cert_chain_append_file_load(
    logger: logging.Logger, raw_path: str
) -> Tuple[Optional[str], List[str]]:
    """Read one ``cert_chain_append`` PEM file and parse-check its certificates."""
    path = _config_path_resolve(raw_path.strip())
    if not path:
        logger.error("cert_chain_append entries must be non-empty paths")
        return (
            f"{CONFIGURATION_ERROR_DETAIL}: "
            "cert_chain_append entries must be non-empty paths",
            [],
        )
    try:
        with open(path, encoding="utf-8") as handle:
            content = handle.read()
    except Exception as err_:
        logger.error("Failed to read cert_chain_append file %s: %s", path, err_)
        return (
            f"{CONFIGURATION_ERROR_DETAIL}: "
            f"Failed to read cert_chain_append file {path}",
            [],
        )
    return _cert_chain_append_pems_parse(logger, path, content)


def config_cert_chain_append_load(
    logger: logging.Logger,
    config_dic: Any,
    section: str = "CAhandler",
) -> Tuple[Optional[str], Optional[List[str]]]:
    """Load ``cert_chain_append`` PEM files from *section*.
    Returns ``(error, pem_list)``. Unset yields ``(None, [])``. Missing files,
    empty files, or unparseable PEM fail closed.
    """
    logger.debug("Helper.config_cert_chain_append_load(%s)", section)
    error, paths = _config_str_list_load(
        logger, config_dic, section, "cert_chain_append"
    )
    if error or not paths:
        logger.debug(
            "Helper.config_cert_chain_append_load() ended with %s",
            "error" if error else "empty",
        )
        return error, paths

    pem_list: List[str] = []
    for raw_path in paths:
        error, file_pems = _cert_chain_append_file_load(logger, raw_path)
        if error:
            return error, None
        pem_list.extend(file_pems)

    logger.debug(
        "Helper.config_cert_chain_append_load() ended with %d certificates",
        len(pem_list),
    )
    return None, pem_list


CERT_CHAIN_PROFILE_KEYS = (
    "cert_chain_skip_list",
    "cert_chain_append",
    "cert_chain_append_matching_only",
    "cert_chain_link_check",
)
_CERT_CHAIN_BOOL_TRUE = {"1", "true", "yes", "on"}
_CERT_CHAIN_BOOL_FALSE = {"0", "false", "no", "off"}


def _config_cert_chain_bool_load(
    logger: logging.Logger,
    config_dic: Any,
    option: str,
    *,
    default: bool,
    section: str = "CAhandler",
) -> Tuple[Optional[str], bool]:
    """Load a cert-chain boolean from *section*."""
    logger.debug("Helper._config_cert_chain_bool_load(%s)", option)
    if not config_dic or section not in config_dic:
        return None, default
    if option not in config_dic[section]:
        return None, default

    getboolean = getattr(config_dic, "getboolean", None)
    if callable(getboolean) and not isinstance(config_dic, dict):
        try:
            return None, bool(getboolean(section, option, fallback=default))
        except Exception as err_:
            logger.error("Failed to parse %s: %s", option, err_)
            return (
                f"{CONFIGURATION_ERROR_DETAIL}: Failed to parse {option}",
                default,
            )

    raw = config_dic[section][option]
    if isinstance(raw, bool):
        return None, raw
    if isinstance(raw, str):
        low = raw.strip().lower()
        if low in _CERT_CHAIN_BOOL_TRUE:
            return None, True
        if low in _CERT_CHAIN_BOOL_FALSE:
            return None, False
    logger.error("%s must be a boolean", option)
    return (
        f"{CONFIGURATION_ERROR_DETAIL}: {option} must be a boolean",
        default,
    )


def config_cert_chain_link_check_load(
    logger: logging.Logger,
    config_dic: Any,
    section: str = "CAhandler",
) -> Tuple[Optional[str], bool]:
    """Load ``cert_chain_link_check``"""
    logger.debug("Helper.config_cert_chain_link_check_load(%s)", section)
    return _config_cert_chain_bool_load(
        logger,
        config_dic,
        "cert_chain_link_check",
        default=True,
        section=section,
    )


def config_cert_chain_append_matching_only_load(
    logger: logging.Logger,
    config_dic: Any,
    section: str = "CAhandler",
) -> Tuple[Optional[str], bool]:
    """Load ``cert_chain_append_matching_only``"""
    logger.debug("Helper.config_cert_chain_append_matching_only_load(%s)", section)
    return _config_cert_chain_bool_load(
        logger,
        config_dic,
        "cert_chain_append_matching_only",
        default=False,
        section=section,
    )


def config_cert_chain_profile_load(
    logger: logging.Logger, key: str, value: Any
) -> Tuple[Optional[str], Any]:
    """Parse one kid-profile cert-chain key with the same loaders as bind.

    Returns ``(error, loaded)``. Unknown keys yield ``(None, None)``.
    """
    logger.debug("Helper.config_cert_chain_profile_load(%s)", key)
    config_dic = {"CAhandler": {key: value}}
    if key == "cert_chain_skip_list":
        return config_cert_chain_skip_list_load(logger, config_dic, "CAhandler")
    if key == "cert_chain_append":
        return config_cert_chain_append_load(logger, config_dic, "CAhandler")
    if key == "cert_chain_append_matching_only":
        return config_cert_chain_append_matching_only_load(
            logger, config_dic, "CAhandler"
        )
    if key == "cert_chain_link_check":
        return config_cert_chain_link_check_load(logger, config_dic, "CAhandler")
    logger.debug("Helper.config_cert_chain_profile_load() ended (unknown key)")
    return None, None


_TNumber = TypeVar("_TNumber", int, float)


def config_number_load(
    logger: logging.Logger,
    config_dic: Any,
    option: str,
    *,
    cast: Callable[[Any], _TNumber],
    current: _TNumber,
    section: str = "CAhandler",
    log_level: str = "error",
) -> _TNumber:
    """Load a numeric config option, keeping ``current`` when parsing fails.

    Uses ``config_dic.get(section, option, fallback=current)`` then ``cast``.
    On failure logs ``Failed to parse {option} parameter: ...`` at
    ``log_level`` (``error`` or ``warning``) and returns ``current``.
    """
    logger.debug("Helper.config_number_load(%s)", option)
    if not config_dic or section not in config_dic:
        logger.debug("Helper.config_number_load(%s) ended (no section)", option)
        return current
    try:
        if isinstance(config_dic, dict):
            section_data = config_dic.get(section) or {}
            raw = (
                section_data.get(option, current)
                if hasattr(section_data, "get")
                else current
            )
        else:
            raw = config_dic.get(section, option, fallback=current)
        value = cast(raw)
    except Exception as err:
        log_fn = getattr(logger, log_level, logger.error)
        log_fn("Failed to parse %s parameter: %s", option, err)
        return current
    logger.debug("Helper.config_number_load(%s) ended", option)
    return value


def config_option_load(
    logger: logging.Logger,
    config_dic: Any,
    option: str,
    *,
    section: str = "CAhandler",
    variable_option: Optional[str] = None,
    current: Optional[str] = None,
) -> Optional[str]:
    """
    Load a config option from ``{option}_variable`` (environment) and/or ``option``.

    Semantics (shared by CA handlers):
    - If ``variable_option`` (default ``f"{option}_variable"``) is set, read
      ``os.environ[env_name]``. Missing env vars are logged and leave ``current``.
    - If ``option`` is also set in the config section, it overwrites the env value
      (INFO: ``Overwrite {option}`` when a prior value exists).
    - If neither key is present, return ``current`` unchanged.

    Returns:
        Resolved string value, or ``current`` / ``None``.
    """
    logger.debug("Helper.config_option_load(%s)", option)
    if section not in config_dic:
        logger.debug("Helper.config_option_load(%s) ended (no section)", option)
        return current

    var_option = (
        variable_option if variable_option is not None else f"{option}_variable"
    )
    section_dic = config_dic[section]
    if option not in section_dic and var_option not in section_dic:
        logger.debug("Helper.config_option_load(%s) ended (unset)", option)
        return current

    value = current
    if var_option in section_dic:
        try:
            value = os.environ[config_dic.get(section, var_option)]
        except Exception as err:
            logger.error("Could not load %s:%s", var_option, err)

    if option in section_dic:
        if value:
            logger.info("Overwrite %s", option)
        value = config_dic.get(section, option)

    logger.debug("Helper.config_option_load(%s) ended", option)
    return value


KRB5_CONFIG_OPTIONS: Tuple[str, ...] = (
    "krb5_principal",
    "krb5_keytab",
    "krb5_cache",
    "krb5_config",
    "krb5_kinit_path",
)


def config_kerberos_options_load(
    logger: logging.Logger,
    config_dic: Any,
    target: Any,
    *,
    section: str = "CAhandler",
) -> None:
    """Load shared ``krb5_*`` options onto *target* via ``config_option_load``.

    Assigns ``krb5_principal``, ``krb5_keytab``, ``krb5_cache``, ``krb5_config``,
    and ``krb5_kinit_path`` from *section* (env ``*_variable`` + direct keys).
    """
    logger.debug("Helper.config_kerberos_options_load()")
    for option in KRB5_CONFIG_OPTIONS:
        setattr(
            target,
            option,
            config_option_load(
                logger,
                config_dic,
                option,
                section=section,
                current=getattr(target, option, None),
            ),
        )
    logger.debug("Helper.config_kerberos_options_load() ended")


def _config_ca_bundle_raw(config_dic: Any, section: str, current: Any) -> Any:
    """Read the raw ``ca_bundle`` value from a ConfigParser-like object or dict."""
    getter = getattr(config_dic, "get", None)
    if callable(getter) and not isinstance(config_dic, dict):
        try:
            return getter(section, "ca_bundle", fallback=current)
        except Exception:
            return current
    if section not in config_dic:
        return current
    section_data = config_dic[section]
    if not hasattr(section_data, "get") or "ca_bundle" not in section_data:
        return current
    return section_data.get("ca_bundle", current)


def _config_ca_bundle_as_bool_or_path(config_dic: Any, section: str, raw: Any) -> Any:
    """Interpret ``ca_bundle`` as a bool when it looks like one, else keep the path."""
    if isinstance(raw, bool):
        return raw
    if not isinstance(raw, str) or raw.lower() not in ("true", "false"):
        return raw
    getboolean = getattr(config_dic, "getboolean", None)
    if callable(getboolean) and not isinstance(config_dic, dict):
        try:
            return getboolean(section, "ca_bundle")
        except Exception:
            pass
    return raw.lower() == "true"


def config_ca_bundle_load(
    logger: logging.Logger,
    config_dic: Any,
    current: Any = True,
    *,
    section: str = "CAhandler",
) -> Any:
    """Load ``ca_bundle`` as a bool when possible, otherwise as a path string."""
    logger.debug("Helper.config_ca_bundle_load()")
    value = _config_ca_bundle_as_bool_or_path(
        config_dic, section, _config_ca_bundle_raw(config_dic, section, current)
    )
    logger.debug("Helper.config_ca_bundle_load() ended with: %s", value)
    return value


def config_dns_server_list_load(
    logger: logging.Logger, config_dic: Any
) -> Tuple[List[str], int]:
    """load parameters"""
    logger.debug("Helper.config_dns_server_list_load()")

    dns_server_list = []
    dns_validation_pause_timer = 0.5

    if "DEFAULT" in config_dic and "dns_server_list" in config_dic["DEFAULT"]:
        try:
            dns_server_list = json.loads(config_dic["DEFAULT"]["dns_server_list"])
        except Exception as err_:
            logger.warning(
                "Failed to load dns_server_list from configuration: %s", err_
            )
    elif "Challenge" in config_dic and "dns_server_list" in config_dic["Challenge"]:
        logger.warning(
            "dns_server_list parameter found in Challenge section - this is deprecated, please use DEFAULT section"
        )
        try:
            dns_server_list = json.loads(config_dic["Challenge"]["dns_server_list"])
        except Exception as err_:
            logger.warning(
                "Failed to load dns_server_list from configuration: %s", err_
            )

        if (
            "Challenge" in config_dic
            and "dns_validation_pause_timer" in config_dic["Challenge"]
        ):
            try:
                dns_validation_pause_timer = int(
                    config_dic["Challenge"]["dns_validation_pause_timer"]
                )
            except Exception as err_:
                logger.warning(
                    "Failed to parse dns_validation_pause_timer from configuration: %s",
                    err_,
                )

    logger.debug("Helper.config_dns_server_list_load() ended with: %s", dns_server_list)
    return dns_server_list, dns_validation_pause_timer


def config_allowed_domainlist_load(logger: logging.Logger, config_dic: Any):
    """load parameters"""
    logger.debug("Helper.config_allowed_domainlist_load()")

    allowed_domainlist = []

    if "Order" in config_dic and "allowed_domainlist" in config_dic["Order"]:
        try:
            allowed_domainlist = json.loads(config_dic["Order"]["allowed_domainlist"])
        except Exception as err_:
            logger.warning(
                "Failed to load allowed_domainlist from configuration: %s", err_
            )
            allowed_domainlist = PARSING_ERR_MSG

    if (
        not allowed_domainlist
        and "CAhandler" in config_dic
        and "allowed_domainlist" in config_dic["CAhandler"]
    ):
        logger.warning(
            "allowed_domainlist parameter found in CAhandler section - this is deprecated, please use Order section"
        )
        try:
            allowed_domainlist = json.loads(
                config_dic["CAhandler"]["allowed_domainlist"]
            )
        except Exception as err_:
            logger.warning(
                "Failed to load allowed_domainlist from configuration: %s", err_
            )
            allowed_domainlist = PARSING_ERR_MSG

    logger.debug(
        "Helper.config_allowed_domainlist_load() ended with: %s", allowed_domainlist
    )
    return allowed_domainlist


def config_allowed_iplist_load(logger: logging.Logger, config_dic: Any):
    """load parameters"""
    logger.debug("Helper.config_allowed_iplist_load()")

    allowed_iplist = []

    if "Order" in config_dic and "allowed_iplist" in config_dic["Order"]:
        try:
            allowed_iplist = json.loads(config_dic["Order"]["allowed_iplist"])
        except Exception as err_:
            logger.warning("Failed to load allowed_iplist from configuration: %s", err_)
            allowed_iplist = PARSING_ERR_MSG

    logger.debug("Helper.config_allowed_iplist_load() ended with: %s", allowed_iplist)
    return allowed_iplist


def config_shortname_denylist_load(logger: logging.Logger, config_dic: Any):
    """Load Order.shortname_denylist JSON list from configuration."""
    logger.debug("Helper.config_shortname_denylist_load()")

    shortname_denylist = []

    if "Order" in config_dic and "shortname_denylist" in config_dic["Order"]:
        try:
            shortname_denylist = json.loads(config_dic["Order"]["shortname_denylist"])
        except Exception as err_:
            logger.warning(
                "Failed to load shortname_denylist from configuration: %s", err_
            )
            shortname_denylist = PARSING_ERR_MSG

    logger.debug(
        "Helper.config_shortname_denylist_load() ended with: %s", shortname_denylist
    )
    return shortname_denylist


def warn_shortname_without_domainlist(
    logger: logging.Logger,
    allow_shortname_from_fqdn: bool,
    allowed_domainlist: Any,
) -> None:
    """Warn when shortname-from-FQDN is enabled without a usable allowed_domainlist."""
    if not allow_shortname_from_fqdn:
        return
    if isinstance(allowed_domainlist, list) and allowed_domainlist:
        return
    logger.warning(
        "allow_shortname_from_fqdn is enabled but allowed_domainlist is empty or "
        "unset; shortname-from-FQDN has no effect without an allowed_domainlist"
    )


def config_async_mode_load(logger: logging.Logger, config_dic: Any, db_type: str):
    """load parameters"""
    logger.debug("Helper.config_async_mode_load()")

    async_mode = False

    async_cfg = config_dic.getboolean("DEFAULT", "async_mode", fallback=False)
    if async_cfg:
        if db_type == "django":
            async_mode = True
        else:
            logger.info(
                "asynchronous Challenge validation disabled, requires django db handler"
            )
    logger.debug("Helper.config_async_mode_load() ended with: %s", async_mode)
    return async_mode


def legacy_acme_get_load(logger: logging.Logger, config_dic) -> bool:
    """Load ``legacy_acme_get`` from ``[DEFAULT]`` (default False).

    When False (default), unauthenticated GET on challenge and authorization
    resources is rejected with HTTP 405 (RFC 8555 / Let's Encrypt behavior).
    When True, legacy unauthenticated GET is allowed.
    """
    logger.debug("Helper.legacy_acme_get_load()")
    enabled = False
    if config_dic:
        enabled = config_dic.getboolean("DEFAULT", "legacy_acme_get", fallback=False)
    if enabled:
        logger.warning(
            "legacy_acme_get is enabled: unauthenticated GET is allowed for "
            "challenge and authorization resources (RFC 8555 prefers POST-as-GET)."
        )
    logger.debug("Helper.legacy_acme_get_load() ended with: %s", enabled)
    return enabled


def challenge_type_configuration_validate(logger: logging.Logger, config_dic) -> None:
    """Emit a startup warning when all RFC 8555 challenge types are disabled."""
    logger.debug("Helper.challenge_type_configuration_validate()")
    if not config_dic:
        return

    std_enabled = any(
        [
            config_dic.getboolean("Challenge", "http_01_support", fallback=True),
            config_dic.getboolean("Challenge", "dns_01_support", fallback=True),
            config_dic.getboolean("Challenge", "tls_alpn_01_support", fallback=True),
        ]
    )
    opt_enabled = config_dic.getboolean(
        "Challenge", "dns_persist_01_support", fallback=False
    )
    if std_enabled or opt_enabled:
        return

    logger.warning(
        "All RFC 8555 challenge types are disabled and dns_persist_01_support "
        "is off; new authorizations will have no challenges unless identifiers "
        "are prevalidated or challenge validation is disabled "
        "(globally, via EAB profile, or with forward/reverse address checks)."
    )


def tnauthlist_configuration_validate(logger: logging.Logger, config_dic) -> None:
    """Emit a startup message when ``tnauthlist_support`` is enabled.

    tkauth-01 has no authority token verification, so the challenge is refused
    unless the break-glass env var acknowledges the risk.
    """
    logger.debug("Helper.tnauthlist_configuration_validate()")
    if not config_dic:
        return
    if not config_dic.getboolean("Order", "tnauthlist_support", fallback=False):
        return

    if security_disable_acknowledged():
        logger.critical(
            "**** SECURITY DISABLE ACKNOWLEDGED via %s: tkauth-01 challenges are "
            "accepted without verifying the authority token. Any account can obtain "
            "certificates for telephone number ranges it does not hold. ****",
            SECURITY_DISABLE_ACK_ENV,
        )
    else:
        logger.error(
            "tnauthlist_support is enabled but tkauth-01 validation is not "
            "implemented; TNAuthList authorizations will be marked invalid and "
            "enrollment will fail. Set %s=1 to accept unverified authority tokens "
            "for testing purposes only.",
            SECURITY_DISABLE_ACK_ENV,
        )


def acme_get_method_not_allowed_problem() -> Dict[str, Any]:
    """ACME problem document for rejected plain GET on challenge/authz."""
    return {
        "type": "urn:ietf:params:acme:error:malformed",
        "detail": "Method not allowed. Use POST-as-GET.",
        "status": 405,
    }


def config_proxy_load(logger, config_dic: Any, host_name: str):
    """load parameters"""
    logger.debug("_config_proxy_load()")

    # Lazy import to avoid circular dependency
    from .network import (  # pylint: disable=C0415
        parse_url,
        proxy_check,
        proxy_url_for_log,
    )

    proxy = {}
    if "DEFAULT" in config_dic and "proxy_server_list" in config_dic["DEFAULT"]:
        try:
            proxy_list = json.loads(config_dic["DEFAULT"]["proxy_server_list"])
            url_dic = parse_url(logger, host_name or "")
            host = url_dic.get("host") or ""
            fqdn = host.split(":")[0]
            if fqdn:
                proxy_server = proxy_check(logger, fqdn, proxy_list)
                proxy = {"http": proxy_server, "https": proxy_server}
        except Exception as err_:
            logger.warning(
                "Failed to parse proxy_server_list from configuration: %s",
                err_,
            )

    logger.debug(
        "config_proxy_load() ended with: %s",
        {
            scheme: proxy_url_for_log(target) if isinstance(target, str) else target
            for scheme, target in proxy.items()
        },
    )
    return proxy


def _warn_acme_srv_cfg_path(
    path: str,
    preferred: str,
    logger: logging.Logger,
) -> None:
    """Warn once when a non-preferred acme_srv.cfg path is used."""
    if path in _ACME_SRV_CFG_PATH_WARNED:
        return
    _ACME_SRV_CFG_PATH_WARNED.add(path)
    message = (
        f"Loading acme_srv.cfg from {path}; prefer {preferred} "
        "or set ACME_SRV_CONFIGFILE. "
        "This fallback path will change in acme2certifier 0.48."
    )
    warnings.warn(message, DeprecationWarning, stacklevel=4)
    logger.warning(message)


def default_deploy_base_dir() -> str:
    """Resolve pip/DEB/RPM deploy root for writable runtime files.

    Order:
    1. ``ACME2CERTIFIER_BASE_DIR`` when set
    2. ``DEB_DEPLOY_BASE_DIR`` if that directory exists (DEB / Ubuntu pip)
    3. ``RPM_DEPLOY_BASE_DIR`` if that directory exists (RPM)
    4. ``DEB_DEPLOY_BASE_DIR`` as the default install layout
    """
    env_base = os.environ.get("ACME2CERTIFIER_BASE_DIR")
    if env_base:
        return env_base
    for candidate in (DEB_DEPLOY_BASE_DIR, RPM_DEPLOY_BASE_DIR):
        if os.path.isdir(candidate):
            return candidate
    return DEB_DEPLOY_BASE_DIR


def default_wsgi_dbfile() -> str:
    """Default SQLite path when ``DBhandler.dbfile`` is unset."""
    return os.path.join(default_deploy_base_dir(), "acme_srv.db")


def resolve_config_path(path: Optional[str]) -> Optional[str]:
    """Resolve relative config paths against ``ACME2CERTIFIER_BASE_DIR``.

    Absolute paths are unchanged. Relative paths without ``ACME2CERTIFIER_BASE_DIR``
    stay relative (process CWD), matching openssl CA handler behavior.
    """
    if not path:
        return path
    if os.path.isabs(path):
        return path
    base_dir = os.environ.get("ACME2CERTIFIER_BASE_DIR")
    if not base_dir:
        return path
    return os.path.normpath(os.path.join(base_dir, path))


def _acme_srv_config_paths(directory: str) -> Tuple[str, ...]:
    """Return cfg, then yaml, then yml paths for one directory."""
    names = (ACME_SRV_CFG_FILENAME,) + ACME_SRV_YAML_FILENAMES
    return tuple(os.path.join(directory, name) for name in names)


def _first_existing_acme_srv_config(directory: str) -> Optional[str]:
    """First existing acme_srv config in a directory (``.cfg`` wins)."""
    for path in _acme_srv_config_paths(directory):
        if os.path.isfile(path):
            return path
    return None


def _default_acme_srv_cfg_file(
    logger: Optional[logging.Logger] = None,
) -> str:
    """Resolve default acme_srv.cfg after the package move.

    Candidates (first existing file wins). At each location ``acme_srv.cfg``
    is tried before ``acme_srv.yaml`` then ``acme_srv.yml``:

    1. Preferred OS deploy roots: ``DEB_DEPLOY_BASE_DIR/`` (DEB) or
       ``RPM_DEPLOY_BASE_DIR/`` (RPM)
    2. Checkout / install root: ``<repo>/``
    3. Nested deploy paths under ``.../acme_srv/`` (warn)
    4. Next to the package module: ``.../acme_srv/``
    5. Legacy repo layout: ``<repo>/acme_srv/`` (warn)

    If nothing exists, fall back to ``DEB_DEPLOY_BASE_DIR/acme_srv.cfg``.
    """
    log = logger or logging.getLogger(__name__)
    log.debug("Helper._default_acme_srv_cfg_file() start")

    helpers_dir = os.path.dirname(os.path.abspath(__file__))
    pkg_dir = os.path.dirname(helpers_dir)  # .../acme_srv (new or install tree)
    install_or_repo_root = os.path.dirname(os.path.dirname(pkg_dir))
    fallback_cfg = os.path.join(DEB_DEPLOY_BASE_DIR, ACME_SRV_CFG_FILENAME)

    preferred_dirs = (
        DEB_DEPLOY_BASE_DIR,
        RPM_DEPLOY_BASE_DIR,
        install_or_repo_root,
    )
    nested_dirs = (
        (os.path.join(DEB_DEPLOY_BASE_DIR, "acme_srv"), DEB_DEPLOY_BASE_DIR),
        (os.path.join(RPM_DEPLOY_BASE_DIR, "acme_srv"), RPM_DEPLOY_BASE_DIR),
    )
    legacy_dir = os.path.join(install_or_repo_root, "acme_srv")
    log.debug(
        "Helper._default_acme_srv_cfg_file(): candidates preferred=%s "
        "nested=%s packaged=%s legacy=%s",
        [path for d in preferred_dirs for path in _acme_srv_config_paths(d)],
        [path for d, _ in nested_dirs for path in _acme_srv_config_paths(d)],
        _acme_srv_config_paths(pkg_dir),
        _acme_srv_config_paths(legacy_dir),
    )

    for deploy_dir in preferred_dirs:
        found = _first_existing_acme_srv_config(deploy_dir)
        if found:
            log.debug(
                "Helper._default_acme_srv_cfg_file() ended with preferred %s",
                found,
            )
            return found

    for nested_dir, preferred_dir in nested_dirs:
        found = _first_existing_acme_srv_config(nested_dir)
        if found:
            preferred = os.path.join(preferred_dir, os.path.basename(found))
            _warn_acme_srv_cfg_path(found, preferred, log)
            log.debug(
                "Helper._default_acme_srv_cfg_file() ended with nested %s",
                found,
            )
            return found

    packaged = _first_existing_acme_srv_config(pkg_dir)
    if packaged:
        log.debug(
            "Helper._default_acme_srv_cfg_file() ended with packaged %s",
            packaged,
        )
        return packaged

    legacy = _first_existing_acme_srv_config(legacy_dir)
    if legacy:
        preferred = os.path.join(install_or_repo_root, os.path.basename(legacy))
        _warn_acme_srv_cfg_path(legacy, preferred, log)
        log.debug(
            "Helper._default_acme_srv_cfg_file() ended with legacy %s",
            legacy,
        )
        return legacy

    log.debug(
        "Helper._default_acme_srv_cfg_file() ended with fallback %s",
        fallback_cfg,
    )
    return fallback_cfg


def _new_config_parser() -> configparser.ConfigParser:
    """Return an empty ConfigParser matching historical load_config() settings."""
    config = configparser.ConfigParser(interpolation=None)
    config.optionxform = str
    return config


def _read_config_file(path: str) -> str:
    """Read a config file as UTF-8. ``utf-8-sig`` strips a leading BOM."""
    with open(path, encoding="utf-8-sig") as handle:
        return handle.read()


def _detect_config_format(content: str, path: str) -> str:
    """Detect INI vs YAML from raw content on every call.

    Extension (``.yaml``/``.yml`` vs ``.cfg``) is a tie-breaker only.
    """
    text = content.lstrip("\ufeff").lstrip()
    if not text:
        return "ini"

    first_line = ""
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        first_line = stripped
        break
    if not first_line:
        return "ini"

    if first_line.startswith("["):
        return "ini"
    if first_line.startswith(("{", "---", "-")):
        return "yaml"
    if ":" in first_line:
        return "yaml"

    ext = os.path.splitext(path)[1].lower()
    if ext in _YAML_CONFIG_EXTENSIONS:
        return "yaml"
    return "ini"


def _parse_ini(content: str) -> configparser.ConfigParser:
    """Parse INI text into ConfigParser."""
    config = _new_config_parser()
    config.read_string(content)
    return config


def _yaml_value_to_option(
    value: Any,
    logger: logging.Logger,
    section: str,
    option: str,
) -> Optional[str]:
    """Normalize a YAML value to a ConfigParser option string.

    ``null`` is omitted (returns ``None``) with a warning. Lists and dicts are
    ``json.dumps``-encoded so existing ``json.loads`` helpers keep working.
    Unsupported types (including ``datetime``/``date``) raise ``ValueError``.
    """
    if value is None:
        logger.warning("Ignoring null YAML option %s.%s", section, option)
        return None
    if isinstance(value, bool):
        return "True" if value else "False"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        return value
    if isinstance(value, (list, dict)):
        return json.dumps(value)
    raise ValueError(
        f"Unsupported YAML type {type(value).__name__} for {section}.{option}"
    )


def _set_yaml_option(
    config: configparser.ConfigParser,
    section: str,
    option: Any,
    value: Any,
    logger: logging.Logger,
) -> None:
    """Set one normalized YAML value on ``config``."""
    if not isinstance(option, str):
        raise ValueError(
            f"YAML config key must be a string, got {type(option).__name__}: {option!r}"
        )
    converted = _yaml_value_to_option(value, logger, section, option)
    if converted is None:
        return
    if section != "DEFAULT" and not config.has_section(section):
        config.add_section(section)
    config.set(section, option, converted)


def _parse_yaml(content: str, logger: logging.Logger) -> configparser.ConfigParser:
    """Parse YAML text and normalize it to ConfigParser.

    Mapping values become sections. Scalar, list, and null values at the root
    are stored under ``DEFAULT``. Non-mapping roots raise ``ValueError``.
    """
    data = yaml.load(content, Loader=_UniqueKeyLoader)
    config = _new_config_parser()
    if data is None:
        return config
    if not isinstance(data, dict):
        raise ValueError(
            f"acme_srv YAML config root must be a mapping, got {type(data).__name__}"
        )
    for raw_key, value in data.items():
        if not isinstance(raw_key, str):
            raise ValueError(
                "YAML config key must be a string, "
                f"got {type(raw_key).__name__}: {raw_key!r}"
            )
        if isinstance(value, dict):
            if raw_key != "DEFAULT" and not config.has_section(raw_key):
                config.add_section(raw_key)
            for option, option_value in value.items():
                _set_yaml_option(config, raw_key, option, option_value, logger)
        else:
            _set_yaml_option(config, "DEFAULT", raw_key, value, logger)
    return config


def _parse_config_content(
    content: str, path: str, logger: logging.Logger
) -> Tuple[configparser.ConfigParser, str]:
    """Detect format, parse, and return ``(config, format)``.

    Format is re-detected on every call. If INI parsing fails, the same content
    is retried as YAML. YAML parse errors are not caught.
    """
    cfg_format = _detect_config_format(content, path)
    logger.debug(
        "Detected acme_srv config format: %s (path=%s)",
        cfg_format,
        path,
    )
    if cfg_format == "yaml":
        return _parse_yaml(content, logger), "yaml"
    try:
        return _parse_ini(content), "ini"
    except configparser.Error:
        logger.debug(
            "INI parse failed, retrying as YAML (path=%s)",
            path,
        )
        return _parse_yaml(content, logger), "yaml"


def cahandler_config_section_set(
    section: str,
    logger: logging.Logger = None,
) -> CahandlerSectionToken:
    """Bind ``load_config()`` reads of ``[CAhandler]`` to a named handler section."""
    log = logger or logging.getLogger(__name__)
    previous = _CAHANDLER_CONFIG_SECTION.get()
    log.debug(
        "Helper.cahandler_config_section_set() start section=%r previous=%r",
        section,
        previous,
    )
    token = _CAHANDLER_CONFIG_SECTION.set(section)
    log.debug(
        "Helper.cahandler_config_section_set() ended active=%r",
        section,
    )
    return token


def cahandler_config_section_reset(
    token: CahandlerSectionToken,
    logger: logging.Logger = None,
) -> None:
    """Clear a ``cahandler_config_section_set()`` binding."""
    log = logger or logging.getLogger(__name__)
    previous = _CAHANDLER_CONFIG_SECTION.get()
    log.debug(
        "Helper.cahandler_config_section_reset() start previous=%r",
        previous,
    )
    _CAHANDLER_CONFIG_SECTION.reset(token)
    log.debug(
        "Helper.cahandler_config_section_reset() ended active=%r",
        _CAHANDLER_CONFIG_SECTION.get(),
    )


def cahandler_config_section_get(
    logger: logging.Logger = None,
) -> Optional[str]:
    """Return the active bound CAhandler config section, if any."""
    log = logger or logging.getLogger(__name__)
    log.debug("Helper.cahandler_config_section_get()")
    section = _CAHANDLER_CONFIG_SECTION.get()
    log.debug("Helper.cahandler_config_section_get() ended with %r", section)
    return section


def _ensure_config_section(parser: configparser.ConfigParser, section: str) -> None:
    """Add ``section`` when it is missing."""
    if not parser.has_section(section):
        parser.add_section(section)


def _copy_config_sections(
    source: configparser.ConfigParser, dest: configparser.ConfigParser
) -> None:
    """Copy every reported section and option from *source* into *dest*."""
    for sec in source.sections():
        _ensure_config_section(dest, sec)
        for key, value in source.items(sec, raw=True):
            dest.set(sec, key, value)


def _copy_cahandler_defaults(
    source: configparser.ConfigParser, dest: configparser.ConfigParser
) -> None:
    """Copy ``[CAhandler]`` keys omitted by ``sections()`` without overwriting."""
    if not source.has_section("CAhandler"):
        return
    _ensure_config_section(dest, "CAhandler")
    for key, value in source.items("CAhandler", raw=True):
        if not dest.has_option("CAhandler", key):
            dest.set("CAhandler", key, value)


def _overlay_section_onto_cahandler(
    source: configparser.ConfigParser,
    dest: configparser.ConfigParser,
    section: str,
) -> None:
    """Write *section* keys onto ``[CAhandler]`` in *dest*."""
    _ensure_config_section(dest, "CAhandler")
    for key, value in source.items(section, raw=True):
        dest.set("CAhandler", key, value)


def _cahandler_section_merged_config(
    config: configparser.ConfigParser,
    section: str,
    logger: logging.Logger,
) -> configparser.ConfigParser:
    """Overlay ``section`` onto ``[CAhandler]`` for handler config reads."""
    if section == "CAhandler":
        return config
    if not config.has_section(section):
        logger.debug(
            "_cahandler_section_merged_config: section %s missing, using CAhandler",
            section,
        )
        return config

    merged = _new_config_parser()
    _copy_config_sections(config, merged)
    _copy_cahandler_defaults(config, merged)
    _overlay_section_onto_cahandler(config, merged, section)
    return merged


def load_config_cache_clear() -> None:
    """Drop cached ConfigParser objects. For tests and worker-reload hooks."""
    with _CONFIG_CACHE_LOCK:
        _CONFIG_CACHE.clear()


def resolve_config(
    config_dic: Optional[configparser.ConfigParser] = None,
    logger: logging.Logger = None,
    mfilter: str = None,
    cfg_file: str = None,
) -> configparser.ConfigParser:
    """Return *config_dic* if given, otherwise ``load_config()``.

    ACME objects use this so a worker-start parser can be injected without
    changing callers that omit it (tests, CLI).
    """
    if config_dic is not None:
        return config_dic
    return load_config(logger, mfilter, cfg_file)


def _apply_bound_cahandler_merge(
    config: configparser.ConfigParser,
    explicit_cfg_file: bool,
    logger: logging.Logger,
) -> configparser.ConfigParser:
    """Overlay the thread-local bound named section onto ``[CAhandler]``."""
    if explicit_cfg_file:
        return config
    bound_section = cahandler_config_section_get(logger)
    if bound_section and bound_section != "CAhandler":
        logger.debug(
            "Helper.load_config(): merging bound CAhandler section %r "
            "into [CAhandler]",
            bound_section,
        )
        return _cahandler_section_merged_config(config, bound_section, logger)
    return config


def load_config(
    logger: logging.Logger = None, mfilter: str = None, cfg_file: str = None
) -> configparser.ConfigParser:
    """small configparser wrappter to load a config file"""
    global _LAST_LOADED_CFG  # pylint: disable=global-statement

    log = logger or logging.getLogger(__name__)
    explicit_cfg_file = cfg_file is not None
    log.debug(
        "Helper.load_config() start mfilter=%r cfg_file=%r",
        mfilter,
        cfg_file,
    )

    if cfg_file:
        source = "explicit"
        log.debug("Helper.load_config(): using explicit cfg_file=%s", cfg_file)
    elif "ACME_SRV_CONFIGFILE" in os.environ:
        cfg_file = os.environ["ACME_SRV_CONFIGFILE"]
        source = "ACME_SRV_CONFIGFILE"
        log.debug(
            "Helper.load_config(): using ACME_SRV_CONFIGFILE=%s",
            cfg_file,
        )
    else:
        cfg_file = _default_acme_srv_cfg_file(log)
        source = "default"

    log.debug("load_config(%s:%s)", mfilter, cfg_file)
    abs_path = os.path.abspath(cfg_file)
    with _CONFIG_CACHE_LOCK:
        cached = _CONFIG_CACHE.get(abs_path)
    if cached is not None:
        config, cfg_format = cached
        _LAST_LOADED_CFG = (abs_path, source, cfg_format)
        if logger is not None:
            _log_cfg_loaded_once(logger, abs_path, source, cfg_format)
        else:
            log.debug(LOADED_ACME_SRV_CFG_MSG, abs_path, source, cfg_format)
        config = _apply_bound_cahandler_merge(config, explicit_cfg_file, log)
        log.debug(
            "Helper.load_config() ended sections=%s (cache hit)",
            list(config.sections()),
        )
        return config

    try:
        content = _read_config_file(cfg_file)
    except OSError:
        log.warning(
            "Helper.load_config(): could not read config file %s",
            cfg_file,
        )
        log.debug(
            "Helper.load_config() ended sections=%s",
            [],
        )
        # needed for backward compatibility - returns an empty configparser object
        return _new_config_parser()

    config, cfg_format = _parse_config_content(content, cfg_file, log)
    with _CONFIG_CACHE_LOCK:
        _CONFIG_CACHE[abs_path] = (config, cfg_format)
    _LAST_LOADED_CFG = (abs_path, source, cfg_format)

    # Only emit INFO when a configured app logger was passed. Module-level
    # load_config() runs before logger_setup(); flush via
    # log_loaded_acme_srv_cfg() afterwards.
    if logger is not None:
        _log_cfg_loaded_once(logger, abs_path, source, cfg_format)
    else:
        log.debug(LOADED_ACME_SRV_CFG_MSG, abs_path, source, cfg_format)
    config = _apply_bound_cahandler_merge(config, explicit_cfg_file, log)
    log.debug(
        "Helper.load_config() ended sections=%s",
        list(config.sections()),
    )
    return config


def load_config_section(
    logger: logging.Logger = None,
    section: str = "CAhandler",
) -> configparser.ConfigParser:
    """Load config and expose a named handler section under ``CAhandler``."""
    log = logger or logging.getLogger(__name__)
    log.debug("load_config_section(%s)", section)
    if section == "CAhandler":
        return load_config(log)
    token = cahandler_config_section_set(section, log)
    try:
        return load_config(log)
    finally:
        cahandler_config_section_reset(token, log)


def load_cahandler_config(
    logger: logging.Logger,
    handler: Any = None,
    section: Optional[str] = None,
) -> configparser.ConfigParser:
    """Deprecated: use ``load_config()`` inside a bound handler context."""
    if section is None and handler is not None:
        section = getattr(
            handler,
            "config_section",
            getattr(handler, "CONFIG_SECTION", "CAhandler"),
        )
    elif section is None:
        section = "CAhandler"
    return load_config_section(logger, section)


def header_info_jsonify(logger: logging.Logger, header_info: str) -> Dict[str, str]:
    """jsonify header info"""
    logger.debug("Helper.header_info_json_parse()")

    header_info_dic = {}
    try:
        if isinstance(header_info, list) and "header_info" in header_info[-1]:
            header_info_dic = json.loads(header_info[-1]["header_info"])
    except Exception as err:
        logger.error("Could not parse header_info_field: %s", err)

    logger.debug(
        "Helper.header_info_json_parse() ended with: %s", bool(header_info_dic)
    )
    return header_info_dic


def header_info_lookup(logger, csr: str, header_info_field, key: str) -> str:
    """lookup header info"""
    logger.debug("Helper.header_info_lookup(%s)", key)

    # Lazy import to avoid circular dependency
    from .network import header_info_get  # pylint: disable=C0415

    result = None
    header_info = header_info_get(logger, csr=csr)

    if header_info:
        header_info_dic = header_info_jsonify(logger, header_info)
        if header_info_field in header_info_dic:
            for ele in header_info_dic[header_info_field].split(" "):
                if key in ele.lower():
                    result = ele.split("=", 1)[1]
                    break
        else:
            logger.warning(
                "Header_info_field not found in header info: %s", header_info_field
            )
    logger.debug("Helper.header_info_lookup(%s) ended with: %s", key, result)
    return result


def profile_lookup(logger: logging.Logger, csr: str) -> str:
    """get profile name from csr"""
    logger.debug("Helper.profile_lookup()")

    from acme2certifier.acme_srv.db_handler import DBstore  # pylint: disable=c0415

    dbstore = DBstore(logger=logger)

    try:
        result = dbstore.certificates_search(
            "csr", csr, ["id", "order_id", "order__profile"]
        )
    except Exception as err:
        logger.warning("Profile lookup failed with: %s", err)
        result = None
    if result and "order__profile" in result[0]:
        # we have a match - get profile name
        profile_name = result[0]["order__profile"]
    else:
        profile_name = None

    logger.debug("Helper.profile_lookup() ended with: %s", profile_name)
    return profile_name


def cahandler_lookup(
    logger: logging.Logger,
    csr: Optional[str] = None,
    cert_raw: Optional[str] = None,
) -> Optional[str]:
    """Return the handler name stored in order table linked to a CSR or certificate."""
    logger.debug("Helper.cahandler_lookup()")

    from acme2certifier.acme_srv.db_handler import DBstore  # pylint: disable=c0415

    dbstore = DBstore(logger=logger)
    if cert_raw:
        search_key, value = "cert_raw", b64_url_recode(logger, cert_raw)
    elif csr:
        search_key, value = "csr", csr
    else:
        return None

    try:
        result = dbstore.certificates_search(
            search_key, value, ["id", "order_id", "order__cahandler"]
        )
    except Exception as err:
        logger.warning("CAhandler lookup failed with: %s", err)
        result = None

    cahandler_name = None
    if result and result[0].get("order__cahandler"):
        cahandler_name = result[0]["order__cahandler"]

    logger.debug("Helper.cahandler_lookup() ended with: %s", cahandler_name)
    return cahandler_name


def client_parameter_validate(
    logger, csr: str, cahandler, value: str, value_list: List[str]
) -> Tuple[str, str]:
    """select value from list"""
    logger.debug("Helper.client_parameter_validate(%s)", value)

    value_to_set = None
    error = None
    if cahandler.profiles:
        logger.debug("Helper.client_parameter_validate(): using profile")
        # get profile info
        client_parameter = profile_lookup(logger, csr)
    else:
        logger.debug("Helper.client_parameter_validate(): using header info")
        # get header info
        client_parameter = header_info_lookup(
            logger, csr, cahandler.header_info_field, value
        )
    if client_parameter:
        if client_parameter in value_list:
            value_to_set = client_parameter
        else:
            error = f'{value} "{client_parameter}" is not allowed'
    else:
        # header not set, use first value from list
        value_to_set = value_list[0]

    logger.debug(
        "Helper.client_parameter_validate(%s) ended with %s/%s",
        value,
        value_to_set,
        error,
    )
    return value_to_set, error


def config_dryrun_load(logger: logging.Logger, config_dic: Any):
    """load dryrun configuration"""
    logger.debug("Helper.config_dryrun_load()")

    dryrun = False
    dryrun_profilename = None

    if "DEFAULT" in config_dic and "dryrun" in config_dic["DEFAULT"]:
        if config_dic["DEFAULT"]["dryrun"].lower() in ["true", "false"]:
            dryrun = config_dic.getboolean("DEFAULT", "dryrun", fallback=False)
        elif config_dic["DEFAULT"]["dryrun"].lower() == "profile":
            if config_dic.get("DEFAULT", "dryrun_profile", fallback=None):
                dryrun_profilename = config_dic["DEFAULT"]["dryrun_profile"]
            else:
                logger.warning(
                    "Dryrun profile name not set in configuration, please set dryrun_profile parameter"
                )

    logger.debug(
        "Helper.config_dryrun_load() ended with: %s/%s", dryrun, dryrun_profilename
    )
    return dryrun, dryrun_profilename


def _dns_persist_account_hash_prefix_normalize(
    raw: Any,
) -> Tuple[Optional[str], Optional[str]]:
    """Normalize dns-persist accountHashPrefix config to a single path segment."""
    if raw is None:
        return None, "dns_persist_account_hash_prefix must be a string"
    # Cosmetic only — do not invent a segment from a hostful URL.
    segment = str(raw).strip().strip("/")
    if not segment:
        return None, "dns_persist_account_hash_prefix must not be empty"
    if "://" in segment:
        return (
            None,
            "dns_persist_account_hash_prefix must be a path segment, not a URL",
        )
    if "/" in segment:
        return (
            None,
            "dns_persist_account_hash_prefix must be a single path segment "
            "(no '/')",
        )
    if any(ch in segment for ch in (" ", "?", "#", "@")):
        return (
            None,
            f"dns_persist_account_hash_prefix contains invalid characters: "
            f"{raw!r}",
        )
    return segment, None


def dns_persist_account_hash_prefix_compose(
    server_name: str,
    url_prefix: str,
    segment: str,
) -> str:
    """Compose absolute accountHashPrefix URI from server + url_prefix + segment."""
    return f"{server_name}{url_prefix}/acme/{segment}/"


def _config_dnspersist_prefix_apply(
    logger: logging.Logger, config_dic: Any, cfg_dic: Dict[str, Any]
) -> None:
    """Validate/normalize account-hash segment into ``cfg_dic``."""
    raw_prefix = config_dic["Challenge"].get(
        "dns_persist_account_hash_prefix", "account-hash"
    )
    segment, prefix_err = _dns_persist_account_hash_prefix_normalize(raw_prefix)
    if prefix_err or segment is None:
        logger.error(
            "Invalid dns_persist_account_hash_prefix %r: %s; "
            "disabling dns_persist_01_support",
            raw_prefix,
            prefix_err,
        )
        cfg_dic["dns_persist_01_support"] = False
        return
    cfg_dic["dns_persist_account_hash_prefix"] = segment


def _config_dnspersist_issuer_apply(
    logger: logging.Logger, config_dic: Any, cfg_dic: Dict[str, Any]
) -> None:
    """Load optional issuer_domain_names; Directory may derive from CAA."""
    if "Directory" not in config_dic or "issuer_domain_names" not in config_dic[
        "Directory"
    ]:
        logger.debug(
            "issuer_domain_names not set; Directory may derive from caaidentities"
        )
        return
    try:
        tmp_issuer_domain_names = json.loads(
            config_dic["Directory"]["issuer_domain_names"]
        )
        if not tmp_issuer_domain_names:
            return
        tmp_issuer_domain_names, err_ = domain_identity_names_normalize(
            tmp_issuer_domain_names,
            max_entries=10,
            allow_empty=False,
            field_name="issuer_domain_names",
        )
        if err_:
            logger.warning("Failed to normalize issuer_domain_names: %s", err_)
            cfg_dic["issuer_domain_names"] = []
            cfg_dic["dns_persist_01_support"] = False
            return
        cfg_dic["issuer_domain_names"] = tmp_issuer_domain_names
    except Exception as err_:
        logger.warning(
            "Failed to parse issuer_domain_names from configuration: %s", err_
        )
        cfg_dic["issuer_domain_names"] = []
        cfg_dic["dns_persist_01_support"] = False


def config_dnspersist_load(logger: logging.Logger, config_dic: Any):
    """load persist configuration"""
    logger.debug("Helper.config_dnspersist_load()")

    cfg_dic: Dict[str, Any] = {
        "dns_persist_01_support": False,
        "dns_persist_account_hash_prefix": "account-hash",
        "dns_persist_allow_policy_wildcard": False,
        "dns_persist_draft01_fallback": True,
        "issuer_domain_names": [],
    }

    if "Challenge" not in config_dic:
        return cfg_dic

    cfg_dic["dns_persist_01_support"] = config_dic["Challenge"].getboolean(
        "dns_persist_01_support", False
    )
    if not cfg_dic["dns_persist_01_support"]:
        return cfg_dic

    _config_dnspersist_prefix_apply(logger, config_dic, cfg_dic)
    cfg_dic["dns_persist_allow_policy_wildcard"] = config_dic["Challenge"].getboolean(
        "dns_persist_allow_policy_wildcard", False
    )
    cfg_dic["dns_persist_draft01_fallback"] = config_dic["Challenge"].getboolean(
        "dns_persist_draft01_fallback", True
    )
    _config_dnspersist_issuer_apply(logger, config_dic, cfg_dic)

    logger.debug("Helper.config_dnspersist_load() ended")
    return cfg_dic


def dns_persist_issuer_domain_names_resolve(
    logger: logging.Logger,
    *,
    dns_persist_01_support: bool,
    issuer_domain_names: Optional[List[str]] = None,
    caaidentities: Optional[List[str]] = None,
) -> Tuple[List[str], bool]:
    """Resolve issuerDomainNames vs caaIdentities for directory meta and challenges.

    Returns ``(issuer_domain_names, dns_persist_01_support)``. When persist stays
    enabled, the list is the directory baseline (override, or first 10 CAA names).
    """
    logger.debug("Helper.dns_persist_issuer_domain_names_resolve()")
    names = list(issuer_domain_names or [])
    caa = list(caaidentities or [])

    if not dns_persist_01_support:
        return names, False

    if not names and not caa:
        logger.error(
            "dns_persist_01_support enabled but neither issuer_domain_names "
            "nor caaIdentities is set"
        )
        return [], False

    if not names:
        resolved = caa[:10]
        logger.info(
            "Using first 10 caaIdentities as issuerDomainNames: %s", resolved
        )
        return resolved, True

    if not caa:
        logger.info("Using issuerDomainNames: %s", names)
        return names, True

    for domain in names:
        if domain not in caa:
            logger.error(
                "issuerDomainNames entry %s not in caaIdentities: %s",
                domain,
                caa,
            )
            return [], False

    logger.info("Using issuerDomainNames: %s", names)
    logger.debug("Helper.dns_persist_issuer_domain_names_resolve() ended")
    return names, True


def _domain_identity_name_entry_normalize(
    raw: Any,
    field_name: str,
) -> Tuple[Optional[str], Optional[str]]:
    """Normalize one domain-identity entry. Returns ``(name, error)``."""
    if raw is None:
        return None, f"{field_name} entry must be a string"
    name = str(raw).strip().rstrip(".").lower()
    if not name:
        return None, f"{field_name} entry must not be empty"
    if " " in name or name.endswith("."):
        return None, f"invalid {field_name} entry: {raw!r}"
    try:
        name_len = len(name.encode("ascii"))
    except UnicodeEncodeError:
        return None, f"{field_name} entry must be an ASCII A-label: {raw!r}"
    if name_len > 253:
        return None, f"{field_name} entry exceeds 253 octets: {name}"
    return name, None


def domain_identity_names_normalize(
    names: Any,
    *,
    max_entries: int = 0,
    allow_empty: bool = False,
    field_name: str = "issuer_domain_names",
) -> Tuple[List[str], Optional[str]]:
    """Normalize domain identity name lists (issuerDomainNames / caaIdentities).
    Returns ``(normalized_list, error)``. On error, list may be partial/empty.
    Per-entry rules (draft-ietf-acme-dns-persist §3.1 / CAA comparison):
    lowercase A-label, no trailing dot, ≤253 octets, unique.
    ``max_entries``: ``0`` means no cap; ``10`` for dns-persist issuerDomainNames.
    ``allow_empty``: ``False`` for issuerDomainNames; ``True`` for optional caaIdentities.
    """
    if not isinstance(names, (list, tuple)):
        return [], f"{field_name} must be a list"

    normalized: List[str] = []
    seen: Set[str] = set()
    for raw in names:
        name, err = _domain_identity_name_entry_normalize(raw, field_name)
        if err:
            return normalized, err
        if name in seen:
            continue
        seen.add(name)
        normalized.append(name)

    if not normalized and not allow_empty:
        return [], f"{field_name} must not be empty"
    if max_entries > 0 and len(normalized) > max_entries:
        return (
            normalized[:max_entries],
            f"{field_name} must not contain more than {max_entries} entries",
        )
    return normalized, None
