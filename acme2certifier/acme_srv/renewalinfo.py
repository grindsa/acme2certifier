# -*- coding: utf-8 -*-
"""Renewalinfo class: ACME renewal info handler with separated config and repository helpers."""

from __future__ import print_function
import base64
import json
import math
import os
import re
from copy import copy
from pathlib import Path
from typing import Dict, FrozenSet, List, Optional, Set, Tuple, Any, Callable
import yaml
from dataclasses import dataclass
from acme2certifier.acme_srv.db_handler import DBstore
from acme2certifier.acme_srv.message import Message, finish_response
from acme2certifier.acme_srv.helper import (
    string_sanitize,
    certid_hex_get,
    uts_to_date_utc,
    error_dic_get,
    load_config,
    ca_handler_load,
    cahandler_lookup,
    uts_now,
    cert_serial_get,
    cert_aki_get,
    b64_url_recode,
    duration_to_seconds,
    parse_url,
    config_eab_profile_load,
    eab_profile_as_bool,
    cert_cn_get,
    cert_san_get,
    pattern_check,
)
from acme2certifier.acme_srv.helpers.cahandler_registry import (
    CAHandlerRegistry,
    resolve_default_ca_handler,
)
from acme2certifier.acme_srv.helpers.global_variables import DB_ERROR_MSG
from acme2certifier.acme_srv.helpers.eab_profile import eab_profile_kid_entry_get
from acme2certifier.acme_srv.helpers.resource_ownership import (
    ResourceOwnershipLookupError,
    check_resource_ownership,
    ownership_lookup_failed,
)

# ARI certid: RFC 9773 aki.serial, or draft-01 CertID; "=" padding tolerated
CERTID_REGEX = re.compile(r"[A-Za-z0-9_-]+={0,2}(\.[A-Za-z0-9_-]+={0,2})?")

# Per-certificate ARI options a kid profile may set. Process-wide switches stay
# on [Renewalinfo] / [CAhandler].
_EAB_RENEWALINFO_KEYS = frozenset(
    {
        "renewal_force",
        "renewalthreshold_pctg",
        "renewal_window_duration",
        "retry_after_timeout",
    }
)
_EAB_RENEWALINFO_BOOL_VALUES = frozenset(
    {"1", "true", "yes", "on", "0", "false", "no", "off"}
)
_CERTIFICATE_FIELDS = (
    "id",
    "name",
    "cert",
    "cert_raw",
    "expire_uts",
    "issue_uts",
    "serial",
    "created_at",
    "order__account__name",
    "order__account__eab_kid",
)
_CERTIFICATE_SERIAL_FIELDS = [
    "id",
    "name",
    "cert",
    "cert_raw",
    "expire_uts",
    "issue_uts",
    "serial",
    "aki",
    "created_at",
    "order__account__name",
    "order__account__eab_kid",
]
_FORCE_FILE_SUFFIXES = {".json": "json", ".yml": "yaml", ".yaml": "yaml"}


@dataclass
class RenewalinfoConfig:
    """configuration dataclass for Renewalinfo handler"""

    renewal_force: bool = False
    renewalthreshold_pctg: float = 85.0
    retry_after_timeout: int = 86400
    renewalinfo_lookup: bool = False
    renewalinfo_disable: bool = False
    renewal_window_duration: Optional[int] = None
    renewal_force_file: Optional[str] = None


class _MalformedCertID(ValueError):
    """The supplied renewal identifier could not be decoded."""


class RenewalinfoRepository:
    """Renewalinfo repository helper with database access methods."""

    def __init__(self, dbstore, logger):
        self.dbstore = dbstore
        self.logger = logger

    def get_certificate_by_certid(self, certid_hex):
        """Retrieve certificate by certid from database."""
        self.logger.debug(
            "RenewalinfoRepository.get_certificate_by_certid(%s)", certid_hex
        )
        try:
            return self.dbstore.certificate_lookup(
                "renewal_info",
                certid_hex,
                _CERTIFICATE_FIELDS,
            )
        except Exception as err_:
            self.logger.critical(
                f"{DB_ERROR_MSG}: failed to look up certificate for renewal info (draft01): %s",
                err_,
            )
            raise ResourceOwnershipLookupError(
                f"failed to look up certificate for certid {certid_hex}"
            ) from err_

    def get_certificates_by_serial(self, serial):
        """Retrieve certificates by serial from database."""
        self.logger.debug(
            "RenewalinfoRepository.get_certificates_by_serial(%s)", serial
        )
        try:
            return self.dbstore.certificates_search(
                "serial",
                serial,
                operant="is",
                vlist=_CERTIFICATE_SERIAL_FIELDS,
            )
        except Exception as err_:
            self.logger.critical(
                f"{DB_ERROR_MSG}: failed to look up certificate for renewal info (draft02): %s",
                err_,
            )
            return []

    def add_certificate(self, data_dic):
        """Add or update certificate in database."""
        self.logger.debug("RenewalinfoRepository.add_certificate()")
        return self.dbstore.certificate_add(data_dic)

    def mark_certificate_replaced(self, cert_name: str) -> int:
        """Set replaced=True for an existing certificate without rewriting other columns."""
        self.logger.debug(
            "RenewalinfoRepository.mark_certificate_replaced(%s)", cert_name
        )
        return self.dbstore.certificate_replaced_update(cert_name)

    def get_housekeeping_param(self, name):
        """Retrieve housekeeping parameter by name from database."""
        self.logger.debug("RenewalinfoRepository.get_housekeeping_param(%s)", name)
        return self.dbstore.hkparameter_get(name)

    def add_housekeeping_param(self, param):
        """Add or update housekeeping parameter in database."""
        self.logger.debug("RenewalinfoRepository.add_housekeeping_param()")
        return self.dbstore.hkparameter_add(param)


class Renewalinfo(object):
    """Renewalinfo handler with business logic, config, and repository helpers."""

    def __init__(
        self,
        debug: bool = False,
        srv_name: str = None,
        logger: object = None,
        config_dic=None,
    ):
        self.debug = debug
        self.logger = logger
        self.server_name = srv_name
        self.config_dic = config_dic
        self.path_dic = {"renewalinfo": "/acme/renewal-info/"}
        self.dbstore = DBstore(self.debug, self.logger)
        self.message = Message(
            self.debug, self.server_name, self.logger, config_dic=config_dic
        )
        self.err_msg_dic = error_dic_get(self.logger)
        self.config = RenewalinfoConfig()
        self._effective_config = self.config
        self.eab_profiling = False
        self.eab_handler = None
        self._force_serials: FrozenSet[str] = frozenset()
        self._force_names: Tuple[str, ...] = ()
        self._force_rules_token: Optional[Tuple[str, int, int]] = None
        self._force_bad_token: Optional[Tuple[str, int, int]] = None
        self._force_rules_valid = False
        self._force_missing_logged = False
        self.repository = RenewalinfoRepository(self.dbstore, self.logger)
        self.cahandler = None
        self.cahandler_registry = None

    def _assign_config_option(
        self,
        attr: str,
        loader: Callable[[], Any],
        error_fmt: str,
        error_value: Any = None,
        set_error_value: bool = False,
    ) -> None:
        """Set a config attribute from *loader*, optionally resetting on error."""
        try:
            setattr(self.config, attr, loader())
        except Exception as err_:
            self.logger.error(error_fmt, err_)
            if set_error_value:
                setattr(self.config, attr, error_value)

    def _parse_renewal_window_duration(self, config_dic: object) -> None:
        """Parse Renewalinfo.renewal_window_duration as seconds, or None."""
        try:
            raw_duration = config_dic.get(
                "Renewalinfo", "renewal_window_duration", fallback=None
            )
            if raw_duration is None or str(raw_duration).strip() == "":
                self.config.renewal_window_duration = None
                return
            self.config.renewal_window_duration = duration_to_seconds(raw_duration)
        except Exception as err_:
            self.logger.error("renewal_window_duration parsing error: %s", err_)
            self.config.renewal_window_duration = None

    def _parse_renewalinfo_section(self, config_dic: object) -> None:
        """Parse the [Renewalinfo] section into ``self.config``."""
        if "Renewalinfo" not in config_dic:
            return
        self._assign_config_option(
            "renewalinfo_disable",
            lambda: config_dic.getboolean(
                "Renewalinfo",
                "renewalinfo_disable",
                fallback=self.config.renewalinfo_disable,
            ),
            "renewalinfo_disable not set: %s",
        )
        self._assign_config_option(
            "renewal_force",
            lambda: config_dic.getboolean(
                "Renewalinfo", "renewal_force", fallback=False
            ),
            "renewal_force parsing error: %s",
            False,
            True,
        )
        self._assign_config_option(
            "renewalthreshold_pctg",
            lambda: float(
                config_dic.get("Renewalinfo", "renewalthreshold_pctg", fallback=85.0)
            ),
            "renewalthreshold_pctg parsing error: %s",
            85.0,
            True,
        )
        self._assign_config_option(
            "retry_after_timeout",
            lambda: int(
                config_dic.get("Renewalinfo", "retry_after_timeout", fallback=86400)
            ),
            "retry_after_timeout parsing error: %s",
            86400,
            True,
        )
        self._parse_renewal_window_duration(config_dic)
        self._parse_renewal_force_file(config_dic)

    def _parse_renewal_force_file(self, config_dic: object) -> None:
        """Store the optional force-list path. The file is read per request."""
        try:
            raw_path = config_dic.get(
                "Renewalinfo", "renewal_force_file", fallback=None
            )
        except Exception as err_:
            self.logger.error("renewal_force_file parsing error: %s", err_)
            self.config.renewal_force_file = None
            return
        if raw_path is None or str(raw_path).strip() == "":
            self.config.renewal_force_file = None
            return
        self.config.renewal_force_file = str(raw_path).strip()

    def _load_configuration(self) -> None:
        """Load renewalinfo configuration from file (harmonized approach)"""
        self.logger.debug("Renewalinfo._load_configuration()")
        config_dic = self.config_dic if self.config_dic is not None else load_config()
        self._parse_renewalinfo_section(config_dic)
        self._load_eab_profile(config_dic)
        self._load_ca_handler(config_dic)
        self._parse_cahandler_section(config_dic)
        self.logger.debug("Renewalinfo._load_configuration() ended.")

    def _load_eab_profile(self, config_dic: object) -> None:
        """Load the EAB handler used to overlay per-kid ARI settings."""
        self.logger.debug("Renewalinfo._load_eab_profile()")
        try:
            self.eab_profiling, self.eab_handler = config_eab_profile_load(
                self.logger, config_dic
            )
        except Exception as err_:
            self.logger.error("Failed to load EAB profile for renewalinfo: %s", err_)
            self.eab_profiling = False
            self.eab_handler = None

    def _parse_cahandler_section(self, config_dic: object) -> None:
        """Parse the [CAHandler] section for ACME URL and profile sync settings."""
        self.logger.debug("Directory._parse_cahandler_section()")
        if "CAhandler" in config_dic:
            cfg_dic = dict(config_dic["CAhandler"])
            self.config.acme_url = cfg_dic.get("acme_url", None)

            try:
                self.config.renewalinfo_lookup = config_dic.getboolean(
                    "CAhandler", "renewalinfo_lookup", fallback=False
                )
            except Exception as err_:
                self.logger.error("renewalinfo_lookup parsing error: %s", err_)
                self.config.renewalinfo_lookup = False

        if self.config.renewalinfo_lookup and not self.config.acme_url:
            self.logger.error("CAhandler section incomplete for renewalinfo lookup")
            self.config.renewalinfo_lookup = False

        self.logger.debug("Directory._parse_cahandler_section() ended")

    def _load_ca_handler(self, config_dic: object) -> None:
        """Load the CA handler registry as configured."""
        self.cahandler_registry = CAHandlerRegistry(self.logger).load(config_dic)
        self.cahandler = resolve_default_ca_handler(
            self.logger, self.cahandler_registry, config_dic, ca_handler_load
        )

    def __enter__(self):
        self._load_configuration()
        return self

    def __exit__(self, *args):
        pass

    # --- Business logic methods ---

    def _lookup_certificate_by_renewalinfo(
        self, renewalinfo_string: str
    ) -> Dict[str, str]:
        self.logger.debug(
            "Renewalinfo._lookup_certificate_by_renewalinfo(%s)", renewalinfo_string
        )
        if not isinstance(renewalinfo_string, str) or not renewalinfo_string.strip():
            raise _MalformedCertID()
        if "." in renewalinfo_string:
            try:
                serial, aki = self._extract_serial_and_aki_from_string(
                    renewalinfo_string
                )
            except ValueError as err:
                raise _MalformedCertID() from err
            cert_dic = self._lookup_certificate_by_serial_and_aki(serial, aki)
        else:
            try:
                _mda, certid_hex = certid_hex_get(self.logger, renewalinfo_string)
            except (ValueError, AttributeError) as err:
                # The draft decoder can return text instead of bytes before .hex().
                raise _MalformedCertID() from err
            cert_dic = self._lookup_certificate_by_certid(certid_hex)
        self.logger.debug(
            "Renewalinfo._lookup_certificate_by_renewalinfo(%s) - ended with: %s",
            renewalinfo_string,
            bool(cert_dic),
        )
        return cert_dic

    def _update_certificate_table_with_serial_and_aki(self) -> bool:
        """backfill serial and aki - returns False if the table could not be read"""
        self.logger.debug("Renewalinfo._update_certificate_table_with_serial_and_aki()")
        result = True
        try:
            certificate_list = self.dbstore.certificates_search(
                "serial",
                None,
                operant="is",
                vlist=["id", "name", "cert", "cert_raw", "serial", "aki"],
            )
        except Exception as err_:
            self.logger.critical(
                f"{DB_ERROR_MSG}: failed to retrieve certificate list for renewal info update: %s",
                err_,
            )
            certificate_list = []
            result = False
        update_cnt = 0
        for cert in certificate_list:
            if (
                "cert_raw" in cert
                and cert["cert_raw"]
                and "name" in cert
                and "cert" in cert
            ):
                serial = cert_serial_get(self.logger, cert["cert_raw"], hexformat=True)
                aki = cert_aki_get(self.logger, cert["cert_raw"])
                data_dic = {
                    "serial": serial,
                    "aki": aki,
                    "name": cert["name"],
                    "cert_raw": cert["cert_raw"],
                    "cert": cert["cert"],
                }
                self.repository.add_certificate(data_dic)
                update_cnt += 1
        self.logger.debug(
            "Renewalinfo._update_certificate_table_with_serial_and_aki(%s) - done",
            update_cnt,
        )
        return result

    def _lookup_certificate_by_certid(self, certid_hex: str) -> Dict[str, str]:
        self.logger.debug("Renewalinfo._lookup_certificate_by_certid()")
        return self.repository.get_certificate_by_certid(certid_hex)

    def _lookup_certificate_by_serial_and_aki(
        self, serial: Optional[str], aki: Optional[str]
    ) -> Dict[str, str]:
        self.logger.debug("Renewalinfo._lookup_certificate_by_serial_and_aki()")
        cert_dic = {}
        if not serial or not aki:
            # None/empty would search serial IS NULL and match unissued rows
            self.logger.debug(
                "Renewalinfo._lookup_certificate_by_serial_and_aki() ended: serial or aki missing"
            )
            return cert_dic
        cert_list = self.repository.get_certificates_by_serial(serial)
        if not cert_list and serial and serial.startswith("0"):
            cert_list = self.repository.get_certificates_by_serial(serial.lstrip("0"))
        for cert in cert_list:
            if cert.get("aki") == aki:
                cert_dic = cert
                break
        self.logger.debug(
            "Renewalinfo._lookup_certificate_by_serial_and_aki() ended with: %s",
            bool(cert_dic),
        )
        return cert_dic

    def _parse_eab_bool(self, value: Any) -> bool:
        """Accept bool and ``eab_profile_as_bool`` tokens. Reject anything else."""
        if isinstance(value, bool):
            return eab_profile_as_bool(value)
        if isinstance(value, int) and value in (0, 1):
            return eab_profile_as_bool(value)
        if (
            isinstance(value, str)
            and value.strip().lower() in _EAB_RENEWALINFO_BOOL_VALUES
        ):
            return eab_profile_as_bool(value)
        raise ValueError("unsupported boolean")

    def _assign_eab_renewalinfo_value(
        self, config: RenewalinfoConfig, key: str, value: Any
    ) -> None:
        """Set one overlay value. Raise ValueError when *value* is invalid."""
        if key == "renewal_force":
            config.renewal_force = self._parse_eab_bool(value)
            return
        if key == "renewalthreshold_pctg":
            if isinstance(value, bool):
                raise ValueError("unsupported threshold")
            parsed = float(value)
            if not math.isfinite(parsed):
                raise ValueError("unsupported threshold")
            config.renewalthreshold_pctg = parsed
            return
        if key == "retry_after_timeout":
            if isinstance(value, bool):
                raise ValueError("unsupported retry_after")
            config.retry_after_timeout = int(value)
            return
        if key == "renewal_window_duration":
            config.renewal_window_duration = duration_to_seconds(value)
            return
        raise ValueError(key)

    def _apply_eab_renewalinfo_block(
        self, config: RenewalinfoConfig, block: Dict[str, Any], eab_kid: str
    ) -> None:
        """Apply present keys from a kid ``renewalinfo`` block onto *config*."""
        for key, value in block.items():
            if key not in _EAB_RENEWALINFO_KEYS:
                self.logger.warning(
                    "EAB profile: ignoring renewalinfo attribute: key: %s", key
                )
                continue
            try:
                self._assign_eab_renewalinfo_value(config, key, value)
            except (TypeError, ValueError) as err_:
                self.logger.error(
                    "EAB profile: ignoring invalid renewalinfo %s for kid %s: %s",
                    key,
                    eab_kid,
                    err_,
                )
                continue
            self.logger.info(
                "%s is set to %s via EAB profiling (eab_kid: %s).",
                key,
                getattr(config, key),
                eab_kid,
            )

    def _load_eab_renewalinfo_block(self, eab_kid: str) -> Dict[str, Any]:
        """Return the kid's renewalinfo mapping, or {} when the block is absent."""
        with self.eab_handler(self.logger) as eab_handler:
            entry = eab_profile_kid_entry_get(eab_handler.key_file_load(), eab_kid)
        block = entry.get("renewalinfo", {})
        if not block:
            return {}
        if not isinstance(block, dict):
            self.logger.warning(
                "EAB profile: ignoring renewalinfo block for kid %s", eab_kid
            )
            return {}
        return block

    def _renewalinfo_config_for_certificate(
        self, cert_dic: Optional[Dict[str, Any]]
    ) -> RenewalinfoConfig:
        """Copy the process config and overlay the issuing account's kid profile."""
        config = copy(self.config)
        if not (self.eab_profiling and self.eab_handler):
            return config
        eab_kid = (cert_dic or {}).get("order__account__eab_kid")
        if not eab_kid:
            return config
        try:
            block = self._load_eab_renewalinfo_block(eab_kid)
        except Exception as err_:
            self.logger.error(
                "Failed to process EAB renewalinfo profile (kid: %s): %s",
                eab_kid,
                err_,
            )
            return config
        self._apply_eab_renewalinfo_block(config, block, eab_kid)
        return config

    def _normalize_force_serial(self, value: Any) -> Optional[str]:
        """Normalize one serial. Return None when the value is not hex."""
        if not isinstance(value, str):
            return None
        raw = value.strip()
        if raw.lower().startswith("serial="):
            raw = raw.split("=", 1)[1].strip()
        if not raw:
            return None
        raw = raw.replace(":", "").replace(" ", "").lower()
        if raw.startswith("0x"):
            raw = raw[2:]
        if not raw:
            return None
        raw = raw.lstrip("0") or "0"
        if any(char not in "0123456789abcdef" for char in raw):
            return None
        return raw

    def _normalize_force_name(self, value: Any) -> Optional[str]:
        """Normalize one DNS pattern. ``*`` is rejected."""
        if not isinstance(value, str):
            return None
        name = value.strip().lower()
        if not name or name == "*":
            return None
        return name

    def _collect_force_serial(self, serials: Set[str], entry: Any) -> None:
        """Normalize and add one force-file serial entry."""
        serial = self._normalize_force_serial(entry)
        if serial is None:
            self.logger.warning("renewal_force_file: skipping serial: %s", entry)
            return
        serials.add(serial)

    def _collect_force_name(self, names: List[str], entry: Any) -> None:
        """Normalize and add one force-file DNS name entry."""
        if isinstance(entry, str) and entry.strip() == "*":
            self.logger.warning("renewal_force_file: ignoring match-all name '*'")
            return
        name = self._normalize_force_name(entry)
        if name is None:
            if isinstance(entry, str) and not entry.strip():
                return
            self.logger.warning("renewal_force_file: skipping name: %s", entry)
            return
        names.append(name)

    def _parse_force_document(
        self, document: Any
    ) -> Tuple[FrozenSet[str], Tuple[str, ...]]:
        """Build serial and name sets from a loaded force-file document."""
        if not isinstance(document, dict):
            raise ValueError("renewal_force_file must be a mapping")
        serials: Set[str] = set()
        names: List[str] = []
        for key, value in document.items():
            if key not in ("serials", "names"):
                self.logger.warning("renewal_force_file: ignoring unknown key: %s", key)
                continue
            if not isinstance(value, list):
                raise ValueError(f"renewal_force_file {key} must be a list")
            for entry in value:
                if key == "serials":
                    self._collect_force_serial(serials, entry)
                else:
                    self._collect_force_name(names, entry)
        return frozenset(serials), tuple(names)

    def _read_force_document(self, path: str, text: str) -> Any:
        """Parse force-file text. The suffix selects JSON or YAML."""
        if not text.strip():
            return {}
        kind = _FORCE_FILE_SUFFIXES.get(Path(path).suffix.lower())
        if kind == "json":
            return json.loads(text)
        if kind == "yaml":
            return yaml.safe_load(text)
        raise ValueError(f"unsupported renewal_force_file suffix: {Path(path).suffix}")

    def _clear_force_rules(self) -> None:
        """Drop the in-memory force list."""
        self._force_serials = frozenset()
        self._force_names = ()
        self._force_rules_token = None
        self._force_bad_token = None
        self._force_rules_valid = False

    def _refresh_force_rules(self) -> None:
        """Reload the force file when its path, mtime, or size changed."""
        path = self.config.renewal_force_file
        if not path:
            self._clear_force_rules()
            self._force_missing_logged = False
            return
        try:
            stat_result = os.stat(path)
        except FileNotFoundError:
            if not self._force_missing_logged:
                self.logger.warning("renewal_force_file not found: %s", path)
                self._force_missing_logged = True
            self._clear_force_rules()
            return
        except OSError as err_:
            self.logger.error("Failed to stat renewal_force_file %s: %s", path, err_)
            if not self._force_rules_valid:
                self._clear_force_rules()
            return
        self._force_missing_logged = False
        token = (path, stat_result.st_mtime_ns, stat_result.st_size)
        if token == self._force_rules_token and self._force_rules_valid:
            return
        if token == self._force_bad_token:
            return
        try:
            file_text = Path(path).read_text(encoding="utf-8")
            document = self._read_force_document(path, file_text)
            serials, names = self._parse_force_document(document)
        except Exception as err_:
            self.logger.error("Failed to load renewal_force_file %s: %s", path, err_)
            self._force_bad_token = token
            if not self._force_rules_valid:
                self._force_serials = frozenset()
                self._force_names = ()
            return
        self._force_serials = serials
        self._force_names = names
        self._force_rules_token = token
        self._force_bad_token = None
        self._force_rules_valid = True
        self.logger.info(
            "Loaded renewal_force_file %s: %s serials, %s names",
            path,
            len(serials),
            len(names),
        )

    def _url_force_serial(self, renewalinfo_string: str) -> Optional[str]:
        """Serial from an aki.serial ARI path, normalized. Other paths yield None."""
        if not renewalinfo_string or "." not in renewalinfo_string:
            return None
        try:
            serial, _aki = self._extract_serial_and_aki_from_string(renewalinfo_string)
        except Exception as err_:
            self.logger.error("Failed to decode ARI serial for renewal force: %s", err_)
            return None
        if not serial:
            return None
        return self._normalize_force_serial(serial)

    def _force_serial_matches(
        self, cert_dic: Optional[Dict[str, Any]], renewalinfo_string: str
    ) -> bool:
        """True when the certificate serial or the ARI URL serial is listed."""
        if not self._force_serials:
            return False
        stored = self._normalize_force_serial((cert_dic or {}).get("serial") or "")
        if not stored:
            stored = self._url_force_serial(renewalinfo_string)
        return bool(stored and stored in self._force_serials)

    def _certificate_for_names(
        self, cert_dic: Optional[Dict[str, Any]]
    ) -> Optional[str]:
        """PEM or stored certificate text used for CN and SAN matching."""
        cert_dic = cert_dic or {}
        for key in ("cert_raw", "cert"):
            value = cert_dic.get(key)
            if isinstance(value, str) and value.strip():
                return value
        return None

    def _force_name_matches(self, cert_dic: Optional[Dict[str, Any]]) -> bool:
        """True when the certificate CN or a DNS SAN matches a force-file pattern."""
        if not self._force_names:
            return False
        certificate = self._certificate_for_names(cert_dic)
        if not certificate:
            return False
        try:
            candidates: List[str] = []
            common_name = cert_cn_get(self.logger, certificate)
            if common_name:
                candidates.append(common_name)
            for san in cert_san_get(self.logger, certificate) or []:
                if isinstance(san, str) and san.upper().startswith("DNS:"):
                    candidates.append(san.split(":", 1)[1])
        except Exception as err_:
            self.logger.error(
                "Failed to read certificate names for renewal force: %s", err_
            )
            return False
        for candidate in candidates:
            for pattern in self._force_names:
                if pattern_check(self.logger, candidate, pattern):
                    return True
        return False

    def _apply_force_file(
        self,
        config: RenewalinfoConfig,
        cert_dic: Optional[Dict[str, Any]],
        renewalinfo_string: str,
    ) -> None:
        """Turn on renewal_force when the force file matches this certificate."""
        try:
            self._refresh_force_rules()
        except Exception as err_:
            self.logger.error("Failed to apply renewal_force_file: %s", err_)
            return
        if self._force_serial_matches(cert_dic, renewalinfo_string):
            config.renewal_force = True
            self.logger.info("renewal_force set by renewal_force_file serial match")
            return
        if self._force_name_matches(cert_dic):
            config.renewal_force = True
            self.logger.info("renewal_force set by renewal_force_file name match")

    def _safe_certificate(self, renewalinfo_string: str) -> Dict[str, Any]:
        """Look up the local certificate for ARI policy. Errors yield {}."""
        try:
            return self._lookup_certificate_by_renewalinfo(renewalinfo_string) or {}
        except Exception as err_:
            self.logger.error(
                "Failed to look up certificate for EAB renewalinfo overlay: %s",
                err_,
            )
            return {}

    def _apply_eab_to_upstream(
        self,
        renewalinfo_string: str,
        rc_code: int,
        renewalinfo_dic: Dict[str, Any],
    ) -> Tuple[int, Dict[str, Any]]:
        """Overlay kid ARI settings onto an upstream renewalInfo document."""
        self._effective_config = self.config
        needs_certificate = bool(
            (self.eab_profiling and self.eab_handler) or self.config.renewal_force_file
        )
        if not needs_certificate:
            return rc_code, renewalinfo_dic
        cert_dic = self._safe_certificate(renewalinfo_string)
        self._effective_config = self._renewalinfo_config_for_certificate(cert_dic)
        self._apply_force_file(self._effective_config, cert_dic, renewalinfo_string)
        if not self._effective_config.renewal_force or not cert_dic:
            return rc_code, renewalinfo_dic
        forced = self._generate_renewalinfo_window(cert_dic, self._effective_config)
        window = forced.get("suggestedWindow")
        if not window:
            return rc_code, renewalinfo_dic
        if isinstance(renewalinfo_dic, dict):
            renewalinfo_dic = dict(renewalinfo_dic)
            renewalinfo_dic["suggestedWindow"] = window
        else:
            renewalinfo_dic = forced
        if not rc_code or rc_code >= 400:
            rc_code = 200
        return rc_code, renewalinfo_dic

    def _generate_renewalinfo_window(
        self,
        cert_dic: Dict[str, str],
        config: Optional[RenewalinfoConfig] = None,
    ) -> Dict[str, str]:
        self.logger.debug("Renewalinfo._generate_renewalinfo_window()")
        config = self.config if config is None else config
        cert_dic = dict(cert_dic)
        if "expire_uts" in cert_dic and cert_dic["expire_uts"]:
            if "issue_uts" not in cert_dic or not cert_dic["issue_uts"]:
                cert_dic["issue_uts"] = uts_now()
            if config.renewal_force:
                self.logger.debug("Renewalinfo.get() - force renewal")
                cert_dic["expire_uts"] = uts_now() + 86400
                start_uts = int(cert_dic["expire_uts"] - (365 * 86400))
            else:
                start_uts = (
                    int(
                        (cert_dic["expire_uts"] - cert_dic["issue_uts"])
                        * config.renewalthreshold_pctg
                        / 100
                    )
                    + cert_dic["issue_uts"]
                )
            end_uts = cert_dic["expire_uts"]
            if not config.renewal_force and config.renewal_window_duration:
                end_uts = min(end_uts, start_uts + config.renewal_window_duration)
            renewalinfo_dic = {
                "suggestedWindow": {
                    "start": uts_to_date_utc(start_uts),
                    "end": uts_to_date_utc(end_uts),
                }
            }
        else:
            renewalinfo_dic = {}
        self.logger.debug("Renewalinfo._generate_renewalinfo_window() ended")
        return renewalinfo_dic

    def _get_renewalinfo_data(self, renewalinfo_string: str) -> Dict[str, str]:
        self.logger.debug("Renewalinfo._get_renewalinfo_data()")
        cert_dic = self._lookup_certificate_by_renewalinfo(renewalinfo_string)
        self._effective_config = self._renewalinfo_config_for_certificate(cert_dic)
        self._apply_force_file(self._effective_config, cert_dic, renewalinfo_string)
        renewalinfo_dic = self._generate_renewalinfo_window(
            cert_dic, self._effective_config
        )
        self.logger.debug(
            "Renewalinfo._get_renewalinfo_data() ended with: %s", renewalinfo_dic
        )
        return renewalinfo_dic

    def _parse_renewalinfo_string_from_url(self, url: str) -> str:
        """Extract ARI certid from a request URL, ignoring scheme and host."""
        self.logger.debug("Renewalinfo._parse_renewalinfo_string_from_url()")
        url_dic = parse_url(self.logger, url)
        path = url_dic.get("path") or url
        renewalinfo_string = string_sanitize(
            self.logger, path.rstrip("/").rsplit("/", 1)[-1]
        )
        self.logger.debug(
            "Renewalinfo._parse_renewalinfo_string_from_url() - renewalinfo_string: %s",
            renewalinfo_string,
        )
        return renewalinfo_string

    def _extract_serial_and_aki_from_string(
        self, renewalinfo_string: str
    ) -> (str, str):
        self.logger.debug("Renewalinfo._extract_serial_and_aki_from_string()")
        renewalinfo_list = renewalinfo_string.split(".")
        if len(renewalinfo_list) == 2:
            # decode to raw bytes: b64_decode() returns str when the bytes
            # happen to be valid UTF-8, and str has no .hex()
            serial = base64.b64decode(
                b64_url_recode(self.logger, renewalinfo_list[1])
            ).hex()
            aki = base64.b64decode(
                b64_url_recode(self.logger, renewalinfo_list[0])
            ).hex()
        else:
            serial = None
            aki = None
        self.logger.debug(
            "Renewalinfo._extract_serial_and_aki_from_string() - serial: %s, aki: %s",
            serial,
            aki,
        )
        return (serial, aki)

    def _cahandler_match(self, renewalinfo_string: str) -> bool:
        """True when the default handler may answer ARI for this certid."""
        self.logger.debug("Renewalinfo._cahandler_match()")
        if not (self.cahandler_registry and self.cahandler_registry.multi_handler):
            return True
        try:
            cert_dic = self._lookup_certificate_by_renewalinfo(renewalinfo_string)
        except Exception as err_:
            self.logger.error("Error when looking up certificate: %s", err_)
            return False
        if not cert_dic or not cert_dic.get("cert_raw"):
            return True
        stored_name = cahandler_lookup(self.logger, cert_raw=cert_dic["cert_raw"])
        result = not stored_name or stored_name == getattr(self.cahandler, "name", None)
        self.logger.debug("Renewalinfo._cahandler_match() ended with: %s", result)
        return result

    def _renewalinfo_from_cahandler(
        self, renewalinfo_string: str
    ) -> Tuple[Optional[Dict[str, str]], Optional[int], Dict[str, Any]]:
        """Look up renewal info at the CA handler.

        Returns ``(early_response, rc_code, renewalinfo_dic)``. *early_response*
        is set when the certid is rejected before the handler is called.
        """
        if not CERTID_REGEX.fullmatch(renewalinfo_string):
            self.logger.error(
                "Renewalinfo.get(): malformed certid rejected: %s",
                renewalinfo_string,
            )
            return (
                self._problem_response(
                    (400, self.err_msg_dic["malformed"], "certid malformed")
                ),
                None,
                {},
            )
        with self.cahandler(None, self.logger) as ca_handler:
            # get renewal info from CA handler
            rc_code, renewalinfo_dic = ca_handler.lookup_renewalinfo(
                self.config.acme_url, renewalinfo_string
            )
        rc_code, renewalinfo_dic = self._apply_eab_to_upstream(
            renewalinfo_string, rc_code, renewalinfo_dic
        )
        return None, rc_code, renewalinfo_dic

    def _renewalinfo_from_local(
        self, renewalinfo_string: str
    ) -> Tuple[int, Dict[str, Any]]:
        """Build renewal info from the local certificate table."""
        # ensure serial and aki fields are populated in certificate table
        if not self.repository.get_housekeeping_param("cert_aki_serial_update"):
            # set the marker only if the certificate table could be read
            if self._update_certificate_table_with_serial_and_aki():
                self.logger.debug("Renewalinfo.get() - update housekeeping")
                self.repository.add_housekeeping_param(
                    {"name": "cert_aki_serial_update", "value": True}
                )

        try:
            renewalinfo_dic = self._get_renewalinfo_data(renewalinfo_string)
            rc_code = 200 if renewalinfo_dic else 404
        except Exception as err_:
            self.logger.error("Error when getting renewal information: %s", err_)
            renewalinfo_dic = {}
            rc_code = 400
        return rc_code, renewalinfo_dic

    def get(self, url: str) -> Dict[str, str]:
        """Get renewal information (backwards compatible public method)"""
        self.logger.debug("Renewalinfo.get()")
        if self.config.renewalinfo_disable:
            self.logger.debug("Renewalinfo.get() - endpoint disabled")
            return {"code": 404, "data": {}}

        renewalinfo_string = self._parse_renewalinfo_string_from_url(url)
        self._effective_config = self.config
        if (
            self.config.renewalinfo_lookup
            and hasattr(self.cahandler, "lookup_renewalinfo")
            and self._cahandler_match(renewalinfo_string)
        ):
            early, rc_code, renewalinfo_dic = self._renewalinfo_from_cahandler(
                renewalinfo_string
            )
            if early is not None:
                return early
        else:
            rc_code, renewalinfo_dic = self._renewalinfo_from_local(renewalinfo_string)
        if renewalinfo_dic:
            return {
                "code": rc_code,
                "data": renewalinfo_dic,
                "header": {
                    "Retry-After": f"{self._effective_config.retry_after_timeout}"
                },
            }
        if not rc_code or rc_code < 400:
            rc_code = 404
        detail = (
            "certificate not found"
            if rc_code == 404
            else "failed to get renewal information"
        )
        return self._problem_response((rc_code, self.err_msg_dic["malformed"], detail))

    def _problem_response(
        self,
        status: Tuple[int, str, str],
        account_name: Optional[str] = None,
    ) -> Dict[str, str]:
        """Build an ACME problem document the same way order/certificate handlers do."""
        code, message, detail = status
        return finish_response(
            self.message, {}, code, message, detail, account_name=account_name
        )

    def update(self, content: str) -> Dict[str, str]:
        """Update renewal info (backwards compatible public method)"""
        self.logger.debug("Renewalinfo.update()")
        if self.config.renewalinfo_disable:
            self.logger.debug("Renewalinfo.update() - endpoint disabled")
            return {"code": 404, "data": {}}
        (
            code,
            message,
            detail,
            _protected,
            payload,
            account_name,
        ) = self.message.check(content)
        if code != 200:
            return self._problem_response((code, message, detail), account_name)
        if "certid" not in payload or "replaced" not in payload:
            return self._problem_response(
                (400, self.err_msg_dic["malformed"], "certid or replaced missing"),
                account_name,
            )
        try:
            cert_dic = self._lookup_certificate_by_renewalinfo(payload["certid"])
        except _MalformedCertID:
            return self._problem_response(
                (400, self.err_msg_dic["malformed"], "certid malformed"), account_name
            )
        except ResourceOwnershipLookupError:
            return self._problem_response(ownership_lookup_failed(), account_name)
        if not cert_dic or not payload["replaced"]:
            return self._problem_response(
                (400, self.err_msg_dic["malformed"], "certificate not found"),
                account_name,
            )
        owner = cert_dic.get("order__account__name")
        own_code, own_message, own_detail = check_resource_ownership(
            self.logger,
            account_name,
            "certificate",
            cert_dic.get("name", payload["certid"]),
            owner,
        )
        if own_code != 200:
            return self._problem_response(
                (own_code, own_message, own_detail), account_name
            )
        cert_name = cert_dic.get("name")
        if not cert_name:
            return self._problem_response(
                (400, self.err_msg_dic["malformed"], "certificate name missing"),
                account_name,
            )
        cert_id = self.repository.mark_certificate_replaced(cert_name)
        if not cert_id:
            return self._problem_response(
                (400, self.err_msg_dic["malformed"], "certificate update failed"),
                account_name,
            )
        return {"code": 200}
