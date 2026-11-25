# -*- coding: utf-8 -*-
"""Directory class"""

# pylint: disable=e0401, r0913, r1705

from __future__ import print_function
import uuid
import json
from typing import Dict, Optional, List, Tuple, Any
from dataclasses import dataclass, field
from .version import __version__, __dbversion__
from .helper import (
    load_config,
    ca_handler_load,
    config_profile_load,
    config_async_mode_load,
    config_dnspersist_load,
    domain_identity_names_normalize,
)
from acme2certifier.acme_srv.helpers.cahandler_registry import (
    CAHandlerRegistry,
    resolve_default_ca_handler,
)
from .db_handler import DBstore
from acme2certifier.acme_srv.helpers.global_variables import DB_ERROR_MSG

GH_HOME = "https://github.com/grindsa/acme2certifier"


@dataclass
class DirectoryConfig:
    """Configuration dataclass for Directory settings and parameters."""

    supress_version: bool = False
    db_check: bool = False
    suppress_product_information: bool = False
    tos_url: Optional[str] = None
    url_prefix: str = ""
    home: str = GH_HOME
    caaidentities: List[str] = field(default_factory=list)
    issuer_domain_names: List[str] = field(default_factory=list)
    dns_persist_01_support: bool = False
    dns_persist_account_hash_prefix: Optional[str] = 'account-hash'
    profiles: Dict = field(default_factory=dict)
    eab: bool = False
    eab_strict_mode: bool = True
    acme_url: Optional[str] = None
    profiles_sync: bool = False
    profiles_sync_interval: int = 604800  # default: 7 days
    async_mode: bool = False
    renewalinfo_disable: bool = False


class DirectoryRepository:
    """Repository for all Directory-related database access."""

    def __init__(self, dbstore: object, logger: object) -> None:
        """Initialize DirectoryRepository with dbstore and logger."""
        self.dbstore = dbstore
        self.logger = logger

    def get_db_version(self) -> Tuple[Optional[str], Optional[str]]:
        """Get the current database version from the DBstore."""
        try:
            return self.dbstore.dbversion_get()
        except Exception as err:
            self.logger.critical(
                f"{DB_ERROR_MSG}: failed to check database version: %s", err
            )
            return None, None

    def profile_list_get(self) -> List[Dict[str, object]]:
        """Get the list of profiles from the database."""
        try:
            profiles = self.dbstore.hkparameter_get("profiles")
        except Exception as err:
            self.logger.critical(f"{DB_ERROR_MSG}: failed to get profile list: %s", err)
            return []
        if profiles:
            try:
                return json.loads(profiles)
            except Exception as err_:
                self.logger.error(
                    "Error when loading the profiles parameter from database: %s", err_
                )
                return []
        return []

    def profile_list_set(self, data_dic: Dict[str, object]) -> None:
        """Set the list of profiles in the database."""
        try:
            self.dbstore.hkparameter_add(data_dic)
        except Exception as err:
            self.logger.critical(f"{DB_ERROR_MSG}: failed to set profile list: %s", err)


class Directory:
    """Main handler for ACME Directory logic, configuration, and response building."""

    def __init__(
        self,
        debug: Optional[object] = None,
        srv_name: Optional[str] = None,
        logger: Optional[object] = None,
        config_dic=None,
    ) -> None:
        """Initialize Directory with configuration, repository, and logger."""
        self.server_name = srv_name
        self.logger = logger
        self.config_dic = config_dic
        self.dbstore = DBstore(debug, self.logger)
        self.repository = DirectoryRepository(self.dbstore, self.logger)
        self.config = DirectoryConfig()
        self.cahandler = None
        self.cahandler_registry = None
        self.version = __version__
        self.dbversion = __dbversion__

    def __enter__(self) -> "Directory":
        """Enter context manager for Directory."""
        self._load_configuration()
        return self

    def __exit__(self, *args) -> None:
        """Exit context manager for Directory."""
        # pylint: disable=w0107
        pass

    def _load_configuration(self) -> None:
        """Load and parse all Directory configuration from file and environment."""
        self.logger.debug("Directory._load_configuration()")
        config_dic = (
            self.config_dic
            if self.config_dic is not None
            else load_config(self.logger, "Directory")
        )
        self._parse_directory_section(config_dic)
        self._parse_dnspersistet_config(config_dic)
        self._parse_booleans(config_dic)
        self._parse_eab_and_profiles(config_dic)
        self._parse_cahandler_section(config_dic)
        self._parse_renewalinfo_section(config_dic)
        self._load_ca_handler(config_dic)
        self.config.async_mode = config_async_mode_load(
            self.logger, config_dic, self.dbstore.type
        )
        self.logger.debug("Directory._load_configuration() ended")


    def _parse_dnspersistet_config(self, config_dic: object) -> None:
        """Parse dns-persist settings; resolve issuerDomainNames vs caaIdentities."""
        tmp_config = config_dnspersist_load(self.logger, config_dic)
        if tmp_config:
            self.config.dns_persist_01_support = tmp_config.get(
                "dns_persist_01_support", False
            )
            self.config.dns_persist_account_hash_prefix = tmp_config.get(
                "dns_persist_account_hash_prefix", "account-hash"
            )
            self.config.issuer_domain_names = tmp_config.get("issuer_domain_names", [])
            self._resolve_issuer_domain_names()
        else:
            self.logger.error(
                "Error when loading the dns_persist configuration from config"
            )

    def _resolve_issuer_domain_names(self) -> None:
        """ build issuerDomainNames from caaIdentities or issuer_domain_names"""
        self.logger.debug("Directory._resolve_issuer_domain_names()")

        if not self.config.dns_persist_01_support:
            return
        if not self.config.issuer_domain_names and not self.config.caaidentities:
            self.logger.error("dns_persist_01_support enabled but neither issuer_domain_names nor caaIdentities is set")
            self.config.dns_persist_01_support = False
            return
        if not self.config.issuer_domain_names:
            # caaidentities is non-empty here (guarded above)
            self.config.issuer_domain_names = self.config.caaidentities[:10]
            self.logger.info("Using first 10 caaIdentities as issuerDomainNames: %s", self.config.issuer_domain_names)
            return
        if not self.config.caaidentities:
            self.logger.info("Using issuerDomainNames: %s", self.config.issuer_domain_names)
            return
        for domain in self.config.issuer_domain_names:
            if domain not in self.config.caaidentities:
                self.logger.error("issuerDomainNames entry %s not in caaIdentities: %s", domain, self.config.caaidentities)
                self.config.issuer_domain_names = []
                self.config.dns_persist_01_support = False
                break
        if self.config.issuer_domain_names:
            self.logger.info("Using issuerDomainNames: %s", self.config.issuer_domain_names)
            return

        self.logger.debug("Directory._resolve_issuer_domain_names() ended")

    def _parse_directory_section(self, config_dic: object) -> None:
        """Parse the [Directory] section for basic config values."""
        if "Directory" in config_dic:
            cfg_dic = dict(config_dic["Directory"])
            self.config.tos_url = cfg_dic.get("tos_url", None)
            self.config.url_prefix = cfg_dic.get("url_prefix", "")
            self.config.home = cfg_dic.get("home", GH_HOME)
            tmp_caaidentities = config_dic.get(
                "Directory", "caaidentities", fallback=None
            )
            if tmp_caaidentities:
                self.config.caaidentities = self._parse_caaidentities(tmp_caaidentities)

    def _parse_caaidentities(self, value: str) -> List[str]:
        """Parse and normalize caaIdentities (no 10-entry cap; empty allowed)."""
        try:
            parsed = json.loads(value)
        except Exception as err_:
            if "[" not in value and '"' not in value:
                parsed = [value]
            else:
                self.logger.error(
                    "Error when loading the caaIdentities parameter from config: %s",
                    err_,
                )
                return []
        if isinstance(parsed, str):
            parsed = [parsed]
        normalized, err = domain_identity_names_normalize(
            parsed,
            max_entries=0,
            allow_empty=True,
            field_name="caaidentities",
        )
        if err:
            self.logger.error(
                "Error when normalizing caaIdentities from config: %s",
                err,
            )
            return []
        return normalized

    def _parse_booleans(self, config_dic: object) -> None:
        """Parse boolean config values for Directory settings."""
        for key, attr in [
            ("supress_version", "supress_version"),
            ("db_check", "db_check"),
            ("suppress_product_information", "suppress_product_information"),
        ]:
            try:
                setattr(
                    self.config,
                    attr,
                    config_dic.getboolean(
                        "Directory", key, fallback=getattr(self.config, attr)
                    ),
                )
            except Exception as err_:
                self.logger.error("%s not set: %s", key, err_)

    def _parse_eab_and_profiles(self, config_dic: object) -> None:
        """Parse EAB handler and profile configuration."""
        if "EABhandler" in config_dic and (
            "eab_handler_file" in config_dic["EABhandler"]
            or "eab_handler_module" in config_dic["EABhandler"]
        ):
            self.config.eab = True
            self.config.eab_strict_mode = self._parse_eab_strict_mode(config_dic)
        self.config.profiles = config_profile_load(self.logger, config_dic)

    def _parse_eab_strict_mode(self, config_dic: object) -> bool:
        """Parse strict EAB account registration mode from [EABhandler]."""
        try:
            return config_dic.getboolean(
                "EABhandler",
                "eab_strict_mode",
                fallback=self.config.eab_strict_mode,
            )
        except Exception:
            try:
                eab_cfg = config_dic["EABhandler"] if "EABhandler" in config_dic else {}
                raw_value = eab_cfg.get("eab_strict_mode", None)
            except Exception:
                raw_value = None
            if raw_value is None:
                return self.config.eab_strict_mode
            if isinstance(raw_value, bool):
                return raw_value

            raw = str(raw_value).strip().lower()
            if raw in ["1", "true", "yes", "on"]:
                return True
            if raw in ["0", "false", "no", "off"]:
                return False

            self.logger.warning(
                "Invalid eab_strict_mode value '%s'; fallback to default '%s'",
                raw_value,
                self.config.eab_strict_mode,
            )
            return self.config.eab_strict_mode

    def _parse_cahandler_section(self, config_dic: object) -> None:
        """Parse the [CAHandler] section for ACME URL and profile sync settings."""
        self.logger.debug("Directory._parse_cahandler_section()")
        if "CAhandler" in config_dic:
            cfg_dic = dict(config_dic["CAhandler"])
            self.config.acme_url = cfg_dic.get("acme_url", None)
            try:
                self.config.profiles_sync = config_dic.getboolean(
                    "CAhandler",
                    "profiles_sync",
                    fallback=self.config.profiles_sync,
                )
            except Exception as err_:
                self.logger.error("profiles_sync not set: %s", err_)

            self._validate_profiles_sync()
            self._set_profiles_sync_interval(config_dic)

        self.logger.debug("Directory._parse_cahandler_section() ended")

    def _parse_renewalinfo_section(self, config_dic: object) -> None:
        """Parse [Renewalinfo] renewalinfo_disable for directory advertisement."""
        self.logger.debug("Directory._parse_renewalinfo_section()")
        if "Renewalinfo" in config_dic:
            try:
                self.config.renewalinfo_disable = config_dic.getboolean(
                    "Renewalinfo",
                    "renewalinfo_disable",
                    fallback=self.config.renewalinfo_disable,
                )
            except Exception as err_:
                self.logger.error("renewalinfo_disable not set: %s", err_)
        self.logger.debug("Directory._parse_renewalinfo_section() ended")

    def _validate_profiles_sync(self) -> None:
        if not self.config.profiles_sync:
            return
        if self.config.profiles:
            self.logger.error(
                "Profiles are configured via acme_srv.cfg. Disabling profile sync."
            )
            self.config.profiles_sync = False
        elif not self.config.acme_url:
            self.logger.error("profiles_sync is set but no acme_url configured.")
            self.config.profiles_sync = False

    def _set_profiles_sync_interval(self, config_dic: object) -> None:
        if not self.config.profiles_sync:
            return
        try:
            self.config.profiles_sync_interval = config_dic.getint(
                "CAhandler",
                "profiles_sync_interval",
                fallback=self.config.profiles_sync_interval,
            )
        except Exception as err_:
            self.logger.error("profiles_sync_interval not set: %s", err_)
        self.logger.debug(
            "Directory._parse_cahandler_section(): profiles_sync is enabled. Interval: %s seconds",
            self.config.profiles_sync_interval,
        )

    def _load_ca_handler(self, config_dic: object) -> None:
        """Load the CA handler registry as configured."""
        self.logger.debug("Directory._load_ca_handler()")
        self.cahandler_registry = CAHandlerRegistry(self.logger).load(config_dic)
        self.cahandler = resolve_default_ca_handler(
            self.logger, self.cahandler_registry, config_dic, ca_handler_load
        )
        self.logger.debug("Directory._load_ca_handler() ended")

    def _build_meta_information(self) -> Dict[str, object]:
        """Build the meta information dictionary for the directory response."""
        self.logger.debug("Directory._build_meta_information()")
        meta_dic = {}
        if not self.config.suppress_product_information:
            meta_dic = {
                "home": self.config.home,
                "author": "grindsa <grindelsack@gmail.com>",
                "name": "acme2certifier",
            }
            if not self.config.supress_version:
                meta_dic["version"] = self.version
        else:
            if self.config.home != GH_HOME:
                meta_dic["home"] = self.config.home
        if self.config.tos_url:
            meta_dic["termsOfService"] = self.config.tos_url
        if self.config.caaidentities:
            meta_dic["caaIdentities"] = self.config.caaidentities
        if self.config.issuer_domain_names and self.config.dns_persist_01_support:
            meta_dic["issuerDomainNames"] = self.config.issuer_domain_names
        if (
            self.config.dns_persist_01_support
            and self.config.dns_persist_account_hash_prefix
        ):
            # Comparison namespace only; path aligned with other /acme/ URLs.
            meta_dic["accountHashPrefix"] = (
                f"{self.server_name}{self.config.url_prefix}/acme/"
                f"{self.config.dns_persist_account_hash_prefix}/"
            )

        if self.config.profiles:
            meta_dic["profiles"] = self.config.profiles
        if self.config.eab:
            meta_dic["externalAccountRequired"] = self.config.eab_strict_mode
        self.logger.debug("Directory._build_meta_information() ended")
        return meta_dic

    def _build_directory_response(self) -> Dict[str, object]:
        """Build the full directory response dictionary for the ACME directory endpoint."""
        self.logger.debug("Directory._build_directory_response()")
        d_dic = {
            "newAuthz": self.server_name + self.config.url_prefix + "/acme/new-authz",
            "newNonce": self.server_name + self.config.url_prefix + "/acme/newnonce",
            "newAccount": self.server_name
            + self.config.url_prefix
            + "/acme/newaccount",
            "newOrder": self.server_name + self.config.url_prefix + "/acme/neworders",
            "revokeCert": self.server_name
            + self.config.url_prefix
            + "/acme/revokecert",
            "keyChange": self.server_name + self.config.url_prefix + "/acme/key-change",
            "meta": self._build_meta_information(),
        }
        if not self.config.renewalinfo_disable:
            d_dic["renewalInfo"] = (
                self.server_name + self.config.url_prefix + "/acme/renewal-info"
            )
        if self.config.db_check:
            version, _script_name = self.repository.get_db_version()
            if version == self.dbversion:
                d_dic["meta"]["db_check"] = "OK"
            else:
                self.logger.error(
                    "Database schema mismatch detected: detected: %s/ expected: %s",
                    version,
                    self.dbversion,
                )
                d_dic["meta"]["db_check"] = "NOK"
        # generate random key in json as recommended by LE
        d_dic[uuid.uuid4().hex] = (
            "https://community.letsencrypt.org/t/adding-random-entries-to-the-directory/33417"
        )
        self.logger.debug("Directory._build_directory_response() ended")
        return d_dic

    def _directory_handlers(self) -> List[Any]:
        """Return handler factories that must pass directory health checks."""
        if self.cahandler_registry:
            if self.cahandler_registry.multi_handler:
                handlers = self.cahandler_registry.referenced_handlers()
                if handlers:
                    return handlers
            elif self.cahandler:
                return [self.cahandler]
        elif self.cahandler:
            return [self.cahandler]
        return []

    def _merge_synced_profiles(
        self,
        merged_profiles: Dict[str, object],
        synced: Dict[str, object],
        handler_name: str,
    ) -> None:
        """Merge profiles from one handler into the directory profile map."""
        for key, value in synced.items():
            if key in merged_profiles and merged_profiles[key] != value:
                self.logger.warning(
                    "profiles_sync: profile '%s' conflict from handler '%s' "
                    "(existing=%s, new=%s); keeping new value",
                    key,
                    handler_name,
                    merged_profiles[key],
                    value,
                )
            merged_profiles[key] = value

    def _initial_directory_error(self, handlers: List[Any]) -> Optional[str]:
        """Return a startup or missing-handler error before probing CAs."""
        if self.cahandler_registry and self.cahandler_registry.startup_error:
            return self.cahandler_registry.startup_error
        if not handlers:
            return "No handler loaded"
        return None

    def _handler_check_error(self, ca_handler: Any, handler_name: str) -> Optional[str]:
        """Run handler_check() and return its error string, if any."""
        if not hasattr(ca_handler, "handler_check"):
            return None
        check_error = ca_handler.handler_check()
        if not check_error:
            return None
        self.logger.critical(
            "CA handler '%s' failed handler_check: %s",
            handler_name,
            check_error,
        )
        return check_error

    def _sync_handler_profiles(
        self,
        ca_handler: Any,
        merged_profiles: Dict[str, object],
        handler_name: str,
    ) -> None:
        """Merge profiles from one handler when profiles_sync is enabled."""
        if not self.config.profiles_sync:
            return
        if not hasattr(ca_handler, "synchronize_profiles"):
            return
        synced = ca_handler.synchronize_profiles(
            self.repository,
            self.config.acme_url,
            self.config.profiles_sync_interval,
            self.config.async_mode,
        )
        if synced:
            self._merge_synced_profiles(merged_profiles, synced, handler_name)

    def _probe_directory_handlers(
        self, handlers: List[Any], error: Optional[str]
    ) -> Tuple[Optional[str], Dict[str, object]]:
        """Run handler_check and optional profile sync across directory handlers."""
        merged_profiles = dict(self.config.profiles or {})
        for bound in handlers:
            handler_name = getattr(bound, "name", "unknown")
            with bound(None, self.logger) as ca_handler:
                check_error = self._handler_check_error(ca_handler, handler_name)
                if check_error:
                    return check_error, merged_profiles
                if not error:
                    self._sync_handler_profiles(
                        ca_handler, merged_profiles, handler_name
                    )
        return error, merged_profiles

    def _directory_response_or_error(self, error: Optional[str]) -> Dict[str, object]:
        """Return the directory payload, or a CA-handler configuration error."""
        if not error:
            return self._build_directory_response()
        self.logger.critical(
            "CA handler error during get_directory_response: %s", error
        )
        return {"error": "error in ca_handler configuration"}

    def get_directory_response(self) -> Dict[str, object]:
        """Public method to get the ACME directory response, including CA handler checks."""
        self.logger.debug("Directory.get_directory_response()")
        handlers = self._directory_handlers()
        error, merged_profiles = self._probe_directory_handlers(
            handlers, self._initial_directory_error(handlers)
        )
        if merged_profiles:
            self.config.profiles = merged_profiles
        return self._directory_response_or_error(error)

    def directory_get(self) -> Dict[str, object]:
        """return response to ACME directory call"""
        self.logger.debug("Directory.directory_get()")
        return self.get_directory_response()

    def servername_get(self) -> str:
        """dumb function to return servername"""
        self.logger.debug("Directory.servername_get()")
        return self.server_name
