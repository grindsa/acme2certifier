# -*- coding: utf-8 -*-
"""Order class"""

from __future__ import print_function
import json
import copy
import re
from typing import Any, List, Tuple, Dict, Optional, Union
from dataclasses import dataclass, field
from acme2certifier.acme_srv.helper import (
    b64_url_recode,
    ca_handler_load,
    config_allowed_domainlist_load,
    config_allowed_iplist_load,
    config_shortname_denylist_load,
    warn_shortname_without_domainlist,
    config_profile_load,
    eab_profile_as_bool,
    error_dic_get,
    generate_random_string,
    load_config,
    parse_url,
    uts_to_date_utc,
    uts_now,
    validate_identifier,
    warn_p256_csr_public_key,
    is_domain_whitelisted,
    is_single_label_name,
    is_shortname_denied,
    shortname_covered_by_siblings,
    config_eab_profile_load,
    config_dryrun_load,
    is_ip_whitelisted,
    is_p256_account_jwk,
    warn_p256_account_key,
)
from acme2certifier.acme_srv.certificate import Certificate
from acme2certifier.acme_srv.db_handler import DBstore
from acme2certifier.acme_srv.helpers.csr import CSRParserPanic
from acme2certifier.acme_srv.helpers.cahandler_registry import CAHandlerRegistry
from acme2certifier.acme_srv.helpers.global_variables import (
    DRYRUN_ENROLLMENT_SKIPPED_DETAIL,
    ENROLLMENT_FAILED_DETAIL,
    DB_ERROR_MSG,
)
from acme2certifier.acme_srv.helpers.resource_ownership import (
    ResourceOwnershipLookupError,
    ownership_unauthorized,
    resolve_resource_ownership,
)
from acme2certifier.acme_srv.helpers.otel import set_span_outcome, span
from acme2certifier.acme_srv.helpers.security_gate import (
    SECURITY_DISABLE_ACK_ENV,
    sectigo_sim_decide,
    shortname_without_challenge_validation_decide,
)
from acme2certifier.acme_srv.message import Message, finish_response

P256_ORDER_KEY_DENIED_DETAIL = (
    "P-256 account keys are not accepted; rotate the account key"
)
# C0/C1 control characters, DEL and the unicode line/paragraph separators
PROFILE_NAME_FORBIDDEN_CHARS = r"[\x00-\x1f\x7f-\x9f\u2028\u2029]"


class OrderDatabaseError(Exception):
    """Exception raised for database-related errors in Order operations."""

    # pylint: disable=unnecessary-pass
    pass


class OrderValidationError(Exception):
    """Exception raised for validation errors in Order operations."""

    # pylint: disable=unnecessary-pass
    pass


class OrderRepository:
    """Repository for all Order-related database operations."""

    def __init__(self, dbstore, logger):
        self.dbstore = dbstore
        self.logger = logger

    def add_order(self, data_dic):
        """Add a new order to the database."""
        try:
            return self.dbstore.order_add(data_dic)
        except Exception as err:
            self.logger.critical(f"{DB_ERROR_MSG}: failed to add order: %s", err)
            raise OrderDatabaseError(f"Failed to add order: {err}") from err

    def add_authorization(self, auth):
        """Add a new authorization to the database."""
        try:
            return self.dbstore.authorization_add(auth)
        except Exception as err:
            self.logger.critical(
                f"{DB_ERROR_MSG}: failed to add authorization: %s", err
            )
            raise OrderDatabaseError(f"Failed to add authorization: {err}") from err

    def update_authorization(self, auth):
        """Update an existing authorization in the database."""
        try:
            return self.dbstore.authorization_update(auth)
        except Exception as err:
            self.logger.critical(
                f"{DB_ERROR_MSG}: failed to update authorization: %s", err
            )
            raise OrderDatabaseError(f"Failed to update authorization: {err}") from err

    def order_lookup(self, key, value, vlist=None):
        """Look up an order in the database."""
        try:
            if vlist:
                return self.dbstore.order_lookup(key, value, vlist)
            return self.dbstore.order_lookup(key, value)
        except Exception as err:
            self.logger.critical(f"{DB_ERROR_MSG}: failed to look up order: %s", err)
            raise OrderDatabaseError(f"Failed to look up order: {err}") from err

    def order_update(self, data_dic):
        """Update an existing order in the database."""
        try:
            return self.dbstore.order_update(data_dic)
        except Exception as err:
            self.logger.critical(f"{DB_ERROR_MSG}: failed to update order: %s", err)
            raise OrderDatabaseError(f"Failed to update order: {err}") from err

    def order_update_if_status(
        self, name: str, new_status: str, expected_status: str
    ) -> int:
        """Conditionally update order status; return affected row count."""
        try:
            return self.dbstore.order_update_if_status(
                name, new_status, expected_status
            )
        except Exception as err:
            self.logger.critical(
                f"{DB_ERROR_MSG}: failed conditional order status update: %s", err
            )
            raise OrderDatabaseError(
                f"Failed conditional order status update: {err}"
            ) from err

    def authorization_lookup(self, key, value, fields):
        """Look up an authorization in the database."""
        try:
            return self.dbstore.authorization_lookup(key, value, fields)
        except Exception as err:
            self.logger.critical(
                f"{DB_ERROR_MSG}: failed to look up authorization: %s", err
            )
            raise OrderDatabaseError(f"Failed to look up authorization: {err}") from err

    def account_lookup(self, key, value):
        """Look up an account in the database."""
        try:
            return self.dbstore.account_lookup(key, value)
        except Exception as err:
            self.logger.critical(f"{DB_ERROR_MSG}: failed to look up account: %s", err)
            raise OrderDatabaseError(f"Failed to look up account: {err}") from err

    def certificate_lookup(self, key, value):
        """Look up a certificate in the database."""
        try:
            return self.dbstore.certificate_lookup(key, value)
        except Exception as err:
            self.logger.critical(
                f"{DB_ERROR_MSG}: failed to look up certificate: %s", err
            )
            raise OrderDatabaseError(f"Failed to look up certificate: {err}") from err

    def hkparameter_get(self, param):
        """Get a hkparameter from the database."""
        try:
            return self.dbstore.hkparameter_get(param)
        except Exception as err:
            self.logger.critical(f"{DB_ERROR_MSG}: failed to get hkparameter: %s", err)
            raise OrderDatabaseError(f"Failed to get hkparameter: {err}") from err

    def orders_invalid_search(self, order_field, timestamp, vlist, operant):
        """Search for invalid orders in the database."""
        try:
            return self.dbstore.orders_invalid_search(
                order_field, timestamp, vlist=vlist, operant=operant
            )
        except Exception as err:
            self.logger.critical(
                f"{DB_ERROR_MSG}: failed to search for invalid orders: %s", err
            )
            raise OrderDatabaseError(
                f"Failed to search for invalid orders: {err}"
            ) from err


@dataclass
class OrderConfiguration:
    """Configuration parameters for Order handling"""

    validity: int = 86400
    authz_validity: int = 86400
    expiry_check_disable: bool = False
    retry_after: int = 600
    tnauthlist_support: bool = False
    email_identifier_support: bool = False
    email_identifier_rewrite: bool = False
    sectigo_sim: bool = False
    identifier_limit: int = 20
    header_info_list: List[Any] = field(default_factory=list)
    profiles: Dict[str, Any] = field(default_factory=dict)
    profiles_sync: bool = False
    profiles_check_disable: bool = True
    idempotent_finalize: bool = False
    allowed_domainlist: List[str] = field(default_factory=list)
    allowed_iplist: List[str] = field(default_factory=list)
    allow_shortname_from_fqdn: bool = False
    allow_shortname_without_challenge_validation: bool = False
    shortname_denylist: List[str] = field(default_factory=list)
    eab_profiling: bool = False
    eab_handler: Optional[Any] = None
    # one field name (single handler) or a list of them (multi-handler mode)
    profile_mapping_field: Union[str, List[str], None] = None
    multi_handler: bool = False
    eab_profile_mapping_applied: bool = False
    dryrun_profilename: Optional[str] = None
    wildcard_certificate_disable: bool = False
    ca_error_details_forward: bool = False
    p256_account_key_deny: bool = False
    legacy_acme_get: bool = False


class Order(object):
    """class for order handling"""

    def __init__(
        self,
        debug: bool = None,
        server_name: str = None,
        logger: object = None,
        config_dic=None,
    ) -> None:
        """Initialize the Order handler"""
        self.debug = debug
        self.server_name = server_name
        self.config_dic = config_dic
        self.config = OrderConfiguration()
        self.logger = logger
        self.dbstore = DBstore(self.debug, self.logger)
        self.path_dic = {
            "authz_path": "/acme/authz/",
            "order_path": "/acme/order/",
            "cert_path": "/acme/cert/",
        }
        self.repository = OrderRepository(self.dbstore, self.logger)
        self.message = Message(
            self.debug, self.server_name, self.logger, config_dic=config_dic
        )
        self.error_msg_dic = error_dic_get(self.logger)

    def __enter__(self) -> "Order":
        """Enter the context manager, loading configuration."""
        self._load_configuration()
        return self

    def __exit__(self, *args) -> None:
        """
        Exit the context manager. (No-op, placeholder for cleanup.)
        """

    def _should_skip_shortname_challenge_validation(
        self,
        identifier: Dict[str, str],
        identifiers: List[Dict[str, str]],
    ) -> bool:
        """True when shortname authz may be marked valid without challenge proof."""
        if not self.config.allow_shortname_without_challenge_validation:
            return False
        if identifier.get("type") != "dns":
            return False
        dns_siblings = [
            item.get("value", "")
            for item in identifiers
            if isinstance(item, dict) and item.get("type") == "dns"
        ]
        return self._is_shortname_allowed_for_identifier(identifier, dns_siblings)

    def _add_authorizations_to_db(
        self, oid: str, payload: Dict[str, str], auth_dic: Dict[str, str]
    ) -> str:
        """Add authorizations to the database for the given order id. Returns error message or None."""
        self.logger.debug("Order._add_authorizations_to_db(%s)", oid)

        if oid:
            error = None
            identifiers = payload["identifiers"]
            for auth in identifiers:
                error = self._add_one_authorization_to_db(
                    oid, auth, identifiers, auth_dic
                )
                if error:
                    break
        else:
            error = self.error_msg_dic["malformed"]

        self.logger.debug("Order._add_authorizations_to_db() ended with %s", error)
        return error

    def _identifier_for_persistence(self, identifier: Any) -> Any:
        """Keep type and value. Other client keys are not identifier fields."""
        self.logger.debug("Order._identifier_for_persistence(%s)", identifier)
        if not isinstance(identifier, dict):
            return identifier
        stored: Dict[str, str] = {}
        if "type" in identifier:
            stored["type"] = identifier["type"]
        if "value" in identifier:
            stored["value"] = identifier["value"]
        return stored

    def _identifiers_for_persistence(self, identifiers: Any) -> Any:
        """Reduce an identifier list to the fields that are stored and returned."""
        if not isinstance(identifiers, list):
            return identifiers
        return [self._identifier_for_persistence(item) for item in identifiers]

    def _authorization_record(
        self, auth_name: str, oid: str, identifier: Dict[str, str]
    ) -> Dict[str, Any]:
        """Build an authorization row from server fields plus type and value."""
        return {
            "name": auth_name,
            "order": oid,
            "type": identifier.get("type"),
            "value": identifier.get("value"),
            "status": "pending",
            "expires": uts_now() + self.config.authz_validity,
        }

    def _add_one_authorization_to_db(
        self,
        oid: str,
        auth: Dict[str, str],
        identifiers: List[Dict[str, str]],
        auth_dic: Dict[str, str],
    ) -> Optional[str]:
        """Persist one authorization; return error detail or None on success."""
        auth_name = generate_random_string(self.logger, 12)
        record = self._authorization_record(auth_name, oid, auth)
        auth_dic[auth_name] = {"type": record["type"], "value": record["value"]}
        skip_shortname_challenge = self._should_skip_shortname_challenge_validation(
            auth, identifiers
        )
        try:
            authz_attrs = {
                "acme.identifier_type": auth.get("type") or "",
            }
            with span(
                "acme.authorization.create", attributes=authz_attrs
            ) as authz_span:
                self.repository.add_authorization(record)
                if self.config.sectigo_sim or skip_shortname_challenge:
                    record["status"] = "valid"
                    self.repository.update_authorization(record)
                    if skip_shortname_challenge:
                        self.logger.warning(
                            "[Order] allow_shortname_without_challenge_validation "
                            "is active with %s; skipping challenge validation for "
                            "shortname %s; relying on sibling FQDN authorization "
                            "in the same order",
                            SECURITY_DISABLE_ACK_ENV,
                            auth.get("value"),
                        )
                set_span_outcome(authz_span, "success")
        except Exception as err_:
            self.logger.critical(
                f"{DB_ERROR_MSG}: failed to add authorization: %s", err_
            )
            return self.error_msg_dic["serverinternal"]
        return None

    def is_profile_valid(self, profile: str) -> str:
        """Check if the given profile is valid."""
        self.logger.debug("Order.is_profile_valid(%s)", profile)
        error = self.error_msg_dic["invalidprofile"]
        # Control characters in a profile become the handler template and can
        # inject further AD CS request attributes; refuse them even when the
        # advertised-name check is off.
        if not isinstance(profile, str) or re.search(
            PROFILE_NAME_FORBIDDEN_CHARS, profile
        ):
            self.logger.warning(
                "Order.is_profile_valid(): profile is not a usable name"
            )
            self.logger.debug("Order.is_profile_valid() ended with %s", error)
            return error
        if self.config.profiles_check_disable:
            self.logger.debug("Order.is_profile_valid(): profile check disabled")
            error = None
        elif (
            self.config.dryrun_profilename and profile == self.config.dryrun_profilename
        ):
            self.logger.info(
                "Order.is_profile_valid(): dryrun profile '%s' submitted",
                profile,
            )
            error = None
        else:
            if profile in self.config.profiles:
                error = None
            else:
                self.logger.warning(
                    "Profile '%s' is not valid. Ignoring submitted profile.", profile
                )
                # cover cornercase, where we have only one profile configured, and the submitted profile is not valid
                # in this case we overwrite the submitted profile silently
                # multi-handler EAB lists must not rewrite: the new name can route to another CA
                if (
                    len(self.config.profiles.keys()) == 1
                    and not self._eab_mapping_blocks_profile_rewrite()
                ):
                    self.logger.info(
                        "Only one profile configured. Overwriting submitted profile '%s' with '%s'.",
                        profile,
                        next(iter(self.config.profiles.keys())),
                    )
                    error = None

        self.logger.debug("Order.is_profile_valid() ended with %s", error)
        return error

    def _add_order_and_authorizations(
        self,
        data_dic: Dict[str, str],
        auth_dic: Dict[str, str],
        payload: Dict[str, str],
        error: Optional[str] = None,
    ) -> Tuple[str, Dict[str, str]]:
        """Add order and its authorizations to the database. Returns error message or None."""
        self.logger.debug("Order._add_order_and_authorizations()")

        with span("acme.order.create") as order_span:
            create_exc: Optional[Exception] = None
            try:
                oid = self.repository.add_order(data_dic)
            except Exception as err_:
                create_exc = err_
                self.logger.critical(f"{DB_ERROR_MSG}: failed to add order: %s", err_)
                oid = None

            if not error:
                error = self._add_authorizations_to_db(oid, payload, auth_dic)
            if create_exc is not None:
                set_span_outcome(order_span, "error", create_exc)
            else:
                set_span_outcome(
                    order_span, "failure" if error or not oid else "success"
                )
            order_name = data_dic.get("name")
            if order_name:
                order_span.set_attribute("acme.order_name", str(order_name))

        self.logger.debug("Order._add_order_and_authorizations() ended with %s", error)
        return error

    def add_profile_to_order(
        self, data_dic: Dict[str, str], payload: Dict[str, str]
    ) -> Tuple[str, Dict[str, str]]:
        """Add a profile to the order if valid."""
        self.logger.debug("Order.add_profile_to_order(%s)", data_dic)
        error = self.is_profile_valid(payload["profile"])
        if not error:
            if self.config.profiles:
                profile = payload["profile"]
                if (
                    not self.config.profiles_check_disable
                    and profile not in self.config.profiles
                    and not (
                        self.config.dryrun_profilename
                        and self.config.dryrun_profilename == profile
                    )
                    and len(self.config.profiles.keys()) == 1
                    and not self._eab_mapping_blocks_profile_rewrite()
                ):
                    profile = next(iter(self.config.profiles.keys()))
                    self.logger.info(
                        "Order.add_profile_to_order(): overwriting submitted profile '%s' with '%s'.",
                        payload["profile"],
                        profile,
                    )

                data_dic["profile"] = profile
            elif (
                self.config.dryrun_profilename
                and self.config.dryrun_profilename == payload["profile"]
            ):
                self.logger.debug(
                    "Order.add_profile_to_order(): adding dryrun profile to order"
                )
                data_dic["profile"] = payload["profile"]
            else:
                self.logger.warning(
                    "Ignore submitted profile '%s' as no profiles are configured.",
                    payload["profile"],
                )
        self.logger.debug("Order.add_profile_to_order() ended with %s", error)
        return error, data_dic

    def _apply_eab_profile(self, account_name: str) -> Optional[str]:
        """Apply EAB profile settings to the order configuration.

        An account which cannot be read yields an error: its eab_kid is not
        known, which differs from having none, so the global settings must
        not be applied in its place.
        """
        self.logger.debug(
            "Order._apply_eab_profile() - apply eab profile setting for account %s",
            account_name,
        )
        self.config.eab_profile_mapping_applied = False

        if not self.config.eab_profiling:
            return None

        try:
            account_dic = self.repository.account_lookup("name", account_name)
        except Exception as err_:
            self.logger.critical(
                f"{DB_ERROR_MSG}: failed to look up account list: %s", err_
            )
            account_dic = {}

        if not account_dic:
            self.logger.error("EAB kid lookup for account %s failed.", account_name)
            return self.error_msg_dic["serverinternal"]

        eab_kid = account_dic.get("eab_kid")

        if not eab_kid:
            return None

        from acme2certifier.acme_srv.helpers.eab_profile import (  # pylint: disable=C0415
            EabProfileLookupError,
            eab_profile_kid_entry_require,
        )

        try:
            with self.config.eab_handler(self.logger) as eab_handler:
                profile_dic = eab_handler.key_file_load()
                eab_profile_kid_entry_require(profile_dic, eab_kid)
                # load allowed_iplist and allowed_domainlist from eab profile if specified
                self.config.allowed_iplist = self._load_eab_profile_param(
                    profile_dic, eab_kid, "allowed_iplist", self.config.allowed_iplist
                )
                self.config.allowed_domainlist = self._load_eab_profile_param(
                    profile_dic,
                    eab_kid,
                    "allowed_domainlist",
                    self.config.allowed_domainlist,
                )
                self.config.wildcard_certificate_disable = eab_profile_as_bool(
                    self._load_eab_profile_param(
                        profile_dic,
                        eab_kid,
                        "wildcard_certificate_disable",
                        self.config.wildcard_certificate_disable,
                    ),
                    default=bool(self.config.wildcard_certificate_disable),
                )
                self.config.allow_shortname_from_fqdn = eab_profile_as_bool(
                    self._load_eab_profile_param(
                        profile_dic,
                        eab_kid,
                        "allow_shortname_from_fqdn",
                        self.config.allow_shortname_from_fqdn,
                    ),
                    default=bool(self.config.allow_shortname_from_fqdn),
                )
                self.config.shortname_denylist = self._load_eab_profile_param(
                    profile_dic,
                    eab_kid,
                    "shortname_denylist",
                    self.config.shortname_denylist,
                )
                eab_skip_shortname_chal = self._load_eab_profile_param(
                    profile_dic,
                    eab_kid,
                    "allow_shortname_without_challenge_validation",
                    None,
                )
                if eab_skip_shortname_chal is not None:
                    self.config.allow_shortname_without_challenge_validation = (
                        shortname_without_challenge_validation_decide(
                            self.logger,
                            eab_profile_as_bool(
                                eab_skip_shortname_chal,
                                default=False,
                            ),
                            source=f"[Order/EAB kid={eab_kid}]",
                        )
                    )
                warn_shortname_without_domainlist(
                    self.logger,
                    self.config.allow_shortname_from_fqdn,
                    self.config.allowed_domainlist,
                )
                self.config.ca_error_details_forward = eab_profile_as_bool(
                    self._load_eab_profile_param(
                        profile_dic,
                        eab_kid,
                        "ca_error_details_forward",
                        self.config.ca_error_details_forward,
                        section="cahandler",
                    ),
                    default=bool(self.config.ca_error_details_forward),
                )

                # load amd apply profiles from eab profile if specified
                eab_profile_dic = self._load_eab_profile_mapping(profile_dic, eab_kid)
                self._apply_eab_profile_mapping(account_name, eab_profile_dic)

                # load profiles_check_disable from eab profile if specified
                self.config.profiles_check_disable = eab_profile_as_bool(
                    self._load_eab_profile_param(
                        profile_dic,
                        eab_kid,
                        "profiles_check_disable",
                        self.config.profiles_check_disable,
                    ),
                    default=bool(self.config.profiles_check_disable),
                )

        except EabProfileLookupError as err:
            self.logger.error(
                "Failed to look up EAB profile for Account %s: %s",
                account_name,
                err,
            )
            return self.error_msg_dic["serverinternal"]
        except Exception as err:
            self.logger.error(
                "Failed to process EAB profile for Account %s (kid: %s): %s",
                account_name,
                eab_kid,
                err,
            )
        return None

    def _profile_mapping_fields(self) -> List[str]:
        """Return the profile mapping field(s) from the configuration as a list."""
        mapping_field = self.config.profile_mapping_field
        if not mapping_field:
            return []
        if isinstance(mapping_field, str):
            return [mapping_field]
        return list(mapping_field)

    def _eab_mapping_blocks_profile_rewrite(self) -> bool:
        """True when a multi-handler EAB list must refuse a mismatched profile."""
        return bool(
            self.config.multi_handler and self.config.eab_profile_mapping_applied
        )

    def _config_multi_handler(self, config_dic: Any) -> bool:
        """Return True if [CAhandler] multi_handler is enabled."""
        if not config_dic or "CAhandler" not in config_dic:
            return False
        try:
            getboolean = getattr(config_dic, "getboolean", None)
            if callable(getboolean):
                return bool(getboolean("CAhandler", "multi_handler", fallback=False))
            value = config_dic["CAhandler"].get("multi_handler", False)
        except Exception:
            return False
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in ("true", "1", "yes", "on")

    def _load_eab_profile_mapping(self, profile_dic, eab_kid) -> Dict[str, bool]:
        """Load and normalize profile mapping from EAB profile."""
        eab_profile_dic: Dict[str, bool] = {}
        for mapping_field in self._profile_mapping_fields():
            eab_profile = self._load_eab_profile_param(
                profile_dic,
                eab_kid,
                mapping_field,
                None,
            )
            # strings stay handler attribute overrides in multi-handler mode
            if self.config.multi_handler and isinstance(eab_profile, str):
                continue
            eab_profile_dic.update(self._profile_mapping_to_dict(eab_profile))
        return eab_profile_dic

    def _apply_eab_profile_mapping(
        self, account_name: str, eab_profile_dic: Dict[str, bool]
    ) -> None:
        """Overwrite configured profiles with EAB profile mapping if provided."""
        if eab_profile_dic:
            self.logger.debug(
                "Order._apply_eab_profile() - overwrite profile information from eab profile for account %s",
                account_name,
            )
            self.config.profiles = eab_profile_dic
            self.config.eab_profile_mapping_applied = True
            if self.config.profiles_check_disable:
                self.logger.debug(
                    "Order._apply_eab_profile() - enabling profile validation because EAB profile mapping is present"
                )
                self.config.profiles_check_disable = False

    def _profile_mapping_to_dict(self, profile_value) -> Dict[str, bool]:
        """Normalize profile mapping value to dict keys."""
        if profile_value is None:
            return {}

        if isinstance(profile_value, str):
            key = profile_value.strip()
            return {key: True} if key else {}

        if isinstance(profile_value, list):
            return {
                str(item).strip(): True
                for item in profile_value
                if item is not None and str(item).strip()
            }

        if isinstance(profile_value, dict):
            # already in target format
            return profile_value

        self.logger.warning(
            "Unsupported profile mapping type: %s",
            type(profile_value).__name__,
        )
        return {}

    def _corr_suffix(
        self,
        account_name: Optional[str] = None,
        order_name: Optional[str] = None,
    ) -> str:
        """Build optional account/order correlation suffix for ops log lines."""
        parts: List[str] = []
        if account_name:
            parts.append(f"account={account_name}")
        if order_name:
            parts.append(f"order={order_name}")
        return f" {' '.join(parts)}" if parts else ""

    def create_order(
        self, payload: Dict[str, str], account_name: str
    ) -> Tuple[str, str, str, Dict[str, str], str]:
        """Create a new order and add it to the database."""
        self.logger.debug("Order.create_order(%s)", account_name)

        error = None
        detail = None
        auth_dic = {}
        order_name = generate_random_string(self.logger, 12)
        expires = uts_now() + self.config.validity

        # apply eab profiling if enabled
        if self.config.eab_profiling and self.config.eab_handler:
            error = self._apply_eab_profile(account_name)

        if error:
            # the identifiers must not be validated with the global settings
            self.logger.warning(
                "Order create failed: EAB profile lookup failed account=%s",
                account_name,
            )
        elif "identifiers" in payload:
            data_dic = {"status": 2, "expires": expires, "account": account_name}
            data_dic["name"] = order_name
            # check the same type/value list that is stored
            identifiers = self._identifiers_for_persistence(payload["identifiers"])
            data_dic["identifiers"] = json.dumps(identifiers)
            error, detail = self._check_identifiers_validity(
                identifiers,
                account_name=account_name,
                order_name=order_name,
            )
            if error:
                data_dic["status"] = 1
            else:
                if "profile" in payload:
                    error, data_dic = self.add_profile_to_order(data_dic, payload)
                    if error == self.error_msg_dic["invalidprofile"]:
                        detail = "Invalid profile specified"
            error = self._add_order_and_authorizations(
                data_dic, auth_dic, payload, error
            )
        else:
            self.logger.warning(
                "Order create failed: missing identifiers account=%s",
                account_name,
            )
            error = self.error_msg_dic["unsupportedidentifier"]

        self.logger.debug("Order.create_order() ended")
        return (error, detail, order_name, auth_dic, uts_to_date_utc(expires))

    def _load_eab_profile_param(
        self, profile_dic, eab_kid, param_name, default=None, section="order"
    ):
        """Helper to load allowed_iplist or allowed_domainlist from EAB profile."""
        from acme2certifier.acme_srv.helpers.eab_profile import (  # pylint: disable=C0415
            eab_profile_kid_entry_get,
        )

        profile_entry = eab_profile_kid_entry_get(profile_dic, eab_kid)
        order_cfg = profile_entry.get(section, {})
        if not isinstance(order_cfg, dict):
            order_cfg = {}

        # Prefer order section and honor explicit falsy values like False or []
        if param_name in order_cfg:
            value = order_cfg.get(param_name)
            self.logger.debug(
                "Order._load_eab_profile_param() - apply %s from eab profile.",
                param_name,
            )
            return value

        # Backward compatibility for deprecated cahandler section
        if section == "order":
            cahandler_cfg = profile_entry.get("cahandler", {})
            if not isinstance(cahandler_cfg, dict):
                cahandler_cfg = {}
            if param_name in cahandler_cfg:
                value = cahandler_cfg.get(param_name)
                if param_name not in self._profile_mapping_fields():
                    self.logger.warning(
                        "%s parameter found in cahandler section of the eab-profile - this is deprecated, please use the order section",
                        param_name,
                    )
                self.logger.debug(
                    "Order._load_eab_profile_param() - apply %s from eab profile.",
                    param_name,
                )
                return value

        return default

    def _load_header_info_config(self, config_dic: Any):
        """Load header info list from config file."""
        self.logger.debug("Order._load_header_info_config()")
        if "Order" in config_dic and "header_info_list" in config_dic["Order"]:
            try:
                self.config.header_info_list = json.loads(
                    config_dic["Order"]["header_info_list"]
                )
            except Exception as err_:
                self.logger.warning(
                    "Failed to parse header_info_list from configuration: %s",
                    err_,
                )
        self.logger.debug("Order._load_header_info_config() ended")

    def _load_order_config(self, config_dic: Any):
        """Load order-related configuration from file."""
        self.logger.debug("Order._load_order_config()")
        self.config.legacy_acme_get = config_dic.getboolean(
            "DEFAULT", "legacy_acme_get", fallback=False
        )
        if "Challenge" in config_dic:
            self.config.sectigo_sim = sectigo_sim_decide(
                self.logger,
                config_dic.getboolean("Challenge", "sectigo_sim", fallback=False),
            )
        if "Account" in config_dic:
            self.config.p256_account_key_deny = config_dic.getboolean(
                "Account", "p256_account_key_deny", fallback=False
            )
        if "Order" in config_dic:
            self.config.tnauthlist_support = config_dic.getboolean(
                "Order", "tnauthlist_support", fallback=False
            )
            self.config.email_identifier_support = config_dic.getboolean(
                "Order", "email_identifier_support", fallback=False
            )
            self.config.email_identifier_rewrite = config_dic.getboolean(
                "Order", "email_identifier_rewrite", fallback=False
            )
            self.config.expiry_check_disable = config_dic.getboolean(
                "Order", "expiry_check_disable", fallback=False
            )
            self.config.idempotent_finalize = config_dic.getboolean(
                "Order", "idempotent_finalize", fallback=False
            )
            self.config.wildcard_certificate_disable = config_dic.getboolean(
                "Order", "wildcard_certificate_disable", fallback=False
            )
            self.config.allow_shortname_from_fqdn = config_dic.getboolean(
                "Order", "allow_shortname_from_fqdn", fallback=False
            )
            self.config.allow_shortname_without_challenge_validation = (
                shortname_without_challenge_validation_decide(
                    self.logger,
                    config_dic.getboolean(
                        "Order",
                        "allow_shortname_without_challenge_validation",
                        fallback=False,
                    ),
                )
            )
            self.config.ca_error_details_forward = config_dic.getboolean(
                "CAhandler", "ca_error_details_forward", fallback=False
            )

            try:
                self.config.retry_after = int(
                    config_dic.get(
                        "Order", "retry_after_timeout", fallback=self.config.retry_after
                    )
                )
            except Exception:
                self.logger.warning(
                    "Failed to parse retry_after from configuration: %s",
                    config_dic["Order"].get("retry_after_timeout", None),
                )
            try:
                self.config.validity = int(
                    config_dic.get("Order", "validity", fallback=self.config.validity)
                )
            except Exception:
                self.logger.warning(
                    "Failed to parse validity from configuration: %s",
                    config_dic["Order"].get("validity", None),
                )
            try:
                self.config.identifier_limit = int(
                    config_dic.get("Order", "identifier_limit", fallback=20)
                )
            except Exception:
                self.logger.warning(
                    "Failed to parse identifier_limit from configuration: %s",
                    config_dic["Order"].get("identifier_limit", None),
                )

        # dryrun / dryrun_profile live in [DEFAULT] and must load without [Order]
        _not_used, self.config.dryrun_profilename = config_dryrun_load(
            self.logger, config_dic
        )

        self.logger.debug("Order._load_order_config() ended")

    def _load_profile_config(self, config_dic: Any):
        """Load profiles from file or database."""
        self.logger.debug("Order._load_profile_config()")
        self._load_profiles_from_config(config_dic)
        self._load_profiles_from_db_if_sync(config_dic)
        self._maybe_disable_profile_check(config_dic)
        self.logger.debug("Order._load_profile_config() ended")

    def _load_profiles_from_config(self, config_dic: Any):
        """Load profiles from configuration file."""
        if "Order" in config_dic and "profiles" in config_dic["Order"]:
            self.logger.debug("Order._config_load(): profile check enabled")
            self.config.profiles_check_disable = False
            self.config.profiles = config_profile_load(self.logger, config_dic)

    def _load_profiles_from_db_if_sync(self, config_dic: Any):
        """Load profiles from database if profiles_sync is set."""
        if "CAhandler" in config_dic and "profiles_sync" in config_dic["CAhandler"]:
            self.config.profiles_sync = config_dic.getboolean(
                "CAhandler", "profiles_sync", fallback=False
            )
            if self.config.profiles_sync and self.config.profiles:
                # a profile list from acme_srv.cfg switches the profile sync off,
                # same rule as in Directory._validate_profiles_sync(). Otherwise a
                # list left in the database by a previous sync would override it
                self.logger.debug(
                    "Order._config_load(): profiles configured via acme_srv.cfg. Disabling profile sync."
                )
                self.config.profiles_sync = False
            if self.config.profiles_sync:
                self.logger.debug(
                    "Order._config_load(): profile_sync set. Loading profiles"
                )
                try:
                    profiles = self.repository.hkparameter_get("profiles")
                except Exception as err:
                    self.logger.critical(
                        f"{DB_ERROR_MSG}: failed to get profile list: %s", err
                    )
                    profiles = None
                if profiles:
                    self._set_profiles_from_db(profiles)

    def _set_profiles_from_db(self, profiles):
        """Set profiles from database string."""
        try:
            profile_dic = json.loads(profiles).get("profiles") or {}
            if not isinstance(profile_dic, dict):
                raise ValueError("profiles is not a JSON object")
            self.config.profiles = profile_dic
        except Exception as err_:
            self.logger.error(
                "Error when loading the profiles parameter from database: %s", err_
            )

    def _maybe_disable_profile_check(self, config_dic: Any):
        """Disable profile check"""
        if self.config.profiles:
            # synchronized profiles exist without an [Order] section
            self.config.profiles_check_disable = config_dic.getboolean(
                "Order", "profiles_check_disable", fallback=False
            )

    def _load_configuration(self):
        """Load all configuration from file."""
        self.logger.debug("Order._load_configuration()")
        config_dic = self.config_dic if self.config_dic is not None else load_config()
        # load order config
        self._load_order_config(config_dic)
        self._load_header_info_config(config_dic)
        if "Authorization" in config_dic:
            try:
                self.config.authz_validity = int(
                    config_dic.get(
                        "Authorization", "validity", fallback=self.config.authz_validity
                    )
                )
            except Exception:
                self.logger.warning(
                    "Failed to parse authz validity from configuration: %s",
                    config_dic["Authorization"].get("validity", None),
                )
        if "Directory" in config_dic and "url_prefix" in config_dic["Directory"]:
            self.path_dic = {
                k: config_dic["Directory"]["url_prefix"] + v
                for k, v in self.path_dic.items()
            }
        self._load_profile_config(config_dic)

        # load allowed domainlist
        self.config.allowed_domainlist = config_allowed_domainlist_load(
            self.logger, config_dic
        )
        # load allowed iplist
        self.config.allowed_iplist = config_allowed_iplist_load(self.logger, config_dic)
        # load shortname denylist (used with allow_shortname_from_fqdn)
        self.config.shortname_denylist = config_shortname_denylist_load(
            self.logger, config_dic
        )
        warn_shortname_without_domainlist(
            self.logger,
            self.config.allow_shortname_from_fqdn,
            self.config.allowed_domainlist,
        )
        # load profiling
        (
            self.config.eab_profiling,
            self.config.eab_handler,
        ) = config_eab_profile_load(self.logger, config_dic)

        self.config.multi_handler = self._config_multi_handler(config_dic)
        self.config.profile_mapping_field = self._load_profile_mapping_field(config_dic)

        self.logger.debug("Order._load_configuration() ended.")

    def _load_profile_mapping_field(
        self, config_dic: Any
    ) -> Union[str, List[str], None]:
        """Load profile mapping field(s) from configuration."""
        self.logger.debug("Order._load_profile_mapping_field()")
        if self._config_multi_handler(config_dic):
            # [CAhandler] names no module in multi-handler mode, so
            # ca_handler_load() has nothing to return. Which handler enrolls is
            # decided per order: take the mapping field of every registered one.
            registry = CAHandlerRegistry(self.logger).load(config_dic)
            mapping_fields = {
                self._profile_mapping_field_get(entry["module"])
                for entry in registry.handlers.values()
            }
            mapping_field_list = sorted(field_ for field_ in mapping_fields if field_)
            self.logger.debug(
                "Order._load_profile_mapping_field() - multi_handler enabled: profile_mapping_fields %s loaded",
                mapping_field_list,
            )
            return mapping_field_list or None

        ca_handler_module = ca_handler_load(self.logger, config_dic)
        return self._profile_mapping_field_get(ca_handler_module)

    def _profile_mapping_field_get(self, ca_handler_module: Any) -> Optional[str]:
        """Get profile mapping field from a CA handler module."""
        if not ca_handler_module:
            return None

        # Backward compatibility: allow module-level definition.
        if hasattr(ca_handler_module, "profile_mapping_field"):
            mapping_field = getattr(ca_handler_module, "profile_mapping_field")
            self.logger.debug(
                "Order._load_profile_mapping_field() - profile_mapping_field '%s' loaded from CA handler module",
                mapping_field,
            )
            return mapping_field

        ca_handler_class = getattr(ca_handler_module, "CAhandler", None)
        if not ca_handler_class:
            return None

        # Best effort: try instance attributes, but never fail startup on constructor issues.
        ca_handler_obj = None
        try:
            ca_handler_obj = ca_handler_class(logger=self.logger)
        except TypeError:
            try:
                ca_handler_obj = ca_handler_class()
            except Exception as err_:
                self.logger.warning(
                    "Order._load_profile_mapping_field() - failed to instantiate CAhandler without logger: %s",
                    err_,
                )
        except Exception as err_:
            self.logger.warning(
                "Order._load_profile_mapping_field() - failed to instantiate CAhandler with logger: %s",
                err_,
            )

        if ca_handler_obj:
            mapping_field = getattr(ca_handler_obj, "profile_mapping_field", None)
            if mapping_field:
                self.logger.debug(
                    "Order._load_profile_mapping_field() - profile_mapping_field '%s' loaded from CAhandler instance",
                    mapping_field,
                )
                return mapping_field

        # Check for class-level attribute if instance attribute is not found
        mapping_field = getattr(ca_handler_class, "profile_mapping_field", None)
        if mapping_field:
            self.logger.debug(
                "Order._load_profile_mapping_field() - profile_mapping_field '%s' loaded from CAhandler class",
                mapping_field,
            )
            return mapping_field

        return None

    def _name_get(self, url: str) -> str:
        """get ordername"""
        self.logger.debug("Order._name_get(%s)", url)

        url_dic = parse_url(self.logger, url)
        order_name = url_dic["path"].replace(self.path_dic["order_path"], "")
        if "/" in order_name:
            order_name, _sinin = order_name.split("/", 1)
        self.logger.debug("Order._name_get() ended")
        return order_name

    def are_identifiers_allowed(
        self,
        identifiers_list: List[str],
        account_name: Optional[str] = None,
        order_name: Optional[str] = None,
    ) -> Tuple[str, str]:
        """Check if the provided identifiers are allowed."""
        self.logger.debug("Order.are_identifiers_allowed()")
        error = None
        detail = None
        allowed_identifiers = self._get_allowed_identifier_types()
        dns_siblings = self._dns_identifier_values(identifiers_list)
        for identifier in identifiers_list:
            error, detail = self._check_single_identifier(
                identifier,
                allowed_identifiers,
                account_name=account_name,
                order_name=order_name,
                dns_siblings=dns_siblings,
            )
            if error:
                break
        self.logger.debug("Order.are_identifiers_allowed() ended with: %s", error)
        return error, detail

    @staticmethod
    def _dns_identifier_values(identifiers_list: List[dict]) -> List[str]:
        """Collect DNS identifier values from an order identifier list."""
        values: List[str] = []
        for identifier in identifiers_list or []:
            if not isinstance(identifier, dict):
                continue
            if identifier.get("type", "").lower() != "dns":
                continue
            value = identifier.get("value")
            if value:
                values.append(value)
        return values

    def _get_allowed_identifier_types(self) -> List[str]:
        allowed = ["dns", "ip"]
        if self.config.tnauthlist_support:
            allowed.append("tnauthlist")
        if self.config.email_identifier_support:
            allowed.append("email")
        return allowed

    def _check_single_identifier(
        self,
        identifier: dict,
        allowed_identifiers: List[str],
        account_name: Optional[str] = None,
        order_name: Optional[str] = None,
        dns_siblings: Optional[List[str]] = None,
    ) -> Tuple[str, str]:
        """Check if a single identifier is allowed."""
        self.logger.debug("Order._check_single_identifier(%s)", identifier)

        error = self._validate_identifier_structure(
            identifier, account_name=account_name, order_name=order_name
        )
        if error:
            return error

        id_type = identifier["type"].lower()

        error = self._validate_identifier_type_supported(
            identifier["type"],
            id_type,
            allowed_identifiers,
            account_name=account_name,
            order_name=order_name,
        )
        if error:
            return error

        error = self._validate_identifier_value(
            identifier,
            id_type,
            account_name=account_name,
            order_name=order_name,
        )
        if error:
            return error

        if id_type == "dns":
            return self._validate_dns_identifier_policy(
                identifier,
                account_name=account_name,
                order_name=order_name,
                dns_siblings=dns_siblings,
            )

        if id_type == "ip":
            return self._validate_ip_identifier_policy(
                identifier, account_name=account_name, order_name=order_name
            )

        if id_type == "email":
            return self._validate_email_identifier_policy(
                identifier, account_name=account_name, order_name=order_name
            )

        return None, None

    def _validate_identifier_structure(
        self,
        identifier: dict,
        account_name: Optional[str] = None,
        order_name: Optional[str] = None,
    ) -> Optional[Tuple[str, str]]:
        """Validate mandatory identifier fields are present."""
        corr = self._corr_suffix(account_name, order_name)
        if "type" not in identifier:
            self.logger.error("Identifier type is missing%s", corr)
            return self.error_msg_dic["malformed"], "Identifier type is missing"

        if "value" not in identifier:
            self.logger.error("Identifier value is missing%s", corr)
            return self.error_msg_dic["malformed"], "Identifier value is missing"

        return None

    def _validate_identifier_type_supported(
        self,
        identifier_type: str,
        id_type: str,
        allowed_identifiers: List[str],
        account_name: Optional[str] = None,
        order_name: Optional[str] = None,
    ) -> Optional[Tuple[str, str]]:
        """Validate identifier type is supported."""
        if id_type in allowed_identifiers:
            return None

        self.logger.error(
            "Identifier type %s not supported%s",
            identifier_type,
            self._corr_suffix(account_name, order_name),
        )
        return (
            self.error_msg_dic["unsupportedidentifier"],
            f"Identifier type {identifier_type} not supported",
        )

    def _validate_identifier_value(
        self,
        identifier: dict,
        id_type: str,
        account_name: Optional[str] = None,
        order_name: Optional[str] = None,
    ) -> Optional[Tuple[str, str]]:
        """Validate identifier value format."""
        if validate_identifier(
            self.logger,
            id_type,
            identifier["value"],
            self.config.tnauthlist_support,
        ):
            return None

        self.logger.error(
            "Identifier value %s not allowed for type %s%s",
            identifier["value"],
            identifier["type"],
            self._corr_suffix(account_name, order_name),
        )
        return (
            self.error_msg_dic["rejectedidentifier"],
            f'identifier value {identifier["value"]} not allowed',
        )

    def _validate_dns_identifier_policy(
        self,
        identifier: dict,
        account_name: Optional[str] = None,
        order_name: Optional[str] = None,
        dns_siblings: Optional[List[str]] = None,
    ) -> Tuple[Optional[str], Optional[str]]:
        """Validate DNS-specific policy constraints."""
        corr = self._corr_suffix(account_name, order_name)
        if self.config.wildcard_certificate_disable and identifier["value"].startswith(
            "*."
        ):
            self.logger.error(
                "Wildcard identifier %s not allowed by configuration%s",
                identifier["value"],
                corr,
            )
            return (
                self.error_msg_dic["rejectedidentifier"],
                f'Wildcard identifier {identifier["value"]} not allowed',
            )

        if not self.config.allowed_domainlist:
            return None, None

        domain_allowed = self._is_domain_allowed_for_identifier(identifier)
        if domain_allowed:
            return None, None

        if self._is_shortname_allowed_for_identifier(identifier, dns_siblings):
            return None, None

        self.logger.error(
            "FQDN/SAN %s not allowed by configuration%s",
            identifier["value"],
            corr,
        )
        return (
            self.error_msg_dic["rejectedidentifier"],
            f'FQDN/SAN {identifier["value"]} not allowed by configuration',
        )

    def _is_shortname_allowed_for_identifier(
        self,
        identifier: dict,
        dns_siblings: Optional[List[str]] = None,
    ) -> bool:
        """Allow single-label DNS name when covered by an allowed sibling FQDN."""
        value = identifier.get("value", "")
        self.logger.debug(
            "Order._is_shortname_allowed_for_identifier(%s, allow=%s)",
            value,
            self.config.allow_shortname_from_fqdn,
        )
        if not self.config.allow_shortname_from_fqdn:
            self.logger.debug(
                "Order._is_shortname_allowed_for_identifier() ended with False"
            )
            return False
        if not is_single_label_name(self.logger, value):
            self.logger.debug(
                "Order._is_shortname_allowed_for_identifier() ended with False"
            )
            return False
        if is_shortname_denied(self.logger, value, self.config.shortname_denylist):
            self.logger.debug(
                "Order._is_shortname_allowed_for_identifier() ended with False (denylist)"
            )
            return False
        result = shortname_covered_by_siblings(
            self.logger,
            value,
            dns_siblings or [],
            self.config.allowed_domainlist,
        )
        self.logger.debug(
            "Order._is_shortname_allowed_for_identifier() ended with %s", result
        )
        return result

    def _is_domain_allowed_for_identifier(self, identifier: dict) -> bool:
        """Check allowlist for DNS identifiers against the identifier value alone."""
        # Wildcard intent lives in the value itself: a leading "*." (RFC 8555).
        # Any other member of the identifier is client input and must never widen policy.
        domain_value = identifier["value"]

        self.logger.debug(
            "Order._check_single_identifier() - Evaluating allowed_domainlist for value='%s'",
            domain_value,
        )

        domain_allowed = is_domain_whitelisted(
            self.logger,
            domain_value,
            self.config.allowed_domainlist,
        )

        self.logger.debug(
            "Order._check_single_identifier() - allowed_domainlist check result for value='%s': %s",
            domain_value,
            domain_allowed,
        )

        return domain_allowed

    def _validate_ip_identifier_policy(
        self,
        identifier: dict,
        account_name: Optional[str] = None,
        order_name: Optional[str] = None,
    ) -> Tuple[Optional[str], Optional[str]]:
        """Validate IP-specific policy constraints."""
        if not self.config.allowed_iplist:
            return None, None

        if is_ip_whitelisted(
            self.logger,
            identifier["value"],
            self.config.allowed_iplist,
        ):
            return None, None

        self.logger.error(
            "IP address %s not allowed by configuration%s",
            identifier["value"],
            self._corr_suffix(account_name, order_name),
        )
        return (
            self.error_msg_dic["rejectedidentifier"],
            f'IP address {identifier["value"]} not allowed by configuration',
        )

    def _validate_email_identifier_policy(
        self,
        identifier: dict,
        account_name: Optional[str] = None,
        order_name: Optional[str] = None,
    ) -> Tuple[Optional[str], Optional[str]]:
        """Validate email-specific policy constraints."""
        if not self.config.allowed_domainlist:
            return None, None

        # same rule as allowed_domainlist_check() applies to the email SANs
        # of a CSR: the part behind the last @ has to be on the list
        _email_name, separator, email_domain = identifier["value"].rpartition("@")
        if separator and is_domain_whitelisted(
            self.logger,
            email_domain,
            self.config.allowed_domainlist,
        ):
            return None, None

        self.logger.error(
            "Email address %s not allowed by configuration%s",
            identifier["value"],
            self._corr_suffix(account_name, order_name),
        )
        return (
            self.error_msg_dic["rejectedidentifier"],
            f'Email address {identifier["value"]} not allowed by configuration',
        )

    def _rewrite_email_identifiers(
        self, identifiers_list: List[Dict[str, str]]
    ) -> List[Dict[str, str]]:
        """Rewrite DNS identifiers with @ to email identifiers."""
        self.logger.debug("Order._rewrite_email_identifiers()")

        if (
            self.config.email_identifier_support
            and self.config.email_identifier_rewrite
        ):
            identifiers_modified = []
            for ident in identifiers_list:
                if (
                    "type" in ident
                    and "value" in ident
                    and ident["type"].lower() == "dns"
                    and "@" in ident["value"]
                ):
                    self.logger.info(
                        "Rewrite DNS identifier '%s' to email identifier",
                        ident["value"],
                    )
                    ident["type"] = "email"
                identifiers_modified.append(ident)
        else:
            identifiers_modified = identifiers_list

        self.logger.debug("Order._rewrite_email_identifiers() ended")
        return identifiers_modified

    def _check_identifier_limit(
        self,
        identifiers_list: List[str],
        account_name: Optional[str] = None,
        order_name: Optional[str] = None,
    ) -> bool:
        """Check and log if identifier limit is exceeded."""
        self.logger.debug("Order._check_identifier_limit()")
        error = False
        if len(identifiers_list) > self.config.identifier_limit:
            self.logger.warning(
                "Number of identifiers %d exceeds limit %d%s",
                len(identifiers_list),
                self.config.identifier_limit,
                self._corr_suffix(account_name, order_name),
            )
            error = True
        return error

    def _check_identifiers_validity(
        self,
        identifiers_list: List[str],
        account_name: Optional[str] = None,
        order_name: Optional[str] = None,
    ) -> Tuple[str, str]:
        """Check validity of identifiers in the order."""
        self.logger.debug("Order._check_identifiers_validity(%s)", identifiers_list)
        # make a deep copy to avoid modifying the original list
        identifiers_list = copy.deepcopy(identifiers_list)

        if identifiers_list and isinstance(identifiers_list, list):

            # rewrite email identifiers if configured
            identifiers_list = self._rewrite_email_identifiers(identifiers_list)

            # check identifier limit
            if self._check_identifier_limit(
                identifiers_list,
                account_name=account_name,
                order_name=order_name,
            ):
                return (
                    self.error_msg_dic["rejectedidentifier"],
                    "identifier limit exceeded",
                )

            # check if identifier types and values are allowed
            error, detail = self.are_identifiers_allowed(
                identifiers_list,
                account_name=account_name,
                order_name=order_name,
            )
            if error:
                self.logger.debug(
                    "Order._check_identifiers_validity() ended with %s:", error
                )
                return error, detail

        else:
            # malformed identifiers list
            self.logger.warning(
                "Order create failed: malformed identifiers list%s",
                self._corr_suffix(account_name, order_name),
            )
            error = self.error_msg_dic["malformed"]
            detail = "malformed identifiers list"

        self.logger.debug("Order._check_identifiers_validity() done with %s:", error)
        return error, detail

    def _get_order_info(self, order_name: str) -> Dict[str, str]:
        """List details of an order. Returns order dict or empty dict on error."""
        self.logger.debug("Order._get_order_info(%s)", order_name)
        try:
            result = self.repository.order_lookup("name", order_name)
        except Exception as err_:
            self.logger.critical(f"{DB_ERROR_MSG}: failed to look up order: %s", err_)
            result = None
        return result

    def _get_order_account_name(self, order_name: str) -> Optional[str]:
        """Return the account that owns an order, or None if missing/unavailable."""
        self.logger.debug("Order._get_order_account_name(%s)", order_name)
        try:
            order_dic = self.repository.order_lookup(
                "name", order_name, vlist=["account__name"]
            )
        except Exception as err_:
            self.logger.critical(
                f"{DB_ERROR_MSG}: failed to look up order account: %s", err_
            )
            raise ResourceOwnershipLookupError(
                f"failed to look up order account for {order_name}"
            ) from err_
        if not order_dic:
            return None
        return order_dic.get("account__name") or order_dic.get("account")

    def _check_order_ownership(
        self, order_name: str, account_name: Optional[str]
    ) -> Tuple[int, str, str]:
        """Verify the requester owns the order."""
        return resolve_resource_ownership(
            self.logger,
            account_name,
            "order",
            order_name,
            lambda: self._get_order_account_name(order_name),
        )

    def _header_info_lookup(self, header: Optional[Dict[str, Any]]) -> str:
        """lookup header information and serialize them in a string"""
        self.logger.debug("Order._header_info_lookup()")

        header_info_dic = {}
        if header and self.config.header_info_list:
            for ele in self.config.header_info_list:
                if ele in header:
                    header_info_dic[ele] = header[ele]

        result = None
        if header_info_dic:
            result = json.dumps(header_info_dic)

        self.logger.debug(
            "Order._header_info_lookup() ended with: %s keys in dic",
            len(header_info_dic.keys()),
        )
        return result

    def _finalize_csr(
        self, order_name: str, payload: Dict[str, str], header: str = None
    ) -> Tuple[int, str, str, str]:
        """Handle CSR finalization for an order"""
        self.logger.debug("Order._finalize_csr(%s)", order_name)

        message = None
        # lookup header information
        header_info = self._header_info_lookup(header)
        # this is a new request
        code, certificate_name, detail = self._process_csr(
            order_name, payload["csr"], header_info
        )

        # change status only if we do not have a poll_identifier (stored in detail variable)
        if code == 200:
            if not detail:
                # update order_status / set to valid
                self.repository.order_update({"name": order_name, "status": "valid"})
        elif certificate_name == "timeout":
            code = 200
            message = certificate_name
        elif certificate_name == "urn:ietf:params:acme:error:rejectedIdentifier":
            code = 401
            message = certificate_name
        elif detail == DRYRUN_ENROLLMENT_SKIPPED_DETAIL:
            message = "urn:ietf:params:acme:error:unauthorized"
        else:
            message = certificate_name
            if not detail:
                detail = ENROLLMENT_FAILED_DETAIL

        self.logger.debug("Order._finalize_csr() ended")
        return (code, message, detail, certificate_name)

    def _finalize_order(
        self, order_name: str, payload: Dict[str, str], header: str = None
    ) -> Tuple[int, str, str, str]:
        """finalize request"""
        self.logger.debug("Order._finalize_order()")

        order_dic = self._get_order_info(order_name)
        status = order_dic.get("status") if order_dic else None

        if status == "ready":
            code, message, detail, certificate_name = self._finalize_ready_order(
                order_name, payload, header
            )
        elif status == "valid" and self.config.idempotent_finalize:
            code, message, detail, certificate_name = self._finalize_valid_order(
                order_name
            )
        else:
            code, message, detail, certificate_name = self._finalize_not_ready_order(
                order_name, status
            )

        self.logger.debug("Order._finalize_order() ended")
        return (code, message, detail, certificate_name)

    def _finalize_ready_order(
        self, order_name: str, payload: Dict[str, str], header: str = None
    ) -> Tuple[int, Optional[str], Optional[str], Optional[str]]:
        """Handle finalize flow for ready orders."""
        if "csr" not in payload:
            self.logger.warning(
                "Order finalize failed: csr missing order=%s",
                order_name,
            )
            return 400, self.error_msg_dic["badcsr"], "csr is missing in payload", None

        if not isinstance(payload["csr"], str):
            self.logger.warning(
                "Order finalize failed: csr is not a string order=%s",
                order_name,
            )
            return 400, self.error_msg_dic["badcsr"], "csr is not a string", None

        try:
            claimed = self.repository.order_update_if_status(
                order_name, "processing", "ready"
            )
        except OrderDatabaseError:
            claimed = 0

        if not claimed:
            return self._finalize_not_ready_order(order_name, "processing")

        if not self._authorizations_valid_for_issuance(order_name):
            self.logger.warning(
                "Order finalize failed: authorizations not valid for issuance order=%s",
                order_name,
            )
            try:
                self.repository.order_update({"name": order_name, "status": "invalid"})
            except OrderDatabaseError:
                pass
            return (
                403,
                self.error_msg_dic["ordernotready"],
                "Order is not ready",
                None,
            )

        return self._finalize_csr(order_name, payload, header)

    def _authorizations_valid_for_issuance(self, order_name: str) -> bool:
        """True when every order authorization is valid and unexpired."""
        self.logger.debug("Order._authorizations_valid_for_issuance(%s)", order_name)
        try:
            authz_list = self.repository.authorization_lookup(
                "order__name",
                order_name,
                ["name", "status__name", "expires"],
            )
        except OrderDatabaseError:
            return False

        if not authz_list:
            return False

        now = uts_now()
        for authz in authz_list:
            if authz.get("status__name") != "valid":
                return False
            expires = authz.get("expires")
            if expires is not None and expires != 0 and expires <= now:
                return False
        return True

    def _finalize_valid_order(
        self, order_name: str
    ) -> Tuple[int, Optional[str], Optional[str], Optional[str]]:
        """Handle idempotent finalize flow when order is already valid."""
        self.logger.debug(
            "Order._finalize_order(): kind of polling request - order is already valid - lookup certificate"
        )

        certificate_name = None
        try:
            cert_dic = self.repository.certificate_lookup("order__name", order_name)
        except Exception as err_:
            self.logger.critical(f"{DB_ERROR_MSG}: Certificate lookup failed: %s", err_)
            cert_dic = {}

        if cert_dic and "name" in cert_dic:
            certificate_name = cert_dic["name"]

        return 200, None, None, certificate_name

    def _finalize_not_ready_order(
        self, order_name: str, status: Optional[str]
    ) -> Tuple[int, str, str, None]:
        """Handle finalize flow for orders that are not ready."""
        self.logger.warning(
            "Order finalize failed: orderNotReady order=%s status=%s",
            order_name,
            status if status is not None else "missing",
        )
        return 403, self.error_msg_dic["ordernotready"], "Order is not ready", None

    def _process_order_request(
        self,
        order_name: str,
        protected: Dict[str, str],
        payload: Dict[str, str],
        header: Optional[str] = None,
    ) -> Tuple[int, str, str, str]:
        """process order"""
        self.logger.debug("Order._process_order_request({%s)", order_name)

        certificate_name = None
        message = None
        detail = None

        if "url" in protected:
            if "finalize" in protected["url"]:
                code, message, detail, certificate_name = self._finalize_order(
                    order_name, payload, header
                )
            else:
                self.logger.debug("polling request()")
                code = 200
                try:
                    cert_dic = self.repository.certificate_lookup(
                        "order__name", order_name
                    )
                except Exception as err_:
                    self.logger.critical(
                        f"{DB_ERROR_MSG}: Certificate lookup failed: %s", err_
                    )
                    cert_dic = {}
                if cert_dic and "name" in cert_dic:
                    certificate_name = cert_dic["name"]
        else:
            code = 400
            message = self.error_msg_dic["malformed"]
            detail = "url is missing in protected"

        self.logger.debug(
            "Order._process_order_request() ended with order:%s %s:%s:%s",
            order_name,
            code,
            message,
            detail,
        )
        return (code, message, detail, certificate_name)

    def _apply_finalize_eab_profile(self, order_name: str) -> Optional[str]:
        """Apply EAB profile for finalize flow when enabled."""
        if not (self.config.eab_profiling and self.config.eab_handler):
            return None

        account_name = self._get_order_account_name(order_name)
        if account_name:
            return self._apply_eab_profile(account_name)
        self.logger.error("EAB kid lookup for order %s failed.", order_name)
        return self.error_msg_dic["serverinternal"]

    def _check_finalize_identifiers(
        self, order_name: str, order_dic: Dict[str, str]
    ) -> Tuple[Optional[str], Optional[str]]:
        """Check the stored order identifiers against the current policy."""
        self.logger.debug("Order._check_finalize_identifiers(%s)", order_name)

        try:
            identifiers = json.loads(order_dic["identifiers"])
        except Exception:
            self.logger.error(
                "Error while parsing the identifiers of order %s", order_name
            )
            identifiers = None

        # the policy in force now may be stricter than when the order was created
        error, detail = self._check_identifiers_validity(
            identifiers, order_name=order_name
        )
        if error:
            self.logger.warning(
                "Order finalize failed: identifiers not allowed by configuration order=%s",
                order_name,
            )
            try:
                self.repository.order_update({"name": order_name, "status": "invalid"})
            except OrderDatabaseError:
                pass

        self.logger.debug("Order._check_finalize_identifiers() ended with %s", error)
        return error, detail

    def _map_csr_enrollment_result(
        self,
        certificate_name: Optional[str],
        error: Optional[str],
        detail: Optional[str],
    ) -> Tuple[int, str, str]:
        """Map CA enrollment result to ACME response tuple."""
        if (
            error == "urn:ietf:params:acme:error:rejectedIdentifier"
            or detail == DRYRUN_ENROLLMENT_SKIPPED_DETAIL
        ):
            return 401, error, detail

        if not error:
            return 200, certificate_name, detail

        if error == self.error_msg_dic["serverinternal"]:
            return 500, error, detail

        return 400, error, detail

    def _reject_invalid_csr(self, order_name: str) -> Tuple[int, str, str]:
        """Invalidate the order when CSR parsing or storage fails."""
        try:
            self.repository.order_update({"name": order_name, "status": "invalid"})
        except OrderDatabaseError:
            pass
        return 400, self.error_msg_dic["badcsr"], "CSR validation failed"

    def _enroll_certificate_for_order(
        self, order_name: str, csr: str, header_info: str
    ) -> Tuple[int, str, str]:
        """Store CSR and perform enrollment for an order."""
        with Certificate(
            self.debug,
            self.server_name,
            self.logger,
            config_dic=self.config_dic,
        ) as certificate:
            certificate.config.ca_error_details_forward = (
                self.config.ca_error_details_forward
            )
            certificate_name = certificate.store_csr(order_name, csr, header_info)
            if not certificate_name:
                return self._reject_invalid_csr(order_name)

            error, detail = certificate.enroll_and_store(
                certificate_name, csr, order_name
            )
            return self._map_csr_enrollment_result(certificate_name, error, detail)

    def _process_csr(
        self, order_name: str, csr: str, header_info: str
    ) -> Tuple[int, str, str]:
        """process certificate signing request"""
        self.logger.debug("Order._process_csr(%s)", order_name)

        order_dic = self._get_order_info(order_name)
        if not order_dic:
            code = 400
            message = self.error_msg_dic["unauthorized"]
            detail = f"order: {order_name} not found"
        else:
            profile_error = self._apply_finalize_eab_profile(order_name)
            if profile_error:
                code = 500
                message = profile_error
                detail = "EAB profile lookup failed"
            else:
                error, detail = self._check_finalize_identifiers(order_name, order_dic)
                if error:
                    code, message, detail = self._map_csr_enrollment_result(
                        None, error, detail
                    )
                else:
                    try:
                        warn_p256_csr_public_key(self.logger, csr, order_name)
                    except CSRParserPanic:
                        return self._reject_invalid_csr(order_name)
                    csr = b64_url_recode(self.logger, csr)
                    code, message, detail = self._enroll_certificate_for_order(
                        order_name, csr, header_info
                    )

        self.logger.debug(
            "Order._process_csr() ended with order:%s %s:{%s:%s",
            order_name,
            code,
            message,
            detail,
        )
        return (code, message, detail)

    def _order_dic_create(self, tmp_dic: Dict[str, str]) -> Dict[str, str]:
        """create order dictionary"""
        self.logger.debug("Order._order_dic_create()")

        order_dic = {}
        if "status" in tmp_dic:
            order_dic["status"] = tmp_dic["status"]
        if "expires" in tmp_dic:
            order_dic["expires"] = uts_to_date_utc(tmp_dic["expires"])
        if "notbefore" in tmp_dic and tmp_dic["notbefore"] != 0:
            order_dic["notBefore"] = uts_to_date_utc(tmp_dic["notbefore"])
        if "notafter" in tmp_dic and tmp_dic["notafter"] != 0:
            order_dic["notAfter"] = uts_to_date_utc(tmp_dic["notafter"])
        if "identifiers" in tmp_dic:
            try:
                order_dic["identifiers"] = json.loads(tmp_dic["identifiers"])
            except Exception:
                self.logger.error(
                    "Error while parsing the identifier %s",
                    tmp_dic["identifiers"],
                )

        self.logger.debug("Order._order_dic_create() ended")
        return order_dic

    def _get_authorization_list(self, order_name: str) -> List[Dict[str, Any]]:
        """Lookup authorization list. Returns list or empty list on error."""
        self.logger.debug("Order._get_authorization_list(%s)", order_name)
        try:
            authz_list = self.repository.authorization_lookup(
                "order__name", order_name, ["name", "status__name"]
            )
        except Exception as err_:
            self.logger.critical(
                f"{DB_ERROR_MSG}: failed to look up authorization list: %s", err_
            )
            authz_list = []
        self.logger.debug("Order._get_authorization_list() ended")
        return authz_list

    def _update_validity_list(
        self,
        authz_list: List[Dict[str, Any]],
        order_dic: Dict[str, str],
        order_name: str,
    ):
        """update validity list and order status"""
        self.logger.debug("Order._update_validity_list()")
        validity_list = []
        for authz in authz_list:
            if "name" in authz:
                order_dic["authorizations"].append(
                    f'{self.server_name}{self.path_dic["authz_path"]}{authz["name"]}'
                )
            if "status__name" in authz:
                if authz["status__name"] == "valid":
                    validity_list.append(True)
                else:
                    validity_list.append(False)

        # update orders status from pending to ready
        if validity_list and "status" in order_dic:
            if False not in validity_list and order_dic["status"] == "pending":
                # status read earlier in the request may be stale
                self.repository.order_update_if_status(order_name, "ready", "pending")

        self.logger.debug("Order.get_order_details() ended")

    def get_order_details(self, order_name: str) -> Dict[str, str]:
        """Show order details based on order name."""
        self.logger.debug("Order.get_order_details(%s)", order_name)

        order_dic = {}
        tmp_dic = self._get_order_info(order_name)
        if tmp_dic:
            # create order dictionary and lookup authorization list
            order_dic = self._order_dic_create(tmp_dic)
            authz_list = self._get_authorization_list(order_name)
            if authz_list:
                order_dic["authorizations"] = []
                # collect status of different authorizations in list and update order status
                self._update_validity_list(authz_list, order_dic, order_name)
        self.logger.debug("Order.get_order_details() ended")
        return order_dic

    def invalidate_expired_orders(
        self, timestamp: int = None
    ) -> Tuple[List[str], List[str]]:
        """Invalidate orders that have expired."""
        self.logger.debug("Order.invalidate_expired_orders(%s)", timestamp)

        if not timestamp:
            timestamp = uts_now()
            self.logger.debug(
                "Order.invalidate_expired_orders(): set timestamp to %s", timestamp
            )

        field_list = [
            "id",
            "name",
            "expires",
            "identifiers",
            "created_at",
            "status__id",
            "status__name",
            "account__id",
            "account__name",
            "account__contact",
        ]
        try:
            order_list = self.repository.orders_invalid_search(
                "expires", timestamp, vlist=field_list, operant="<="
            )
        except Exception as err_:
            self.logger.critical(
                f"{DB_ERROR_MSG}: failed to search for expired orders: %s", err_
            )
            order_list = []
        output_list = []
        for order in order_list:
            # select all orders which are not invalid
            if (
                "name" in order
                and "status__name" in order
                and order["status__name"] != "invalid"
            ):
                # change status and add to output list
                output_list.append(order)
                data_dic = {"name": order["name"], "status": "invalid"}
                try:
                    self.repository.order_update(data_dic)
                except Exception as err_:
                    self.logger.critical(
                        f"{DB_ERROR_MSG}: failed to update order status to invalid: %s",
                        err_,
                    )

        self.logger.debug(
            "Order.invalidate_expired_orders() ended: %s orders identified",
            len(output_list),
        )
        return (field_list, output_list)

    def _warn_p256_account_key(self, account_name: Optional[str]) -> Any:
        """Warn when the account that signed newOrder uses a P-256 key."""
        self.logger.debug("Order._warn_p256_account_key(%s)", account_name)
        if not account_name:
            return
        try:
            account_dic = self.repository.account_lookup("name", account_name)
        except Exception as err_:
            self.logger.debug("Order._warn_p256_account_key() lookup failed: %s", err_)
            return
        if not isinstance(account_dic, dict):
            return
        jwk = account_dic.get("jwk")
        if isinstance(jwk, str):
            try:
                jwk = json.loads(jwk)
            except (TypeError, ValueError):
                return
        warn_p256_account_key(self.logger, jwk, account_name)
        return jwk if isinstance(jwk, dict) else None

    def _p256_new_order_block(
        self, account_name: Optional[str]
    ) -> Optional[Tuple[int, str, str]]:
        """Warn, and reject newOrder when a P-256 account key is forbidden."""
        self.logger.debug("Order._p256_new_order_block(%s)", account_name)
        jwk = self._warn_p256_account_key(account_name)
        if not (self.config.p256_account_key_deny and is_p256_account_jwk(jwk)):
            return None
        self.logger.warning(
            "Order create rejected: P-256 account key account=%s", account_name
        )
        return (
            400,
            self.error_msg_dic["badpubkey"],
            P256_ORDER_KEY_DENIED_DETAIL,
        )

    def _new_order_success_response(
        self,
        order_name: str,
        auth_dic: Dict[str, Any],
        expires: str,
    ) -> Dict[str, Any]:
        """Build the 201 Created body for a new order."""
        response_dic: Dict[str, Any] = {
            "header": {
                "Location": (
                    f'{self.server_name}{self.path_dic["order_path"]}{order_name}'
                )
            },
            "data": {
                "identifiers": [],
                "authorizations": [],
                "status": "pending",
                "expires": expires,
                "finalize": (
                    f'{self.server_name}{self.path_dic["order_path"]}'
                    f"{order_name}/finalize"
                ),
            },
        }
        for auth_name, value in auth_dic.items():
            response_dic["data"]["authorizations"].append(
                f'{self.server_name}{self.path_dic["authz_path"]}{auth_name}'
            )
            response_dic["data"]["identifiers"].append(value)
        return response_dic

    def _initialize_authorizations(self, authz_url_list: List[str]) -> None:
        """Create token, expiry and challenges for the authorizations of a new order.

        Used with legacy_acme_get only: the unauthenticated authorization GET
        never writes, so the account that signed the newOrder request gets its
        authorizations prepared right here instead.
        """
        self.logger.debug("Order._initialize_authorizations()")
        from acme2certifier.acme_srv.authorization import (  # pylint: disable=C0415
            Authorization,
        )

        try:
            with Authorization(
                self.debug, self.server_name, self.logger, config_dic=self.config_dic
            ) as authorization:
                for authz_url in authz_url_list:
                    authorization.get_authorization_details(authz_url)
        except Exception as err_:
            self.logger.error("Failed to initialize authorizations: %s", err_)
        self.logger.debug("Order._initialize_authorizations() ended")

    def _map_create_order_error(
        self, error: str, detail: Optional[str]
    ) -> Tuple[int, str, str]:
        """Map create_order error codes to HTTP status, message, and detail."""
        if error in [
            self.error_msg_dic["rejectedidentifier"],
            self.error_msg_dic["invalidprofile"],
        ]:
            return (
                403,
                error,
                detail or "Some of the requested identifiers got rejected",
            )
        if error == self.error_msg_dic["malformed"]:
            return (
                400,
                error,
                detail or "One of the requested identifiers is not supported",
            )
        return 400, error, "Could not process order"

    def create_from_content(self, content: str) -> Dict[str, str]:
        """new order request (renamed from new)"""
        self.logger.debug("Order.create_from_content()")

        response_dic: Dict[str, Any] = {}
        # check message
        code, message, detail, _protected, payload, account_name = self.message.check(
            content
        )

        if code == 200:
            blocked = self._p256_new_order_block(account_name)
            if blocked:
                code, message, detail = blocked
        if code == 200:
            error, detail, order_name, auth_dic, expires = self.create_order(
                payload, account_name
            )
            if not error:
                code = 201
                response_dic = self._new_order_success_response(
                    order_name, auth_dic, expires
                )
                if self.config.legacy_acme_get:
                    self._initialize_authorizations(
                        response_dic["data"]["authorizations"]
                    )
            else:
                code, message, detail = self._map_create_order_error(error, detail)

        # prepare/enrich response
        response_dic = finish_response(
            self.message,
            response_dic,
            code,
            message,
            detail,
            account_name=account_name,
        )

        self.logger.debug(
            "Order.create_from_content() returns: %s", json.dumps(response_dic)
        )
        return response_dic

    def _parse_order_message(
        self,
        protected: Dict[str, str],
        payload: Dict[str, str],
        header: str = None,
        account_name: Optional[str] = None,
    ) -> Tuple[int, str, str, str, str]:
        """parse new order message"""
        self.logger.debug("Order._parse_order_message()")

        order_name = certificate_name = None
        code = message = detail = None

        if "url" in protected:
            order_name = self._name_get(protected["url"])
            if order_name:
                # Ownership before get_order_details (pending→ready side effect).
                code, message, detail = self._check_order_ownership(
                    order_name, account_name
                )
                if code == 200:
                    order_dic = self.get_order_details(order_name)
                    if order_dic:
                        (
                            code,
                            message,
                            detail,
                            certificate_name,
                        ) = self._process_order_request(
                            order_name, protected, payload, header
                        )
                    else:
                        # Same client error as missing/denied (no existence oracle).
                        self.logger.warning(
                            "Order request failed: order not found order=%s",
                            order_name,
                        )
                        code, message, detail = ownership_unauthorized()
            else:
                self.logger.warning("Order request failed: order name missing")
                code = 400
                message = self.error_msg_dic["malformed"]
                detail = "order name is missing"
        else:
            self.logger.warning("Order request failed: url missing in protected")
            code = 400
            message = self.error_msg_dic["malformed"]
            detail = "url is missing in protected"

        self.logger.debug("Order._parse_order_message() ended with code: %s", code)
        return (code, message, detail, certificate_name, order_name)

    def parse_order_content(self, content: str, header: str = None) -> Dict[str, str]:
        """parse order request (renamed from parse)"""
        self.logger.debug("Order.parse_order_content()")

        response_dic = {}
        # check message
        code, message, detail, protected, payload, account_name = self.message.check(
            content
        )

        if code == 200:
            # invalidate expired orders, but only once the request passed message.check
            if not self.config.expiry_check_disable:
                self.invalidate_expired_orders()

            # parse message
            (
                code,
                message,
                detail,
                certificate_name,
                order_name,
            ) = self._parse_order_message(
                protected, payload, header, account_name=account_name
            )

            if code == 200:
                # create response
                response_dic["header"] = {}
                response_dic["header"][
                    "Location"
                ] = f'{self.server_name}{self.path_dic["order_path"]}{order_name}'
                response_dic["data"] = self.get_order_details(order_name)
                if (
                    "status" in response_dic["data"]
                    and response_dic["data"]["status"] == "processing"
                ):
                    # set retry header as cert issuane is not completed.
                    response_dic["header"]["Retry-After"] = f"{self.config.retry_after}"
                response_dic["data"][
                    "finalize"
                ] = f'{self.server_name}{self.path_dic["order_path"]}{order_name}/finalize'
                # add the path to certificate if order-status is ready
                if (
                    certificate_name
                    and "status" in response_dic["data"]
                    and response_dic["data"]["status"] == "valid"
                ):
                    response_dic["data"][
                        "certificate"
                    ] = f'{self.server_name}{self.path_dic["cert_path"]}{certificate_name}'

        # prepare/enrich response
        response_dic = finish_response(
            self.message,
            response_dic,
            code,
            message,
            detail,
            account_name=account_name,
        )

        self.logger.debug(
            "Order.parse_order_content() returns: %s", json.dumps(response_dic)
        )
        return response_dic

    # === Legacy API Compatibility ===

    def invalidate(self, timestamp: int = None) -> Tuple[List[str], List[str]]:
        """invalidate orders"""
        self.logger.debug(
            "Order.invalidate() - Compatibility wrapper for old method name"
        )
        return self.invalidate_expired_orders(timestamp)

    def new(self, content: str) -> Dict[str, str]:
        """new order request"""
        self.logger.debug("Order.new() - Compatibility wrapper for old method name")
        return self.create_from_content(content)

    def parse(self, content: str, header: str = None) -> Dict[str, str]:
        """parse order request"""
        self.logger.debug("Order.parse() - Compatibility wrapper for old method name")
        return self.parse_order_content(content, header)
