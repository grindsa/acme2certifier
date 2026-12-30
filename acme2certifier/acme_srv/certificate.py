# -*- coding: utf-8 -*-
# pylint: disable=r0902, r0912, r0913, r0915, r1705
"""certificate class"""

from __future__ import print_function
import json
import time
from typing import List, Tuple, Dict, Union, Optional, Any, Set
from dataclasses import dataclass
from acme2certifier.acme_srv.helper import (
    allowed_domainlist_check,
    b64_url_recode,
    ca_handler_load,
    cert_aki_get,
    cert_cn_get,
    cert_dates_get,
    cert_san_get,
    cert_tnauthlist_extension_get,
    cert_bound_names_get,
    cert_serial_get,
    certid_asn1_get,
    config_cahandler_allowed_domainlist_load,
    config_eab_profile_load,
    config_shortname_denylist_load,
    cahandler_lookup,
    csr_san_get,
    csr_bound_names_get,
    csr_extensions_get,
    csr_tnauthlist_extension_get,
    csr_ca_extensions_get,
    csr_extra_cn_get,
    csr_subject_email_get,
    csr_unbound_subject_get,
    csr_unbound_content_get,
    csr_unbound_san_types,
    san_list_to_bound_names,
    date_to_uts_utc,
    eab_profile_as_bool,
    enrollment_certificate_reset,
    enrollment_certificate_set,
    error_dic_get,
    hooks_load,
    load_config,
    pembundle_to_list,
    profile_lookup,
    string_sanitize,
    uts_now,
    uts_to_date_utc,
    config_async_mode_load,
    config_dryrun_load,
)
from acme2certifier.acme_srv.helpers.cahandler_registry import (
    BoundCAHandler,
    CAHandlerRegistry,
    resolve_default_ca_handler,
)
from acme2certifier.acme_srv.helpers.csr import (
    CSRParserPanic,
    _normalize_bound_name,
    guard_csr_parser,
)
from acme2certifier.acme_srv.helpers.eab_profile import EabProfileLookupError
from acme2certifier.acme_srv.db_handler import DBstore
from acme2certifier.acme_srv.message import Message, finish_response
from acme2certifier.acme_srv.threadwithreturnvalue import ThreadWithReturnValue
from acme2certifier.acme_srv.certificate_manager import CertificateManager
from acme2certifier.acme_srv.certificate_repository import DatabaseCertificateRepository
from acme2certifier.acme_srv.helpers.global_variables import (
    DRYRUN_ENROLLMENT_SKIPPED_DETAIL,
    ENROLLMENT_FAILED_DETAIL,
    REVOCATION_FAILED_DETAIL,
    DB_ERROR_MSG,
)
from acme2certifier.acme_srv.helpers.resource_ownership import (
    ResourceOwnershipLookupError,
    ownership_lookup_failed,
    resolve_resource_ownership,
)
from acme2certifier.acme_srv.helpers.otel import (
    ATTR_ACCOUNT_NAME,
    ATTR_CAHANDLER,
    ATTR_CA_OPERATION,
    ATTR_OUTCOME,
    SPAN_CA_HANDLER_CALL,
    counter_add,
    histogram_record,
    mark_enrollment_session_complete,
    set_span_outcome,
    span,
    span_attribute,
    tag_current_span,
)

CERT_CHAIN_REWRITE_FAILED_LOG = "Certificate chain rewrite failed: %s"


# CertificateLogger moved from certificate_logger.py
class CertificateLogger:
    """Handles all certificate operation logging"""

    def __init__(self, logger, cert_operations_log: str, repository):
        """
        Initialize certificate logger

        Args:
            logger: Logger instance for output
            cert_operations_log: Logging format ("json", "text", or "")
            repository: Repository for database operations
        """
        self.logger = logger
        self.cert_operations_log = cert_operations_log
        self.repository = repository

    def log_certificate_issuance(
        self,
        certificate_name: str,
        certificate: str,
        order_name: str,
        cert_reusage: bool = False,
    ):
        """Log certificate issuance"""
        self.logger.debug(
            "CertificateLogger.log_certificate_issuance(%s)", certificate_name
        )

        # Lookup account name and kid
        try:
            order_dic = self.repository.order_lookup(
                "name",
                order_name,
                [
                    "id",
                    "name",
                    "account__name",
                    "account__eab_kid",
                    "profile",
                    "account__contact",
                ],
            )
        except Exception as err:
            self.logger.error(
                f"{DB_ERROR_MSG}: failed to get account information for cert issuance log: {err}"
            )
            order_dic = {}

        data_dic = {
            "account_name": order_dic.get("account__name", ""),
            "account_contact": order_dic.get("account__contact", ""),
            "certificate_name": certificate_name,
            "serial_number": cert_serial_get(self.logger, certificate, hexformat=True),
            "common_name": cert_cn_get(self.logger, certificate),
            "san_list": cert_san_get(self.logger, certificate),
            "expires": "",
        }

        if cert_reusage:
            # Add cert reusage flag if set to true
            data_dic["reused"] = cert_reusage

        if order_dic.get("account__eab_kid", ""):
            # Add kid if existing
            data_dic["eab_kid"] = order_dic.get("account__eab_kid", "")

        if order_dic.get("profile", None):
            # Add profile if existing
            data_dic["profile"] = order_dic.get("profile", "")

        _, expire_uts = cert_dates_get(self.logger, certificate)
        if expire_uts:
            # Add expires from cert if existing
            data_dic["expires"] = uts_to_date_utc(expire_uts)

        if self.cert_operations_log == "json":
            # Log in json format
            self._log_as_json(data_dic, "Certificate issued")
        else:
            # Log in text format
            self._log_issuance_as_text(certificate_name, data_dic)

        self.logger.debug("CertificateLogger.log_certificate_issuance() ended")

    def log_certificate_revocation(self, certificate: str, code: int):
        """Log certificate revocation"""
        self.logger.debug("CertificateLogger.log_certificate_revocation()")

        if code == 200:
            status = "successful"
        else:
            status = "failed"

        # Lookup account name and kid
        try:
            cert_dic = self.repository.certificate_lookup(
                "cert_raw",
                b64_url_recode(self.logger, certificate),
                [
                    "name",
                    "order__account__name",
                    "order__account__eab_kid",
                    "order__account__contact",
                    "order__profile",
                ],
            )
        except Exception as err:
            self.logger.error(
                f"{DB_ERROR_MSG}: failed to get account information for cert revocation: %s",
                err,
            )
            cert_dic = {}

        # Construct log message including certificate name
        self.logger.debug(
            "CertificateLogger.log_certificate_revocation(%s)", cert_dic.get("name", "")
        )

        data_dic = {
            "account_name": cert_dic.get("order__account__name", ""),
            "account_contact": cert_dic.get("order__account__contact", ""),
            "certificate_name": cert_dic.get("name", ""),
            "serial_number": cert_serial_get(self.logger, certificate, hexformat=True),
            "common_name": cert_cn_get(self.logger, certificate),
            "profile": cert_dic.get("order__profile", ""),
            "san_list": cert_san_get(self.logger, certificate),
            "status": status,
        }

        if cert_dic.get("order__account__eab_kid", ""):
            data_dic["eab_kid"] = cert_dic.get("order__account__eab_kid")

        if self.cert_operations_log == "json":
            # Log in json format
            self._log_as_json(data_dic, "Certificate revoked")
        else:
            # Log in text format
            self._log_revocation_as_text(data_dic)

        self.logger.debug("CertificateLogger.log_certificate_revocation() ended")

    def _log_as_json(self, data_dic: Dict, operation_type: str):
        """Log data as JSON format"""
        self.logger.info(
            "%s: %s",
            operation_type,
            json.dumps(data_dic, sort_keys=True),
        )

    def _log_issuance_as_text(self, certificate_name: str, data_dic: Dict):
        """Log certificate issuance as text string"""
        log_string = f'Certificate {certificate_name} issued for account {data_dic["account_name"]} {data_dic["account_contact"]}'

        if data_dic.get("eab_kid", ""):
            log_string = log_string + f' with EAB KID {data_dic["eab_kid"]}'

        if data_dic.get("profile", ""):
            log_string = log_string + f' with Profile {data_dic["profile"]}'

        log_string = (
            log_string
            + f', Serial: {data_dic["serial_number"]}, Common Name: {data_dic["common_name"]}, SANs: {data_dic["san_list"]}, Expires: {data_dic["expires"]}'
        )

        if data_dic.get("reused", ""):
            log_string = log_string + f' reused: {data_dic["reused"]}'

        self.logger.info(log_string)

    def _log_revocation_as_text(self, data_dic: Dict):
        """Log certificate revocation as text string"""
        log_string = f'Certificate {data_dic["certificate_name"]} revocation {data_dic["status"]} for account {data_dic["account_name"]} {data_dic["account_contact"]}'  # noqa: E501

        if data_dic.get("eab_kid", ""):
            log_string = log_string + f' with EAB KID {data_dic["eab_kid"]}'

        if data_dic.get("profile", ""):
            log_string = log_string + f' with Profile {data_dic["profile"]}'

        log_string = (
            log_string
            + f'. Serial: {data_dic["serial_number"]}, Common Name: {data_dic["common_name"]}, SANs: {data_dic["san_list"]}'
        )

        self.logger.info(log_string)


# CertificateConfiguration harmonized with Challenge class approach
@dataclass
class CertificateConfiguration:
    """
    Configuration dataclass for Certificate operations.
    Centralizes all configuration settings for the Certificate class and its components.
    """

    debug: bool = False
    server_name: Optional[str] = None
    cert_operations_log: Optional[Any] = None
    cert_reusage_timeframe: int = 0
    cn2san_add: bool = False
    csr_binding_strict: bool = True
    csr_subject_strict: bool = True
    cert_san_check_strict: bool = False
    email_identifier_rewrite: bool = False
    dryrun: bool = False
    dryrun_profilename: Optional[str] = None
    enrollment_timeout: int = 5
    retry_after: int = 600
    tnauthlist_support: bool = False
    async_mode: bool = False
    ignore_pre_hook_failure: bool = False
    ignore_post_hook_failure: bool = True
    ignore_success_hook_failure: bool = False
    hook_error_details_forward: bool = False
    ca_error_details_forward: bool = False


_HOOKS_UNAVAILABLE_MSG = "enrollment hooks could not be loaded"


class HooksUnavailable:
    """Placeholder for configured hooks which failed to load: every hook fails"""

    def pre_hook(self, *_args: Any, **_kwargs: Any) -> None:
        """fail the same way a hook raising an exception does"""
        raise RuntimeError(_HOOKS_UNAVAILABLE_MSG)

    def success_hook(self, *_args: Any, **_kwargs: Any) -> None:
        """fail the same way a hook raising an exception does"""
        raise RuntimeError(_HOOKS_UNAVAILABLE_MSG)

    def post_hook(self, *_args: Any, **_kwargs: Any) -> None:
        """fail the same way a hook raising an exception does"""
        raise RuntimeError(_HOOKS_UNAVAILABLE_MSG)


class Certificate(object):
    """CA  handler"""

    # Order status constants for better readability
    ORDER_STATUS_PROCESSING = 4
    ORDER_STATUS_VALID = 5

    # Error message constants
    INVALID_INPUT_PARAMS_MSG = "Invalid input parameters: %s"

    # Value written to the error column of a certificate once it got revoked
    CERT_REVOKED_MARKER = "revoked"

    def __init__(
        self, debug: bool = False, srv_name: str = None, logger=None, config_dic=None
    ):
        self.debug = debug
        self.logger = logger
        self.server_name = srv_name
        self.config_dic = config_dic

        self.path_dic = {"cert_path": "/acme/cert/"}

        # Create configuration dataclass from config file using harmonized approach
        self.config = CertificateConfiguration()

        # Core components
        self.dbstore = DBstore(self.debug, self.logger)
        self.repository = DatabaseCertificateRepository(self.dbstore, self.logger)

        # Legacy properties for backward compatibility
        self.cahandler = None
        self.cahandler_registry = None
        self.eab_profiling = False
        self.eab_handler_class = None
        self.err_msg_dic = error_dic_get(self.logger)
        self.hooks = None
        self.message = Message(
            self.debug, self.server_name, self.logger, config_dic=config_dic
        )

        # Initialize the new architecture components with configuration
        self.certificate_manager = CertificateManager(
            self.debug, self.logger, self.err_msg_dic, self.repository, self.config
        )
        self.certificate_logger = CertificateLogger(
            self.logger, self.config.cert_operations_log, self.repository
        )

    def __enter__(self):
        """Makes ACMEHandler a Context Manager"""
        self._load_configuration()
        return self

    def __exit__(self, *args):
        """cose the connection at the end of the context"""

    def _validate_input_parameters(self, **kwargs) -> Dict[str, str]:
        """Validate input parameters and return validation errors"""
        errors = {}
        for param_name, param_value in kwargs.items():
            if param_value is None or (
                isinstance(param_value, str) and not param_value.strip()
            ):
                errors[param_name] = f"{param_name} cannot be empty or None"
        return errors

    def _create_error_response(
        self, code: int, message: str, detail: str = None
    ) -> Dict[str, str]:
        """Create standardized error response"""
        return {"code": code, "data": message, "detail": detail}

    def _validate_certificate_account_ownership(
        self, account_name: str, certificate: str
    ) -> bool:
        """Validate that the account owns the certificate"""
        self.logger.debug("Certificate._validate_certificate_account_ownership()")
        try:
            result = self.repository.certificate_account_check(
                account_name, b64_url_recode(self.logger, certificate)
            )
        except Exception as err_:
            self.logger.critical(
                f"{DB_ERROR_MSG}: failed to check account for certificate: %s", err_
            )
            result = None
        self.logger.debug(
            "Certificate._validate_certificate_account_ownership() ended with: %s",
            result,
        )
        return result

    def _lookup_certificate_owner_account(self, certificate_name: str) -> Optional[str]:
        """Return the account that owns a certificate, or None if missing."""
        self.logger.debug(
            "Certificate._lookup_certificate_owner_account(%s)", certificate_name
        )
        try:
            cert_dic = self.repository.certificate_lookup(
                "name", certificate_name, ["order__account__name"]
            )
        except Exception as err_:
            self.logger.critical(
                f"{DB_ERROR_MSG}: failed to look up certificate owner: %s", err_
            )
            raise ResourceOwnershipLookupError(
                f"failed to look up certificate owner for {certificate_name}"
            ) from err_
        if not cert_dic:
            return None
        return cert_dic.get("order__account__name")

    def _check_certificate_ownership(
        self, certificate_name: str, account_name: Optional[str]
    ) -> Tuple[int, str, str]:
        """Verify the requester owns the certificate."""
        return resolve_resource_ownership(
            self.logger,
            account_name,
            "certificate",
            certificate_name,
            lambda: self._lookup_certificate_owner_account(certificate_name),
        )

    def _parse_order_identifiers(self, identifier_dic: Dict[str, str]) -> list:
        """Load order identifiers JSON; return [] on parse failure."""
        try:
            return json.loads(identifier_dic["identifiers"].lower())
        except Exception:
            return []

    def _validate_authorization_tnauthlist(
        self, identifier_dic: Dict[str, str], certificate: str
    ) -> List[str]:
        """Match order identifiers against the TNAuthList certificate extension."""
        try:
            tnauth_value = cert_tnauthlist_extension_get(self.logger, certificate)
            tnauthlist = [tnauth_value] if tnauth_value else []
            return self._validate_identifiers_against_tnauthlist(
                identifier_dic, tnauthlist
            )
        except Exception as err:
            self.logger.warning(
                "Error while parsing certificate for TNAuthList identifier check: %s",
                err,
            )
            return []

    def _certificate_san_list(self, certificate: str) -> list:
        """SANs from the certificate, optionally filling DNS from CN."""
        san_list = cert_san_get(self.logger, certificate)
        if self.config.cn2san_add:
            cert_cn = cert_cn_get(self.logger, certificate)
            if not san_list and cert_cn:
                san_list.append(f"DNS:{cert_cn}")
        return san_list

    def _missing_csr_sans(self, csr: str, certificate: str) -> List[str]:
        """Return CSR SANs that are absent from the issued leaf certificate."""
        self.logger.debug("Certificate._missing_csr_sans()")
        try:
            csr_sans = {san.lower() for san in csr_san_get(self.logger, csr)}
            # Enrollment/poll pass a PEM chain (or leaf PEM), not base64url DER.
            cert_sans = {
                san.lower()
                for san in cert_san_get(self.logger, certificate, recode=False)
            }
        except Exception as err:
            self.logger.warning(
                "Could not compare CSR SANs against issued certificate: %s", err
            )
            return []

        missing = sorted(csr_sans - cert_sans)
        self.logger.debug("Certificate._missing_csr_sans() ended with %s", missing)
        return missing

    def _check_issued_certificate_sans(
        self, csr: str, certificate: str
    ) -> Optional[str]:
        """Log (and optionally fail) when the issued cert is missing CSR SANs."""
        self.logger.debug("Certificate._check_issued_certificate_sans()")
        missing = self._missing_csr_sans(csr, certificate)
        if not missing:
            self.logger.debug("Certificate._check_issued_certificate_sans() ended")
            return None

        self.logger.error("Issued certificate missing CSR SANs: %s", missing)
        if self.config.cert_san_check_strict:
            self.logger.debug(
                "Certificate._check_issued_certificate_sans() ended with error"
            )
            return f"Issued certificate missing CSR SANs: {missing}"
        self.logger.debug("Certificate._check_issued_certificate_sans() ended")
        return None

    def _validate_authorization_sans(
        self, identifiers: list, certificate: str
    ) -> List[str]:
        """Match order identifiers against certificate SANs / bound names."""
        try:
            if self.config.csr_binding_strict:
                bound_names = cert_bound_names_get(
                    self.logger,
                    certificate,
                    email_identifier_rewrite=self.config.email_identifier_rewrite,
                )
                return self._validate_identifiers_against_sans(
                    identifiers, [], bound_names=bound_names
                )
            san_list = self._certificate_san_list(certificate)
            return self._validate_identifiers_against_sans(identifiers, san_list)
        except Exception as err:
            self.logger.warning(
                "Error while parsing certificate for SAN identifier check: %s",
                err,
            )
            return []

    def _validate_certificate_authorization(
        self, identifier_dic: Dict[str, str], certificate: str
    ) -> List[str]:
        self.logger.debug("Certificate._validate_certificate_authorization()")
        identifiers = self._parse_order_identifiers(identifier_dic)
        use_tnauthlist = (
            self.config.tnauthlist_support
            and self._check_for_tnauth_identifiers(identifiers)
        )
        if use_tnauthlist:
            identifier_status = self._validate_authorization_tnauthlist(
                identifier_dic, certificate
            )
            name_identifiers = self._name_identifiers(identifiers)
            if name_identifiers:
                identifier_status.extend(
                    self._validate_authorization_sans(name_identifiers, certificate)
                )
        else:
            identifier_status = self._validate_authorization_sans(
                identifiers, certificate
            )
        self.logger.debug("Certificate._validate_certificate_authorization() ended")
        return identifier_status

    def _validate_order_authorization(self, order_name: str, certificate: str) -> bool:
        """Validate that the account holds authorization for all identifiers = SANs in the certificate"""
        self.logger.debug("Certificate._validate_order_authorization()")

        # empty list of statuses
        identifier_status = []

        # get identifiers for order
        try:
            identifier_dic = self.repository.order_lookup(
                "name", order_name, ["identifiers"]
            )
        except Exception as err_:
            self.logger.critical(
                f"{DB_ERROR_MSG}: failed to check authorization for order '%s': %s",
                order_name,
                err_,
            )
            identifier_dic = {}

        if identifier_dic and "identifiers" in identifier_dic:
            # get identifier status list
            identifier_status = self._validate_certificate_authorization(
                identifier_dic, certificate
            )

        result = False
        if identifier_status and False not in identifier_status:
            result = True

        self.logger.debug(
            "Certificate._validate_order_authorization() ended with %s", result
        )
        return result

    def _lookup_order_account_name(self, order_name: str) -> Optional[str]:
        """Return the account that owns an order."""
        self.logger.debug("Certificate._lookup_order_account_name(%s)", order_name)
        try:
            order_dic = self.repository.order_lookup(
                "name", order_name, ["account__name"]
            )
        except Exception as err_:
            self.logger.critical(
                f"{DB_ERROR_MSG}: failed to look up order owner: %s", err_
            )
            return None
        if not order_dic:
            return None
        return order_dic.get("account__name")

    def _check_certificate_reusability(
        self, csr: str, account_name: Optional[str]
    ) -> Tuple[None, str, str, str]:
        """Check if an existing certificate can be reused"""
        self.logger.debug(
            "Certificate._check_certificate_reusability(%s, account=%s)",
            self.config.cert_reusage_timeframe,
            account_name,
        )
        try:
            result_dic = self.repository.search_certificates(
                "csr",
                csr,
                (
                    "cert",
                    "cert_raw",
                    "expire_uts",
                    "issue_uts",
                    "created_at",
                    "id",
                    "order__account__name",
                    "error",
                ),
            )
        except Exception as err_:
            self.logger.critical(
                f"{DB_ERROR_MSG}: failed to search for certificate reusage: %s", err_
            )
            result_dic = None

        cert = None
        cert_raw = None
        message = None

        if result_dic:
            self.logger.debug(
                "Certificate._check_certificate_reusability(): found %s certificates",
                len(result_dic),
            )
            uts = uts_now()
            # sort certificates by creation date
            for certificate in sorted(
                result_dic, key=lambda i: i["issue_uts"], reverse=True
            ):
                try:
                    uts_create = date_to_uts_utc(certificate["created_at"])
                except Exception as _err:
                    self.logger.error(
                        "Date conversion error during certificate reusage check: id:%s/created_at:%s",
                        certificate["id"],
                        certificate["created_at"],
                    )
                    uts_create = 0

                self.logger.debug(
                    "uts: %s, reusage_tf: %s,  uts_create: %s, uts_exp: %s",
                    uts,
                    self.config.cert_reusage_timeframe,
                    uts_create,
                    certificate["expire_uts"],
                )
                # check if there certificates within reusage timeframe
                # Require same owning account; skip reuse when account is unknown.
                # Never deliver a certificate which is flagged as revoked.
                if (
                    certificate["cert_raw"]
                    and certificate["cert"]
                    and certificate.get("error") != self.CERT_REVOKED_MARKER
                    and account_name
                    and certificate.get("order__account__name") == account_name
                    and uts - self.config.cert_reusage_timeframe <= uts_create
                    and uts <= certificate["expire_uts"]
                ):
                    cert = certificate["cert"]
                    cert_raw = certificate["cert_raw"]
                    message = f'reused certificate from id: {certificate["id"]}'
                    break
        else:
            self.logger.debug(
                "Certificate._check_certificate_reusability(): no certificates found"
            )

        self.logger.debug(
            "Certificate._check_certificate_reusability() ended with %s", message
        )
        return (None, cert, cert_raw, message)

    def _load_hooks_configuration(self, config_dic: Any):
        """Load hook configuration from config dictionary"""
        self.logger.debug("Certificate._load_hooks_configuration()")

        # load hooks according to configuration
        hooks_module = hooks_load(self.logger, config_dic)
        if hooks_module:
            try:
                # store handler in variable
                self.hooks = hooks_module.Hooks(self.logger)
            except Exception as err:
                self.logger.critical("Enrollment hooks could not be loaded: %s", err)
                # a configured hook that did not load has failed, it is not absent
                self.hooks = HooksUnavailable()
        elif "Hooks" in config_dic and (
            config_dic["Hooks"].get("hooks_module")
            or config_dic["Hooks"].get("hooks_file")
        ):
            # hooks_load() gives None for a broken module too, not only for "not set"
            self.hooks = HooksUnavailable()

        # Hooks section
        if "Hooks" in config_dic:
            self.config.ignore_pre_hook_failure = config_dic.getboolean(
                "Hooks", "ignore_pre_hook_failure", fallback=False
            )
            self.config.ignore_post_hook_failure = config_dic.getboolean(
                "Hooks", "ignore_post_hook_failure", fallback=True
            )
            self.config.ignore_success_hook_failure = config_dic.getboolean(
                "Hooks", "ignore_success_hook_failure", fallback=False
            )
            self.config.hook_error_details_forward = config_dic.getboolean(
                "Hooks", "hook_error_details_forward", fallback=False
            )

        self.logger.debug("Certificate._load_hooks_configuration() ended")

    def _load_certificate_parameters(self, config_dic: Optional[Any] = None):
        """Load various certificate parameters - now handled by CertificateConfig"""
        self.logger.debug(
            "Certificate._load_certificate_parameters() - delegated to CertificateConfig"
        )
        # Certificate section
        try:
            self.config.cert_reusage_timeframe = int(
                config_dic.get(
                    "Certificate",
                    "cert_reusage_timeframe",
                    fallback=0,
                )
            )
        except Exception:
            self.logger.error(
                "Invalid cert_reusage_timeframe value in configuration, using default of 0 seconds"
            )

        try:
            self.config.enrollment_timeout = int(
                config_dic.get("Certificate", "enrollment_timeout", fallback=5)
            )
        except Exception:
            self.logger.error(
                "Invalid enrollment_timeout value in configuration, using default of 5 seconds"
            )

        try:
            self.config.retry_after = int(
                config_dic.get("Certificate", "retry_after", fallback=600)
            )
        except Exception:
            self.logger.error(
                "Invalid retry_after value in configuration, using default of 600 seconds"
            )

        self.config.cert_operations_log = config_dic.get(
            "Certificate", "cert_operations_log", fallback=None
        )
        if self.config.cert_operations_log:
            self.config.cert_operations_log = self.config.cert_operations_log.lower()

        self.config.csr_binding_strict = config_dic.getboolean(
            "Certificate", "csr_binding_strict", fallback=True
        )
        self.config.csr_subject_strict = config_dic.getboolean(
            "Certificate", "csr_subject_strict", fallback=True
        )
        self.config.cert_san_check_strict = config_dic.getboolean(
            "Certificate", "cert_san_check_strict", fallback=False
        )

        # Order section
        if "Order" in config_dic:
            self.config.tnauthlist_support = config_dic.getboolean(
                "Order", "tnauthlist_support", fallback=False
            )
            self.config.email_identifier_rewrite = config_dic.getboolean(
                "Order", "email_identifier_rewrite", fallback=False
            )

        # CAhandler section
        if "CAhandler" in config_dic:
            handler_file = config_dic.get("CAhandler", "handler_file", fallback=None)
            handler_module = config_dic.get(
                "CAhandler", "handler_module", fallback=None
            )
            if (
                handler_file is not None and handler_file.endswith("asa_ca_handler.py")
            ) or (
                handler_module is not None and handler_module.endswith("asa_ca_handler")
            ):
                self.logger.debug(
                    "Certificate._load_certificate_parameters(): enabling cn2san_add for asa_ca_handler"
                )
                self.config.cn2san_add = True

            self.config.ca_error_details_forward = config_dic.getboolean(
                "CAhandler", "ca_error_details_forward", fallback=False
            )

        # Directory section
        if "Directory" in config_dic and "url_prefix" in config_dic["Directory"]:
            self.path_dic = {
                k: config_dic["Directory"]["url_prefix"] + v
                for k, v in self.path_dic.items()
            }

        self.config.async_mode = config_async_mode_load(
            self.logger, config_dic, self.dbstore.type
        )

        self.logger.debug("Certificate._load_certificate_parameters() ended")

    def _load_configuration(self):
        """Load certificate configuration from file"""
        self.logger.debug("Certificate._load_configuration()")
        config_dic = self.config_dic if self.config_dic is not None else load_config()
        self.config_dic = config_dic

        self.cahandler_registry = CAHandlerRegistry(self.logger).load(config_dic)
        self.cahandler = resolve_default_ca_handler(
            self.logger, self.cahandler_registry, config_dic, ca_handler_load
        )
        self._backfill_order_cahandler()

        self.eab_profiling, self.eab_handler_class = config_eab_profile_load(
            self.logger, config_dic
        )

        # load hooks
        self._load_hooks_configuration(config_dic)

        # load certificate parameters
        self._load_certificate_parameters(config_dic)

        # Update CertificateLogger with the loaded configuration
        self.certificate_logger.cert_operations_log = self.config.cert_operations_log

        # load dryrun configuration
        self.config.dryrun, self.config.dryrun_profilename = config_dryrun_load(
            self.logger, config_dic
        )

        self.logger.debug("ca_handler: %s", self.cahandler)
        self.logger.debug("Certificate._load_configuration() ended.")

    def _eab_cahandler_name(
        self, lookup_value: Optional[str], revocation: bool
    ) -> Optional[str]:
        """Return EAB-configured CA handler name, if any."""
        if not (
            self.eab_profiling and self.eab_handler_class is not None and lookup_value
        ):
            return None
        try:
            with self.eab_handler_class(self.logger) as eab_handler:
                if hasattr(eab_handler, "cahandler_name_get"):
                    return eab_handler.cahandler_name_get(
                        lookup_value, revocation=revocation
                    )
        except EabProfileLookupError:
            # eab_kid not known - falling back to the default handler is not an option
            raise
        except Exception as err:
            self.logger.warning(
                "Failed to look up cahandler_name via EAB handler: %s", err
            )
        return None

    def _eab_cahandler_profile(
        self, csr: Optional[str], revocation: bool = False
    ) -> dict:
        """Return the per-kid cahandler profile dict, if EAB profiling is on."""
        if not (self.eab_profiling and self.eab_handler_class is not None and csr):
            return {}
        try:
            with self.eab_handler_class(self.logger) as eab_handler:
                if hasattr(eab_handler, "eab_profile_get"):
                    return eab_handler.eab_profile_get(csr, revocation=revocation) or {}
        except EabProfileLookupError:
            raise
        except Exception as err:
            self.logger.warning("Failed to look up EAB cahandler profile: %s", err)
        return {}

    def _cahandler_hints_from_order(
        self, order_name: str
    ) -> Tuple[Optional[str], Optional[str]]:
        """Return (order_profile, stored_name) from an order record."""
        try:
            order_dic = self.repository.order_lookup(
                "name", order_name, ["profile", "cahandler"]
            )
        except Exception as err:
            self.logger.error(
                "Failed to load order profile/cahandler for %s: %s",
                order_name,
                err,
            )
            raise
        if not order_dic:
            return None, None
        return order_dic.get("profile") or None, order_dic.get("cahandler") or None

    def _cahandler_lookup_hints(
        self,
        csr: Optional[str],
        cert_raw: Optional[str],
        order_name: Optional[str],
    ) -> Tuple[Optional[str], Optional[str]]:
        """Return (order_profile, stored_name) from CSR, cert, or order."""
        if csr:
            return (
                profile_lookup(self.logger, csr),
                cahandler_lookup(self.logger, csr=csr),
            )
        if cert_raw:
            return (
                profile_lookup(self.logger, cert_raw=cert_raw),
                cahandler_lookup(self.logger, cert_raw=cert_raw),
            )
        if order_name:
            return self._cahandler_hints_from_order(order_name)
        return None, None

    def _bound_cahandler_or_fallback(
        self,
        bound: Optional[BoundCAHandler],
        cahandler_name: Optional[str],
    ) -> Optional[BoundCAHandler]:
        """Use resolved handler, or default unless an unknown EAB name was requested."""
        if bound is not None:
            self.logger.debug("Certificate._resolve_cahandler() -> %s", bound.name)
            return bound
        if cahandler_name:
            return None
        self.logger.error(
            "Certificate._resolve_cahandler: no handler resolved; using default"
        )
        return self.cahandler

    def _resolve_cahandler(
        self,
        csr: Optional[str] = None,
        order_name: Optional[str] = None,
        revocation: bool = False,
        cert_raw: Optional[str] = None,
    ) -> Optional[BoundCAHandler]:
        """Resolve the CAhandler factory for enroll/revoke/poll."""
        self.logger.debug("Certificate._resolve_cahandler()")
        if self.cahandler_registry is None:
            return self.cahandler

        if revocation and cert_raw:
            # revokeCert sends base64url; cert_raw is stored as padded base64
            lookup_value = b64_url_recode(self.logger, cert_raw)
        else:
            lookup_value = csr
        try:
            cahandler_name = self._eab_cahandler_name(lookup_value, revocation)
        except EabProfileLookupError as err:
            self.logger.error(
                "Certificate._resolve_cahandler: no handler resolved: %s", err
            )
            return None
        try:
            order_profile, stored_name = self._cahandler_lookup_hints(
                csr, cert_raw, order_name
            )
        except Exception as err:
            self.logger.error(
                "Certificate._resolve_cahandler: handler lookup failed: %s", err
            )
            return None
        bound = self.cahandler_registry.resolve(
            cahandler_name=cahandler_name,
            order_profile=order_profile,
            csr=csr if not revocation else None,
            stored_name=stored_name,
        )
        return self._bound_cahandler_or_fallback(bound, cahandler_name)

    def _backfill_order_cahandler(self) -> None:
        """Pin pre-migration orders to the handler that issued them."""
        registry = self.cahandler_registry
        if not registry or not registry.multi_handler:
            return
        handler_name = registry.former_name or registry.default_name
        if not handler_name or handler_name not in registry.handlers:
            self.logger.error(
                "Cannot backfill orders.cahandler: handler %r is not registered",
                handler_name,
            )
            return
        try:
            updated = self.dbstore.orders_cahandler_backfill(handler_name)
        except Exception as err:
            self.logger.error("Failed to backfill orders.cahandler: %s", err)
            return
        if updated:
            self.logger.info(
                "Backfilled orders.cahandler=%s on %s pre-migration order(s)",
                handler_name,
                updated,
            )

    def _persist_order_cahandler(
        self, order_name: Optional[str], handler_name: Optional[str]
    ) -> None:
        if not order_name or not handler_name:
            return
        if not self.cahandler_registry or not self.cahandler_registry.multi_handler:
            return
        try:
            self.repository.order_update(
                {"name": order_name, "cahandler": handler_name}
            )
        except Exception as err:
            self.logger.warning(
                "Failed to persist cahandler '%s' on order %s: %s",
                handler_name,
                order_name,
                err,
            )

    def _csr_subject_cn_unbound(self, csr: str) -> bool:
        """True when the CSR subject holds Common Names the name checks never see.

        Binding, allow-lists and handler routing read the first subject CN only.
        A subject that cannot be parsed is rejected as well (fail closed).
        """
        self.logger.debug("Certificate._csr_subject_cn_unbound()")
        try:
            extra_cn_list = csr_extra_cn_get(self.logger, csr)
        except Exception as err_:
            self.logger.warning(
                "Error while reading CSR subject Common Names: %s", err_
            )
            return True

        result = bool(extra_cn_list)
        if result:
            self.logger.warning(
                "CSR contains %s subject Common Names; multiple Common Names are not allowed",
                len(extra_cn_list) + 1,
            )
        self.logger.debug("Certificate._csr_subject_cn_unbound() ended with %s", result)
        return result

    def _eab_subject_profile_active(
        self, csr: str, certificate_name: Optional[str]
    ) -> bool:
        """True when this certificate's EAB kid profile whitelists subject DN attributes.

        Finalize runs before the CA handler's EAB subject check. A profile that
        lists DN attributes is the operator's authorization for those attributes,
        so the strict subject reject is skipped and that later check stays in
        charge. The kid is taken from this certificate row, not from the CSR.
        A failed lookup keeps the strict reject.
        """
        self.logger.debug(
            "Certificate._eab_subject_profile_active(%s)", certificate_name
        )
        result = False
        if (
            self.eab_profiling
            and self.eab_handler_class is not None
            and certificate_name
        ):
            token = enrollment_certificate_set(certificate_name, self.logger)
            try:
                profile = self._eab_cahandler_profile(csr)
                subject = profile.get("subject") if isinstance(profile, dict) else None
                result = isinstance(subject, dict) and bool(subject)
            except EabProfileLookupError as err_:
                self.logger.warning(
                    "EAB subject profile lookup failed; keeping strict subject binding: %s",
                    err_,
                )
                result = False
            except Exception as err_:
                self.logger.warning(
                    "EAB subject profile lookup failed; keeping strict subject binding: %s",
                    err_,
                )
                result = False
            finally:
                enrollment_certificate_reset(token, self.logger)

        self.logger.debug(
            "Certificate._eab_subject_profile_active() ended with %s", result
        )
        return result

    def _csr_subject_unbound(
        self, csr: str, certificate_name: Optional[str] = None
    ) -> bool:
        """True when the CSR subject holds attributes the order never authorized.

        Binding compares SANs, the first subject CN and subject e-mail
        attributes with the order. Other subject attributes would reach a
        CA handler that forwards the CSR unchanged unchecked. The check is
        skipped when csr_subject_strict is False, or when this certificate's
        EAB kid profile has a subject whitelist. A subject that cannot be
        parsed is rejected as well (fail closed).
        """
        self.logger.debug("Certificate._csr_subject_unbound()")
        if not self.config.csr_subject_strict:
            self.logger.debug("Certificate._csr_subject_unbound() ended with False")
            return False
        if self._eab_subject_profile_active(csr, certificate_name):
            self.logger.debug("Certificate._csr_subject_unbound() ended with False")
            return False
        try:
            unbound_list = csr_unbound_subject_get(self.logger, csr)
        except Exception as err_:
            self.logger.warning("Error while reading CSR subject attributes: %s", err_)
            return True

        result = bool(unbound_list)
        if result:
            self.logger.warning(
                "CSR contains subject attributes not covered by ACME binding: %s",
                unbound_list,
            )
        self.logger.debug("Certificate._csr_subject_unbound() ended with %s", result)
        return result

    def _csr_extensions_unreadable(self, csr: str) -> bool:
        """True when the extension list of the CSR cannot be parsed.

        On a parser error the SAN helpers only log and report no SANs at all,
        so the names in such a CSR would never be compared with the order
        although a CA handler passing the CSR on unchanged still submits them
        to the CA (fail closed).
        """
        self.logger.debug("Certificate._csr_extensions_unreadable()")
        try:
            csr_extensions_get(self.logger, csr)
        except Exception as err_:
            self.logger.warning("Error while reading CSR extensions: %s", err_)
            return True

        self.logger.debug("Certificate._csr_extensions_unreadable() ended with False")
        return False

    def _csr_subject_email_unbound(
        self, csr: str, identifiers: List[Dict[str, str]]
    ) -> bool:
        """True when the CSR subject names an e-mail address the order lacks.

        SANs and the first subject CN are all that binding compares. A subject
        emailAddress (or mail) attribute is therefore held to the rule for an
        rfc822Name SAN: the order needs a matching email identifier.
        A subject that cannot be parsed is rejected as well (fail closed).
        """
        self.logger.debug("Certificate._csr_subject_email_unbound()")
        try:
            email_names = {
                ("email", email.lower())
                for email in csr_subject_email_get(self.logger, csr)
            }
            unbound_names = email_names - self._order_identifier_set(identifiers)
        except Exception as err_:
            self.logger.warning(
                "Error while reading CSR subject e-mail addresses: %s", err_
            )
            return True

        result = bool(unbound_names)
        if result:
            self.logger.warning(
                "CSR subject e-mail addresses are not identifiers of the order: %s",
                unbound_names,
            )
        self.logger.debug(
            "Certificate._csr_subject_email_unbound() ended with %s", result
        )
        return result

    def _csr_content_unbound(self, csr: str, tnauthlist: bool = False) -> bool:
        """True when the CSR has request attributes or extensions outside binding.

        Names are all an order authorizes, while a CA handler forwarding the
        CSR unchanged hands the whole request to the CA (AD CS: account SID
        or template extension, request attributes such as "SAN:dns=...").
        Attributes or extensions which cannot be parsed are a reason to
        reject the CSR too (fail closed).
        """
        self.logger.debug("Certificate._csr_content_unbound()")
        try:
            unbound_content = csr_unbound_content_get(
                self.logger, csr, tnauthlist=tnauthlist
            )
        except Exception as err_:
            self.logger.warning(
                "Error while reading CSR attributes and extensions: %s", err_
            )
            return True

        result = bool(unbound_content)
        if result:
            self.logger.warning(
                "CSR contains attributes or extensions not covered by ACME binding: %s",
                unbound_content,
            )
        self.logger.debug("Certificate._csr_content_unbound() ended with %s", result)
        return result

    def _csr_ca_extensions_requested(self, csr: str) -> bool:
        """True when the CSR requests CA or OCSP responder signing authority.

        An order proves control of names, and some CA handlers hand the CSR
        unchanged to a CA that may copy its extensions into the certificate.
        Extensions that cannot be parsed are rejected as well (fail closed).
        """
        self.logger.debug("Certificate._csr_ca_extensions_requested()")
        try:
            ca_extensions = csr_ca_extensions_get(self.logger, csr)
        except Exception as err_:
            self.logger.warning("Error while reading CSR CA extensions: %s", err_)
            return True

        result = bool(ca_extensions)
        if result:
            self.logger.warning(
                "CSR requests extensions not covered by an ACME order: %s",
                ca_extensions,
            )
        self.logger.debug(
            "Certificate._csr_ca_extensions_requested() ended with %s", result
        )
        return result

    def _csr_binding_rejected(
        self,
        csr: str,
        identifiers: List[Dict[str, str]],
        tnauthlist_identifier_in: bool,
        certificate_name: Optional[str] = None,
    ) -> bool:
        """True when the CSR carries names or content the order does not authorize."""
        self.logger.debug("Certificate._csr_binding_rejected()")

        # Reject SAN GeneralNames that binding never sees (URI, otherName, …).
        unbound_san_types = csr_unbound_san_types(self.logger, csr)
        result = False
        if unbound_san_types:
            self.logger.warning(
                "CSR contains SAN types not covered by ACME binding: %s",
                unbound_san_types,
            )
            result = True
        elif self._csr_subject_cn_unbound(csr):
            result = True
        elif self._csr_subject_unbound(csr, certificate_name):
            result = True
        elif self._csr_extensions_unreadable(csr):
            result = True
        elif self._csr_subject_email_unbound(csr, identifiers):
            result = True
        elif self._csr_content_unbound(
            csr, bool(self.config.tnauthlist_support and tnauthlist_identifier_in)
        ):
            result = True
        elif self._csr_ca_extensions_requested(csr):
            result = True

        self.logger.debug("Certificate._csr_binding_rejected() ended with %s", result)
        return result

    def _validate_tnauthlist_identifiers_from_csr(
        self,
        identifier_dic: Dict[str, str],
        identifiers: List[Dict[str, str]],
        csr: str,
    ) -> List[bool]:
        """Compare a TNAuthList order with the CSR TNAuthList extension and names."""
        self.logger.debug("Certificate._validate_tnauthlist_identifiers_from_csr()")
        try:
            tnauth_value = csr_tnauthlist_extension_get(self.logger, csr)
            tnauthlist = [tnauth_value] if tnauth_value else []
            identifier_status = self._validate_identifiers_against_tnauthlist(
                identifier_dic, tnauthlist
            )
            identifier_status.extend(
                self._validate_csr_name_binding(
                    self._name_identifiers(identifiers), csr
                )
            )
        except Exception as err_:
            identifier_status = []
            self.logger.warning(
                "Error while parsing CSR for TNAuthList identifier check: %s", err_
            )
        self.logger.debug(
            "Certificate._validate_tnauthlist_identifiers_from_csr() ended with %s",
            identifier_status,
        )
        return identifier_status

    def _validate_san_identifiers_from_csr(
        self, identifiers: List[Dict[str, str]], csr: str
    ) -> List[bool]:
        """Compare order identifiers with CSR SAN and subject names."""
        self.logger.debug("Certificate._validate_san_identifiers_from_csr()")
        try:
            if self.config.csr_binding_strict:
                bound_names = csr_bound_names_get(
                    self.logger,
                    csr,
                    email_identifier_rewrite=self.config.email_identifier_rewrite,
                )
                identifier_status = self._validate_identifiers_against_sans(
                    identifiers, [], bound_names=bound_names
                )
            else:
                san_list = csr_san_get(self.logger, csr)
                identifier_status = self._validate_identifiers_against_sans(
                    identifiers, san_list
                )
                # subset is fine, yet the subject CN has to be proven like a SAN
                identifier_status.append(self._csr_names_in_order(identifiers, csr))
        except Exception as err_:
            identifier_status = []
            self.logger.warning(
                "Error while checking identifiers against SAN: %s",
                err_,
            )
        self.logger.debug(
            "Certificate._validate_san_identifiers_from_csr() ended with %s",
            identifier_status,
        )
        return identifier_status

    def _load_and_validate_identifiers(
        self,
        identifier_dic: Dict[str, str],
        csr: str,
        certificate_name: Optional[str] = None,
    ) -> List[str]:
        self.logger.debug("Certificate._load_and_validate_identifiers()")
        # load identifiers
        try:
            identifiers = json.loads(identifier_dic["identifiers"].lower())
        except Exception:
            identifiers = []

        # do we need to check for tnauth
        tnauthlist_identifer_in = self._check_for_tnauth_identifiers(identifiers)

        if self._csr_binding_rejected(
            csr, identifiers, tnauthlist_identifer_in, certificate_name
        ):
            identifier_status = [False]
        elif self.config.tnauthlist_support and tnauthlist_identifer_in:
            identifier_status = self._validate_tnauthlist_identifiers_from_csr(
                identifier_dic, identifiers, csr
            )
        else:
            identifier_status = self._validate_san_identifiers_from_csr(
                identifiers, csr
            )

        self.logger.debug(
            "Certificate._load_and_validate_identifiers() ended with %s",
            identifier_status,
        )
        return identifier_status

    def _validate_csr_against_order(self, certificate_name: str, csr: str) -> bool:
        """Validate CSR extensions against order requirements"""
        self.logger.debug("Certificate._validate_csr_against_order()")

        # fetch certificate dictionary from DB
        certificate_dic = self._get_certificate_info(certificate_name)
        self.logger.debug(
            "Certificate._get_certificate_info() ended with:%s", certificate_dic
        )

        # empty list of statuses
        identifier_status = []

        if "order" in certificate_dic:
            # get identifiers for order
            try:
                identifier_dic = self.repository.order_lookup(
                    "name", certificate_dic["order"], ["identifiers", "profile"]
                )
            except Exception as err_:
                self.logger.critical(
                    f"{DB_ERROR_MSG} in Certificate when checking the CSR identifiers: %s",
                    err_,
                )
                identifier_dic = {}

            if identifier_dic and "identifiers" in identifier_dic:
                identifier_status = self._load_and_validate_identifiers(
                    identifier_dic, csr, certificate_name
                )

            # additional profile checks can be implemented here based on identifier_dic["profile"]
            if identifier_dic.get("profile", None):
                self.logger.debug(
                    "Certificate._validate_csr_against_order(): additional profile checks can be implemented here based on profile: %s",
                    identifier_dic["profile"],
                )
                if (
                    identifier_dic.get("profile", None)
                    == self.config.dryrun_profilename
                ):
                    self.logger.debug(
                        "Certificate._validate_csr_against_order(): enabling dryrun mode for profile: %s",
                        identifier_dic["profile"],
                    )
                    self.config.dryrun = True

        csr_check_result = False

        if identifier_status and False not in identifier_status:
            csr_check_result = True

        self.logger.debug(
            "Certificate._validate_csr_against_order() ended with %s", csr_check_result
        )
        return csr_check_result

    def _process_certificate_enrollment(
        self, csr: str, order_name: Optional[str] = None
    ) -> Tuple[str, str, str, str]:
        self.logger.debug("Certificate._process_certificate_enrollment()")

        poll_identifier = None
        error = None
        account_name = (
            self._lookup_order_account_name(order_name) if order_name else None
        )
        if self.config.cert_reusage_timeframe:
            (
                error,
                certificate,
                certificate_raw,
                poll_identifier,
            ) = self._check_certificate_reusability(csr, account_name)
        else:
            certificate = None
            certificate_raw = None

        if not certificate or not certificate_raw:
            self.logger.debug(
                "Certificate._process_certificate_enrollment(): trigger enrollment"
            )
            handler_factory = self._resolve_cahandler(csr=csr, order_name=order_name)
            if handler_factory is None:
                return (
                    self.err_msg_dic.get("serverinternal", "Internal error"),
                    None,
                    None,
                    None,
                    False,
                )
            self._persist_order_cahandler(
                order_name, getattr(handler_factory, "name", None)
            )
            handler_name = getattr(handler_factory, "name", None)
            handler_section = getattr(handler_factory, "section", None)
            if not isinstance(handler_name, str):
                handler_name = "unknown"
            # Tag parent acme.certificate.enroll before the CA child span starts.
            tag_current_span({ATTR_CAHANDLER: handler_name})
            extra = f" ({handler_section})" if isinstance(handler_section, str) else ""
            self.logger.info(
                "Certificate enrollment via CA handler '%s'%s",
                handler_name,
                extra,
            )
            (
                error,
                certificate,
                certificate_raw,
                poll_identifier,
            ) = self._enroll_via_cahandler(
                handler_factory, handler_name, csr, order_name
            )
            cert_reusage = False
        else:
            self.logger.info("Reuse existing certificate")
            cert_reusage = True

        self.logger.debug("Certificate._process_certificate_enrollment() ended")
        return (error, certificate, certificate_raw, poll_identifier, cert_reusage)

    def _enroll_via_cahandler(
        self,
        handler_factory: BoundCAHandler,
        handler_name: str,
        csr: str,
        order_name: Optional[str],
    ) -> Tuple[Optional[str], Optional[str], Optional[str], Optional[str]]:
        """Enroll via CA handler with OTEL span/counter instrumentation."""
        ca_attrs = {
            ATTR_CAHANDLER: handler_name,
            ATTR_CA_OPERATION: "enroll",
        }
        if order_name:
            ca_attrs["acme.order_name"] = order_name
        with span(SPAN_CA_HANDLER_CALL, attributes=ca_attrs) as ca_span:
            try:
                with handler_factory(self.debug, self.logger) as ca_handler:
                    error = self._cahandler_allowed_domainlist_check(
                        handler_factory, ca_handler, csr
                    )
                    if error:
                        certificate, certificate_raw, poll_identifier = (
                            None,
                            None,
                            None,
                        )
                    else:
                        (
                            error,
                            certificate,
                            certificate_raw,
                            poll_identifier,
                        ) = ca_handler.enroll(csr)
                    error, certificate, certificate_raw = self._cert_bundle_rewrite(
                        error, certificate, certificate_raw, handler_factory, csr
                    )
            except Exception as err:
                self.logger.error(
                    "CA handler '%s' enroll() raised: %s", handler_name, err
                )
                set_span_outcome(ca_span, "error", err)
                counter_add(
                    SPAN_CA_HANDLER_CALL,
                    attributes={
                        ATTR_CAHANDLER: handler_name,
                        ATTR_CA_OPERATION: "enroll",
                        ATTR_OUTCOME: "error",
                    },
                )
                return str(err), None, None, None
            ca_outcome = "failure" if error else "success"
            set_span_outcome(ca_span, ca_outcome)
            counter_add(
                SPAN_CA_HANDLER_CALL,
                attributes={
                    ATTR_CAHANDLER: handler_name,
                    ATTR_CA_OPERATION: "enroll",
                    ATTR_OUTCOME: ca_outcome,
                },
            )
        return error, certificate, certificate_raw, poll_identifier

    def _cahandler_allowed_domainlist_check(
        self, handler_factory: BoundCAHandler, ca_handler: Any, csr: str
    ) -> Optional[str]:
        """Check the CSR against allowed_domainlist of the bound named CAhandler."""
        self.logger.debug("Certificate._cahandler_allowed_domainlist_check()")
        section = getattr(handler_factory, "section", None)
        # the plain [CAhandler] section is already covered when the order is
        # created, and a handler instance carrying its own allowed_domainlist
        # (openssl, entrust) applies the list itself with its own matching rules
        if (
            not isinstance(handler_factory, BoundCAHandler)
            or section == "CAhandler"
            or hasattr(ca_handler, "allowed_domainlist")
        ):
            self.logger.debug(
                "Certificate._cahandler_allowed_domainlist_check() skipped"
            )
            return None

        config_dic = (
            self.config_dic if self.config_dic is not None else load_config(self.logger)
        )
        error, allowed_domainlist = config_cahandler_allowed_domainlist_load(
            self.logger, config_dic, section
        )
        if not error and allowed_domainlist:
            allow_shortname_from_fqdn = False
            if config_dic and "Order" in config_dic:
                allow_shortname_from_fqdn = config_dic.getboolean(
                    "Order", "allow_shortname_from_fqdn", fallback=False
                )
            shortname_denylist = config_shortname_denylist_load(self.logger, config_dic)
            if not isinstance(shortname_denylist, list):
                shortname_denylist = []
            error = allowed_domainlist_check(
                self.logger,
                csr,
                allowed_domainlist,
                allow_shortname_from_fqdn=allow_shortname_from_fqdn,
                shortname_denylist=shortname_denylist,
                dns_only=True,
            )
        if error:
            self.logger.error(
                "allowed_domainlist check for [%s] failed: %s", section, error
            )

        self.logger.debug(
            "Certificate._cahandler_allowed_domainlist_check() ended with %s", error
        )
        return error

    def _cert_bundle_rewrite(
        self,
        error: Optional[str],
        certificate: Optional[str],
        certificate_raw: Optional[str],
        handler_factory: Optional[BoundCAHandler] = None,
        csr: Optional[str] = None,
    ) -> Tuple[Optional[str], Optional[str], Optional[str]]:
        """Apply the resolved CAhandler chain rewrite to a PEM bundle."""
        self.logger.debug("Certificate._cert_bundle_rewrite()")
        if error or not certificate:
            self.logger.debug("Certificate._cert_bundle_rewrite() skipped")
            return error, certificate, certificate_raw

        if isinstance(handler_factory, BoundCAHandler):
            factory = handler_factory
            if self.eab_profiling and self.eab_handler_class and csr:
                try:
                    profile = self._eab_cahandler_profile(csr)
                except EabProfileLookupError as err:
                    self.logger.error(CERT_CHAIN_REWRITE_FAILED_LOG, err)
                    return "EAB profile lookup failed", None, None
                overlay_error, factory = handler_factory.eab_chain_overlay(
                    self.logger, profile
                )
                if overlay_error:
                    self.logger.error(CERT_CHAIN_REWRITE_FAILED_LOG, overlay_error)
                    self.logger.debug(
                        "Certificate._cert_bundle_rewrite() ended with error"
                    )
                    return overlay_error, None, None
            rewrite_error, certificate = factory.cert_chain_rewrite(
                self.logger, certificate
            )
            if rewrite_error:
                self.logger.error(CERT_CHAIN_REWRITE_FAILED_LOG, rewrite_error)
                self.logger.debug("Certificate._cert_bundle_rewrite() ended with error")
                return rewrite_error, None, None

        self.logger.debug("Certificate._cert_bundle_rewrite() ended")
        return error, certificate, certificate_raw

    def _get_certificate_renewal_info(self, certificate: str) -> Optional[str]:
        """get renewal info"""
        self.logger.debug("Certificate._renewal_info_get()")

        certificate_list = pembundle_to_list(self.logger, certificate)

        if len(certificate_list) > 1:
            renewal_info_hex = certid_asn1_get(
                self.logger, certificate_list[0], certificate_list[1]
            )
        else:
            self.logger.warning(
                "Skipping renewal info calculation, less than two certificates found in bundle"
            )
            renewal_info_hex = None

        self.logger.debug(
            "Certificate.certid_asn1_get() ended with %s", renewal_info_hex
        )
        return renewal_info_hex

    def _store_certificate_and_update_order(
        self,
        certificate: str,
        certificate_raw: str,
        poll_identifier: str,
        certificate_name: str,
        order_name: str,
        csr: str,
    ) -> Tuple[int, str]:
        """Store certificate and update order status"""
        self.logger.debug("Certificate._store_certificate_and_update_order()")

        error = None
        issue_uts, expire_uts = cert_dates_get(self.logger, certificate_raw)
        try:
            result = self._store_certificate_in_database(
                certificate_name,
                certificate,
                certificate_raw,
                issue_uts,
                expire_uts,
                poll_identifier,
            )
            if not result:
                # the ca issued this certificate but the database does not hold it.
                # That is a failed enrollment, so the order must not turn valid.
                # The log is then the only place to find it for revocation at the ca
                self.logger.critical(
                    f"{DB_ERROR_MSG}: certificate %s of order %s got issued but could not be stored: %s",
                    certificate_name,
                    order_name,
                    certificate_raw,
                )
                return (
                    None,
                    self._handle_enrollment_error(
                        DB_ERROR_MSG, None, order_name, certificate_name
                    ),
                )
            if self.hooks:
                try:
                    self.hooks.success_hook(
                        certificate_name,
                        order_name,
                        csr,
                        certificate,
                        certificate_raw,
                        poll_identifier,
                    )
                    self.logger.debug(
                        "Certificate._store_certificate_and_update_order: success_hook successful"
                    )
                except Exception as err:
                    self.logger.error(
                        "Exception during success_hook execution: %s", err
                    )
                    if not self.config.ignore_success_hook_failure:
                        error = (
                            None,
                            "success_hook_error",
                            self._hook_failure_detail("success-hook failed", err),
                        )
            # the order status is written only after the success_hook returned: an
            # order must not be valid while the hook can still abort the enrollment
            if error:
                self.logger.debug(
                    "Certificate._store_certificate_and_update_order(): invalidating order as success_hook failed: %s",
                    order_name,
                )
                self._update_order_status({"name": order_name, "status": "invalid"})
            else:
                self._update_order_status({"name": order_name, "status": "valid"})

        except Exception as err_:
            result = None
            self.logger.critical(
                f"{DB_ERROR_MSG}: failed to store certificate: %s", err_
            )
            # report it like any failed enrollment: a (result, error, detail) tuple
            error = self._handle_enrollment_error(
                DB_ERROR_MSG, None, order_name, certificate_name
            )

        self.logger.debug("Certificate._store_certificate_and_update_order() ended")
        return (result, error)

    def log_certificate_issuance(
        self,
        certificate_name: str,
        certificate_raw: str,
        order_name: str,
        cert_reusage: bool = False,
    ) -> None:
        """Write the issuance record when cert_operations_log is enabled."""
        if self.config.cert_operations_log:
            try:
                self.certificate_logger.log_certificate_issuance(
                    certificate_name, certificate_raw, order_name, cert_reusage
                )
            except Exception as log_exc:
                self.logger.error(
                    "Exception during log_certificate_issuance: %s", log_exc
                )

    def run_success_hook(
        self,
        certificate_name: str,
        order_name: str,
        csr: Optional[str],
        certificate: str,
        certificate_raw: str,
        poll_identifier: Optional[str] = None,
    ) -> Optional[Tuple[None, str, str]]:
        """Run success_hook after a certificate was stored."""
        if not self.hooks:
            return None
        try:
            self.hooks.success_hook(
                certificate_name,
                order_name,
                csr,
                certificate,
                certificate_raw,
                poll_identifier,
            )
            self.logger.debug("Certificate.run_success_hook: success_hook successful")
        except Exception as err:
            self.logger.error("Exception during success_hook execution: %s", err)
            if not self.config.ignore_success_hook_failure:
                return (
                    None,
                    "success_hook_error",
                    self._hook_failure_detail("success-hook failed", err),
                )
        return None

    def _resolve_client_enrollment_error(
        self, raw_error: str, poll_identifier: Optional[str]
    ) -> Tuple[str, str]:
        """Map internal enrollment failure to ACME type and client-visible detail."""
        if poll_identifier and not raw_error:
            return raw_error, poll_identifier
        if raw_error == "Either CN or SANs are not allowed by configuration":
            return (
                self.err_msg_dic["rejectedidentifier"],
                "CN or SANs are not allowed by configuration",
            )
        if raw_error and raw_error.startswith("Issued certificate missing CSR SANs"):
            return self.err_msg_dic["serverinternal"], raw_error
        if self.config.ca_error_details_forward and raw_error:
            return self.err_msg_dic["serverinternal"], raw_error
        return self.err_msg_dic["serverinternal"], ENROLLMENT_FAILED_DETAIL

    def _resolve_client_revocation_error(
        self,
        certificate: str,
        message: Optional[str],
        detail: Optional[str],
    ) -> Tuple[Optional[str], Optional[str]]:
        """Return ACME type and client-visible detail for a failed CA revocation."""
        lookup_value = b64_url_recode(self.logger, certificate) if certificate else None
        try:
            eab_profile = self._eab_cahandler_profile(lookup_value, revocation=True)
        except EabProfileLookupError:
            eab_profile = {}
        if eab_profile_as_bool(
            eab_profile.get("ca_error_details_forward"),
            default=bool(self.config.ca_error_details_forward),
        ):
            return message, detail
        if message not in self.err_msg_dic.values():
            message = self.err_msg_dic["serverinternal"]
        return message, REVOCATION_FAILED_DETAIL

    def _handle_enrollment_error(
        self,
        error: str,
        poll_identifier: Optional[str],
        order_name: str,
        certificate_name: str,
    ) -> Tuple[None, str, str]:
        """Store error message for later analysis"""
        self.logger.debug("Certificate._handle_enrollment_error(%s)", error)

        result = None
        try:
            if not poll_identifier:
                self.logger.debug(
                    "Certificate._handle_enrollment_error(): invalidating order as there is no certificate and no poll_identifier: %s/%s",
                    error,
                    order_name,
                )
                self._update_order_status({"name": order_name, "status": "invalid"})
            self._store_certificate_error(certificate_name, error, poll_identifier)
        except Exception as err_:
            result = None
            self.logger.critical(
                f"{DB_ERROR_MSG}: failed to store certificate error: %s", err_
            )

        error, detail = self._resolve_client_enrollment_error(error, poll_identifier)
        self.logger.debug(
            "Certificate._handle_enrollment_error() ended with: %s", result
        )
        return (result, error, detail)

    def _execute_pre_enrollment_hooks(
        self, certificate_name: str, order_name: str, csr: str
    ) -> Optional[Tuple[Optional[str], str, str]]:
        self.logger.debug(
            "Certificate._execute_pre_enrollment_hooks(%s, %s)",
            certificate_name,
            order_name,
        )
        hook_error = None
        if self.hooks:
            try:
                self.hooks.pre_hook(certificate_name, order_name, csr)
                self.logger.debug(
                    "Certificate._execute_pre_enrollment_hooks(): pre_hook successful"
                )
            except Exception as err:
                self.logger.error("Exception during pre_hook execution: %s", err)
                if not self.config.ignore_pre_hook_failure:
                    hook_error = (
                        None,
                        "pre_hook_error",
                        self._hook_failure_detail("pre-hook failed", err),
                    )

        self.logger.debug("Certificate._execute_pre_enrollment_hooks(%s)", hook_error)
        return hook_error

    def _hook_failure_detail(self, fallback: str, err: BaseException) -> str:
        """Client-visible hook detail. Raw text only when explicitly enabled."""
        if self.config.hook_error_details_forward:
            return str(err)
        return fallback

    def _execute_post_enrollment_hooks(
        self, certificate_name: str, order_name: str, csr: str, error: str
    ) -> Optional[Tuple[None, str, str]]:
        self.logger.debug(
            "Certificate._execute_post_enrollment_hooks(%s, %s",
            certificate_name,
            order_name,
        )
        hook_error = None
        if self.hooks:
            try:
                self.hooks.post_hook(certificate_name, order_name, csr, error)
                self.logger.debug(
                    "Certificate._execute_post_enrollment_hooks(): post_hook successful"
                )
            except Exception as err:
                self.logger.error("Exception during post_hook execution: %s", err)
                if not self.config.ignore_post_hook_failure:
                    hook_error = (
                        None,
                        "post_hook_error",
                        self._hook_failure_detail("post-hook failed", err),
                    )

        self.logger.debug("Certificate._execute_post_enrollment_hooks(%s)", hook_error)
        return hook_error

    def _process_enrollment_and_store_certificate(
        self, certificate_name: str, csr: str, order_name: str = None
    ) -> Tuple[str, str, str]:
        """Process certificate enrollment and store the result"""
        self.logger.debug(
            "Certificate._process_enrollment_and_store_certificate(%s, %s, %s)",
            certificate_name,
            order_name,
            csr,
        )

        detail = None
        error = None

        # the same CSR may be stored for other orders and accounts: EAB kid,
        # profile and CA handler are looked up for this certificate only
        token = enrollment_certificate_set(certificate_name, self.logger)
        try:
            hook_error = self._execute_pre_enrollment_hooks(
                certificate_name, order_name, csr
            )
            if hook_error:
                # pre-hook refused the request, no enrollment - invalidate order
                self._update_order_status({"name": order_name, "status": "invalid"})
                return hook_error

            # enroll certificate
            (
                error,
                certificate,
                certificate_raw,
                poll_identifier,
                cert_reusage,
            ) = self._process_certificate_enrollment(csr, order_name)
            if certificate:
                san_error = self._check_issued_certificate_sans(csr, certificate)
                if san_error:
                    return self._handle_enrollment_error(
                        san_error, None, order_name, certificate_name
                    )
                result, error = self._store_certificate_and_update_order(
                    certificate,
                    certificate_raw,
                    poll_identifier,
                    certificate_name,
                    order_name,
                    csr,
                )
                if error:
                    return error
                self.log_certificate_issuance(
                    certificate_name, certificate_raw, order_name, cert_reusage
                )

            else:
                self.logger.error(
                    "Enrollment error: %s order=%s certificate=%s",
                    error,
                    order_name,
                    certificate_name,
                )
                result, error, detail = self._handle_enrollment_error(
                    error, poll_identifier, order_name, certificate_name
                )

            hook_error = self._execute_post_enrollment_hooks(
                certificate_name, order_name, csr, error
            )
            if hook_error:
                return hook_error

            self.logger.debug(
                "Certificate._process_enrollment_and_store_certificate() ended with: %s:%s",
                result,
                error,
            )
            return (result, error, detail)
        except Exception as err:
            self.logger.error(
                "Unexpected error during enrollment order=%s certificate=%s: %s",
                order_name,
                certificate_name,
                err,
            )
            return self._handle_enrollment_error(
                str(err), None, order_name, certificate_name
            )
        finally:
            enrollment_certificate_reset(token, self.logger)

    def _check_identifier_match(
        self,
        cert_type: str,
        cert_value: str,
        identifiers: List[Dict[str, str]],
        san_is_in: bool,
    ) -> bool:
        """Check if identifier matches certificate values"""
        self.logger.debug(
            "Certificate._check_identifier_match(%s/%s)", cert_type, cert_value
        )

        if cert_type and cert_value:
            for identifier in identifiers:
                if (
                    "type" in identifier
                    and identifier["type"].lower() == cert_type
                    and identifier["value"].lower() == cert_value
                ):
                    san_is_in = True
                    break

        self.logger.debug("Certificate._check_identifier_match(%s)", san_is_in)
        return san_is_in

    def _name_identifiers(
        self, identifiers: List[Dict[str, str]]
    ) -> List[Dict[str, str]]:
        """Order identifiers that bind CSR or certificate names."""
        return [
            identifier
            for identifier in identifiers
            if identifier.get("type", "").lower() in ("dns", "ip", "email")
        ]

    def _validate_csr_name_binding(
        self, identifiers: List[Dict[str, str]], csr: str
    ) -> List[bool]:
        """Bind CSR names to order identifiers.

        A TNAuthList-only order has no name identifiers. Such a CSR may carry
        names only when those names are also identifiers of the order, so any
        bound name fails this check.
        """
        self.logger.debug("Certificate._validate_csr_name_binding()")

        if not identifiers:
            bound_names = csr_bound_names_get(
                self.logger,
                csr,
                email_identifier_rewrite=self.config.email_identifier_rewrite,
            )
            if bound_names:
                self.logger.warning(
                    "CSR names are not covered by the TNAuthList order: %s",
                    bound_names,
                )
                result = [False]
            else:
                result = [True]
            self.logger.debug(
                "Certificate._validate_csr_name_binding() ended with %s", result
            )
            return result

        if self.config.csr_binding_strict:
            bound_names = csr_bound_names_get(
                self.logger,
                csr,
                email_identifier_rewrite=self.config.email_identifier_rewrite,
            )
            result = self._validate_identifiers_against_sans(
                identifiers, [], bound_names=bound_names
            )
        else:
            san_list = csr_san_get(self.logger, csr)
            result = self._validate_identifiers_against_sans(identifiers, san_list)
            result.append(self._csr_names_in_order(identifiers, csr))

        self.logger.debug(
            "Certificate._validate_csr_name_binding() ended with %s", result
        )
        return result

    def _order_identifier_set(
        self, identifiers: List[Dict[str, str]]
    ) -> Set[Tuple[str, str]]:
        """Build normalized set of order identifiers for binding comparison."""
        order_set: Set[Tuple[str, str]] = set()
        for identifier in identifiers:
            if "type" not in identifier or "value" not in identifier:
                continue
            normalized = _normalize_bound_name(
                identifier["type"],
                identifier["value"],
                email_identifier_rewrite=self.config.email_identifier_rewrite,
            )
            if normalized:
                order_set.add(normalized)
        return order_set

    def _compare_bound_name_sets(
        self,
        identifiers: List[Dict[str, str]],
        san_list: List[str],
        bound_names: Optional[Set[Tuple[str, str]]],
    ) -> List[bool]:
        """Strict mode: order identifier set must equal certificate bound names."""
        order_set = self._order_identifier_set(identifiers)
        if bound_names is None:
            bound_names = san_list_to_bound_names(
                self.logger,
                san_list,
                email_identifier_rewrite=self.config.email_identifier_rewrite,
            )

        if not order_set and not bound_names:
            self.logger.error("No identifiers or bound names to compare")
            return [False]
        if order_set == bound_names:
            return [True]

        self.logger.warning(
            "CSR/order identifier mismatch: order_only=%s bound_only=%s",
            order_set - bound_names,
            bound_names - order_set,
        )
        return [False]

    def _csr_names_in_order(self, identifiers: List[Dict[str, str]], csr: str) -> bool:
        """Legacy mode: no CSR name (SAN, subject CN) outside the order identifiers."""
        self.logger.debug("Certificate._csr_names_in_order()")
        bound_names = csr_bound_names_get(
            self.logger,
            csr,
            email_identifier_rewrite=self.config.email_identifier_rewrite,
        )
        unbound_names = bound_names - self._order_identifier_set(identifiers)
        if unbound_names:
            self.logger.warning(
                "CSR/order identifier mismatch: bound_only=%s", unbound_names
            )

        result = not unbound_names
        self.logger.debug("Certificate._csr_names_in_order() ended with %s", result)
        return result

    def _split_san_entry(self, san: str) -> Tuple[Optional[str], Optional[str]]:
        """Split ``TYPE:value`` SAN; return (None, None) on parse failure."""
        try:
            cert_type, cert_value = san.lower().split(":", 1)
            return cert_type, cert_value
        except Exception as err_:
            self.logger.error("Error while splitting san %s: %s", san, err_)
            return None, None

    def _match_sans_to_identifiers(
        self, identifiers: List[Dict[str, str]], san_list: List[str]
    ) -> List[bool]:
        """Legacy mode: each SAN must match an order identifier."""
        identifier_status: List[bool] = []
        for san in san_list:
            cert_type, cert_value = self._split_san_entry(san)
            san_is_in = self._check_identifier_match(
                cert_type, cert_value, identifiers, False
            )
            self.logger.debug(
                "SAN check for %s against identifiers returned %s",
                san.lower(),
                san_is_in,
            )
            identifier_status.append(san_is_in)

        if not identifier_status:
            self.logger.error("No SANs found in certificate")
            identifier_status.append(False)
        return identifier_status

    def _validate_identifiers_against_sans(
        self,
        identifiers: List[Dict[str, str]],
        san_list: List[str],
        bound_names: Optional[Set[Tuple[str, str]]] = None,
    ) -> List[bool]:
        """Compare order identifiers against CSR/certificate names."""
        self.logger.debug("Certificate._validate_identifiers_against_sans()")

        if self.config.csr_binding_strict:
            identifier_status = self._compare_bound_name_sets(
                identifiers, san_list, bound_names
            )
        else:
            identifier_status = self._match_sans_to_identifiers(identifiers, san_list)

        self.logger.debug(
            "Certificate._validate_identifiers_against_sans() ended with %s",
            identifier_status,
        )
        return identifier_status

    def _check_tnauth_identifier_match(
        self, identifier: Dict[str, str], tnauthlist: List[str]
    ) -> bool:
        """Check TNAuth identifier against TNAuth list"""
        self.logger.debug("Certificate._check_tnauth_identifier_match(%s)", identifier)

        result = False
        # get the tnauthlist identifier
        if "type" in identifier and identifier["type"].lower() == "tnauthlist":
            # check if tnauthlist extension is in extension list
            if "value" in identifier and identifier["value"] in tnauthlist:
                result = True

        self.logger.debug(
            "Certificate._check_tnauth_identifier_match() ended with %s", result
        )
        return result

    def _validate_identifiers_against_tnauthlist(
        self, identifier_dic: Dict[str, str], tnauthlist: List[str]
    ):
        """Compare identifiers and check if each is in TNAuth list"""
        self.logger.debug("Certificate._validate_identifiers_against_tnauthlist()")

        identifier_status = []
        # reload identifiers (case senetive)
        try:
            identifiers = json.loads(identifier_dic["identifiers"])
        except Exception:
            identifiers = []

        if tnauthlist and not identifier_dic:
            identifier_status.append(False)
        elif identifiers and tnauthlist:
            for identifier in identifiers:
                identifier_type = identifier.get("type", "").lower()
                if identifier_type in ("dns", "ip", "email"):
                    continue
                identifier_status.append(
                    self._check_tnauth_identifier_match(identifier, tnauthlist)
                )
            if not identifier_status:
                identifier_status.append(False)
        else:
            identifier_status.append(False)

        self.logger.debug(
            "Certificate._validate_identifiers_against_tnauthlist() ended with %s",
            identifier_status,
        )
        return identifier_status

    def _get_certificate_info(
        self,
        certificate_name: str,
        flist: List[str] = ("name", "csr", "cert", "order__name"),
    ) -> Dict[str, str]:
        """Get certificate information from database"""
        self.logger.debug("Certificate._get_certificate_info(%s)", certificate_name)
        try:
            result = self.repository.certificate_lookup("name", certificate_name, flist)
        except Exception as err_:
            self.logger.critical(
                f"{DB_ERROR_MSG}: failed to get certificate info: %s", err_
            )
            result = None
        return result

    def _update_order_status(self, data_dic: Dict[str, str]):
        """Update order status based on order name"""
        self.logger.debug("Certificate._update_order_status(%s)", data_dic)
        try:
            self.repository.order_update(data_dic)
        except Exception as err_:
            self.logger.critical(f"{DB_ERROR_MSG}: failed to update order: %s", err_)

    def _validate_revocation_reason(self, reason: str) -> str:
        """Validate revocation reason code"""
        self.logger.debug("Certificate._validate_revocation_reason(%s)", reason)

        # taken from https://tools.ietf.org/html/rfc5280#section-5.3.1
        allowed_reasons = {
            0: "unspecified",
            1: "keyCompromise",
            # 2: 'cACompromise',
            3: "affiliationChanged",
            4: "superseded",
            5: "cessationOfOperation",
            6: "certificateHold",
            # 8: 'removeFromCRL',
            # 9: 'privilegeWithdrawn',
            # 10: 'aACompromise'
        }

        result = allowed_reasons.get(reason, None)
        self.logger.debug(
            "Certificate._validate_revocation_reason() ended with %s", result
        )
        return result

    def _validate_revocation_request(
        self, account_name: str, payload: Dict[str, str]
    ) -> Tuple[int, str]:
        """Validate revocation request for consistency"""
        self.logger.debug("Certificate._validate_revocation_request(%s)", account_name)
        log_msg = "Certificate._validate_revocation_request() ended with: %s, %s"

        if "reason" in payload:
            # check revocation reason if we get one
            rev_reason = self._validate_revocation_reason(payload["reason"])
            if not rev_reason:
                code = 400
                error = self.err_msg_dic["badrevocationreason"]
                self.logger.warning(
                    "Certificate revoke failed: badRevocationReason account=%s reason=%s",
                    account_name,
                    payload.get("reason"),
                )
                self.logger.debug(
                    log_msg,
                    code,
                    error,
                )
                return (code, error)
        else:
            # set revocation reason to unspecified
            rev_reason = "unspecified"

        if "certificate" not in payload:
            self.logger.warning(
                "Certificate revoke failed: certificate missing in payload account=%s",
                account_name,
            )
            code = 400
            error = self.err_msg_dic["malformed"]
            self.logger.debug(
                log_msg,
                code,
                error,
            )
            return (code, error)

        # check if the account issued the certificate and return the order name
        order_name = self._validate_certificate_account_ownership(
            account_name, payload["certificate"]
        )
        if not order_name:
            code = 403
            error = self.err_msg_dic["unauthorized"]
            self.logger.warning(
                "Certificate revoke failed: unauthorized (ownership) account=%s",
                account_name,
            )
            self.logger.debug(
                log_msg,
                code,
                error,
            )
            return (code, error)

        # check if the account holds the authorization for the identifiers
        auth_chk = self._validate_order_authorization(
            order_name, payload["certificate"]
        )
        if not auth_chk:
            code = 403
            error = self.err_msg_dic["unauthorized"]
            self.logger.warning(
                "Certificate revoke failed: unauthorized (authorization) account=%s order=%s",
                account_name,
                order_name,
            )
            self.logger.debug(
                log_msg,
                code,
                error,
            )
            return (code, error)

        code = 200
        error = rev_reason

        self.logger.debug(log_msg, code, error)
        return (code, error)

    def _store_certificate_in_database(
        self,
        certificate_name: str,
        certificate: str,
        raw: str,
        issue_uts: int = 0,
        expire_uts: int = 0,
        poll_identifier: str = None,
    ) -> int:
        """Store certificate in database"""
        self.logger.debug(
            "Certificate._store_certificate_in_database(%s)", certificate_name
        )

        renewal_info_hex = self._get_certificate_renewal_info(certificate)
        serial = cert_serial_get(self.logger, raw, hexformat=True)
        aki = cert_aki_get(self.logger, raw)

        data_dic = {
            "cert": certificate,
            "name": certificate_name,
            "cert_raw": raw,
            "issue_uts": issue_uts,
            "expire_uts": expire_uts,
            "poll_identifier": poll_identifier,
            "renewal_info": renewal_info_hex,
            "serial": serial,
            "aki": aki,
        }
        try:
            cert_id = self.repository.certificate_add(data_dic)
        except Exception as err_:
            cert_id = None
            self.logger.critical(
                "acme2certifier database error in Certificate._store_certificate_in_database(): %s",
                err_,
            )
        self.logger.debug(
            "Certificate._store_certificate_in_database(%s) ended", cert_id
        )
        return cert_id

    def _store_certificate_error(
        self, certificate_name: str, error: str, poll_identifier: Optional[str]
    ) -> int:
        """Store certificate error information in database"""
        self.logger.debug("Certificate._store_certificate_error(%s)", certificate_name)
        data_dic = {
            "error": error,
            "name": certificate_name,
            "poll_identifier": poll_identifier,
        }
        try:
            cert_id = self.repository.certificate_add(data_dic)
        except Exception as err_:
            cert_id = None
            self.logger.critical(
                f"{DB_ERROR_MSG}: failed to store certificate error: %s", err_
            )
        self.logger.debug("Certificate._store_certificate_error(%s) ended", cert_id)
        return cert_id

    def _store_certificate_revocation(self, certificate: str) -> None:
        """Mark a revoked certificate in database so that it is not reused"""
        self.logger.debug("Certificate._store_certificate_revocation()")
        try:
            # each reuse leaves a copy in the row of its order - mark every copy
            cert_list = self.repository.search_certificates(
                "cert_raw", b64_url_recode(self.logger, certificate), ("name",)
            )
            for cert in cert_list or []:
                self.repository.certificate_add(
                    {"name": cert["name"], "error": self.CERT_REVOKED_MARKER}
                )
        except Exception as err_:
            self.logger.critical(
                f"{DB_ERROR_MSG}: failed to store certificate revocation: %s", err_
            )
        self.logger.debug("Certificate._store_certificate_revocation() ended")

    def _check_for_tnauth_identifiers(
        self, identifier_dic: List[Dict[str, str]]
    ) -> int:
        """Check if we have TNAuth list identifiers"""
        self.logger.debug("Certificate._check_for_tnauth_identifiers()")
        # check if we have a tnauthlist identifier
        tnauthlist_identifer_in = False
        if identifier_dic:
            for identifier in identifier_dic:
                if "type" in identifier:
                    if identifier["type"].lower() == "tnauthlist":
                        tnauthlist_identifer_in = True
        self.logger.debug(
            "Certificate._check_for_tnauth_identifiers() ended with: %s",
            tnauthlist_identifer_in,
        )
        return tnauthlist_identifer_in

    def certlist_search(
        self,
        key: str,
        value: Union[str, int],
        vlist: List[str] = None,
    ) -> Dict[str, str]:
        """get certificate from database"""
        self.logger.debug("Certificate.certlist_search(%s: %s)", key, value)

        if vlist is None:
            vlist = ["name", "csr", "cert", "order__name"]

        # Delegate to certificate manager for search with business logic
        search_result = self.certificate_manager.search_certificates(key, value, vlist)

        # Return certificates list for backward compatibility
        return search_result.get("certificates", None)

    def cleanup(
        self, timestamp: int = None, purge: bool = False
    ) -> Tuple[List[str], List[str]]:
        """cleanup routine to shrink table-size"""
        self.logger.debug("Certificate.cleanup(%s,%s)", timestamp, purge)

        if not timestamp:
            timestamp = uts_now()

        # Delegate to certificate manager
        field_list, report_list = self.certificate_manager.cleanup_certificates(
            timestamp, purge
        )

        self.logger.debug(
            "Certificate.cleanup() ended with: %s certs", len(report_list)
        )
        return (field_list, report_list)

    def _update_certificate_dates(self, cert: Dict[str, str]):
        """Update issue and expiry date with date from certificate"""
        self.logger.debug("Certificate._update_certificate_dates()")

        if "issue_uts" in cert and "expire_uts" in cert:
            if cert["issue_uts"] == 0 and cert["expire_uts"] == 0:
                if cert["cert_raw"]:
                    issue_uts, expire_uts = cert_dates_get(
                        self.logger, cert["cert_raw"]
                    )
                    if issue_uts or expire_uts:
                        self._store_certificate_in_database(
                            cert["name"],
                            cert["cert"],
                            cert["cert_raw"],
                            issue_uts,
                            expire_uts,
                            # hand the CA reference back, revocation depends on it
                            cert.get("poll_identifier"),
                        )
            else:
                self.logger.debug(
                    "Certificate._update_certificate_dates(): certificate %s already has issue and expiry dates - skipping update",
                    cert["name"],
                )

        self.logger.debug("Certificate._update_certificate_dates() ended")

    def dates_update(self):
        """scan certificates and update issue/expiry date"""
        self.logger.debug("Certificate.dates_update()")

        # For backward compatibility with tests, get certificate list and process each
        cert_list = self.certlist_search(
            "issue_uts",
            0,
            vlist=[
                "id",
                "name",
                "cert",
                "cert_raw",
                "issue_uts",
                "expire_uts",
                "poll_identifier",
            ],
        )
        if cert_list:
            for cert in cert_list:
                self._update_certificate_dates(cert)

        self.logger.debug("Certificate.dates_update() ended")

    def _handle_enrollment_thread_execution(
        self, certificate_name: str, csr: str, order_name: str
    ) -> Tuple[str, str]:
        """Handle the threaded enrollment execution with proper error handling"""
        try:
            twrv = ThreadWithReturnValue(
                target=self._process_enrollment_and_store_certificate,
                args=(certificate_name, csr, order_name),
            )
            twrv.daemon = True
            twrv.start()
            if self.config.async_mode:
                enroll_result = (None, None, "asynchronous enrollment started")
            else:
                enroll_result = twrv.join(timeout=self.config.enrollment_timeout)

            self.logger.debug("Certificate enrollment thread completed")

            if enroll_result is None:
                return "timeout", "Enrollment process timed out"

            return self._parse_enrollment_result(enroll_result)

        except Exception as err:
            self.logger.error("Error during threaded enrollment execution: %s", err)
            # Ensure order is not left stuck in processing without an error marker.
            try:
                self._handle_enrollment_error(
                    str(err), None, order_name, certificate_name
                )
            except Exception as store_err:
                self.logger.critical(
                    "%s: failed to record enrollment thread failure: %s",
                    DB_ERROR_MSG,
                    store_err,
                )
            return (
                self.err_msg_dic["serverinternal"],
                "Enrollment thread execution failed",
            )

    def _parse_enrollment_result(self, enroll_result) -> Tuple[str, str]:
        """Parse enrollment result with proper error handling"""
        self.logger.debug("Certificate._parse_enrollment_result(%s)", enroll_result)
        if isinstance(enroll_result, tuple) and len(enroll_result) >= 2:
            _, error, *detail = enroll_result
            return error, detail[0] if detail else ""
        else:
            self.logger.error("Unexpected enrollment result format: %s", enroll_result)
            return (
                self.err_msg_dic["serverinternal"],
                "Unexpected enrollment result format",
            )

    def process_certificate_enrollment_request(
        self, certificate_name: str, csr: str, order_name: str = None
    ) -> Tuple[str, str]:
        """Process certificate enrollment request and validate CSR with improved error handling"""
        enroll_attrs: Dict[str, Any] = {}
        if order_name:
            enroll_attrs["acme.order_name"] = order_name
        started = time.perf_counter()
        with span("acme.certificate.enroll", attributes=enroll_attrs) as enroll_span:
            outcome = "error"
            outcome_exc: Optional[BaseException] = None
            enrollment_started = False
            try:
                # Validate input parameters
                validation_errors = self._validate_input_parameters(
                    certificate_name=certificate_name, csr=csr
                )
                if validation_errors:
                    self.logger.error(self.INVALID_INPUT_PARAMS_MSG, validation_errors)
                    outcome = "failure"
                    return self.err_msg_dic["badcsr"], "Invalid input parameters"

                self.logger.debug(
                    "Certificate.process_certificate_enrollment_request(%s, %s)",
                    certificate_name,
                    order_name,
                )

                # Validate CSR against order
                try:
                    with guard_csr_parser():
                        csr_check_result = self._validate_csr_against_order(
                            certificate_name, csr
                        )
                except CSRParserPanic:
                    outcome = "failure"
                    return self.err_msg_dic["badcsr"], "CSR validation failed"
                except Exception as err:
                    self.logger.error("Error validating CSR against order: %s", err)
                    outcome = "error"
                    outcome_exc = err
                    return self.err_msg_dic["serverinternal"], "CSR validation failed"

                if not csr_check_result:
                    self.logger.warning(
                        "Certificate enrollment failed: CSR vs order mismatch certificate=%s order=%s",
                        certificate_name,
                        order_name,
                    )
                    outcome = "failure"
                    return self.err_msg_dic["badcsr"], "CSR validation failed"

                if self.config.dryrun:
                    self.logger.info(
                        "Dry run mode enabled - skipping enrollment and certificate issuance"
                    )
                    outcome = "skipped"
                    return (
                        self.err_msg_dic["unauthorized"],
                        DRYRUN_ENROLLMENT_SKIPPED_DETAIL,
                    )

                # Process enrollment
                enrollment_started = True
                error, detail = self._handle_enrollment_thread_execution(
                    certificate_name, csr, order_name
                )
                outcome = "failure" if error else "success"
                if not error:
                    mark_enrollment_session_complete()
                self.logger.debug(
                    "Certificate.process_certificate_enrollment_request() ended with: %s:%s",
                    error,
                    detail,
                )
                return (error, detail)

            except Exception as err:
                self.logger.critical(
                    "Unexpected error in process_certificate_enrollment_request: %s",
                    err,
                )
                outcome = "error"
                outcome_exc = err
                return (
                    self.err_msg_dic["serverinternal"],
                    "Unexpected error during enrollment",
                )
            finally:
                if order_name and not enrollment_started:
                    # we returned without starting an enrollment, so no certificate
                    # will follow - the order must not stay in status "processing"
                    self._update_order_status({"name": order_name, "status": "invalid"})
                set_span_outcome(enroll_span, outcome, outcome_exc)
                hist_attrs: Dict[str, Any] = {ATTR_OUTCOME: outcome}
                cahandler = span_attribute(enroll_span, ATTR_CAHANDLER)
                if cahandler is not None:
                    hist_attrs[ATTR_CAHANDLER] = cahandler
                histogram_record(
                    "acme.issuance.duration",
                    time.perf_counter() - started,
                    attributes=hist_attrs,
                )

    def _determine_certificate_response(
        self, cert_info: Dict, certificate_name: Optional[str] = None
    ) -> Dict[str, str]:
        """Determine appropriate response based on certificate info"""
        self.logger.debug("Certificate._determine_certificate_response()")

        if not cert_info or "order__status_id" not in cert_info:
            # Unknown / non-matching certificate name (client error, not a server fault)
            return self._create_error_response(
                404,
                self.err_msg_dic["malformed"],
                "Certificate not found",
            )

        order_status = cert_info["order__status_id"]

        if order_status == self.ORDER_STATUS_VALID:
            return self._handle_valid_certificate(cert_info)
        elif order_status == self.ORDER_STATUS_PROCESSING:
            return self._handle_processing_certificate()
        else:
            self.logger.warning(
                "Certificate request failed: orderNotReady certificate=%s status=%s",
                certificate_name,
                order_status,
            )
            return self._create_error_response(403, self.err_msg_dic["ordernotready"])

    def _handle_valid_certificate(self, cert_info: Dict) -> Dict[str, str]:
        """Handle response for valid certificate"""
        if "cert" in cert_info and cert_info["cert"]:
            return {
                "code": 200,
                "data": cert_info["cert"],
                "header": {"Content-Type": "application/pem-certificate-chain"},
            }
        else:
            return self._create_error_response(500, self.err_msg_dic["serverinternal"])

    def _handle_processing_certificate(self) -> Dict[str, str]:
        """Handle response for processing certificate"""
        return {
            "code": 403,
            "data": self.err_msg_dic["ratelimited"],
            "header": {"Retry-After": f"{self.config.retry_after}"},
        }

    def get_certificate_details(self, url: str) -> Dict[str, str]:
        """Get certificate details from URL with improved error handling"""
        try:
            # Validate input
            validation_errors = self._validate_input_parameters(url=url)
            if validation_errors:
                self.logger.error(self.INVALID_INPUT_PARAMS_MSG, validation_errors)
                return self._create_error_response(400, "Invalid URL parameter")

            certificate_name = string_sanitize(
                self.logger,
                url.replace(f'{self.server_name}{self.path_dic["cert_path"]}', ""),
            )
            self.logger.debug(
                "Certificate.get_certificate_details(%s)", certificate_name
            )

            # Get certificate info using manager with error handling
            try:
                cert_info = self.certificate_manager.get_certificate_info(
                    certificate_name
                )
            except Exception as err:
                self.logger.error("Error retrieving certificate info: %s", err)
                return self._create_error_response(
                    500, self.err_msg_dic["serverinternal"]
                )

            response_dic = self._determine_certificate_response(
                cert_info, certificate_name=certificate_name
            )
            self.logger.debug(
                "Certificate.get_certificate_details(%s) ended", response_dic["code"]
            )
            return response_dic

        except Exception as err:
            self.logger.critical("Unexpected error in get_certificate_details: %s", err)
            return self._create_error_response(500, self.err_msg_dic["serverinternal"])

    def _validate_certificate_request_message(
        self, content: str
    ) -> Tuple[int, str, str, Dict, Dict, str]:
        """Validate certificate request message"""
        try:
            return self.message.check(content)
        except Exception as err:
            self.logger.error("Error validating certificate request message: %s", err)
            return (
                400,
                self.err_msg_dic["malformed"],
                "Message validation failed",
                {},
                {},
                "",
            )

    def _prepare_certificate_response(
        self,
        response_dic: Dict,
        code: int,
        message: str,
        detail: str,
        account_name: Optional[str] = None,
    ) -> Dict[str, str]:
        """Prepare and format certificate response"""
        try:
            response_dic = finish_response(
                self.message,
                response_dic,
                code,
                message,
                detail,
                account_name=account_name,
            )

            # Serialize dict data to JSON if needed
            if isinstance(response_dic.get("data"), dict):
                response_dic["data"] = json.dumps(response_dic["data"])

            return response_dic
        except Exception as err:
            self.logger.error("Error preparing certificate response: %s", err)
            return {
                "code": 500,
                "data": self.err_msg_dic["serverinternal"],
                "detail": "Response formatting failed",
            }

    def _resolve_certificate_ownership(
        self, certificate_name: str, account_name: Optional[str]
    ) -> Tuple[int, str, str]:
        """Run ownership check and map unexpected errors to a lookup failure."""
        try:
            return self._check_certificate_ownership(certificate_name, account_name)
        except Exception as err:
            self.logger.error("Error checking certificate ownership: %s", err)
            return ownership_lookup_failed()

    def _load_certificate_details_response(
        self, url: str, code: int, message: str, detail: str
    ) -> Tuple[int, str, str, Dict[str, str]]:
        """Load certificate details, or return an ACME error tuple."""
        try:
            response_dic = self.get_certificate_details(url)
        except Exception as err:
            self.logger.error("Error getting certificate details: %s", err)
            return (
                500,
                self.err_msg_dic["serverinternal"],
                "Certificate retrieval failed",
                {},
            )
        if response_dic["code"] in (400, 403, 404, 500):
            return (
                response_dic["code"],
                response_dic["data"],
                response_dic.get("detail"),
                response_dic,
            )
        return code, message, detail, response_dic

    def _process_valid_certificate_request(
        self,
        protected: Dict[str, str],
        account_name: Optional[str],
        code: int,
        message: str,
        detail: str,
    ) -> Tuple[int, str, str, Dict[str, str]]:
        """Handle a successfully authenticated certificate POST."""
        if "url" not in protected:
            return (
                400,
                self.err_msg_dic["malformed"],
                "url missing in protected header",
                {},
            )
        certificate_name = string_sanitize(
            self.logger,
            protected["url"].replace(
                f'{self.server_name}{self.path_dic["cert_path"]}', ""
            ),
        )
        own_code, own_message, own_detail = self._resolve_certificate_ownership(
            certificate_name, account_name
        )
        if own_code != 200:
            return own_code, own_message, own_detail, {}
        return self._load_certificate_details_response(
            protected["url"], code, message, detail
        )

    def process_certificate_request(self, content: str) -> Dict[str, str]:
        """Process certificate request with improved error handling and reduced complexity"""
        try:
            validation_errors = self._validate_input_parameters(content=content)
            if validation_errors:
                self.logger.error(self.INVALID_INPUT_PARAMS_MSG, validation_errors)
                return self._prepare_certificate_response(
                    {}, 400, self.err_msg_dic["malformed"], "Invalid content parameter"
                )

            self.logger.debug("Certificate.process_certificate_request()")
            (
                code,
                message,
                detail,
                protected,
                _payload,
                account_name,
            ) = self._validate_certificate_request_message(content)

            response_dic: Dict[str, str] = {}
            if code == 200:
                code, message, detail, response_dic = (
                    self._process_valid_certificate_request(
                        protected, account_name, code, message, detail
                    )
                )

            final_response = self._prepare_certificate_response(
                response_dic, code, message, detail, account_name=account_name
            )
            self.logger.debug(
                "Certificate.process_certificate_request() ended with: %s",
                final_response.get("code", "no code found"),
            )
            return final_response

        except Exception as err:
            self.logger.critical(
                "Unexpected error in process_certificate_request: %s", err
            )
            return self._prepare_certificate_response(
                {},
                500,
                self.err_msg_dic["serverinternal"],
                "Unexpected error during request processing",
            )

    def _validate_revocation_message(
        self, content: str
    ) -> Tuple[int, str, str, str, Dict, str]:
        """Validate revocation message and extract components"""
        try:
            return self.message.check(content)
        except Exception as err:
            self.logger.error("Error validating revocation message: %s", err)
            return (
                400,
                self.err_msg_dic["malformed"],
                "Message validation failed",
                {},
                {},
                "",
            )

    def _process_certificate_revocation(
        self, account_name: str, payload: Dict
    ) -> Tuple[int, str, str]:
        """Process the actual certificate revocation"""
        try:
            code, error = self._validate_revocation_request(account_name, payload)
            if code != 200:
                return code, error, None

            # Perform revocation
            rev_date = uts_to_date_utc(uts_now())
            handler_factory = self._resolve_cahandler(
                cert_raw=payload.get("certificate"),
                revocation=True,
            )
            if handler_factory is None:
                return 500, self.err_msg_dic["serverinternal"], None
            handler_name = getattr(handler_factory, "name", None)
            if not isinstance(handler_name, str):
                handler_name = "unknown"
            revoke_attrs = {
                ATTR_CAHANDLER: handler_name,
                ATTR_CA_OPERATION: "revoke",
            }
            if account_name:
                revoke_attrs[ATTR_ACCOUNT_NAME] = account_name
            with span(SPAN_CA_HANDLER_CALL, attributes=revoke_attrs) as ca_span:
                with handler_factory(self.debug, self.logger) as ca_handler:
                    code, message, detail = ca_handler.revoke(
                        payload["certificate"], error, rev_date
                    )
                ca_outcome = "success" if code == 200 else "failure"
                set_span_outcome(ca_span, ca_outcome)
                counter_add(
                    SPAN_CA_HANDLER_CALL,
                    attributes={
                        ATTR_CAHANDLER: handler_name,
                        ATTR_CA_OPERATION: "revoke",
                        ATTR_OUTCOME: ca_outcome,
                    },
                )

            if code == 200:
                # remember the revocation so the certificate is not reused later
                self._store_certificate_revocation(payload["certificate"])
            else:
                self.logger.error(
                    "Certificate revoke failed: CA returned code=%s type=%s detail=%s account=%s",
                    code,
                    message,
                    detail,
                    account_name,
                )
                message, detail = self._resolve_client_revocation_error(
                    payload.get("certificate"), message, detail
                )

            # Log revocation if configured
            if self.config.cert_operations_log:
                try:
                    self.certificate_logger.log_certificate_revocation(
                        payload["certificate"], code
                    )
                except Exception as log_err:
                    self.logger.warning(
                        "Failed to log certificate revocation: %s", log_err
                    )

            return code, message, detail

        except Exception as err:
            self.logger.error("Error during certificate revocation: %s", err)
            return (
                500,
                self.err_msg_dic["serverinternal"],
                "Revocation processing failed",
            )

    def revoke_certificate(self, content: str) -> Dict[str, str]:
        """Process certificate revocation request with improved error handling"""
        try:
            # Validate input
            validation_errors = self._validate_input_parameters(content=content)
            if validation_errors:
                self.logger.error(self.INVALID_INPUT_PARAMS_MSG, validation_errors)
                return finish_response(
                    self.message,
                    {},
                    400,
                    self.err_msg_dic["malformed"],
                    "Invalid content",
                )

            self.logger.debug("Certificate.revoke_certificate()")

            # Validate and parse message
            (
                code,
                message,
                detail,
                _protected,
                payload,
                account_name,
            ) = self._validate_revocation_message(content)

            if code == 200:
                if "certificate" in payload:
                    code, message, detail = self._process_certificate_revocation(
                        account_name, payload
                    )
                else:
                    self.logger.warning(
                        "Certificate revoke failed: certificate missing in payload account=%s",
                        account_name,
                    )
                    code = 400
                    message = self.err_msg_dic["malformed"]
                    detail = "certificate not found"

            # Prepare response
            response_dic = finish_response(
                self.message, {}, code, message, detail, account_name=account_name
            )

            self.logger.debug(
                "Certificate.revoke_certificate() ended with: %s", response_dic
            )
            return response_dic

        except Exception as err:
            self.logger.critical("Unexpected error in revoke_certificate: %s", err)
            return finish_response(
                self.message,
                {},
                500,
                self.err_msg_dic["serverinternal"],
                "Unexpected error during revocation",
            )

    def _handle_successful_certificate_poll(
        self,
        certificate_name: str,
        certificate: str,
        certificate_raw: str,
        order_name: str,
        poll_identifier: Optional[str] = None,
        csr: Optional[str] = None,
    ) -> Optional[int]:
        """Handle successful certificate polling result"""
        try:
            # Get issuing and expiration date
            issue_uts, expire_uts = cert_dates_get(self.logger, certificate_raw)

            # Update certificate record in database and keep the identifier the
            # CA handler reported, the same way a direct enrollment stores it
            result = self._store_certificate_in_database(
                certificate_name,
                certificate,
                certificate_raw,
                issue_uts,
                expire_uts,
                poll_identifier,
            )
            if not result:
                # leave order and poll_identifier untouched so the next poll retries
                self.logger.critical(
                    f"{DB_ERROR_MSG}: polled certificate %s of order %s could not be stored",
                    certificate_name,
                    order_name,
                )
                return None

            hook_error = self.run_success_hook(
                certificate_name,
                order_name,
                csr,
                certificate,
                certificate_raw,
                poll_identifier,
            )
            if hook_error:
                self.logger.debug(
                    "Certificate._handle_successful_certificate_poll(): invalidating order as success_hook failed: %s",
                    order_name,
                )
                self._update_order_status({"name": order_name, "status": "invalid"})
                return None

            # Update order status to valid only after success_hook returned
            try:
                self.repository.order_update({"name": order_name, "status": "valid"})
            except Exception as err:
                self.logger.critical(
                    f"{DB_ERROR_MSG} updating order status during polling: %s", err
                )
                # Continue execution as certificate was stored successfully

            # Issuance record only for a certificate that was stored
            self.log_certificate_issuance(certificate_name, certificate_raw, order_name)

            return result

        except Exception as err:
            self.logger.error("Error handling successful certificate poll: %s", err)
            return None

    def _handle_failed_certificate_poll(
        self,
        certificate_name: str,
        error: str,
        poll_identifier: str,
        order_name: str,
        rejected: bool,
    ) -> None:
        """Handle failed certificate polling result"""
        try:
            self.logger.warning(
                "Certificate poll failed: %s certificate=%s order=%s rejected=%s",
                error,
                certificate_name,
                order_name,
                rejected,
            )
            # Store error message for later analysis
            self._store_certificate_error(certificate_name, error, poll_identifier)

            # Update order status if rejected
            if rejected:
                try:
                    self.repository.order_update(
                        {"name": order_name, "status": "invalid"}
                    )
                except Exception as err:
                    self.logger.critical(
                        f"{DB_ERROR_MSG} updating order status to invalid: %s", err
                    )

        except Exception as err:
            self.logger.error("Error handling failed certificate poll: %s", err)

    def poll_certificate_status(
        self, certificate_name: str, poll_identifier: str, csr: str, order_name: str
    ) -> Optional[int]:
        """Poll certificate status from CA and store result in database with improved error handling"""
        try:
            # Validate input parameters
            validation_errors = self._validate_input_parameters(
                certificate_name=certificate_name,
                poll_identifier=poll_identifier,
                csr=csr,
                order_name=order_name,
            )
            if validation_errors:
                self.logger.error(self.INVALID_INPUT_PARAMS_MSG, validation_errors)
                return None

            self.logger.debug(
                "Certificate.poll_certificate_status(%s: %s)",
                certificate_name,
                poll_identifier,
            )

            # Poll certificate from CA handler
            token = enrollment_certificate_set(certificate_name, self.logger)
            try:
                handler_factory = self._resolve_cahandler(
                    csr=csr, order_name=order_name
                )
                if handler_factory is None:
                    return None
                with handler_factory(self.debug, self.logger) as ca_handler:
                    (
                        error,
                        certificate,
                        certificate_raw,
                        poll_identifier,
                        rejected,
                    ) = ca_handler.poll(certificate_name, poll_identifier, csr)
                    error, certificate, certificate_raw = self._cert_bundle_rewrite(
                        error, certificate, certificate_raw, handler_factory, csr
                    )
            except Exception as err:
                self.logger.error("Error polling certificate from CA handler: %s", err)
                return None
            finally:
                enrollment_certificate_reset(token, self.logger)

            # Process poll result
            if certificate:
                san_error = self._check_issued_certificate_sans(csr, certificate)
                if san_error:
                    self._handle_failed_certificate_poll(
                        certificate_name,
                        san_error,
                        poll_identifier,
                        order_name,
                        True,
                    )
                    result = None
                else:
                    result = self._handle_successful_certificate_poll(
                        certificate_name,
                        certificate,
                        certificate_raw,
                        order_name,
                        poll_identifier,
                        csr,
                    )
            else:
                self._handle_failed_certificate_poll(
                    certificate_name, error, poll_identifier, order_name, rejected
                )
                result = None

            self.logger.debug(
                "Certificate.poll_certificate_status(%s: %s) ended",
                certificate_name,
                poll_identifier,
            )
            return result

        except Exception as err:
            self.logger.critical("Unexpected error in poll_certificate_status: %s", err)
            return None

    def store_certificate_signing_request(
        self, order_name: str, csr: str, header_info: str
    ) -> str:
        """Store certificate signing request into database with improved error handling"""
        self.logger.debug(
            "Certificate.store_certificate_signing_request(%s)", order_name
        )

        # Delegate to certificate manager for CSR validation and storage
        try:
            (
                success,
                certificate_name,
            ) = self.certificate_manager.validate_and_store_csr(
                order_name, csr, header_info
            )
        except Exception as err:
            self.logger.error("Error during CSR validation and storage: %s", err)
            certificate_name = ""
            success = False

        if not success:
            error_msg = f"Failed to store CSR for order {order_name}"
            self.logger.error(error_msg)
        else:
            self.logger.debug(
                "Certificate.store_certificate_signing_request() ended successfully"
            )
        return certificate_name

    # === Legacy API Compatibility ===
    # Legacy methods for backward compatibility - use descriptive methods instead

    def enroll_and_store(
        self, certificate_name: str, csr: str, order_name: str = None
    ) -> Tuple[str, str]:
        """Legacy API compatibility - use process_certificate_enrollment_request instead."""
        self.logger.debug("Certificate.enroll_and_store() called - legacy API")
        return self.process_certificate_enrollment_request(
            certificate_name, csr, order_name
        )

    def new_get(self, url: str) -> Dict[str, str]:
        """Legacy API compatibility - use get_certificate_details instead."""
        self.logger.debug("Certificate.new_get() called - legacy API")
        return self.get_certificate_details(url)

    def new_post(self, content: str) -> Dict[str, str]:
        """Legacy API compatibility - use process_certificate_request instead."""
        self.logger.debug("Certificate.new_post() called - legacy API")
        return self.process_certificate_request(content)

    def revoke(self, content: str) -> Dict[str, str]:
        """Legacy API compatibility - use revoke_certificate instead."""
        self.logger.debug("Certificate.revoke() called - legacy API")
        return self.revoke_certificate(content)

    def poll(
        self, certificate_name: str, poll_identifier: str, csr: str, order_name: str
    ) -> int:
        """Legacy API compatibility - use poll_certificate_status instead."""
        self.logger.debug("Certificate.poll() called - legacy API")
        return self.poll_certificate_status(
            certificate_name, poll_identifier, csr, order_name
        )

    def store_csr(self, order_name: str, csr: str, header_info: str) -> str:
        """Legacy API compatibility - use store_certificate_signing_request instead."""
        self.logger.debug("Certificate.store_csr() called - legacy API")
        return self.store_certificate_signing_request(order_name, csr, header_info)
