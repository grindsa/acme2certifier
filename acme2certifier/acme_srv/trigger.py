"""trigger class"""

# pylint: disable=c0209
from __future__ import print_function
import json
from typing import Any, Dict, List, Optional, Tuple
from acme2certifier.acme_srv.certificate import Certificate
from acme2certifier.acme_srv.db_handler import DBstore
from acme2certifier.acme_srv.helper import (
    convert_byte_to_string,
    convert_string_to_byte,
    cert_dates_get,
    cert_pubkey_get,
    csr_pubkey_get,
    cert_der2pem,
    b64_decode,
    load_config,
    ca_handler_load,
    config_eab_profile_load,
    enrollment_certificate_reset,
    enrollment_certificate_set,
)
from acme2certifier.acme_srv.helpers.cahandler_registry import (
    BoundCAHandler,
    CAHandlerRegistry,
    resolve_default_ca_handler,
)
from acme2certifier.acme_srv.helpers.eab_profile import EabProfileLookupError
from acme2certifier.acme_srv.helpers.global_variables import DB_ERROR_MSG
from acme2certifier.acme_srv.helpers.trigger_auth import (
    TRIGGER_SIGNATURE_HEADER,
    trigger_ca_cert_load,
    trigger_cert_chain_verify,
    trigger_hmac_keys_load,
    trigger_hmac_verify,
    trigger_signature_from_headers,
)

_PARSE_RETURNS_MSG = "Trigger.parse() returns: %s"


def trigger_config_enabled(config_dic) -> bool:
    """Return True when [Trigger] enabled is set in acme_srv.cfg."""
    getboolean = getattr(config_dic, "getboolean", None)
    if callable(getboolean):
        return bool(getboolean("Trigger", "enabled", fallback=False))
    # Defensive: empty/malformed mocks used in some unit tests
    section = config_dic.get("Trigger") if hasattr(config_dic, "get") else None
    if isinstance(section, dict):
        value = str(section.get("enabled", "False")).strip().lower()
        return value in {"1", "true", "yes", "on"}
    return False


def handler_supports_trigger(cahandler_cls) -> bool:
    """Return True when the CA handler class opts into trigger support."""
    return bool(getattr(cahandler_cls, "supports_trigger", False))


def _cahandler_class_load(logger, config_dic):
    """Load CAhandler factory from the configured CA handler registry."""
    registry = CAHandlerRegistry(logger).load(config_dic)
    return resolve_default_ca_handler(logger, registry, config_dic, ca_handler_load)


def _trigger_status_log(
    logger, log_status: bool, level: str, message: str, *args
) -> None:
    """Emit a trigger-enablement status log when requested."""
    if log_status:
        getattr(logger, level)(message, *args)


def resolve_trigger_endpoint(logger, config_dic, *, log_status: bool = False) -> bool:
    """
    Decide whether the /trigger HTTP endpoint should be active.

    Requires [Trigger] enabled=True, CAhandler.supports_trigger=True,
    a readable ca_cert, and either hmac_keys or gated auth_disable.
    Missing supports_trigger defaults to False. Does not raise on misconfig.
    """
    if not trigger_config_enabled(config_dic):
        return False

    cahandler_cls = _cahandler_class_load(logger, config_dic)
    if cahandler_cls is None:
        _trigger_status_log(
            logger,
            log_status,
            "warning",
            "Trigger enabled in config but CA handler could not be loaded; "
            "leaving /trigger disabled",
        )
        return False

    if not handler_supports_trigger(cahandler_cls):
        _trigger_status_log(
            logger,
            log_status,
            "warning",
            "Trigger enabled in config but CA handler %s does not set "
            "supports_trigger=True; leaving /trigger disabled",
            getattr(cahandler_cls, "__module__", cahandler_cls),
        )
        return False

    hmac_keys, auth_disabled = trigger_hmac_keys_load(logger, config_dic)
    ca_cert = trigger_ca_cert_load(logger, config_dic)
    if not ca_cert:
        _trigger_status_log(
            logger,
            log_status,
            "error",
            "Trigger enabled but [Trigger] ca_cert is missing or unreadable; "
            "leaving /trigger disabled",
        )
        return False
    if not hmac_keys and not auth_disabled:
        _trigger_status_log(
            logger,
            log_status,
            "error",
            "Trigger enabled but no hmac_keys/hmac_keys_file configured "
            "(and auth_disable is not acknowledged); leaving /trigger disabled",
        )
        return False

    _trigger_status_log(logger, log_status, "info", "Trigger HTTP endpoint enabled")
    return True


class Trigger(object):
    """Challenge handler"""

    def __init__(
        self,
        debug: bool = False,
        srv_name: str = None,
        logger: object = None,
        config_dic=None,
    ):
        self.debug = debug
        self.server_name = srv_name
        self.cahandler = None
        self.logger = logger
        self.config_dic = config_dic
        self.dbstore = DBstore(debug, self.logger)
        self.tnauthlist_support = False
        self.enabled = False
        self.hmac_keys: List[str] = []
        self.auth_disabled = False
        self.ca_cert: Optional[str] = None
        self.eab_profiling = False
        self.eab_handler_class = None

    def __enter__(self):
        """Makes ACMEHandler a Context Manager"""
        self._config_load()
        return self

    def __exit__(self, *args):
        """close the connection at the end of the context"""

    def _certname_lookup(self, cert_pem: str) -> List[str]:
        """compared certificate against csr stored in db"""
        self.logger.debug("Trigger._certname_lookup()")

        result_list = []
        # extract the public key form certificate
        cert_pubkey = cert_pubkey_get(self.logger, cert_pem)
        with Certificate(
            self.debug, "foo", self.logger, config_dic=self.config_dic
        ) as certificate:
            # search certificates in status "processing"
            cert_list = certificate.certlist_search(
                "order__status_id", 4, ["name", "csr", "order__name"]
            )

            for cert in cert_list:
                # extract public key from certificate and compare it with pub from cert
                if "csr" in cert and cert["csr"]:
                    try:
                        csr_pubkey = csr_pubkey_get(self.logger, cert["csr"])
                    except Exception as err_:
                        # a csr whose public key is unreadable can never be the one
                        # we look for; skip it so it does not stop the other orders
                        self.logger.warning(
                            "Skipping certificate %s (order=%s): public key of csr cannot be read: %s",
                            cert.get("name"),
                            cert.get("order__name"),
                            err_,
                        )
                        continue
                    if csr_pubkey == cert_pubkey:
                        result_list.append(
                            {
                                "cert_name": cert["name"],
                                "order_name": cert["order__name"],
                                "csr": cert["csr"],
                            }
                        )
        self.logger.debug("Trigger._certname_lookup() ended with: %s", result_list)

        return result_list

    def _config_load(self):
        """ " load config from file"""
        self.logger.debug("Certificate._config_load()")
        config_dic = self.config_dic if self.config_dic is not None else load_config()
        self.config_dic = config_dic
        if "Order" in config_dic:
            self.tnauthlist_support = config_dic.getboolean(
                "Order", "tnauthlist_support", fallback=False
            )

        registry = CAHandlerRegistry(self.logger).load(config_dic)
        self.cahandler = resolve_default_ca_handler(
            self.logger, registry, config_dic, ca_handler_load
        )

        self.hmac_keys, self.auth_disabled = trigger_hmac_keys_load(
            self.logger, config_dic
        )
        self.ca_cert = trigger_ca_cert_load(self.logger, config_dic)
        self.enabled = resolve_trigger_endpoint(
            self.logger, config_dic, log_status=False
        )
        self.eab_profiling, self.eab_handler_class = config_eab_profile_load(
            self.logger, config_dic
        )
        self.logger.debug("ca_handler: %s", self.cahandler)
        self.logger.debug("Certificate._config_load() ended.")

    def _certificate_record_add(
        self, cert_bundle: str, cert_name: str, cert_raw: str
    ) -> bool:
        """Persist certificate bundle for a processing order."""
        try:
            # same record as enroll and poll: dates, serial, aki and renewal_info
            issue_uts, expire_uts = cert_dates_get(self.logger, cert_raw)
            with Certificate(
                self.debug, "foo", self.logger, config_dic=self.config_dic
            ) as certificate:
                # pylint: disable=w0212
                cert_id = certificate._store_certificate_in_database(
                    cert_name, cert_bundle, cert_raw, issue_uts, expire_uts
                )
            if not cert_id:
                self.logger.critical(
                    "%s: failed to add certificate during trigger processing: store returned no id",
                    DB_ERROR_MSG,
                )
                return False
        except Exception as err_:
            self.logger.critical(
                f"{DB_ERROR_MSG}: failed to add certificate during trigger processing: %s",
                err_,
            )
            return False
        return True

    def _certificate_issuance_log(
        self, cert_name: str, cert_raw: str, order_name: Optional[str]
    ) -> None:
        """Log the issuance of a certificate stored by the trigger."""
        with Certificate(
            self.debug, "foo", self.logger, config_dic=self.config_dic
        ) as certificate:
            certificate.log_certificate_issuance(cert_name, cert_raw, order_name)

    def _success_hook_error(
        self,
        cert_name: str,
        order_name: str,
        csr: Optional[str],
        cert_bundle: str,
        cert_raw: str,
    ) -> Optional[Tuple[None, str, str]]:
        """Run success_hook for a trigger-delivered certificate."""
        with Certificate(
            self.debug, "foo", self.logger, config_dic=self.config_dic
        ) as certificate:
            return certificate.run_success_hook(
                cert_name, order_name, csr, cert_bundle, cert_raw, None
            )

    def _order_status_valid_set(self, order_name: str) -> None:
        """Mark the matching order as valid after certificate store."""
        try:
            self.dbstore.order_update({"name": order_name, "status": "valid"})
        except Exception as err_:
            self.logger.critical(
                f"{DB_ERROR_MSG}: failed to update order status during trigger processing: %s",
                err_,
            )

    def _order_status_invalid_set(self, order_name: str) -> None:
        """Invalidate the order after a failing success_hook."""
        try:
            self.dbstore.order_update({"name": order_name, "status": "invalid"})
        except Exception as err_:
            self.logger.critical(
                f"{DB_ERROR_MSG}: failed to update order status during trigger processing: %s",
                err_,
            )

    def _matched_certificates_store(
        self, cert_name_list: List[Dict[str, str]], cert_bundle: str, cert_raw: str
    ) -> bool:
        """Store certificates and mark related orders valid."""
        stored = True
        for cert in cert_name_list:
            if not self._certificate_record_add(
                cert_bundle, cert["cert_name"], cert_raw
            ):
                # do not touch the order: in processing the ca can deliver again
                stored = False
                continue
            order_name = cert.get("order_name")
            if order_name:
                hook_error = self._success_hook_error(
                    cert["cert_name"],
                    order_name,
                    cert.get("csr"),
                    cert_bundle,
                    cert_raw,
                )
                if hook_error:
                    # certificate is stored; the order must not become valid
                    self._order_status_invalid_set(order_name)
                    continue
                self._order_status_valid_set(order_name)
            self._certificate_issuance_log(cert["cert_name"], cert_raw, order_name)
        return stored

    def _cert_san_check(self, csr: Optional[str], cert_pem: str) -> Optional[str]:
        """Check that the certificate carries the SANs of the csr of the order."""
        self.logger.debug("Trigger._cert_san_check()")
        with Certificate(
            self.debug, "foo", self.logger, config_dic=self.config_dic
        ) as certificate:
            # reuse the comparison of enrollment and poll; cert_san_check_strict applies
            # pylint: disable=W0212
            san_error = certificate._check_issued_certificate_sans(csr, cert_pem)
        self.logger.debug("Trigger._cert_san_check() ended with: %s", san_error)
        return san_error

    def _cert_store(
        self, cert_bundle: str, cert_raw: str, cert_pem: str
    ) -> Tuple[int, str, str]:
        """store certificate"""
        self.logger.debug("Trigger._cert_store()")

        if not self.ca_cert:
            self.logger.error("Trigger ca_cert not configured")
            return (400, "certificate verification failed", None)

        if not trigger_cert_chain_verify(
            self.logger, cert_pem, cert_bundle, self.ca_cert
        ):
            self.logger.warning("submitted certificate failed ca_cert chain verify")
            return (400, "certificate verification failed", None)

        cert_name_list = self._certname_lookup(cert_pem)
        if len(cert_name_list) > 1:
            self.logger.warning(
                "ambiguous pubkey match for %s processing orders",
                len(cert_name_list),
            )
            return (409, "ambiguous certificate match", None)

        if not cert_name_list:
            self.logger.debug("Trigger._cert_store() ended")
            return (400, "certificate_name lookup failed", None)

        # the order was picked by public key alone, and a client reusing its key
        # has other certificates with that key. A refused certificate leaves the
        # order in processing, the one issued for it may still arrive
        if self._cert_san_check(cert_name_list[0].get("csr"), cert_pem):
            self.logger.warning(
                "submitted certificate does not match the csr of order %s",
                cert_name_list[0].get("order_name"),
            )
            return (400, "certificate san check failed", None)

        stored = self._matched_certificates_store(cert_name_list, cert_bundle, cert_raw)
        self.logger.debug("Trigger._cert_store() ended")
        if not stored:
            return (500, "certificate store failed", None)
        return (200, "OK", None)

    def _eab_cahandler_profile(
        self, csr: Optional[str], certificate_name: Optional[str] = None
    ) -> dict:
        """Return the per-kid cahandler profile dict, if EAB profiling is on."""
        if not (self.eab_profiling and self.eab_handler_class is not None and csr):
            return {}
        # resolve the kid through the processing order that was matched
        token = enrollment_certificate_set(certificate_name, self.logger)
        try:
            with self.eab_handler_class(self.logger) as eab_handler:
                if hasattr(eab_handler, "eab_profile_get"):
                    return eab_handler.eab_profile_get(csr) or {}
        except EabProfileLookupError:
            raise
        except Exception as err:
            self.logger.warning("Failed to look up EAB cahandler profile: %s", err)
        finally:
            enrollment_certificate_reset(token, self.logger)
        return {}

    def _eab_processing_csr(
        self, cert_pem: str
    ) -> Tuple[Optional[str], Optional[str]]:
        """CSR and certificate name of the unique processing order for *cert_pem*."""
        if not (self.eab_profiling and self.eab_handler_class):
            return None, None
        names = self._certname_lookup(cert_pem)
        if len(names) == 1:
            return names[0].get("csr"), names[0].get("cert_name")
        return None, None

    def _cert_bundle_rewrite(
        self, cert_bundle: str, cert_pem: str
    ) -> Tuple[Optional[str], Optional[str]]:
        """Apply BoundCAHandler skip/append, with a kid-profile overlay when set."""
        if not isinstance(self.cahandler, BoundCAHandler):
            return None, cert_bundle
        factory = self.cahandler
        csr, certificate_name = self._eab_processing_csr(cert_pem)
        if csr:
            try:
                profile = self._eab_cahandler_profile(csr, certificate_name)
            except EabProfileLookupError as err:
                self.logger.error("Trigger chain rewrite failed: %s", err)
                return "EAB profile lookup failed", None
            overlay_error, factory = factory.eab_chain_overlay(self.logger, profile)
            if overlay_error:
                return overlay_error, None
        return factory.cert_chain_rewrite(self.logger, cert_bundle)

    def _payload_process(self, payload: str) -> Tuple[int, str, str]:
        """process payload"""
        self.logger.debug("Trigger._payload_process()")
        with self.cahandler(self.debug, self.logger) as ca_handler:
            if payload:
                error, cert_bundle, cert_raw = ca_handler.trigger(payload)
                if cert_bundle and cert_raw:
                    cert_pem = convert_byte_to_string(
                        cert_der2pem(b64_decode(self.logger, cert_raw))
                    )
                    rewrite_error, cert_bundle = self._cert_bundle_rewrite(
                        cert_bundle, cert_pem
                    )
                    if rewrite_error:
                        code = 400
                        message = rewrite_error
                        detail = None
                    else:
                        code, message, detail = self._cert_store(
                            cert_bundle, cert_raw, cert_pem
                        )
                else:
                    code = 400
                    message = error
                    detail = None
            else:
                code = 400
                message = "payload malformed"
                detail = None

        self.logger.debug("Trigger._payload_process() ended with: %s %s", code, message)
        return (code, message, detail)

    def _auth_check(self, raw_body: bytes, headers: Optional[Dict[str, Any]]) -> bool:
        """Return True when the request passes trigger HMAC authentication."""
        if self.auth_disabled:
            return True
        signature = trigger_signature_from_headers(headers)
        if trigger_hmac_verify(raw_body, signature, self.hmac_keys):
            return True
        self.logger.warning(
            "Trigger authentication failed (missing/invalid %s)",
            TRIGGER_SIGNATURE_HEADER,
        )
        return False

    def parse(
        self, content: Any, headers: Optional[Dict[str, Any]] = None
    ) -> Dict[str, str]:
        """new oder request"""
        self.logger.debug("Trigger.parse()")

        if not self.enabled:
            self.logger.warning(
                "Trigger endpoint disabled; set [Trigger] enabled=True, "
                "hmac_keys (or gated auth_disable), ca_cert, and use a CA handler "
                "with supports_trigger=True"
            )
            response_dic = {
                "header": {},
                "code": 403,
                "data": {
                    "status": 403,
                    "type": "unauthorized",
                    "detail": "trigger endpoint disabled",
                },
            }
            self.logger.debug(_PARSE_RETURNS_MSG, json.dumps(response_dic))
            return response_dic

        if isinstance(content, (bytes, bytearray)):
            raw_body = bytes(content)
        else:
            raw_body = convert_string_to_byte(content if content is not None else "")

        if not self._auth_check(raw_body, headers):
            response_dic = {
                "header": {},
                "code": 403,
                "data": {
                    "status": 403,
                    "type": "unauthorized",
                    "detail": "trigger authentication failed",
                },
            }
            self.logger.debug(_PARSE_RETURNS_MSG, json.dumps(response_dic))
            return response_dic

        # convert to json structure
        try:
            payload = json.loads(convert_byte_to_string(raw_body))
        except Exception:
            payload = {}

        if "payload" in payload:
            if payload["payload"]:
                code, message, detail = self._payload_process(payload["payload"])
            else:
                code = 400
                message = "malformed"
                detail = "payload empty"
        else:
            code = 400
            message = "malformed"
            detail = "payload missing"
        response_dic = {}

        # prepare/enrich response
        response_dic["header"] = {}
        response_dic["code"] = code
        response_dic["data"] = {"status": code, "type": message}
        if detail:
            response_dic["data"]["detail"] = detail

        self.logger.debug(_PARSE_RETURNS_MSG, json.dumps(response_dic))
        return response_dic
