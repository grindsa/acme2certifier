# -*- coding: utf-8 -*-
# pylint: disable=r0913
"""message class"""

from __future__ import print_function
import json
import logging
from typing import Any, Tuple, Dict, List, Optional
from dataclasses import dataclass
from acme2certifier.acme_srv.helper import (
    decode_message,
    load_config,
    eab_handler_load,
    uts_to_date_utc,
    uts_now,
    protected_url_matches_request,
)
from acme2certifier.acme_srv.error import Error
from acme2certifier.acme_srv.db_handler import DBstore
from acme2certifier.acme_srv.nonce import Nonce
from acme2certifier.acme_srv.signature import Signature
from acme2certifier.acme_srv.helpers.global_variables import (
    DB_ERROR_MSG,
    CONFIGURATION_ERROR_DETAIL,
)

# Re-exported for backwards compatibility; the gate now lives in helpers.security_gate.
from acme2certifier.acme_srv.helpers.security_gate import (  # noqa: F401
    SECURITY_DISABLE_ACK_ENV,
    security_disable_acknowledged,
)
from acme2certifier.acme_srv.helpers.otel import set_span_outcome, span

ACME_ERROR_MALFORMED = "urn:ietf:params:acme:error:malformed"


def finish_response(
    handler: Any,
    response_dic: Optional[Dict[str, str]],
    code: int,
    message: Optional[str],
    detail: Optional[str] = None,
    add_nonce: bool = True,
    account_name: Optional[str] = None,
) -> Dict[str, str]:
    """Build the standard ACME status dict and pass it to ``prepare_response``."""
    return handler.prepare_response(
        response_dic or {},
        {"code": code, "type": message, "detail": detail},
        add_nonce=add_nonce,
        account_name=account_name,
    )


@dataclass
class MessageConfiguration:
    """Contains message related configuration options."""

    signature_check_disable: bool = False
    nonce_check_disable: bool = False
    acct_path: str = "/acme/acct/"
    revocation_path: str = "/acme/revokecert"
    eabkid_check_disable: bool = False
    eab_strict_mode: bool = True
    invalid_eabkid_deactivate: bool = False
    eab_handler: Optional[object] = None


class AccountRepository:
    """Repository for account related database operations"""

    def __init__(self, dbstore):
        self.dbstore = dbstore

    def account_lookup(self, key, value):
        """Lookup an account by a given key and value."""
        return self.dbstore.account_lookup(key, value)

    def account_update(self, data_dic, active):
        """Update account information in the database."""
        return self.dbstore.account_update(data_dic, active)

    def cli_permissions_get(self, account_name):
        """Get CLI permissions for a specific account."""
        return self.dbstore.cli_permissions_get(account_name)


class Message(object):
    """Message handler"""

    def __init__(
        self,
        debug: bool = False,
        srv_name: str = None,
        logger: object = None,
        config_dic=None,
    ):
        self.debug = debug
        self.logger = logger
        self.config_dic = config_dic
        self.nonce = Nonce(self.debug, self.logger, config_dic=config_dic)
        self.dbstore = DBstore(self.debug, self.logger)
        self.repo = AccountRepository(self.dbstore)
        self.server_name = srv_name
        self.config = self._load_configuration()
        # Absolute HTTP request URL for RFC 8555 §6.4 binding (set by views).
        self.request_url: Optional[str] = None

    def __enter__(self):
        """Makes ACMEHandler a Context Manager"""
        return self

    def __exit__(self, *args):
        """Close the connection at the end of the context"""

    def _reject_protected_url_mismatch(
        self, protected: Optional[Dict[str, str]], request_url: str
    ) -> Optional[Tuple[int, str, str]]:
        """RFC 8555 §6.4: protected url must equal the HTTP request target."""
        if not isinstance(protected, dict):
            return (
                400,
                ACME_ERROR_MALFORMED,
                "url missing in protected header",
            )
        protected_url = protected.get("url")
        if not protected_url:
            return (
                400,
                ACME_ERROR_MALFORMED,
                "url missing in protected header",
            )
        if not protected_url_matches_request(protected_url, request_url):
            self.logger.warning(
                "Rejecting JWS protected url mismatch protected=%s request=%s",
                protected_url,
                request_url,
            )
            return (
                400,
                ACME_ERROR_MALFORMED,
                "JWS protected 'url' does not match the request URL",
            )
        return None

    def _apply_security_disable_gate(
        self, nonce_check_disable: bool, signature_check_disable: bool
    ) -> Tuple[bool, bool]:
        """Keep checks on unless break-glass env acknowledges insecure disable flags."""
        if not (nonce_check_disable or signature_check_disable):
            return False, False

        enabled: List[str] = []
        if nonce_check_disable:
            enabled.append("nonce_check_disable")
        if signature_check_disable:
            enabled.append("signature_check_disable")
        enabled_csv = ", ".join(enabled)

        if not security_disable_acknowledged():
            self.logger.warning(
                "Ignoring %s in [Nonce]; nonce/signature checks remain enabled. "
                "Set %s=1 only for testing if you intentionally need these options.",
                enabled_csv,
                SECURITY_DISABLE_ACK_ENV,
            )
            return False, False

        self.logger.critical(
            "**** SECURITY DISABLE ACKNOWLEDGED via %s: %s ****",
            SECURITY_DISABLE_ACK_ENV,
            enabled_csv,
        )
        return nonce_check_disable, signature_check_disable

    def _apply_eabkid_check_disable_gate(self, eabkid_check_disable: bool) -> bool:
        """Honor eabkid_check_disable only when break-glass env acknowledges it."""
        if not eabkid_check_disable:
            return False

        if not security_disable_acknowledged():
            self.logger.warning(
                "Ignoring eabkid_check_disable in [EABhandler]; EAB kid checks "
                "remain enabled. Set %s=1 only for testing if you intentionally "
                "need this option.",
                SECURITY_DISABLE_ACK_ENV,
            )
            return False

        self.logger.critical(
            "**** SECURITY DISABLE ACKNOWLEDGED via %s: eabkid_check_disable ****",
            SECURITY_DISABLE_ACK_ENV,
        )
        return True

    def _load_configuration(self) -> MessageConfiguration:
        """Load and parse config from file and return MessageConfiguration dataclass."""
        self.logger.debug("Message._load_configuration()")
        config_dic = self.config_dic if self.config_dic is not None else load_config()
        msg_config = MessageConfiguration()
        if "Nonce" in config_dic:
            nonce_check_disable = config_dic.getboolean(
                "Nonce", "nonce_check_disable", fallback=False
            )
            signature_check_disable = config_dic.getboolean(
                "Nonce", "signature_check_disable", fallback=False
            )
            (
                msg_config.nonce_check_disable,
                msg_config.signature_check_disable,
            ) = self._apply_security_disable_gate(
                nonce_check_disable, signature_check_disable
            )
        if "EABhandler" in config_dic:
            msg_config.eabkid_check_disable = self._apply_eabkid_check_disable_gate(
                config_dic.getboolean(
                    "EABhandler", "eabkid_check_disable", fallback=False
                )
            )
            if msg_config.eabkid_check_disable:
                # Acknowledged disable: skip EAB handler load (existing behavior).
                pass
            elif (
                "eab_handler_file" in config_dic["EABhandler"]
                or "eab_handler_module" in config_dic["EABhandler"]
            ):
                eab_handler_module = eab_handler_load(self.logger, config_dic)
                if eab_handler_module:
                    msg_config.invalid_eabkid_deactivate = config_dic.getboolean(
                        "EABhandler", "invalid_eabkid_deactivate", fallback=False
                    )
                    msg_config.eab_handler = eab_handler_module.EABhandler
                else:
                    self.logger.critical("EABHandler could not get loaded")
            else:
                self.logger.critical(
                    "%s: EABHandler incomplete", CONFIGURATION_ERROR_DETAIL
                )

            msg_config.eab_strict_mode = config_dic.getboolean(
                "EABhandler", "eab_strict_mode", fallback=True
            )
        else:
            # No EAB configured — kid revalidation is N/A (not an explicit disable).
            msg_config.eabkid_check_disable = True

        if "Directory" in config_dic and "url_prefix" in config_dic["Directory"]:
            url_prefix = config_dic["Directory"]["url_prefix"]
            msg_config.acct_path = url_prefix + "/acme/acct/"
            msg_config.revocation_path = url_prefix + "/acme/revokecert"

        self.logger.debug("Message._load_configuration() ended")
        return msg_config

    _CHECK_EAB_CREDENTIALS_LOG_MSG = "Message._check_and_handle_invalid_eab_credentials() ended with account_name: %s"

    def _check_and_handle_invalid_eab_credentials(self, account_name: str):
        """Check for accounts with invalid eab credentials."""
        self.logger.debug("Message._check_and_handle_invalid_eab_credentials()")

        account_dic = self._safe_account_lookup(account_name)
        if not account_dic:
            self.logger.error("Account lookup for %s failed.", account_name)
            self.logger.debug(
                self._CHECK_EAB_CREDENTIALS_LOG_MSG,
                None,
            )
            return None

        eab_kid = account_dic.get("eab_kid", None)

        if self.config.eab_strict_mode and not eab_kid:
            self.logger.error("Account %s has no eab credentials", account_name)
            self.logger.debug(
                self._CHECK_EAB_CREDENTIALS_LOG_MSG,
                None,
            )
            return None

        if eab_kid and not self.config.eab_handler:
            # EAB is configured but no handler is available, so the kid cannot
            # be checked: reject the request and leave the account untouched
            self.logger.error(
                "EAB credentials of account %s cannot be verified: no EAB handler loaded",
                account_name,
            )
            self.logger.debug(
                self._CHECK_EAB_CREDENTIALS_LOG_MSG,
                None,
            )
            return None

        eab_mac_key_exists = True
        if eab_kid:
            eab_mac_key_exists = self._eab_mac_key_exists(eab_kid)
        if not eab_mac_key_exists:
            if eab_mac_key_exists is None:
                # lookup failed: the store gave no answer about this kid, so
                # refuse the request but leave the account as it is
                self.logger.error(
                    "EAB credentials: %s could not be verified as eab-credential store lookup failed.",
                    eab_kid,
                )
            else:
                self._handle_missing_eab_credentials(account_name, eab_kid)
            self.logger.debug(
                self._CHECK_EAB_CREDENTIALS_LOG_MSG,
                None,
            )
            return None

        self.logger.debug(
            "Message._check_and_handle_invalid_eab_credentials() eab credentials validated or not required for account_name: %s",
            account_name,
        )
        self.logger.debug(
            self._CHECK_EAB_CREDENTIALS_LOG_MSG,
            account_name,
        )
        return account_name

    def _safe_account_lookup(self, account_name: str):
        try:
            return self.repo.account_lookup("name", account_name)
        except Exception as err:
            self.logger.error(f"Account lookup for {account_name} failed: {err}")
            return None

    def _eab_mac_key_exists(self, eab_kid: str) -> Optional[bool]:
        """Look up eab_kid in the eab-credential store; None if that lookup failed."""
        try:
            with self.config.eab_handler(self.logger) as eab_handler:
                eab_mac_key = eab_handler.mac_key_get(eab_kid)
                if not eab_mac_key:
                    return False
                return True
        except Exception as err:
            self.logger.error(f"EAB handler error: {err}")
            return None

    def _handle_missing_eab_credentials(self, account_name: str, eab_kid: str):
        self.logger.error(
            "EAB credentials: %s could not be found in eab-credential store.",
            eab_kid,
        )
        if self.config.invalid_eabkid_deactivate:
            self.logger.error(
                "Account %s will be deactivated due to missing eab credentials",
                account_name,
            )
            data_dic = {
                "name": account_name,
                "status_id": 7,
                "jwk": f"DEACTIVATED invalid_eabkid_deactivate {account_name} {uts_to_date_utc(uts_now())}",
            }
            try:
                self.repo.account_update(data_dic, active=False)
            except Exception as err:
                self.logger.error(f"Account update failed: {err}")

    def _extract_account_name_for_revocation(
        self, content: Dict[str, str]
    ) -> Optional[str]:
        """this is needed for cases where we get a revocation message signed with account key but account name is missing"""
        self.logger.debug("Message._extract_account_name_for_revocation()")

        try:
            account_list = self.repo.account_lookup("jwk", json.dumps(content["jwk"]))
        except Exception as err_:
            self.logger.critical(
                f"{DB_ERROR_MSG}: failed to look up account name for revocation: {err_}"
            )
            return None
        if account_list and "name" in account_list:
            kid = account_list["name"]
        else:
            kid = None

        self.logger.debug(
            "Message._get_account_name_for_revocation() ended with kid: %s", kid
        )
        return kid

    def _extract_account_name_from_content(
        self, content: Dict[str, str]
    ) -> Optional[str]:
        """get name for account"""
        self.logger.debug("Message._name_get(): content: %s", content)

        if "kid" in content:
            self.logger.debug("Message._name_get(): kid: %s", content["kid"])
            kid = content["kid"].replace(
                f"{self.server_name}{self.config.acct_path}", ""
            )
            if "/" in kid:
                self.logger.debug("Message._name_get(): clear kid")
                kid = None
        elif "jwk" in content and "url" in content:
            self.logger.debug(
                "Message._name_get(): server_name: %s url: %s",
                self.server_name,
                content["url"],
            )
            if content["url"] == f"{self.server_name}{self.config.revocation_path}":
                self.logger.debug("Message._name_get(): revocation")
                kid = self._extract_account_name_for_revocation(content)
            else:
                kid = None
        else:
            kid = None

        self.logger.debug(
            "Message._extract_account_name_from_content() returns: %s", kid
        )
        return kid

    def extract_account_name_from_content(
        self, content: Dict[str, str]
    ) -> Optional[str]:
        """public method to get name for account"""
        self.logger.debug("Message.extract_account_name_from_content()")
        kid = self._extract_account_name_from_content(content)
        self.logger.debug(
            "Message.extract_account_name_from_content() ended with: %s", kid
        )
        return kid

    def _check_nonce_for_replay_protection(
        self, skip_nonce_check: bool, protected: Dict[str, str]
    ) -> Tuple[int, Optional[str], Optional[str]]:
        """check nonce for anti replay protection"""
        self.logger.debug("Message._check_nonce_for_replay_protection()")
        with span("acme.nonce.check") as active:
            if skip_nonce_check or self.config.nonce_check_disable:
                if self.config.nonce_check_disable:
                    self.logger.error(
                        "**** NONCE CHECK DISABLED!!! Severe security issue ****"
                    )
                else:
                    self.logger.info(
                        "Skip nonce check of inner payload during keyrollover"
                    )
                code = 200
                message = None
                detail = None
                set_span_outcome(active, "skipped")
            else:
                code, message, detail = self.nonce.check(protected)
                set_span_outcome(active, "success" if code == 200 else "failure")

        self.logger.debug(
            "Message._check_nonce_for_replay_protection() ended with: %s", code
        )
        return (code, message, detail)

    def _reject_invalid_key_headers(
        self, protected: Optional[Dict[str, str]]
    ) -> Optional[Tuple[int, str, str]]:
        """Reject conflicting key headers and non-string account identifiers."""
        if not isinstance(protected, dict):
            return None
        if "kid" in protected and "jwk" in protected:
            self.logger.warning(
                "Rejecting JWS protected header containing both kid and jwk"
            )
            return (
                400,
                ACME_ERROR_MALFORMED,
                "The request included both 'kid' and 'jwk' fields; only one is allowed",
            )
        if "kid" in protected and not isinstance(protected["kid"], str):
            return 400, ACME_ERROR_MALFORMED, "JWS protected 'kid' must be a string"
        return None

    def _validate_message_and_check_signature(
        self,
        skip_nonce_check: bool,
        skip_signature_check: bool,
        content: str,
        protected: Dict[str, str],
        use_emb_key: bool,
        request_url: Optional[str] = None,
    ) -> Tuple[int, str, str, str]:
        """Decoding successful - check nonce for anti replay protection and signature."""
        self.logger.debug("Message._validate_message_and_check_signature()")

        invalid = self._reject_invalid_key_headers(protected)
        if invalid is not None:
            code, message, detail = invalid
            return (code, message, detail, None)

        if request_url is not None:
            url_mismatch = self._reject_protected_url_mismatch(protected, request_url)
            if url_mismatch is not None:
                code, message, detail = url_mismatch
                return (code, message, detail, None)

        code, message, detail = self._check_nonce_for_replay_protection(
            skip_nonce_check, protected
        )
        account_name = None

        # nonce check successful - get account name
        account_name = self._extract_account_name_from_content(protected)

        if code == 200 and not skip_signature_check:
            signature = Signature(self.debug, self.server_name, self.logger)
            with span("acme.jws.verify") as active:
                sig_check, error, error_detail = signature.check(
                    account_name, content, use_emb_key, protected
                )
                if sig_check:
                    code = 200
                    message = None
                    detail = None
                    set_span_outcome(active, "success")
                else:
                    code = 403
                    message = error
                    detail = error_detail
                    set_span_outcome(active, "failure")

            self.logger.debug(
                "Message._validate_message_and_check_signature() ended with: %s", code
            )

        # check for invalid eab-credentials if not disabled and not using embedded key
        # must not run before the signature check as it may deactivate the account
        if code == 200 and not self.config.eabkid_check_disable and not use_emb_key:
            account_name = self._check_and_handle_invalid_eab_credentials(account_name)
            if not account_name:
                return (
                    403,
                    "urn:ietf:params:acme:error:unauthorized",
                    "invalid eab credentials",
                    None,
                )

        return (code, message, detail, account_name)

    # pylint: disable=R0914
    def check(
        self,
        content: str,
        use_emb_key: bool = False,
        skip_nonce_check: bool = False,
        request_url: Optional[str] = None,
        skip_request_url_check: bool = False,
    ) -> Tuple[int, str, str, Dict[str, str], Dict[str, str], str]:
        """validate message"""
        self.logger.debug("Message.check()")

        # disable signature check if paramter has been set
        if self.config.signature_check_disable:
            self.logger.error(
                "**** SIGNATURE_CHECK_DISABLE!!! Severe security issue ****"
            )
            skip_signature_check = True
        else:
            skip_signature_check = False

        bind_url: Optional[str] = None
        if not skip_request_url_check:
            candidate = request_url if request_url is not None else self.request_url
            if isinstance(candidate, str):
                bind_url = candidate

        # decode message
        result, error_detail, protected, payload, _signature = decode_message(
            self.logger, content
        )
        account_name = None
        if result:
            (
                code,
                message,
                detail,
                account_name,
            ) = self._validate_message_and_check_signature(
                skip_nonce_check,
                skip_signature_check,
                content,
                protected,
                use_emb_key,
                request_url=bind_url,
            )
        else:
            code = 400
            message = ACME_ERROR_MALFORMED
            detail = error_detail

        self.logger.debug("Message._check() ended with:%s", code)
        return (code, message, detail, protected, payload, account_name)

    def cli_check(
        self, content: str
    ) -> Tuple[int, str, str, Dict[str, str], Dict[str, str], str, Dict[str, str]]:
        """validate message coming from CLI client"""
        self.logger.debug("Message.cli_check()")

        # decode message
        result, error_detail, protected, payload, _signature = decode_message(
            self.logger, content
        )
        account_name = None
        permissions = {}
        if result:
            invalid = self._reject_invalid_key_headers(protected)
            if invalid is not None:
                code, message, detail = invalid
                self.logger.debug("Message.cli_check() ended with:%s", code)
                return (
                    code,
                    message,
                    detail,
                    protected,
                    payload,
                    None,
                    permissions,
                )
            # check signature
            account_name = self._extract_account_name_from_content(protected)
            signature = Signature(self.debug, self.server_name, self.logger)
            sig_check, error, error_detail = signature.cli_check(account_name, content)
            if sig_check:
                code = 200
                message = None
                detail = None
                try:
                    permissions = self.repo.cli_permissions_get(account_name)
                except Exception as err:
                    self.logger.error(f"cli_permissions_get failed: {err}")
                    permissions = {}
            else:
                code = 403
                message = error
                detail = error_detail
        else:
            # message could not get decoded
            code = 400
            message = ACME_ERROR_MALFORMED
            detail = error_detail

        self.logger.debug("Message.cli_check() ended with:%s", code)
        return (code, message, detail, protected, payload, account_name, permissions)

    def prepare_response(
        self,
        response_dic: Dict[str, str],
        status_dic: Dict[str, str],
        add_nonce: bool = True,
        account_name: Optional[str] = None,
    ) -> Dict[str, str]:
        """prepare response_dic; log ACME problems at WARNING/ERROR"""
        self.logger.debug("Message.prepare_response()")
        if "code" not in status_dic:
            status_dic["code"] = 500
            status_dic["type"] = "urn:ietf:params:acme:error:serverInternal"
            status_dic["detail"] = "http status code missing"

        if "type" not in status_dic:
            status_dic["type"] = "urn:ietf:params:acme:error:serverInternal"

        if "detail" not in status_dic:
            status_dic["detail"] = None

        # create response
        response_dic["code"] = status_dic["code"]

        # create header if not existing
        if "header" not in response_dic:
            response_dic["header"] = {}

        if status_dic["code"] >= 400:
            if status_dic["detail"]:
                # some error occured get details
                error_message = Error(self.debug, self.logger)
                status_dic["detail"] = error_message.enrich_error(
                    status_dic["type"], status_dic["detail"]
                )
                response_dic["data"] = {
                    "status": status_dic["code"],
                    "type": status_dic["type"],
                    "detail": status_dic["detail"],
                }
            else:
                response_dic["data"] = {
                    "status": status_dic["code"],
                    "type": status_dic["type"],
                }

            log_level = logging.ERROR if status_dic["code"] >= 500 else logging.WARNING
            self.logger.log(
                log_level,
                "ACME problem code=%s type=%s detail=%s account=%s",
                status_dic["code"],
                status_dic.get("type"),
                response_dic["data"].get("detail"),
                account_name,
            )

        # always add nonce to header
        if add_nonce:
            response_dic["header"]["Replay-Nonce"] = self.nonce.generate_and_add()

        return response_dic

    def finish_response(
        self,
        response_dic: Optional[Dict[str, str]],
        code: int,
        message: Optional[str],
        detail: Optional[str] = None,
        add_nonce: bool = True,
        account_name: Optional[str] = None,
    ) -> Dict[str, str]:
        """Wrap ``prepare_response`` with the standard ACME status dict."""
        return finish_response(
            self, response_dic, code, message, detail, add_nonce, account_name
        )
