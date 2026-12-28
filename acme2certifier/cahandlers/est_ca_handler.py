# -*- coding: utf-8 -*-
"""ca handler for generic EST server"""

from __future__ import print_function
from typing import Any, List, Tuple, Dict
import requests
from requests.auth import HTTPBasicAuth
from requests_pkcs12 import Pkcs12Adapter
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization.pkcs7 import (
    load_pem_pkcs7_certificates,
    load_der_pkcs7_certificates,
)

# pylint: disable=e0401
from acme2certifier.acme_srv.helper import (
    load_config,
    b64_decode,
    b64_url_recode,
    b64_wrap,
    cert_pubkey_get,
    csr_pubkey_get,
    pembundle_to_list,
    convert_byte_to_string,
    convert_string_to_byte,
    config_proxy_load,
    handler_config_check,
    config_number_load,
    config_option_load,
    pkcs7_to_pem,
    config_ca_bundle_load,
    client_session_apply,
)
from acme2certifier.acme_srv.helpers.global_variables import CONFIGURATION_ERROR_DETAIL


class CAhandler(object):
    """EST CA  handler"""

    def __init__(self, _debug: bool = False, logger: object = None):
        self.logger = logger
        self.est_host = None
        self.est_client_cert = False
        self.cert_passphrase = False
        self.est_user = None
        self.est_password = None
        self.ca_bundle = True
        self.proxy = None
        self.request_timeout = 20
        self.session = None

    def __enter__(self):
        """Makes CAhandler a Context Manager"""
        if not self.est_host:
            self._config_load()
        return self

    def __exit__(self, *args):
        """cose the connection at the end of the context"""

    def _cacerts_get(self) -> Tuple[str, str]:
        """get ca certs from cerver"""
        self.logger.debug("CAhandler._cacerts_get()")
        error = None
        if self.est_host:
            try:
                if self.est_client_cert:
                    self.logger.debug("CAhandler._cacerts_get() by using client-certs")
                    # client auth
                    response = self.session.get(
                        self.est_host + "/cacerts",
                        verify=self.ca_bundle,
                        proxies=self.proxy,
                        timeout=self.request_timeout,
                    )
                else:
                    self.logger.debug(
                        "CAhandler._cacerts_get() by using userid/password"
                    )
                    response = self.session.get(
                        self.est_host + "/cacerts",
                        auth=HTTPBasicAuth(self.est_user, self.est_password),
                        verify=self.ca_bundle,
                        proxies=self.proxy,
                        timeout=self.request_timeout,
                    )
                pem = self._pkcs7_to_pem(b64_decode(self.logger, response.text))
            except Exception as err_:
                self.logger.error("Error while getting the CA certificates: %s", err_)
                error = err_
                pem = None
        else:
            self.logger.error(
                '%s: "est_host" parameter is missing',
                CONFIGURATION_ERROR_DETAIL,
            )
            error = None
            pem = None

        self.logger.debug("CAhandler._cacerts_get() ended with err: %s", error)
        return (error, pem)

    def _cert_bundle_create(
        self, error: str, ca_pem: str, cert_raw: str
    ) -> Tuple[str, str, str]:
        """create cert bundle"""
        self.logger.debug("CAhandler._cert_bundle_create()")

        cert_bundle = None
        if not error:
            cert_bundle = cert_raw + ca_pem
            cert_raw = cert_raw.replace("-----BEGIN CERTIFICATE-----\n", "")
            cert_raw = cert_raw.replace("-----END CERTIFICATE-----\n", "")
            cert_raw = cert_raw.replace("\n", "")
        else:
            self.logger.error("Simpleenroll error: %s", error)

        self.logger.debug("CAhandler._cert_bundle_create()")
        return (error, cert_bundle, cert_raw)

    def _issued_cert_get(self, csr: str, cert_raw: str) -> Tuple[str, str]:
        """select the issued certificate from a reply holding several certificates"""
        self.logger.debug("CAhandler._issued_cert_get()")

        error = None
        cert_list = pembundle_to_list(self.logger, cert_raw or "")
        if len(cert_list) > 1:
            # a PKCS#7 does not define certificate order; match the CSR key
            cert_raw = None
            try:
                csr_pubkey = csr_pubkey_get(self.logger, csr)
                for cert in cert_list:
                    if cert_pubkey_get(self.logger, cert) == csr_pubkey:
                        cert_raw = cert
                        break
            except Exception as err_:
                self.logger.error(
                    "Error while looking up the issued certificate: %s", err_
                )
            if not cert_raw:
                error = "no certificate matching the csr found in enrollment response"

        self.logger.debug("CAhandler._issued_cert_get() ended with err: %s", error)
        return (error, cert_raw)

    def _config_host_load(self, config_dic: Any):
        """load est server address"""
        self.logger.debug("CAhandler._config_host_load()")

        est_host = config_option_load(self.logger, config_dic, "est_host", current=None)
        if est_host:
            self.est_host = est_host + "/.well-known/est"
        if not self.est_host:
            self.logger.error('Missing "est_host" parameter')

        self.logger.debug("CAhandler._config_host_load() ended")

    def _cert_passphrase_load(self, config_dic: Any):
        """load cert passphrase"""
        self.logger.debug("CAhandler._cert_passphrase_load()")
        self.cert_passphrase = config_option_load(
            self.logger, config_dic, "cert_passphrase", current=self.cert_passphrase
        )
        self.logger.debug("CAhandler._cert_passphrase_load() ended")

    def _config_clientauth_load(self, config_dic: Any):
        """check if we need to use clientauth"""
        self.logger.debug("CAhandler._config_clientauth_load()")

        # client auth via pem files
        if "est_client_cert" in config_dic["CAhandler"]:
            if "est_client_key" in config_dic["CAhandler"]:
                self.logger.debug("CAhandler._config_clientauth_load(): load pem")
                self.est_client_cert = config_dic.get(
                    "CAhandler", "est_client_cert", fallback=self.est_client_cert
                )
                client_session_apply(
                    self.session,
                    pem_cert=config_dic.get("CAhandler", "est_client_cert"),
                    pem_key=config_dic.get("CAhandler", "est_client_key"),
                )
            elif (
                "cert_passphrase" in config_dic["CAhandler"]
                or "cert_passphrase_variable" in config_dic["CAhandler"]
            ):
                self.logger.debug("CAhandler._config_clientauth_load(): load pkcs12")
                self.est_client_cert = config_dic.get("CAhandler", "est_client_cert")
                self._cert_passphrase_load(config_dic)
                client_session_apply(
                    self.session,
                    pkcs12_filename=config_dic.get("CAhandler", "est_client_cert"),
                    pkcs12_password=self.cert_passphrase,
                    mount_url=self.est_host,
                    pkcs12_adapter_cls=Pkcs12Adapter,
                )
            else:
                self.logger.error(
                    '%s: Clientauth incomplete: either "est_client_key or "cert_passphrase" parameter is missing in config file',
                    CONFIGURATION_ERROR_DETAIL,
                )

        self.logger.debug("CAhandler._config_clientauth_load() ended")

    def _config_userauth_load(self, config_dic: Any):
        """check if we need to use user-auth"""
        self.logger.debug("CAhandler._config_userauth_load()")

        if (
            "est_user_variable" in config_dic["CAhandler"]
            or "est_user" in config_dic["CAhandler"]
        ):
            self.est_user = config_option_load(
                self.logger, config_dic, "est_user", current=self.est_user
            )

        self.logger.debug("CAhandler._config_userauth_load() ended")

    def _config_password_load(self, config_dic: Any):
        """load password"""
        self.logger.debug("CAhandler._config_password_load()")

        if (
            "est_password_variable" in config_dic["CAhandler"]
            or "est_password" in config_dic["CAhandler"]
        ):
            self.est_password = config_option_load(
                self.logger, config_dic, "est_password", current=self.est_password
            )

        if (self.est_user and not self.est_password) or (
            self.est_password and not self.est_user
        ):
            self.logger.error(
                '%s: either "est_user" or "est_password" parameter is missing in config file',
                CONFIGURATION_ERROR_DETAIL,
            )

        self.logger.debug("CAhandler._config_password_load() ended")

    def _config_parameters_load(self, config_dic: Any):
        """load config paramters"""
        self.logger.debug("CAhandler._config_load()")

        self.ca_bundle = config_ca_bundle_load(
            self.logger, config_dic, current=self.ca_bundle
        )

        self.request_timeout = config_number_load(
            self.logger,
            config_dic,
            "request_timeout",
            cast=int,
            current=self.request_timeout,
        )

        self.logger.debug("CAhandler._config_load() ended")

    def _config_proxy_load(self, config_dic: Any):
        """load config paramters"""
        self.logger.debug("CAhandler._config_proxy_load()")
        self.proxy = config_proxy_load(self.logger, config_dic, self.est_host)
        self.logger.debug("CAhandler._config_proxy_load() ended")

    def _config_load(self):
        """ " load config from file"""
        # pylint: disable=R0912, R0915
        self.logger.debug("CAhandler._config_load()")
        config_dic = load_config(self.logger, "CAhandler")

        if "CAhandler" in config_dic:

            with requests.Session() as self.session:
                # load host information
                self._config_host_load(config_dic)
                # load clientauth
                self._config_clientauth_load(config_dic)
                # load user
                self._config_userauth_load(config_dic)
                # load password
                self._config_password_load(config_dic)
                # load paramters
                self._config_parameters_load(config_dic)
                # check if we have one authentication scheme
                if not self.est_client_cert and not self.est_user:
                    self.logger.error(
                        "%s: either user or client authentication must be configured",
                        CONFIGURATION_ERROR_DETAIL,
                    )
                elif self.est_client_cert and self.est_user:
                    self.logger.error(
                        "%s: user and client authentication cannot be configured together",
                        CONFIGURATION_ERROR_DETAIL,
                    )
                if self.est_client_cert and not self.ca_bundle:
                    self.logger.error(
                        "%s: client authentication requires a ca_bundle",
                        CONFIGURATION_ERROR_DETAIL,
                    )

        # load proxy information
        self._config_proxy_load(config_dic)

        self.logger.debug("CAhandler._config_load() ended")

    def _pkcs7_to_pem(self, pkcs7_content: str, outform: str = "string") -> List[str]:
        """convert pkcs7 to pem"""
        self.logger.debug("CAhandler._pkcs7_to_pem()")

        result = pkcs7_to_pem(self.logger, pkcs7_content, outform)

        self.logger.debug("Certificate._pkcs7_to_pem() ended")
        return result

    def _simpleenroll(self, csr: str) -> Tuple[str, str]:
        """EST /simpleenroll request."""
        self.logger.debug("CAhandler._simpleenroll()")
        error = None
        try:
            headers = {"Content-Type": "application/pkcs10"}
            if self.est_client_cert:
                # client auth
                response = self.session.post(
                    self.est_host + "/simpleenroll",
                    data=csr,
                    headers=headers,
                    verify=self.ca_bundle,
                    proxies=self.proxy,
                    timeout=self.request_timeout,
                )
            else:
                response = self.session.post(
                    self.est_host + "/simpleenroll",
                    data=csr,
                    auth=HTTPBasicAuth(self.est_user, self.est_password),
                    headers=headers,
                    verify=self.ca_bundle,
                    proxies=self.proxy,
                    timeout=self.request_timeout,
                )
            # response.raise_for_status()
            pem = self._pkcs7_to_pem(b64_decode(self.logger, response.text))
        except Exception as err_:
            self.logger.error("Enrollment error: %s", err_)
            error = str(err_)
            pem = None

        self.logger.debug("CAhandler._simpleenroll() ended with err: %s", error)
        return (error, pem)

    def enroll(self, csr: str) -> Tuple[str, str, str, bool]:
        """enroll certificate from NCLM"""
        self.logger.debug("CAhandler.enroll()")
        cert_bundle = None
        error = None
        cert_raw = None
        csr_orig = csr

        # recode csr
        csr = b64_wrap(b64_url_recode(self.logger, csr)) + "\n"

        if self.est_host:
            error, ca_pem = self._cacerts_get()

        if not error:
            if ca_pem:
                error, cert_raw = self._simpleenroll(csr)
                if not error:
                    # a reply with chain certificates is reduced to the issued one
                    error, cert_raw = self._issued_cert_get(csr_orig, cert_raw)
                # build certificate bundle
                error, cert_bundle, cert_raw = self._cert_bundle_create(
                    error, ca_pem, cert_raw
                )
            else:
                error = "no CA certificates found"
                self.logger.error("No CA certificates found")
        else:
            self.logger.error("Error while fetching the CA certificates: %s", error)

        self.logger.debug("Certificate.enroll() ended")
        return (error, cert_bundle, cert_raw, None)

    def handler_check(self):
        """check if handler is ready"""
        self.logger.debug("CAhandler.check()")
        error = handler_config_check(self.logger, self, ["est_host"])
        self.logger.debug("CAhandler.check() ended with %s", error)
        return error

    def poll(
        self, _cert_name: str, poll_identifier: str, _csr: str
    ) -> Tuple[str, str, str, str, bool]:
        """poll status of pending CSR and download certificates"""
        self.logger.debug("CAhandler.poll()")

        error = "Method not implemented."
        cert_bundle = None
        cert_raw = None
        rejected = False

        self.logger.debug("CAhandler.poll() ended")
        return (error, cert_bundle, cert_raw, poll_identifier, rejected)

    def revoke(
        self, _cert: str, _rev_reason: str, _rev_date: str
    ) -> Tuple[int, str, str]:
        """revoke certificate"""
        self.logger.debug("CAhandler.tsg_id_lookup()")

        code = 500
        message = "urn:ietf:params:acme:error:serverInternal"
        detail = "Revocation is not supported."

        self.logger.debug("CAhandler.revoke() ended")
        return (code, message, detail)

    def trigger(self, _payload: str) -> Tuple[str, str, str]:
        """process trigger message and return certificate"""
        self.logger.debug("CAhandler.trigger()")

        error = "Method not implemented."
        cert_bundle = None
        cert_raw = None

        self.logger.debug("CAhandler.trigger() ended with error: %s", error)
        return (error, cert_bundle, cert_raw)
